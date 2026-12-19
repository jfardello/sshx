package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/fileupdate"
)

func initHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	return home
}

func runInit(t *testing.T, d dependencies, answers []string, args ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	d.stdout, d.stderr = &output, &output
	d.initPrompt = func(_ context.Context, s string) (string, error) {
		output.WriteString(s)
		if len(answers) == 0 {
			t.Fatalf("unexpected question %q", s)
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	if d.agePrompt == nil {
		d.agePrompt = func(context.Context, string, int) ([]byte, error) {
			t.Fatal("unexpected secret prompt")
			return nil, nil
		}
	}
	cmd := newRootCommandWithDependencies(d)
	cmd.SetArgs(append([]string{"init"}, args...))
	err := cmd.ExecuteContext(t.Context())
	if len(answers) != 0 {
		t.Fatalf("unused answers %d: %v", len(answers), err)
	}
	return output.String(), err
}

func TestInitPersonalStore(t *testing.T) {
	home := initHome(t)
	key := filepath.Join(home, "config", "sshx", "identity.age")
	root := filepath.Join(home, "vault")
	d := dependencies{loadConfig: loadUserConfig, agePrompt: func(_ context.Context, prompt string, _ int) ([]byte, error) {
		if prompt == "SSH password: " {
			return []byte("fixture-password"), nil
		}
		return []byte("fixture-passphrase"), nil
	}}
	out, err := runInit(t, d, []string{"", "y", "yes"})
	if err != nil || !strings.Contains(out, "Policy SHA-256") || !strings.Contains(out, "sshx ssh personal/server") || strings.Contains(out, "fixture-") {
		t.Fatal(err, out)
	}
	cfg, err := config.LoadUser()
	if err != nil || cfg.CredentialBackend == nil || *cfg.CredentialBackend != "age" || cfg.Age == nil || *cfg.Age.Store != root || !slices.Equal(cfg.Age.IdentityFiles, []string{key}) {
		t.Fatal("wrong defaults", err)
	}
	if _, err := agestore.IdentityRecipient(t.Context(), root, agestore.IdentitySource{Path: key}, nil); !errors.Is(err, agestore.ErrLocked) {
		t.Fatalf("expected encrypted identity, got %v", err)
	}
	repo, err := agestore.Open(t.Context(), root, agestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	review, err := repo.InspectPolicy(t.Context())
	if err != nil || len(review.Policy.Admins) != 1 || len(review.Policy.Rules) != 1 || review.Policy.Rules[0].Path != "^" || len(review.Policy.Rules[0].Recipients) != 0 {
		t.Fatal("unexpected personal policy", err)
	}
	var stdout bytes.Buffer
	runner := &recordingRunner{}
	d.stdout, d.stderr, d.runProgram = &stdout, &stdout, runner.run
	for _, args := range [][]string{{"age", "add", "secret", "personal/server", "--target", "alice@server.example"}, {"ssh", "personal/server"}} {
		cmd := newRootCommandWithDependencies(d)
		cmd.SetArgs(args)
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatal(args, err)
		}
	}
	if runner.program != "ssh" || !slices.Equal(runner.args, []string{"alice@server.example"}) || string(runner.password) != "fixture-password" || strings.Contains(stdout.String(), "fixture-") {
		t.Fatal("wrong connection or exposed secret")
	}
}

func TestInitResume(t *testing.T) {
	home := initHome(t)
	key, root := filepath.Join(home, "admin"), filepath.Join(home, "custom")
	admin, err := agestore.GenerateIdentityFile(t.Context(), root, key, agestore.IdentityOptions{Unencrypted: true})
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--store", root, "--identity", key}
	out, err := runInit(t, dependencies{}, []string{"yes", ""}, args...)
	if !errors.Is(err, context.Canceled) || !strings.Contains(out, admin) {
		t.Fatal(err, out)
	}
	name, _ := config.UserPath()
	if _, err = os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("saved before acceptance")
	}
	trust, _ := config.AgeTrustDir()
	repo, err := agestore.Open(t.Context(), root, agestore.Options{TrustDir: trust})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Snapshot(t.Context()); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatal("trusted without acceptance", err)
	}
	wrong := filepath.Join(home, "other")
	if _, err = agestore.GenerateIdentityFile(t.Context(), root, wrong, agestore.IdentityOptions{Unencrypted: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = runInit(t, dependencies{}, []string{"yes"}, "--store", root, "--identity", wrong); err == nil {
		t.Fatal("accepted wrong identity")
	}
	if _, err = runInit(t, dependencies{}, []string{"yes", "yes"}, args...); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	out, err = runInit(t, dependencies{}, []string{"y"}, "--backend", "age")
	after, statErr := os.Stat(name)
	if err != nil || statErr != nil || !os.SameFile(info, after) || !strings.Contains(out, "already trusted") {
		t.Fatal("repeated setup changed config", out, err)
	}
	review, err := repo.InspectPolicy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	review.Policy.Rules[0].ID = "revised"
	if _, _, err = repo.ApplyPolicy(t.Context(), review.Policy, agestore.Access{Identities: []agestore.IdentitySource{{Path: key}}}); err != nil {
		t.Fatal(err)
	}
	out, err = runInit(t, dependencies{}, []string{"yes", "no"}, "--backend", "age")
	if !errors.Is(err, context.Canceled) || !strings.Contains(out, "revised") || !strings.Contains(out, "default") {
		t.Fatal(err, out)
	}
	if _, err = repo.Snapshot(t.Context()); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatal("changed policy trusted", err)
	}
}

func TestInitSafety(t *testing.T) {
	home := initHome(t)
	name, _ := config.UserPath()
	for _, args := range [][]string{
		{"--backend", "auto"}, {"--store", "relative"}, {"--identity", filepath.Join(home, "vault", "key")},
		{"--backend", "gopass", "--store", home}, {"--backend", "age", "--store", ""},
		{"--identity", filepath.Join(name, "identity")}, {"--store", name + ".lock"},
	} {
		if _, err := runInit(t, dependencies{}, nil, args...); err == nil {
			t.Fatal(args)
		}
	}
	if _, err := runInit(t, dependencies{}, []string{"4"}); err != nil {
		t.Fatal(err)
	}
	if _, err := runInit(t, dependencies{}, []string{"1", "n"}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatal("files created before confirmation", err)
	}
	d := dependencies{agePrompt: func(_ context.Context, s string, _ int) ([]byte, error) { return []byte(s), nil }}
	if _, err := runInit(t, d, []string{"yes"}, "--backend", "age"); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatal(err)
	}
	root := filepath.Join(home, "vault")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "unrelated"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runInit(t, dependencies{}, nil, "--backend", "age"); err == nil {
		t.Fatal("accepted nonempty directory")
	}
}

func TestInitExternalProviders(t *testing.T) {
	initHome(t)
	gp, ss := &recordingStore{}, &recordingStore{}
	d := dependencies{gopassStore: gp, secretServiceStore: func(context.Context) (credentialStore, error) { return ss, nil }}
	name, _ := config.UserPath()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("# keep\nagent:\n  verbose: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runInit(t, d, []string{"2", "work/", "yes"}); err != nil {
		t.Fatal(err)
	}
	before, err := config.LoadUser()
	if err != nil || *before.GopassPrefix != "work" || *before.CredentialBackend != "gopass" || gp.searchPrefix != "work" || gp.secretCalls != 0 || gp.closeCalls != 1 {
		t.Fatal(err)
	}
	ss.searchErr = errors.New("private-marker")
	if _, err = runInit(t, d, []string{"Login", "yes"}, "--backend", "secret-service"); err == nil || strings.Contains(err.Error(), "private-marker") {
		t.Fatal(err)
	}
	if current, _ := config.LoadUser(); *current.CredentialBackend != "gopass" {
		t.Fatal("changed after provider failure")
	}
	ss.searchErr = nil
	if _, err = runInit(t, d, []string{"Login", "yes"}, "--backend", "secret-service"); err != nil {
		t.Fatal(err)
	}
	current, err := config.LoadUser()
	data, _ := os.ReadFile(name)
	if err != nil || !bytes.Contains(data, []byte("# keep")) || !*current.Agent.Verbose || current.GopassPrefix != nil || *current.SecretCollection != "Login" || *current.CredentialBackend != "secret-service" || ss.searchPrefix != "Login" || ss.secretCalls != 0 || ss.closeCalls != 2 {
		t.Fatal(err, string(data))
	}
	if _, err = config.ConfigureBackend(t.Context(), name, before, "gopass", "", config.AgeOverrides{}); !errors.Is(err, fileupdate.ErrConflict) {
		t.Fatal("stale config accepted", err)
	}
}

func TestInitMissingProviderHint(t *testing.T) {
	initHome(t)
	t.Setenv("PATH", t.TempDir())
	var out bytes.Buffer
	d := dependencies{goos: "darwin", gopassStore: newGopassStore(&out), stdout: &out, stderr: &out}
	cmd := newRootCommandWithDependencies(d)
	cmd.SetArgs([]string{"credentials", "list"})
	if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "sshx init") {
		t.Fatal(err)
	}
}

func TestInitPublicPrompt(t *testing.T) {
	for _, tc := range []struct {
		input, want string
		err         error
	}{
		{"\n", "", nil}, {"yex\bs\n", "yes", nil}, {"y\x04", "", context.Canceled}, {"\x03", "", context.Canceled},
	} {
		master, _, fd := registrationPTY(t)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		done := make(chan error, 1)
		go func() {
			answer, err := readTerminalLineFD(ctx, fd, registrationPassphrasePrompt, 32, publicLine)
			if string(answer) != tc.want || !errors.Is(err, tc.err) {
				done <- errors.New("unexpected terminal answer")
				return
			}
			done <- nil
		}()
		registrationPromptOutput(t, master)
		_, err := master.WriteString(tc.input)
		result := <-done
		cancel()
		if err != nil || result != nil {
			t.Fatalf("input %q: %v %v", tc.input, err, result)
		}
	}
}
