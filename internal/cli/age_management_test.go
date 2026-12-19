package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
)

type ageHarness struct {
	t                        *testing.T
	root, key, policy, admin string
	prompt                   func(context.Context, string, int) ([]byte, error)
}

func newAgeHarness(t *testing.T) *ageHarness {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	h := &ageHarness{t: t, root: filepath.Join(dir, "store"), key: filepath.Join(dir, "key"), policy: filepath.Join(dir, "policy")}
	h.prompt = func(context.Context, string, int) ([]byte, error) { t.Fatal("unexpected prompt"); return nil, nil }
	configEditWant(t, "", "config", "age.store", h.root)
	configEditWant(t, "", "config", "age.identity-files", h.key)
	return h
}

func (h *ageHarness) run(ok bool, input string, args ...string) string {
	t := h.t
	t.Helper()
	var output bytes.Buffer
	cmd := newRootCommandWithDependencies(dependencies{stdout: &output, stderr: &output, loadConfig: loadUserConfig, agePrompt: h.prompt})
	cmd.SetIn(strings.NewReader(input))
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs(append([]string{"age"}, args...))
	err := cmd.ExecuteContext(t.Context())
	if (err == nil) != ok {
		t.Fatalf("%v: unexpected result %v", args, err)
	}
	if err != nil {
		output.WriteString(err.Error())
	}
	if strings.Contains(output.String(), "MARKER") {
		t.Fatal("sensitive output")
	}
	return output.String()
}

func (h *ageHarness) writePolicy(id, recipient string) {
	policy := fmt.Sprintf("version: 1\nadmins: [%s]\nrules:\n  - id: %s\n    path: '^team/'\n    recipients: [%s]\n", h.admin, id, recipient)
	if err := os.WriteFile(h.policy, []byte(policy), 0600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *ageHarness) init() {
	h.admin = strings.TrimSpace(h.run(true, "", "identity", "generate", "--output", h.key, "--unencrypted"))
	h.writePolicy("first", "")
	out := h.run(true, "", "init", "--store", h.root, "--policy", h.policy)
	h.run(false, "", "list")
	h.run(true, "", "trust", "--accept", strings.Fields(out)[4])
}

func TestAgeManagement(t *testing.T) {
	h := newAgeHarness(t)
	h.init()
	h.run(false, "", "identity", "generate", "--output", h.key, "--unencrypted")
	h.run(false, "", "init", "--policy", h.policy)
	add := []string{"add", "secret", "team/db", "--target", "me@host", "--stdin"}
	for _, bad := range []string{"", "a\nb", "a\x00b", strings.Repeat("x", agestore.MaxPayloadBytes+1)} {
		h.run(false, bad, add...)
	}
	h.run(true, "secret-MARKER\r\n", add...)
	h.run(false, "new", add...)
	h.run(true, "new", append(add, "--replace")...)
	h.run(false, "", "remove", "team/d", "--yes")
	h.run(false, "", "remove", "team/db", "--non-interactive")
	h.prompt = func(context.Context, string, int) ([]byte, error) { return []byte("no"), nil }
	h.run(false, "", "remove", "team/db")
	if out := h.run(true, "", "list"); !strings.Contains(out, "team/db\tme@host") {
		t.Fatal(out)
	}
	if out := h.run(true, "", "check"); !strings.Contains(out, "1 payloads") || !strings.Contains(out, agestore.RecipientCoverage) {
		t.Fatal(out)
	}
	h.run(true, "", "remove", "team/db", "--yes")
	if strings.Contains(h.run(true, "", "list"), "team/db") {
		t.Fatal("entry still present")
	}
	h.run(false, "", "remove", "team/db", "--yes")
}

func TestAgePolicyTrust(t *testing.T) {
	h := newAgeHarness(t)
	h.init()
	member := h.key + "2"
	recipient := strings.TrimSpace(h.run(true, "", "identity", "generate", "--output", member, "--unencrypted"))
	h.writePolicy("second", recipient)
	configEditWant(t, "", "config", "age.identity-files", member)
	if out := h.run(false, "", "policy", "apply", "--file", h.policy); !strings.Contains(out, "administrator") {
		t.Fatal(out)
	}
	configEditWant(t, "", "config", "age.identity-files", h.key)
	h.run(true, "", "policy", "apply", "--file", h.policy)
	out := h.run(true, "", "trust", "--show")
	for _, want := range []string{"- Rule 1 \"first\"", "+ Rule 1 \"second\"", recipient} {
		if !strings.Contains(out, want) {
			t.Fatal(out)
		}
	}
	h.run(false, "", "trust", "--accept", strings.Repeat("0", 64))
	h.run(false, "", "trust", "--non-interactive")
	h.run(false, "", "list")
	h.prompt = func(context.Context, string, int) ([]byte, error) { return []byte("yes"), nil }
	h.run(true, "", "trust")
	h.run(true, "", "check")
	if out := h.run(true, "", "policy", "apply", "--file", h.policy); !strings.Contains(out, "unchanged") {
		t.Fatal(out)
	}
}

func TestAgeEncryptedSSHKey(t *testing.T) {
	h := newAgeHarness(t)
	h.init()
	key, _ := registerTestKey(t, true)
	path := h.key + ".ssh"
	if err := os.WriteFile(path, key, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"add", "key", "team/key", "--file", path}
	h.run(false, "", append(args, "--non-interactive")...)
	h.run(false, string(key), "add", "key", "team/key", "--stdin")
	h.run(false, "invalid-MARKER", "add", "key", "team/key", "--stdin")
	h.prompt = func(_ context.Context, p string, _ int) ([]byte, error) {
		if p != registrationPassphrasePrompt {
			t.Fatal("wrong prompt")
		}
		return []byte("PASSPHRASE-MARKER"), nil
	}
	h.run(true, "", args...)
	trust, _ := config.AgeTrustDir()
	repo, err := agestore.Open(t.Context(), h.root, agestore.Options{TrustDir: trust})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := repo.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	access := agestore.Access{Identities: []agestore.IdentitySource{{Path: h.key}}}
	ref, err := snap.ResolvePath(t.Context(), "team/key", access)
	if err != nil {
		t.Fatal(err)
	}
	data, err := snap.ReadTyped(t.Context(), ref, "sshx.ssh-key", access)
	defer clear(data)
	if err != nil || !bytes.Equal(key, data) {
		t.Fatal("key encryption changed", err)
	}
	plain, _ := registerTestKey(t, false)
	h.run(true, string(plain), "add", "key", "team/plain", "--stdin")
}

func TestAgeProtectedIdentityAndCancellation(t *testing.T) {
	h := newAgeHarness(t)
	gen := []string{"identity", "generate", "--output", h.key}
	h.run(false, "", append(gen, "--non-interactive")...)
	h.prompt = func(context.Context, string, int) ([]byte, error) { return nil, errors.New("no tty MARKER") }
	h.run(false, "", gen...)
	h.prompt = func(context.Context, string, int) ([]byte, error) { return []byte("pass-MARKER"), nil }
	h.admin = strings.TrimSpace(h.run(true, "", gen...))
	h.writePolicy("first", "")
	init := h.run(true, "", "init", "--policy", h.policy)
	h.run(true, "", "trust", "--accept", strings.Fields(init)[4])
	h.run(true, "", "list")
	h.prompt = func(context.Context, string, int) ([]byte, error) { return nil, context.Canceled }
	h.run(false, "", "add", "secret", "team/x", "--target", "host")
	h.run(false, "", "list", "--non-interactive")
}

func TestAgeHelpAndErrors(t *testing.T) {
	h := newAgeHarness(t)
	if out := h.run(true, "", "--help"); !strings.Contains(out, "trust") {
		t.Fatal(out)
	}
	h.run(false, "", "add", "invalid")
	h.run(false, "", "add", "secret", "team/test", "MARKER")
	h.run(false, "", "add", "secret", "team/test", "--password=MARKER")
	h.run(false, "", "remove", "../escape", "--yes")
	h.run(false, "", "identity", "generate", "--output", filepath.Join(h.root, "id"), "--unencrypted")
}

func TestAgeListIgnoresCorruptPayload(t *testing.T) {
	h := newAgeHarness(t)
	h.init()
	h.run(true, "secret-MARKER", "add", "secret", "team/db", "--target", "me@host", "--stdin")
	data, err := os.ReadFile(filepath.Join(h.root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := agestore.ParseManifest(t.Context(), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	// Keep only the active catalog intact. The payload must be read by check alone.
	files, err := filepath.Glob(filepath.Join(h.root, "objects", "*.age"))
	if err != nil || len(files) < 2 {
		t.Fatal("missing encrypted objects", err)
	}
	for _, path := range files {
		if filepath.Base(path) != string(manifest.Groups[0].Catalog.ID)+".age" {
			if err := os.WriteFile(path, []byte("corrupt-MARKER"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !strings.Contains(h.run(true, "", "list"), "team/db") {
		t.Fatal("missing entry")
	}
	h.run(false, "", "check")
}
