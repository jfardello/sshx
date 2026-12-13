package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/promptprotocol"
)

func TestAgePasswordCommands(t *testing.T) {
	ctx := t.Context()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", base)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "config"))
	root, key := filepath.Join(base, "store"), filepath.Join(base, "id")
	trust, err := config.AgeTrustDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(trust, 0700); err != nil {
		t.Fatal(err)
	}
	admin, err := agestore.GenerateIdentityFile(ctx, root, key, agestore.IdentityOptions{Unencrypted: true})
	if err != nil {
		t.Fatal(err)
	}
	policy := agestore.Policy{Version: agestore.Version, Admins: []string{admin}, Rules: []agestore.Rule{{ID: "all", Path: "^"}}}
	store, _, review, err := agestore.Init(ctx, root, policy, agestore.Options{TrustDir: trust})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	access := agestore.Access{Identities: []agestore.IdentitySource{{Path: key}}}
	var private []string
	for _, name := range []string{"a", "b"} {
		entry := agestore.Entry{Path: "team/" + name, Type: "sshx.secret", Metadata: map[string]string{"sshx.target": name + "@example.org"}}
		result, err := store.Put(ctx, entry, []byte("password-"+name), access, false)
		if err != nil {
			t.Fatal(err)
		}
		private = append(private, string(result.Ref.EntryID), string(result.Ref.StoreID), "password-"+name)
	}
	configEditWant(t, "", "config", "set", "age.store", root)
	configEditWant(t, "", "config", "set", "age.identity-files", key)
	configEditWant(t, "", "config", "set", "credential-backend", "age")
	for _, tc := range []struct{ args, want []string }{
		{[]string{"credentials", "list"}, nil},
		{[]string{"ssh", "team/b", "uptime"}, []string{"b@example.org", "uptime"}},
		{[]string{"scp", "b@example.org", "local", ":/remote"}, []string{"local", "b@example.org:/remote"}},
		{[]string{"ssh", "--ui", "desktop"}, []string{"b@example.org"}},
	} {
		var stdout, stderr bytes.Buffer
		runner := &recordingRunner{}
		cmd := newRootCommandWithDependencies(dependencies{stdout: &stdout, stderr: &stderr, loadConfig: loadUserConfig, runProgram: runner.run,
			checkSSHTerminal: func() error { return nil },
			selectDesktop: func(_ context.Context, _ string, rows []promptprotocol.SelectionDisplay) (int, error) {
				if len(rows) != 2 || rows[1].Backend != "age" || rows[1].Label != "team/b" || rows[1].Collection != "" {
					t.Fatal("unexpected picker metadata")
				}
				return 1, nil
			}})
		cmd.SetArgs(tc.args)
		if err := cmd.ExecuteContext(ctx); err != nil {
			t.Fatal(tc.args, err)
		}
		if tc.want == nil {
			if runner.program != "" || !strings.Contains(stdout.String(), "team/b") {
				t.Fatal("expected metadata only")
			}
		} else if runner.program != tc.args[0] || !slices.Equal(runner.args, tc.want) || string(runner.password) != "password-b" {
			t.Fatal("wrong invocation", tc.args)
		}
		for _, value := range private {
			if strings.Contains(stdout.String()+stderr.String(), value) {
				t.Fatal("private data exposed")
			}
		}
	}
}
