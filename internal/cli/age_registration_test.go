package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/agent"
	"golang.org/x/crypto/ssh"
)

func (h *ageHarness) registerAgeKey(encrypted bool) ssh.PublicKey {
	t := h.t
	t.Helper()
	raw, pub := registerTestKey(t, encrypted)
	path := h.key + ".ssh"
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	h.run(true, "", "add", "key", "team/key", "--file", path)
	var out bytes.Buffer
	cmd := newRootCommandWithDependencies(dependencies{stdout: &out, stderr: &out, loadConfig: loadUserConfig, agePrompt: h.prompt,
		registrationPassphrase: func(ctx context.Context) ([]byte, error) { return h.prompt(ctx, registrationPassphrasePrompt, 4096) }})
	cmd.SetArgs([]string{"agent", "register", "work", "--backend", "age", "--reference", "team/key", "--enable", "--unrestricted-local"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	name, err := agent.RegistryPath()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Keys []agent.RegistryRecord }
	if json.Unmarshal(b, &doc) != nil || len(doc.Keys) != 1 || !agestore.ID(doc.Keys[0].Reference).Valid() || !agestore.ID(doc.Keys[0].Collection).Valid() || bytes.Contains(b, []byte("team/key")) {
		t.Fatal("registration did not persist only stable references")
	}
	return pub
}

func TestAgeRegistrationNestedPrompts(t *testing.T) {
	h := newAgeHarness(t)
	var prompts []string
	h.prompt = func(_ context.Context, msg string, _ int) ([]byte, error) {
		if msg == registrationPassphrasePrompt {
			prompts = append(prompts, "ssh")
			return []byte("PASSPHRASE-MARKER"), nil
		}
		prompts = append(prompts, "age")
		return []byte("identity-MARKER"), nil
	}
	h.admin = strings.TrimSpace(h.run(true, "", "identity", "generate", "--output", h.key))
	h.writePolicy("first", "")
	init := h.run(true, "", "init", "--policy", h.policy)
	h.run(true, "", "trust", "--accept", strings.Fields(init)[4])
	prompts = nil
	h.registerAgeKey(true)
	if strings.Join(prompts, ",") != "ssh,age,age,ssh" {
		t.Fatal(prompts)
	}
	h.run(true, "", "add", "secret", "team/db", "--target", "me@host")
	prompts = nil
	runner := &recordingRunner{}
	cmd := newRootCommandWithDependencies(dependencies{stdout: io.Discard, stderr: io.Discard, loadConfig: loadUserConfig, agePrompt: h.prompt, runProgram: runner.run})
	cmd.SetArgs([]string{"ssh", "team/db", "--credential-backend", "age"})
	if err := cmd.ExecuteContext(t.Context()); err != nil || runner.program != "ssh" || strings.Join(prompts, ",") != "age,age" {
		t.Fatal("expected separate discovery and selected read", err, prompts)
	}
	clear(runner.password)
}

// Exercise the installed OpenSSH client with both sshx password injection
// and a registered agent key. The server and credentials are disposable.
func TestAgeOpenSSH(t *testing.T) {
	if os.Getenv("SSHX_AGENT_OPENSSH_INTEGRATION") != "1" {
		t.Skip("set SSHX_AGENT_OPENSSH_INTEGRATION=1")
	}
	h := newAgeHarness(t)
	h.init()
	dir, err := os.MkdirTemp("", "sx-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("SSH_ASKPASS_REQUIRE", "never")
	t.Setenv("SSH_AUTH_SOCK", "")
	pub := h.registerAgeKey(false)
	h.run(true, "fixture", "add", "secret", "team/db", "--target", "tester@127.0.0.1", "--stdin")
	hostRaw, _ := registerTestKey(t, false)
	host, err := ssh.ParsePrivateKey(hostRaw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, method, allowedUser string }{
		{"password", "password", ""},
		{"publickey", "publickey", "tester"},
		{"denied-user", "publickey", "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := tc.method
			cfg := &ssh.ServerConfig{}
			cfg.AddHostKey(host)
			if method == "password" {
				cfg.PasswordCallback = func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
					if c.User() == "tester" && string(p) == "fixture" {
						return nil, nil
					}
					return nil, errors.New("wrong password")
				}
			} else {
				cfg.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
					if c.User() == "tester" && bytes.Equal(k.Marshal(), pub.Marshal()) {
						return nil, nil
					}
					return nil, errors.New("wrong public key")
				}
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_, port, _ := net.SplitHostPort(listener.Addr().String())
			hosts := filepath.Join(dir, "known_hosts")
			if err := os.WriteFile(hosts, []byte(fmt.Sprintf("[127.0.0.1]:%s %s", port, ssh.MarshalAuthorizedKey(host.PublicKey()))), 0600); err != nil {
				t.Fatal(err)
			}
			if method == "publickey" {
				reg := newRootCommandWithDependencies(dependencies{stdout: io.Discard, stderr: io.Discard, loadConfig: loadUserConfig})
				reg.SetArgs([]string{"agent", "register", "work", "--backend", "age", "--reference", "team/key",
					"--replace", "--enable", "--destination", tc.allowedUser + "@127.0.0.1", "--port", port, "--known-hosts", hosts})
				if err := reg.ExecuteContext(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			go serveAgeSSH(listener, cfg)
			flags := []string{"-F", "/dev/null", "-p", port, "-o", "UserKnownHostsFile=" + hosts, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes", "-o", "PreferredAuthentications=" + method, "-o", "IdentityFile=none", "-o", "ConnectTimeout=5", "-o", "NumberOfPasswordPrompts=1"}
			var out bytes.Buffer
			// OpenSSH and the verbose agent write stderr concurrently.
			stderr, err := os.CreateTemp(dir, "stderr-*")
			if err != nil {
				t.Fatal(err)
			}
			defer stderr.Close()
			cmd := newRootCommandWithDependencies(dependencies{stdout: &out, stderr: stderr, loadConfig: loadUserConfig, runProgram: func(program string, args []string, p []byte) error {
				in, err := os.Open(os.DevNull)
				if err != nil {
					return err
				}
				defer in.Close()
				return runPTY(program, args, p, in, &out, stderr)
			}})
			if method == "password" {
				cmd.SetArgs([]string{"ssh", "team/db", "--credential-backend", "age", "-x", strings.Join(flags, " "), "true"})
			} else {
				cmd.SetArgs(append(append([]string{"agent", "run", "--verbose", "--", "ssh"}, flags...), "tester@127.0.0.1", "true"))
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			err = cmd.ExecuteContext(ctx)
			diag, readErr := os.ReadFile(stderr.Name())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if tc.name == "denied-user" {
				if err == nil || ctx.Err() != nil || out.Len() != 0 || !strings.Contains(string(diag), "agent refused operation") {
					t.Fatalf("expected destination refusal, got %v %q %q", err, out.String(), string(diag))
				}
				return
			}
			if err != nil || out.String() != "authenticated" {
				t.Fatalf("OpenSSH %v %q %q", err, out.String(), string(diag))
			}
		})
	}
}

func serveAgeSSH(l net.Listener, cfg *ssh.ServerConfig) {
	conn, err := l.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	server, chans, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	ch, ok := <-chans
	if !ok || ch.ChannelType() != "session" {
		return
	}
	session, reqs, err := ch.Accept()
	if err != nil {
		return
	}
	defer session.Close()
	for r := range reqs {
		r.Reply(r.Type == "exec", nil)
		if r.Type == "exec" {
			io.WriteString(session, "authenticated")
			session.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			session.Close()
			server.Wait()
			return
		}
	}
}

func TestAgePickerCancellationAndReplacement(t *testing.T) {
	h := newAgeHarness(t)
	h.init()
	add := []string{"add", "secret", "team/db", "--stdin", "--target", "me@host"}
	h.run(true, "original", add...)
	for _, changed := range []bool{false, true} {
		picked := false
		cmd := newRootCommandWithDependencies(dependencies{stdout: io.Discard, stderr: io.Discard, loadConfig: loadUserConfig,
			runProgram: func(string, []string, []byte) error {
				t.Fatal("connected after cancellation or replacement")
				return nil
			},
			selectShell: func(ctx context.Context, refs []credentialRef) (int, error) {
				picked = true
				if !changed {
					return -1, context.Canceled
				}
				h.run(true, "replacement", append(add, "--replace")...)
				return 0, nil
			}})
		cmd.SetArgs([]string{"ssh", "--credential-backend", "age", "--ui", "shell"})
		if err := cmd.ExecuteContext(t.Context()); err == nil || !picked {
			t.Fatal("expected picker failure", err)
		}
	}
}
