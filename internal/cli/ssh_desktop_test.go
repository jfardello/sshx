package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jfardello/sshx/internal/desktopselect"
	"github.com/jfardello/sshx/internal/promptprotocol"
	"golang.org/x/sys/unix"
)

type desktopSSHExit struct{}

func (*desktopSSHExit) Error() string { return "SSH exited" }
func (*desktopSSHExit) Code() int     { return 23 }

func TestDesktopSSHExactReference(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		store := &recordingStore{entries: []credentialRef{
			{Backend: credentialBackendSecretService, ID: "private-a", Collection: "Login", Label: "same", Attributes: map[string]string{"sshx.target": "alice@host"}},
			{Backend: credentialBackendSecretService, ID: "private-b", Collection: "Login", Label: "same", Attributes: map[string]string{"sshx.target": "alice@host"}},
		}}
		original := store.entries[1]
		original.Target = "alice@host"
		original.Attributes = map[string]string{"sshx.target": "alice@host"}
		var pickerContext context.Context
		sshExit := &desktopSSHExit{}
		ran := false
		deps := dependencies{ctx: context.Background(), goos: "linux", checkSSHTerminal: func() error { return nil },
			secretServiceStore: func(context.Context) (credentialStore, error) { return store, nil },
			selectDesktop: func(ctx context.Context, helper string, display []promptprotocol.SelectionDisplay) (int, error) {
				pickerContext = ctx
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 30*time.Second || helper != "/configured-helper" || store.secretCalls != 0 {
					t.Fatal("picker configuration or ordering incorrect")
				}
				want := promptprotocol.SelectionDisplay{Label: "same", Target: "alice@host", Backend: "secret-service", Collection: "Login"}
				if !reflect.DeepEqual(display, []promptprotocol.SelectionDisplay{want, want}) {
					t.Fatalf("unexpected public metadata: %+v", display)
				}
				// Changing provider-owned metadata or returned display text cannot
				// replace the parent's original reference or its validated target.
				store.entries[1].ID = "replacement"
				store.entries[1].Attributes["sshx.target"] = "attacker@elsewhere"
				display[1].Target = "attacker@elsewhere"
				return 1, nil
			},
			runProgram: func(program string, args []string, password []byte) error {
				ran = true
				if pickerContext.Err() != context.Canceled || program != "ssh" || string(password) != "secret" || !reflect.DeepEqual(args, []string{"alice@host", "uptime"}) {
					t.Fatalf("incorrect session handoff: %s %v %v", program, args, pickerContext.Err())
				}
				return sshExit
			}}
		cmd := newRootCommandWithDependencies(deps)
		args := []string{"same", "--ui=desktop", "--prompt-helper=/configured-helper", "uptime"}
		if explicit {
			args = append([]string{"ssh"}, args...)
		}
		cmd.SetArgs(args)
		err := cmd.Execute()
		if !errors.Is(err, sshExit) || !ran || store.secretCalls != 1 || store.searchCalls != 1 || !reflect.DeepEqual(store.credential, original) {
			t.Fatalf("exact reference/status lost: %v %+v", err, store.credential)
		}
	}
}

func TestDesktopSSHFailuresAndDirectMatches(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		query                         string
		pickErr, secretErr, ttyErr    error
		index                         int
		wantPick, wantSecret, wantRun bool
		wantCode                      int
	}{
		{name: "cancel", pickErr: desktopselect.ErrCanceled, wantPick: true, wantCode: 130},
		{name: "interrupt", pickErr: context.Canceled, wantPick: true, wantCode: 130},
		{name: "timeout", pickErr: context.DeadlineExceeded, wantPick: true, wantCode: 1},
		{name: "invalid-response", pickErr: desktopselect.ErrFailed, wantPick: true, wantCode: 1},
		{name: "unavailable", pickErr: desktopselect.ErrUnavailable, wantPick: true, wantCode: 1},
		{name: "invalid-index", index: 9, wantPick: true, wantCode: 1},
		{name: "deleted", secretErr: errors.New("selected item no longer exists"), wantPick: true, wantSecret: true, wantCode: 1},
		{name: "no-terminal", ttyErr: errSelectionTTY, wantCode: 1},
		{name: "direct-no-terminal", query: "scope/alice@host", ttyErr: errSelectionTTY, wantCode: 1},
		{name: "browse-one", wantPick: true, wantSecret: true, wantRun: true},
		{name: "query-one", query: "host", wantSecret: true, wantRun: true},
		{name: "exact-path", query: "scope/alice@host", wantSecret: true, wantRun: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingStore{entries: gopassCredentialRefs("scope/alice@host"), secretErr: tc.secretErr}
			picked, ran := false, false
			deps := dependencies{ctx: context.Background(), goos: "darwin", gopassStore: store,
				checkSSHTerminal: func() error { return tc.ttyErr },
				selectDesktop: func(_ context.Context, _ string, display []promptprotocol.SelectionDisplay) (int, error) {
					picked = true
					if len(display) != 1 || display[0].Label != "alice@host" || display[0].Collection != "" || store.secretCalls != 0 {
						t.Fatal("private reference exposed or password retrieved before selection")
					}
					return tc.index, tc.pickErr
				},
				runProgram: func(string, []string, []byte) error { ran = true; return nil },
			}
			args := []string{"--ui=desktop"}
			if tc.query != "" {
				args = append(args, tc.query)
			}
			err := executeSSH(args, deps)
			code := 0
			if err != nil {
				code = 1
				var exit interface{ Code() int }
				if errors.As(err, &exit) {
					code = exit.Code()
				}
			}
			if code != tc.wantCode || picked != tc.wantPick || ran != tc.wantRun || (store.secretCalls == 1) != tc.wantSecret {
				t.Fatalf("code=%d picked=%v secret=%d ran=%v err=%v", code, picked, store.secretCalls, ran, err)
			}
			if store.searchCalls > 1 || (tc.ttyErr != nil && store.searchCalls != 0) {
				t.Fatal("fallback lookup or discovery without terminal")
			}
		})
	}
}

// A real private-pipe helper exercises the CLI's default desktopselect client.
func TestDesktopSSHHelperProcess(t *testing.T) {
	mode := os.Getenv("SSHX_TEST_DESKTOP_HELPER")
	if mode == "" {
		return
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	r, err := promptprotocol.DecodeSelectionRequest(input)
	if err != nil {
		os.Exit(3)
	}
	var response []byte
	if mode == "foreign-token" {
		response = []byte(`{"version":2,"request_id":"` + r.RequestID + `","approved":true,"token":"` + strings.Repeat("f", 64) + `"}`)
	} else if mode == "cancel" {
		response, err = promptprotocol.EncodeSelectionResponse(r, false, "")
	} else {
		response, err = promptprotocol.EncodeSelectionResponse(r, true, r.Options[len(r.Options)-1].Token)
	}
	if err != nil {
		os.Exit(4)
	}
	_, _ = os.Stdout.Write(response)
	os.Exit(0)
}

func desktopSSHHelper(t *testing.T, mode string) string {
	t.Helper()
	helper := filepath.Join(t.TempDir(), "helper")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\nexport SSHX_TEST_DESKTOP_HELPER=" + quote(mode) + "\nexec " + quote(os.Args[0]) + " '-test.run=^TestDesktopSSHHelperProcess$'\n"
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return helper
}

func TestDesktopSSHSessionProcess(t *testing.T) {
	mode := os.Getenv("SSHX_TEST_DESKTOP_SESSION")
	if mode == "" {
		return
	}
	store := &recordingStore{entries: gopassCredentialRefs("a/alice@host", "b/alice@host")}
	ran := false
	if mode == "success" {
		if err := requireSSHTerminal(); err != nil {
			t.Fatal("controlling terminal missing", err)
		}
	}
	err := executeSSH([]string{"--ui=desktop", "--prompt-helper=" + os.Getenv("SSHX_TEST_DESKTOP_PATH")}, dependencies{
		goos: "darwin", gopassStore: store, stdout: os.Stdout, stderr: os.Stderr,
		runProgram: func(string, []string, []byte) error {
			ran = true
			input, err := io.ReadAll(os.Stdin)
			if err != nil || string(input) != "redirected-stdin-marker" {
				t.Fatal("helper consumed session input")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := registrationTTYPoll(ctx, 3, unix.POLLIN); err != nil {
				t.Fatal("terminal input consumed before session", err)
			}
			var terminalInput [64]byte
			n, err := unix.Read(3, terminalInput[:])
			if err != nil || string(terminalInput[:n]) != "terminal-input\n" {
				t.Fatal("terminal input changed", err)
			}
			_, err = os.Stdout.WriteString("ssh-output\n")
			return err
		},
	})
	if mode == "success" {
		if err != nil || !ran || store.passwordEntry != "b/alice@host" {
			t.Fatal("session failed", err)
		}
	} else if err == nil || ran || store.secretCalls != 0 || store.searchCalls != 0 {
		t.Fatal("missing terminal did not fail before discovery", err)
	}
}

func TestDesktopSSHPrivatePipes(t *testing.T) {
	for _, mode := range []string{"success", "cancel", "foreign-token"} {
		t.Run(mode, func(t *testing.T) {
			store := &recordingStore{entries: gopassCredentialRefs("a/alice@host", "b/alice@host")}
			runner := &recordingRunner{}
			err := executeSSH([]string{"--ui=desktop", "--prompt-helper=" + desktopSSHHelper(t, mode)}, dependencies{
				goos: "darwin", gopassStore: store, checkSSHTerminal: func() error { return nil }, runProgram: runner.run,
			})
			if mode == "success" {
				if err != nil || store.passwordEntry != "b/alice@host" || runner.program != "ssh" {
					t.Fatal(err)
				}
			} else if err == nil || store.secretCalls != 0 || runner.program != "" {
				t.Fatal("invalid selection connected", err)
			}
			if mode != "success" {
				var status interface{ Code() int }
				isCancellation := errors.As(err, &status) && status.Code() == 130
				if isCancellation != (mode == "cancel") {
					t.Fatal("incorrect helper cancellation status", err)
				}
			}
		})
	}
	for _, mode := range []string{"success", "missing"} {
		t.Run("terminal/"+mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDesktopSSHSessionProcess$")
			cmd.Env = append(os.Environ(), "SSHX_TEST_DESKTOP_SESSION="+mode, "SSHX_TEST_DESKTOP_PATH="+desktopSSHHelper(t, "success"))
			cmd.Stdin = strings.NewReader("redirected-stdin-marker")
			var output, diagnostic bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &diagnostic
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if mode == "success" {
				master, slave, _ := registrationPTY(t)
				cmd.ExtraFiles = []*os.File{slave}
				cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, 3
				if _, err := master.Write([]byte("terminal-input\n")); err != nil {
					t.Fatal(err)
				}
			}
			if err := cmd.Run(); err != nil {
				t.Fatalf("%v: %s %s", err, &output, &diagnostic)
			}
			want := "PASS\n"
			if mode == "success" {
				want = "ssh-output\n" + want
			}
			if !strings.HasPrefix(output.String(), want) || diagnostic.Len() != 0 {
				t.Fatalf("streams changed: %q %q", &output, &diagnostic)
			}
		})
	}
}
