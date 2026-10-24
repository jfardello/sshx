//go:build !windows && !darwin

package promptzenity

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jfardello/sshx/internal/promptprotocol"
)

// The subprocess gives the library a fresh executable lookup cache. A fake
// native backend verifies actual options without showing a desktop dialog.
func TestZenityNativeOptions(t *testing.T) {
	if os.Getenv("SSHX_ZENITY_ADAPTER_TEST") == "1" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		switch os.Getenv("SSHX_ZENITY_ACTION") {
		case "confirm":
			approved, err := (Zenity{}).Confirm(ctx, "description")
			if err != nil || !approved {
				t.Fatal("approval failed")
			}
		case "password":
			password, err := (Zenity{}).Password(ctx, "description")
			if err != nil || string(password) != "secret" {
				t.Fatal("entry failed")
			}
		case "reject":
			approved, err := (Zenity{}).Confirm(ctx, "description")
			if err != nil || approved {
				t.Fatal("rejection failed")
			}
		case "empty":
			password, err := (Zenity{}).Password(ctx, "description")
			if err != nil || len(password) != 0 {
				t.Fatal("empty entry failed")
			}
		case "error":
			if _, err := (Zenity{}).Password(ctx, "description"); err != ErrFailed {
				t.Fatal("error not sanitized")
			}
		case "cancel":
			cancel()
			if _, err := (Zenity{}).Confirm(ctx, "description"); err != ErrFailed {
				t.Fatal("cancellation failed")
			}
		}
		return
	}
	for _, action := range []string{"confirm", "password", "reject", "empty", "error", "cancel"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "args")
			script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + marker + "'\n"
			switch action {
			case "password":
				script += "printf 'secret\\n'\n"
			case "reject":
				script += "exit 1\n"
			case "error":
				script += "echo sensitive-error >&2\nexit 2\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "zenity"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestZenityNativeOptions$")
			cmd.Env = append(os.Environ(), "PATH="+dir, "SSHX_ZENITY_ADAPTER_TEST=1", "SSHX_ZENITY_ACTION="+action)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("adapter: %v %s", err, out)
			}
			if action == "cancel" {
				return
			}
			b, err := os.ReadFile(marker)
			if err != nil {
				t.Fatal(err)
			}
			args := "\n" + string(b)
			if action == "confirm" || action == "reject" {
				for _, opt := range []string{"--question", "--no-markup", "--default-cancel", "Allow once", "Reject"} {
					if !strings.Contains(args, "\n"+opt+"\n") {
						t.Fatalf("missing %s: %s", opt, args)
					}
				}
			} else {
				for _, opt := range []string{"--entry", "--hide-text", "Reject"} {
					if !strings.Contains(args, "\n"+opt+"\n") {
						t.Fatalf("missing %s: %s", opt, args)
					}
				}
			}
			if strings.Contains(args, "--entry-text") {
				t.Fatal("prepopulated passphrase")
			}
		})
	}
}

func TestZenityNativeSelection(t *testing.T) {
	for _, tool := range []string{"zenity", "qarma", "matedialog"} {
		for _, mode := range []string{"last", "long", "cancel", "empty", "unknown", "error", "context", "multiple", "overflow", "leading-zero", "timeout"} {
			t.Run(tool+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				marker := filepath.Join(dir, "args")
				script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + marker + "'\n"
				switch mode {
				case "last", "long":
					script += "printf '2\\n'\n"
				case "cancel":
					script += "exit 1\n"
				case "unknown":
					script += "printf '3\\n'\n"
				case "error":
					script += "echo sensitive-error >&2\nexit 2\n"
				case "multiple":
					script += "printf '1\\n2\\n'\n"
				case "overflow":
					script += "printf '%0100d' 0\n"
				case "leading-zero":
					script += "printf '02\\n'\n"
				case "timeout":
					script += "exec /bin/sleep 5\n"
				}
				if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", dir)
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if mode == "context" {
					cancel()
				}
				if mode == "timeout" {
					ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
					defer cancel()
				}
				d := promptprotocol.SelectionDisplay{Label: `--column=Injected | \u003cb\u003e\n`, Target: "alice@host", Backend: "gopass"}
				if mode == "long" {
					d.Label = strings.Repeat("x", promptprotocol.MaxSelectionFieldBytes)
				}
				index, approved, err := (Zenity{}).Select(ctx, []promptprotocol.SelectionDisplay{d, d})
				switch mode {
				case "last", "long":
					if err != nil || !approved || index != 1 {
						t.Fatal("duplicate row retargeted", index, err)
					}
				case "cancel", "empty":
					if err != nil || approved || index != -1 {
						t.Fatal("cancellation accepted", index, err)
					}
				default:
					if err != ErrFailed || approved || index != -1 {
						t.Fatal("failure escaped", index, err)
					}
				}
				if mode == "context" {
					if _, err := os.Stat(marker); !os.IsNotExist(err) {
						t.Fatal("canceled dialog launched")
					}
					return
				}
				data, err := os.ReadFile(marker)
				if err != nil {
					t.Fatal(err)
				}
				args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
				end := -1
				for i, arg := range args {
					if arg == "--" {
						end = i
						break
					}
				}
				if end < 0 {
					t.Fatal("missing option boundary")
				}
				want := []string{"1", d.Label, d.Target, d.Backend, "", "2", d.Label, d.Target, d.Backend, ""}
				if !reflect.DeepEqual(args[end+1:], want) {
					t.Fatalf("cells joined or altered: %q", args[end+1:])
				}
				options := "\n" + strings.Join(args[:end], "\n") + "\n"
				for _, opt := range []string{"--list", "--column=Credential", "--column=SSH target", "--column=Backend", "--column=Collection", "--hide-column=1", "--print-column=1", "--ok-label=Select once", "--cancel-label=Cancel"} {
					if !strings.Contains(options, "\n"+opt+"\n") {
						t.Fatal("missing table option", opt)
					}
				}
				if strings.Contains(options, "--multiple") || strings.Contains(options, "--hide-header") {
					t.Fatal("invalid selection table mode")
				}
			})
		}
	}
}

func TestZenityNativeSelectionUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	d := promptprotocol.SelectionDisplay{Label: "host", Target: "host", Backend: "gopass"}
	for _, rows := range [][]promptprotocol.SelectionDisplay{nil, {d}} {
		if index, approved, err := (Zenity{}).Select(context.Background(), rows); err != ErrFailed || approved || index != -1 {
			t.Fatal("missing dialog accepted", err)
		}
	}
}
