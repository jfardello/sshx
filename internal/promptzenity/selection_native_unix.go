//go:build !windows && !darwin

package promptzenity

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/jfardello/sshx/internal/promptprotocol"
)

// Selection uses native columns, which the library's single-column API cannot
// express. A hidden local ordinal identifies the original row even after sorting;
// no display value or provider reference is used as a lookup key.
func (Zenity) Select(ctx context.Context, displays []promptprotocol.SelectionDisplay) (int, bool, error) {
	if ctx.Err() != nil || len(displays) == 0 || len(displays) > promptprotocol.MaxSelectionCandidates {
		return -1, false, ErrFailed
	}
	var executable string
	for _, tool := range []string{"qarma", "zenity", "matedialog"} {
		if path, err := exec.LookPath(tool); err == nil {
			executable = path
			break
		}
	}
	if executable == "" {
		return -1, false, ErrFailed
	}
	args := []string{"--list", "--title=sshx local credential selection",
		"--text=Select one credential.", "--ok-label=Select once", "--cancel-label=Cancel",
		"--width=960", "--height=480", "--column=ID", "--column=Credential",
		"--column=SSH target", "--column=Backend", "--column=Collection",
		"--hide-column=1", "--print-column=1", "--"}
	for i, d := range displays {
		// Cells have already passed the protocol's canonical display validation.
		args = append(args, strconv.Itoa(i+1), d.Label, d.Target, d.Backend, d.Collection)
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	var output selectionOutput
	cmd.Stdout, cmd.Stderr = &output, io.Discard
	// The helper supervisor owns cleanup of the worker's whole process group.
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if ctx.Err() != nil || output.overflow {
		return -1, false, ErrFailed
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return -1, false, nil
		}
		return -1, false, ErrFailed
	}
	chosen := strings.TrimSuffix(string(output.data), "\n")
	if chosen == "" {
		return -1, false, nil
	}
	for i := range displays {
		if chosen == strconv.Itoa(i+1) {
			return i, true, nil
		}
	}
	return -1, false, ErrFailed
}

// A native dialog returns only a small ordinal, never arbitrary display output.
type selectionOutput struct {
	data     []byte
	overflow bool
}

func (o *selectionOutput) Write(p []byte) (int, error) {
	if len(p) > 64-len(o.data) {
		o.overflow = true
		return 0, ErrFailed
	}
	o.data = append(o.data, p...)
	return len(p), nil
}
