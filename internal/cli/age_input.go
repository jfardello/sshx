package cli

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/agent"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/credential"
	"github.com/jfardello/sshx/internal/credential/age"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func ageTerminalLine(ctx context.Context, prompt string, limit int) ([]byte, error) {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return readTerminalLineFD(ctx, fd, prompt, limit, secretLine)
}

func (a *ageCLI) ask(ctx context.Context, prompt string, limit int) ([]byte, error) {
	if a.noninteractive {
		return nil, errors.New("operation requires interactive input")
	}
	data, err := a.prompt(ctx, prompt, limit)
	if err != nil || len(data) == 0 || len(data) > limit {
		clear(data)
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return nil, context.Canceled
		}
		return nil, errors.New("could not read input from a controlling terminal")
	}
	return data, nil
}

func (a *ageCLI) confirm(ctx context.Context, prompt string) error {
	answer, err := a.ask(ctx, prompt, 16)
	defer clear(answer)
	if err != nil {
		return err
	}
	if !bytes.Equal(answer, []byte("yes")) {
		return context.Canceled
	}
	return nil
}

func (a *ageCLI) unlock() agestore.UnlockFunc {
	if a.noninteractive {
		return nil
	}
	return func(ctx context.Context, source agestore.IdentitySource) ([]byte, error) {
		return a.ask(ctx, fmt.Sprintf("Unlock age identity %q: ", source.Path), agestore.MaxPassphraseBytes)
	}
}

func (a *ageCLI) generate(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	paths := config.AgeOverrides{Store: a.cfg.Store, IdentityFiles: []string{a.output}}
	if err := paths.Validate(); err != nil {
		return errors.New("--output requires an absolute identity path outside the store")
	}
	recipient, err := a.generateIdentity(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), recipient)
	return err
}

func (a *ageCLI) generateIdentity(ctx context.Context) (string, error) {
	opts := agestore.IdentityOptions{Unencrypted: a.unencrypted}
	if !a.unencrypted {
		pass, err := a.ask(ctx, "New age identity passphrase: ", agestore.MaxPassphraseBytes)
		defer clear(pass)
		if err != nil {
			return "", err
		}
		repeat, err := a.ask(ctx, "Repeat age identity passphrase: ", agestore.MaxPassphraseBytes)
		defer clear(repeat)
		if err != nil {
			return "", err
		}
		if subtle.ConstantTimeCompare(pass, repeat) != 1 {
			return "", errors.New("passphrases do not match")
		}
		opts.Passphrase = pass
	}
	recipient, err := agestore.GenerateIdentityFile(ctx, *a.cfg.Store, a.output, opts)
	return recipient, ageError(err)
}

func ageInputFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, errors.New("cannot open age input file")
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("age input must be a regular file")
	}
	return f, nil
}

// Read into a single owned allocation. Allow one trailing LF or CRLF only
// for password input. Key bytes must survive validation unchanged.
func readAgeInput(ctx context.Context, r io.Reader, secret bool) ([]byte, error) {
	limit := agestore.MaxPayloadBytes
	if secret {
		limit += 2
	}
	buf := make([]byte, limit+1)
	n := 0
	for n < len(buf) {
		if err := ctx.Err(); err != nil {
			clear(buf)
			return nil, err
		}
		if f, ok := r.(*os.File); ok {
			fd := int(f.Fd())
			if fd < 0 {
				clear(buf)
				return nil, errors.New("age input is closed")
			}
			if term.IsTerminal(fd) {
				clear(buf)
				return nil, errors.New("redirect --stdin from a file or pipe")
			}
			ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 100)
			if errors.Is(err, unix.EINTR) || err == nil && ready == 0 {
				continue
			}
			if err != nil {
				clear(buf)
				return nil, errors.New("cannot poll age input")
			}
		}
		count, err := r.Read(buf[n:])
		n += count
		if err == io.EOF {
			break
		}
		if err != nil || count == 0 {
			clear(buf)
			return nil, errors.New("cannot read age input")
		}
	}
	data := buf[:n]
	if secret && bytes.HasSuffix(data, []byte("\n")) {
		data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
		clear(buf[len(data):])
	}
	if len(data) > agestore.MaxPayloadBytes {
		clear(buf)
		return nil, credential.ErrTooLarge
	}
	if len(data) == 0 || secret && bytes.ContainsAny(data, "\x00\r\n") {
		clear(buf)
		return nil, errors.New("expected a nonempty key or single-line password")
	}
	return data, nil
}

func (a *ageCLI) add(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	entry := credential.WriteEntry{Path: args[0], Replace: a.replace, Kind: credential.SSHKey}
	secret := cmd.Name() == "secret"
	if secret {
		entry.Kind, entry.Target = credential.Password, a.target
		if _, err := credential.Target(credential.Ref{Backend: credential.BackendAge, Attributes: map[string]string{"sshx.target": a.target}}, ""); err != nil {
			return errors.New("a valid SSH --target is required")
		}
	} else if a.stdin == (a.file != "") {
		return errors.New("choose exactly one of --file or --stdin")
	}
	if len(a.cfg.IdentityFiles) == 0 {
		return errors.New("set age.identity-files first")
	}
	store, err := age.Open(ctx, a.cfg, a.unlock())
	if err != nil {
		return ageError(err)
	}
	defer store.Close()
	var data []byte
	switch {
	case a.stdin:
		data, err = readAgeInput(ctx, cmd.InOrStdin(), secret)
	case secret:
		data, err = a.ask(ctx, "SSH password: ", agestore.MaxPayloadBytes)
	default:
		f, openErr := ageInputFile(a.file)
		if openErr != nil {
			return openErr
		}
		data, err = readAgeInput(ctx, f, false)
		f.Close()
	}
	defer clear(data)
	if err != nil {
		return err
	}
	if !secret {
		var prompt func(context.Context) ([]byte, error)
		if !a.noninteractive {
			prompt = func(ctx context.Context) ([]byte, error) {
				return a.ask(ctx, registrationPassphrasePrompt, maxRegistrationPassphraseBytes)
			}
		}
		if _, err := agent.RegistrationPublicKey(ctx, data, prompt); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return ageError(err)
			}
			return errors.New("invalid or unsupported SSH private key, or passphrase unavailable or rejected")
		}
	}
	result, err := store.Put(ctx, entry, data)
	if result.DurabilityUncertain {
		return errors.New("entry published with uncertain durability, verify before retrying")
	}
	if errors.Is(err, agestore.ErrExists) {
		return errors.New("entry already exists, use --replace to replace it")
	}
	return ageError(err)
}

// Only commands with an explicitly supplied terminal reader can unlock.
func (d dependencies) identityUnlock() agestore.UnlockFunc {
	if d.agePrompt == nil {
		return nil
	}
	unlock := (&ageCLI{prompt: d.agePrompt}).unlock()
	return func(ctx context.Context, source agestore.IdentitySource) ([]byte, error) {
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
		defer stop()
		return unlock(ctx, source)
	}
}
