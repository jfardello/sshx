package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/fileupdate"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

type initWizard struct {
	deps                     dependencies
	backend, store, identity string
}

func newInitCommand(deps dependencies) *cobra.Command {
	if deps.initPrompt == nil {
		deps.initPrompt = initTerminalLine
	}
	if deps.agePrompt == nil {
		deps.agePrompt = ageTerminalLine
	}
	w := &initWizard{deps: deps}
	cmd := &cobra.Command{
		Use: "init", Short: "Interactively set up a credential backend", Args: cobra.NoArgs, RunE: w.run,
		Example: "  sshx init\n  sshx init --backend age --store \"$HOME/vault\"\n  sshx init --backend gopass",
	}
	cmd.SetOut(deps.stdout)
	cmd.SetErr(deps.stderr)
	cmd.Flags().StringVar(&w.backend, "backend", "", "choose age, gopass or secret-service")
	cmd.Flags().StringVar(&w.store, "store", "", "absolute age store path (defaults to configured path or $HOME/vault)")
	cmd.Flags().StringVar(&w.identity, "identity", "", "absolute age identity path (defaults to configured identities or identity.age beside config.yaml)")
	return cmd
}

func initTerminalLine(ctx context.Context, prompt string) (string, error) {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("sshx init requires a controlling terminal")
	}
	defer unix.Close(fd)
	line, err := readTerminalLineFD(ctx, fd, prompt, 1024, publicLine)
	if errors.Is(err, context.Canceled) {
		return "", context.Canceled
	}
	if err != nil {
		return "", errors.New("cannot read setup input from the terminal")
	}
	return string(line), nil
}

func (w *initWizard) confirm(ctx context.Context, prompt string) error {
	s, err := w.deps.initPrompt(ctx, prompt+" [y/N] ")
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes":
		return ctx.Err()
	default:
		return context.Canceled
	}
}

func (w *initWizard) chooseBackend(ctx context.Context, current string, cfg config.Overrides) (string, error) {
	def := "1"
	if current == "gopass" || current == "auto" && cfg.GopassPrefix != nil && *cfg.GopassPrefix != "" {
		def = "2"
	}
	if current == "secret-service" || current == "auto" && cfg.SecretCollection != nil && *cfg.SecretCollection != "" {
		def = "3"
	}
	gopass := "existing store"
	if _, err := exec.LookPath("gopass"); err != nil {
		gopass = "unavailable, executable missing from PATH"
	}
	service := "desktop session, including KWallet"
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" && os.Getenv("XDG_RUNTIME_DIR") == "" {
		service = "requires a session D-Bus"
	}
	menu := fmt.Sprintf(`Choose a credential backend (current %s)
  1. Internal encrypted store (age, recommended)
  2. gopass (%s)
  3. Secret Service (%s)
  4. Configure later
Select [%s]: `, current, gopass, service, def)
	choice, err := w.deps.initPrompt(ctx, menu)
	if err != nil {
		return "", err
	}
	if choice == "" {
		choice = def
	}
	switch choice {
	case "1":
		return "age", nil
	case "2":
		return "gopass", nil
	case "3":
		return "secret-service", nil
	case "4":
		return "", nil
	default:
		return "", errors.New("choose a number from 1 to 4")
	}
}

func (w *initWizard) run(cmd *cobra.Command, _ []string) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer stop()
	w.deps.ctx = ctx
	name, err := config.UserPath()
	if err != nil {
		return err
	}
	cfg, err := config.Load(name)
	if err != nil {
		return err
	}
	for _, f := range []string{"backend", "store", "identity"} {
		v := cmd.Flags().Lookup(f)
		if v.Changed && v.Value.String() == "" {
			return fmt.Errorf("--%s cannot be empty", f)
		}
	}
	current := "auto"
	if cfg.CredentialBackend != nil {
		current = *cfg.CredentialBackend
	}
	if w.backend == "" && (w.store != "" || w.identity != "") {
		w.backend = "age"
	}
	if w.backend == "" {
		w.backend, err = w.chooseBackend(ctx, current, cfg)
		if err != nil || w.backend == "" {
			return err
		}
	}
	if w.backend != "age" && (w.store != "" || w.identity != "") {
		return errors.New("--store and --identity require the age backend")
	}
	summary := fmt.Sprintf("Use %s for credential discovery and password connections.\n", w.backend)
	if current != w.backend && current != "auto" {
		summary += fmt.Sprintf("Replace the current %s setting.\n", current)
	}
	if cfg.GopassPrefix != nil && *cfg.GopassPrefix != "" && w.backend != "gopass" {
		summary += "Clear the configured gopass prefix.\n"
	}
	if cfg.SecretCollection != nil && *cfg.SecretCollection != "" && w.backend != "secret-service" {
		summary += "Clear the configured Secret Service collection.\n"
	}
	var scope string
	var age config.AgeOverrides
	switch w.backend {
	case "age":
		age, err = w.setupAge(cmd, name, cfg.Age, summary)
	case "gopass", "secret-service":
		scope, err = w.setupExternal(ctx, cfg, summary)
	default:
		return errors.New("choose --backend age, gopass or secret-service")
	}
	if err != nil {
		return err
	}
	state, err := config.ConfigureBackend(ctx, name, cfg, w.backend, scope, age)
	if state == fileupdate.DurabilityUncertain {
		return errors.New("configuration published but synchronization failed, check sshx config before retrying")
	}
	if err != nil {
		return fmt.Errorf("cannot save configuration, review sshx config and rerun sshx init: %w", err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Configured credential backend %s.\n", w.backend)
	if w.backend == "age" {
		fmt.Fprintln(cmd.OutOrStdout(), "Back up the identity separately from the vault. Keep its passphrase safe.\n\n  sshx age add secret personal/server --target alice@server.example\n  sshx age list\n  sshx ssh personal/server")
	} else {
		fmt.Fprintln(cmd.OutOrStdout(), "Run sshx credentials list to check discovery.")
	}
	return nil
}

// Check discovery without retrieving a secret or launching an unlock prompt.
func (w *initWizard) setupExternal(ctx context.Context, cfg config.Overrides, summary string) (string, error) {
	label, previous := "gopass prefix", cfg.GopassPrefix
	if w.backend == "secret-service" {
		label, previous = "Secret Service collection", cfg.SecretCollection
	}
	prompt := label + " (Enter for all): "
	if previous != nil && *previous != "" {
		prompt = fmt.Sprintf("%s (Enter to keep %q, / for all): ", label, *previous)
	}
	scope, err := w.deps.initPrompt(ctx, prompt)
	if err != nil {
		return "", err
	}
	if scope == "" && previous != nil {
		scope = *previous
	} else if scope == "/" {
		scope = ""
	}
	if w.backend == "gopass" && scope != "" {
		if scope, err = normalizeGopassPrefix(scope); err != nil {
			return "", err
		}
	}
	if err = w.confirm(ctx, summary+fmt.Sprintf("%s: %q\nCheck availability and save these settings?", label, scope)); err != nil {
		return "", err
	}
	selection, err := selectCredentialStore(commandOptions{credentialBackend: credentialBackend(w.backend)}, w.deps)
	if err == nil {
		_, err = selection.store.Search(ctx, credentialQuery{Collection: scope})
		err = errors.Join(err, selection.store.Close())
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		if w.backend == "gopass" {
			return "", errors.New("gopass unavailable, check installation and the initialized store with gopass list --flat")
		}
		return "", errors.New("Secret Service unavailable, check the desktop session, collection and keyring")
	}
	return scope, nil
}
