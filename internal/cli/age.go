package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/credential"
	"github.com/jfardello/sshx/internal/credential/age"
	"github.com/spf13/cobra"
)

type ageCLI struct {
	cfg    config.AgeOverrides
	prompt func(context.Context, string, int) ([]byte, error)

	store, policy, output       string
	file, target, digest        string
	unencrypted, noninteractive bool
	stdin, replace, yes, show   bool
}

func newAgeCommand(deps dependencies) *cobra.Command {
	a := &ageCLI{prompt: deps.agePrompt}
	if a.prompt == nil {
		a.prompt = ageTerminalLine
	}
	requireSubcommand := func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return cmd.Help()
		}
		return errors.New("unknown age subcommand (see --help)")
	}
	root := &cobra.Command{Use: "age", Short: "Manage an encrypted age credential store", RunE: requireSubcommand}
	root.SetOut(deps.stdout)
	root.SetErr(deps.stderr)
	root.PersistentFlags().StringVar(&a.store, "store", "", "absolute store path (defaults to age.store)")
	root.PersistentFlags().BoolVar(&a.noninteractive, "non-interactive", false, "never open a terminal or request input interactively")
	root.SetFlagErrorFunc(func(*cobra.Command, error) error { return errors.New("invalid age option (see --help)") })
	group := func(name, short string) *cobra.Command {
		c := &cobra.Command{Use: name, Short: short, RunE: requireSubcommand}
		root.AddCommand(c)
		return c
	}
	command := func(parent *cobra.Command, use, short string, n int, run func(*cobra.Command, []string) error) *cobra.Command {
		c := &cobra.Command{Use: use, Short: short, Args: func(_ *cobra.Command, args []string) error {
			if len(args) != n {
				return errors.New("invalid age arguments (see --help)")
			}
			if n == 1 {
				return agestore.ValidatePath(args[0])
			}
			return nil
		}, RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
			defer stop()
			cmd.SetContext(ctx)
			if err := ctx.Err(); err != nil {
				return err
			}
			if deps.loadConfig != nil {
				cfg, err := deps.loadConfig()
				if err != nil {
					return errors.New("cannot load sshx configuration")
				}
				if cfg.Age != nil {
					a.cfg = *cfg.Age
				}
			}
			if cmd.Flags().Changed("store") {
				a.cfg.Store = &a.store
			}
			if a.cfg.Store == nil {
				return errors.New("set age.store or supply --store")
			}
			if err := a.cfg.Validate(); err != nil {
				return err
			}
			if a.stdin {
				a.noninteractive = true
			}
			return run(cmd, args)
		}}
		parent.AddCommand(c)
		return c
	}
	initCmd := command(root, "init", "Create an empty store from a policy file", 0, a.init)
	initCmd.Flags().StringVar(&a.policy, "policy", "", "initial YAML policy file (required)")
	gen := command(group("identity", "Manage age identities"), "generate", "Generate an identity and print its public recipient", 0, a.generate)
	gen.Flags().StringVar(&a.output, "output", "", "new absolute identity path outside the store (required)")
	gen.Flags().BoolVar(&a.unencrypted, "unencrypted", false, "write an unencrypted private identity")
	add := group("add", "Store a password or SSH private key")
	for _, kind := range []string{"secret", "key"} {
		c := command(add, kind+" path", "Store a "+kind+" at an exact logical path", 1, a.add)
		c.Flags().BoolVar(&a.stdin, "stdin", false, "read from standard input without prompting")
		c.Flags().BoolVar(&a.replace, "replace", false, "replace an existing entry at this exact path")
		if kind == "secret" {
			c.Flags().StringVar(&a.target, "target", "", "SSH destination (required)")
		} else {
			c.Flags().StringVar(&a.file, "file", "", "SSH private key file (or use --stdin)")
		}
	}
	command(root, "list", "List accessible catalog metadata without reading payloads", 0, a.list)
	remove := command(root, "remove path", "Remove an exact logical path", 1, a.remove)
	remove.Flags().BoolVarP(&a.yes, "yes", "y", false, "confirm deletion")
	command(root, "check", "Verify accessible catalogs and payloads", 0, a.check)
	apply := command(group("policy", "Manage the public store policy"), "apply", "Migrate the store as a current administrator", 0, a.apply)
	apply.Flags().StringVar(&a.file, "file", "", "proposed YAML policy file (required)")
	trust := command(root, "trust", "Review and explicitly accept the current public policy", 0, a.trust)
	trust.Flags().BoolVar(&a.show, "show", false, "display the review without accepting")
	trust.Flags().StringVar(&a.digest, "accept", "", "accept only this reviewed SHA-256 digest without prompting")
	trust.MarkFlagsMutuallyExclusive("show", "accept")
	return root
}

func (a *ageCLI) access() (agestore.Access, error) {
	if len(a.cfg.IdentityFiles) == 0 {
		return agestore.Access{}, errors.New("set age.identity-files first")
	}
	return age.Access(a.cfg, a.unlock()), nil
}

func (a *ageCLI) open(ctx context.Context) (*agestore.Store, error) {
	trust, err := config.AgeTrustDir()
	if err != nil {
		return nil, err
	}
	return agestore.Open(ctx, *a.cfg.Store, agestore.Options{TrustDir: trust})
}

func (a *ageCLI) list(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	access, err := a.access()
	if err != nil {
		return err
	}
	store, err := a.open(ctx)
	if err != nil {
		return ageError(err)
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		return ageError(err)
	}
	listing, err := snap.List(ctx, access)
	if err != nil {
		return ageError(err)
	}
	w := cmd.OutOrStdout()
	if _, err = fmt.Fprintln(w, "TYPE\tPATH\tTARGET"); err != nil {
		return err
	}
	for _, item := range listing.Entries {
		target := ""
		if item.Type == string(credential.Password) {
			target = item.Metadata["sshx.target"]
		}
		if _, err = fmt.Fprintf(w, "%s\t%s\t%s\n", safeCredentialField(item.Type), safeCredentialField(item.Path), safeCredentialField(target)); err != nil {
			return err
		}
	}
	if listing.InaccessibleGroups > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "%d inaccessible groups\n", listing.InaccessibleGroups)
	}
	if listing.Locked {
		return ageError(agestore.ErrLocked)
	}
	return nil
}

func (a *ageCLI) remove(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	access, err := a.access()
	if err != nil {
		return err
	}
	store, err := a.open(ctx)
	if err != nil {
		return ageError(err)
	}
	if !a.yes {
		if err := a.confirm(ctx, fmt.Sprintf("Remove %q? Type yes to confirm: ", args[0])); err != nil {
			return err
		}
	}
	result, err := store.DeletePath(ctx, args[0], access)
	return ageMutation(cmd.ErrOrStderr(), result, err)
}

func (a *ageCLI) check(cmd *cobra.Command, _ []string) error {
	access, err := a.access()
	if err != nil {
		return err
	}
	store, err := a.open(cmd.Context())
	if err != nil {
		return ageError(err)
	}
	report, err := store.Check(cmd.Context(), access)
	if err != nil {
		return ageError(err)
	}
	w := cmd.OutOrStdout()
	if _, err = fmt.Fprintf(w, "Checked %d groups and %d payloads, %d inaccessible groups\n%s\n", report.CheckedGroups, report.CheckedPayloads, report.InaccessibleGroups, report.RecipientCoverage); err != nil {
		return err
	}
	if report.Orphans == nil {
		return errors.New("partial check, supply an administrator identity to check all groups")
	}
	_, err = fmt.Fprintf(w, "Unreferenced objects %d, policies %d (retained)\n", len(report.Orphans.Objects), len(report.Orphans.Policies))
	return err
}

func ageMutation(w io.Writer, r agestore.MutationResult, err error) error {
	if len(r.Unreferenced) > 0 {
		fmt.Fprintf(w, "%d unreferenced objects retained, run sshx age check\n", len(r.Unreferenced))
	}
	if r.State == agestore.PublishedDurabilityUncertain {
		return errors.New("age change published with uncertain durability, verify before retrying")
	}
	return ageError(err)
}

// Return only fixed diagnostics, never parser, file or callback details.
func ageError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, agestore.ErrUntrusted), errors.Is(err, agestore.ErrTrust):
		return errors.New("check private trust directory and review policy with sshx age trust")
	case errors.Is(err, credential.ErrLocked), errors.Is(err, agestore.ErrLocked), errors.Is(err, agestore.ErrPassphrase):
		return errors.New("age identity locked or passphrase rejected")
	case errors.Is(err, agestore.ErrIntegrity):
		return errors.New("age integrity check failed, verify store files and policy")
	}
	for _, known := range []error{
		context.Canceled, context.DeadlineExceeded, agestore.ErrIdentity,
		agestore.ErrExists, agestore.ErrNotFound, agestore.ErrUnmatchedPath,
		agestore.ErrInaccessible, agestore.ErrAdminRequired, agestore.ErrConflict,
		agestore.ErrBusy, agestore.ErrTooLarge, agestore.ErrTrustDurability,
		agestore.ErrStaleSnapshot, agestore.ErrVersion, agestore.ErrWorkFactor,
		credential.ErrReference, credential.ErrTooLarge, credential.ErrProviderChanged,
	} {
		if errors.Is(err, known) {
			return known
		}
	}
	return errors.New("age operation failed, check paths, file permissions and store format")
}
