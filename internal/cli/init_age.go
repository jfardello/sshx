package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/fileupdate"
	"github.com/spf13/cobra"
)

// An unrelated directory must never become a vault merely because it
// happens to have the default name.
func existingVault(root string) (bool, error) {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.IsDir() {
		return false, errors.New("age store requires a real directory, choose another --store")
	}
	if _, err := os.Lstat(filepath.Join(root, "manifest.json")); err == nil {
		return true, nil
	}
	dir, err := os.Open(root)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	if _, err = dir.Readdirnames(1); !errors.Is(err, io.EOF) {
		return false, errors.New("store directory is not empty and has no age manifest, choose another --store")
	}
	return false, nil
}

type ageSetup struct {
	cfg                config.AgeOverrides
	trust, summary     string
	existing, generate bool
}

func (w *initWizard) planAge(name string, previous *config.AgeOverrides, summary string) (ageSetup, error) {
	var cfg config.AgeOverrides
	if previous != nil {
		cfg = *previous
	}
	if w.store != "" {
		cfg.Store = &w.store
	}
	if cfg.Store == nil {
		home, err := os.UserHomeDir()
		if err != nil {
			return ageSetup{}, err
		}
		root := filepath.Join(home, "vault")
		cfg.Store = &root
	}
	if w.identity != "" {
		cfg.IdentityFiles = []string{w.identity}
	}
	if len(cfg.IdentityFiles) == 0 {
		cfg.IdentityFiles = []string{filepath.Join(filepath.Dir(name), "identity.age")}
	}
	if err := cfg.Validate(); err != nil {
		return ageSetup{}, err
	}
	root := *cfg.Store
	trust, err := config.AgeTrustDir()
	if err != nil {
		return ageSetup{}, err
	}
	// Never create a directory where the configuration or its lock belongs.
	overlaps := func(a, b string) bool {
		return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
	}
	reserved := func(path string) bool {
		return overlaps(path, trust) || overlaps(path, name) || overlaps(path, name+".lock")
	}
	if reserved(root) {
		return ageSetup{}, errors.New("choose a store separate from sshx configuration and local trust records")
	}
	existing, err := existingVault(root)
	if err != nil {
		return ageSetup{}, err
	}
	if existing {
		summary += fmt.Sprintf("Connect to store %q\n", root)
	} else {
		summary += fmt.Sprintf("Create store %q\nPersonal policy: one administrator, all paths, no other recipients.\n", root)
		if len(cfg.IdentityFiles) != 1 {
			return ageSetup{}, errors.New("choose one administrator with --identity for a new store")
		}
	}
	generate := false
	for _, path := range cfg.IdentityFiles {
		if reserved(path) || overlaps(path, root) {
			return ageSetup{}, errors.New("choose a separate identity file with --identity")
		}
		info, statErr := os.Lstat(path)
		switch {
		case errors.Is(statErr, os.ErrNotExist) && !existing:
			generate = true
			summary += fmt.Sprintf("Generate a passphrase-protected identity at %q\n", path)
		case statErr != nil || !info.Mode().IsRegular():
			return ageSetup{}, fmt.Errorf("a readable identity file is required at %q, supply an existing --identity", path)
		default:
			summary += fmt.Sprintf("Reuse identity %q\n", path)
		}
	}
	return ageSetup{cfg: cfg, trust: trust, summary: summary, existing: existing, generate: generate}, nil
}

func (w *initWizard) setupAge(cmd *cobra.Command, name string, previous *config.AgeOverrides, summary string) (cfg config.AgeOverrides, err error) {
	plan, err := w.planAge(name, previous, summary)
	if err != nil {
		return config.AgeOverrides{}, err
	}
	ctx := w.deps.ctx
	cfg, trust, existing := plan.cfg, plan.trust, plan.existing
	root := *cfg.Store
	if err = w.confirm(ctx, plan.summary+"Continue?"); err != nil {
		return cfg, err
	}
	a := ageCLI{cfg: cfg, output: cfg.IdentityFiles[0], prompt: w.deps.agePrompt}
	if err = fileupdate.EnsurePrivateDirectory(trust); err != nil {
		return cfg, errors.New("cannot prepare the private age trust directory")
	}
	var repo *agestore.Store
	var review agestore.PolicyReview
	if existing {
		repo, err = a.open(ctx)
		if err == nil {
			review, err = repo.InspectPolicy(ctx)
		}
		if err != nil {
			return cfg, ageError(err)
		}
	}
	if !existing {
		defer func() {
			if err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "Setup incomplete. Keep any created files and rerun sshx init with the same paths to resume.")
			}
		}()
	}
	recipient, err := plan.recipient(ctx, &a, review.Policy, cmd.OutOrStdout())
	if err != nil {
		return cfg, err
	}
	if !existing {
		// Check again after interactive input, before publishing any store files.
		if found, err := existingVault(root); err != nil || found {
			return cfg, errors.New("store directory changed during setup, rerun sshx init")
		}
		policy := agestore.Policy{
			Version: agestore.Version,
			Admins:  []string{recipient},
			Rules:   []agestore.Rule{{ID: "default", Path: "^", Recipients: []string{}}},
		}
		var result agestore.MutationResult
		repo, result, review, err = agestore.Init(ctx, root, policy, agestore.Options{TrustDir: trust})
		if err = ageMutation(cmd.ErrOrStderr(), result, err); err != nil {
			return cfg, err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Created store %q.\n", root)
	}
	if review.Previous == nil || review.Changed {
		var text strings.Builder
		if existing {
			text.WriteString("Verify the store ID and policy digest with the owner before accepting.\n")
		}
		if err = writeAgeReview(&text, review); err != nil {
			return cfg, err
		}
		if err = w.confirm(ctx, text.String()+"Trust this policy?"); err != nil {
			return cfg, err
		}
		if err = repo.AcceptPolicy(ctx, review); err != nil {
			return cfg, ageError(err)
		}
	} else {
		fmt.Fprintln(cmd.OutOrStdout(), "Policy already trusted.")
	}
	_, err = repo.Snapshot(ctx)
	return cfg, ageError(err)
}

func policyIncludes(p agestore.Policy, recipient string) bool {
	if slices.Contains(p.Admins, recipient) {
		return true
	}
	for _, r := range p.Rules {
		if slices.Contains(r.Recipients, recipient) {
			return true
		}
	}
	return false
}

func (plan ageSetup) recipient(ctx context.Context, a *ageCLI, policy agestore.Policy, out io.Writer) (string, error) {
	if plan.generate {
		parent := filepath.Dir(a.output)
		if _, err := os.Lstat(parent); errors.Is(err, os.ErrNotExist) {
			if err = fileupdate.EnsurePrivateDirectory(parent); err != nil {
				return "", errors.New("cannot create private identity directory")
			}
		}
		recipient, err := a.generateIdentity(ctx)
		if err == nil {
			fmt.Fprintf(out, "Created identity %q.\n", a.output)
		}
		return recipient, err
	}
	for _, path := range plan.cfg.IdentityFiles {
		recipient, err := agestore.IdentityRecipient(ctx, *plan.cfg.Store, agestore.IdentitySource{Path: path}, a.unlock())
		if err != nil {
			return "", ageError(err)
		}
		if !plan.existing || policyIncludes(policy, recipient) {
			return recipient, nil
		}
	}
	return "", errors.New("no configured identity is a recipient of this store, check --identity and --store")
}
