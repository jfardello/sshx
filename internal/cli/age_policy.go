package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/fileupdate"
	"github.com/spf13/cobra"
)

func agePolicy(ctx context.Context, path string) (agestore.Policy, error) {
	if path == "" {
		return agestore.Policy{}, errors.New("a YAML policy file is required")
	}
	f, err := ageInputFile(path)
	if err != nil {
		return agestore.Policy{}, err
	}
	defer f.Close()
	compiled, err := agestore.ParsePolicy(ctx, f)
	if err != nil {
		if ctx.Err() != nil {
			return agestore.Policy{}, ctx.Err()
		}
		return agestore.Policy{}, errors.New("invalid age policy, check version, admins, rules and recipients")
	}
	return compiled.Policy(), nil
}

func (a *ageCLI) init(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	policy, err := agePolicy(ctx, a.policy)
	if err != nil {
		return err
	}
	_, result, review, err := agestore.Init(ctx, *a.cfg.Store, policy, agestore.Options{})
	if err = ageMutation(cmd.ErrOrStderr(), result, err); err != nil {
		return err
	}
	return agePolicyPublished(cmd.OutOrStdout(), review)
}

func agePolicyPublished(w io.Writer, review agestore.PolicyReview) error {
	_, err := fmt.Fprintf(w, "Store %s\nPolicy SHA-256 %s\nReview and accept with sshx age trust before use.\n", review.Pin.StoreID, review.Pin.Digest)
	return err
}

func (a *ageCLI) apply(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	policy, err := agePolicy(ctx, a.file)
	if err != nil {
		return err
	}
	access, err := a.access()
	if err != nil {
		return err
	}
	repo, err := a.open(ctx)
	if err != nil {
		return ageError(err)
	}
	result, review, err := repo.ApplyPolicy(ctx, policy, access)
	if err = ageMutation(cmd.ErrOrStderr(), result, err); err != nil {
		return err
	}
	if result.State == agestore.Unchanged {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Policy unchanged")
		return err
	}
	return agePolicyPublished(cmd.OutOrStdout(), review)
}

// Show the full ordered rules on both sides. Order is significant, even
// when all recipients and regular expressions are unchanged.
func writeAgeReview(w io.Writer, r agestore.PolicyReview) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Store %s\n", r.Pin.StoreID)
	describe := func(prefix string, p agestore.Policy, digest agestore.Digest) {
		fmt.Fprintf(&b, "%s Policy SHA-256 %s\n%s Administrators %s\n", prefix, digest, prefix, strings.Join(p.Admins, " "))
		for i, rule := range p.Rules {
			readers := strings.Join(rule.Recipients, " ")
			if readers == "" {
				readers = "(administrators only)"
			}
			fmt.Fprintf(&b, "%s Rule %d %q path %q recipients %s\n", prefix, i+1, rule.ID, rule.Path, readers)
		}
	}
	if r.Previous == nil {
		b.WriteString("No previously accepted policy\n")
	} else if r.Changed {
		describe("-", *r.Previous, r.PreviousDigest)
	}
	describe("+", r.Policy, r.Pin.Digest)
	_, err := io.WriteString(w, b.String())
	return err
}

func (a *ageCLI) trust(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	dir, err := config.AgeTrustDir()
	if err != nil {
		return err
	}
	root := *a.cfg.Store
	if root == dir || strings.HasPrefix(dir, root+"/") || strings.HasPrefix(root, dir+"/") || fileupdate.EnsurePrivateDirectory(dir) != nil {
		return ageError(agestore.ErrTrust)
	}
	repo, err := a.open(ctx)
	if err != nil {
		return ageError(err)
	}
	r, err := repo.InspectPolicy(ctx)
	if err != nil {
		return ageError(err)
	}
	if err = writeAgeReview(cmd.OutOrStdout(), r); err != nil {
		return errors.New("cannot display policy review")
	}
	if cmd.Flags().Changed("accept") && a.digest != string(r.Pin.Digest) {
		return errors.New("policy digest differs from reviewed digest")
	}
	if r.Previous != nil && !r.Changed {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Policy already accepted")
		return err
	}
	if a.show {
		return nil
	}
	if a.digest == "" {
		if err := a.confirm(ctx, fmt.Sprintf("Accept policy %s? Type yes to confirm: ", r.Pin.Digest)); err != nil {
			return err
		}
	}
	if err = repo.AcceptPolicy(ctx, r); err != nil {
		return ageError(err)
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), "Policy accepted")
	return err
}
