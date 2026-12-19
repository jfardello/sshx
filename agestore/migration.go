package agestore

import (
	"context"
	"errors"
	"slices"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// ApplyPolicy migrates the complete active store under a current administrator
// identity. A successful change still requires explicit local acceptance.
// On failure inspect State and Unreferenced before deciding how to recover.
func (s *Store) ApplyPolicy(ctx context.Context, next Policy, access Access) (MutationResult, PolicyReview, error) {
	start, err := s.Snapshot(ctx)
	if err != nil {
		return MutationResult{}, PolicyReview{}, publicationErrorIfStale(err)
	}
	tx := transaction{store: s, start: start, next: Manifest{Version: Version, StoreID: start.StoreID(), Generation: NewID()}}
	var proposed *CreationPolicy
	err = start.withReader(ctx, access, func(dir *securefile.StoreDir, reader *objectReader) error {
		admin, err := reader.administrator(ctx, start.policy.policy.Admins)
		if err != nil {
			return err
		}
		proposed, err = CompilePolicy(ctx, next)
		if err != nil {
			return err
		}
		return tx.migrate(ctx, dir, admin, proposed)
	})
	if err != nil {
		return MutationResult{Unreferenced: tx.staged}, PolicyReview{}, publicationErrorIfStale(err)
	}
	review := policyReview(start.StoreID(), proposed, start.trust)
	if proposed.Digest() == start.policy.Digest() {
		return MutationResult{}, review, nil
	}
	tx.next.Policy = tx.stage(policyDir, proposed.Canonical())
	result, err := tx.commit(ctx)
	if result.State == Unchanged {
		return result, PolicyReview{}, err
	}
	return result, review, err
}

// Restrict discovery to the proven administrator. A second member identity
// must never mask missing administrator access to a group.
func (r *objectReader) administrator(ctx context.Context, admins []string) (*objectReader, error) {
	var unavailable error
	for i, source := range r.access.Identities {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt := r.load(ctx, i)
		if errors.Is(attempt.err, ErrLocked) || errors.Is(attempt.err, ErrPassphrase) {
			unavailable = attempt.err
			continue
		}
		if attempt.err != nil {
			return nil, attempt.err
		}
		if slices.Contains(admins, attempt.key.Recipient().String()) {
			return &objectReader{
				access:  Access{StoreRoot: r.access.StoreRoot, Identities: []IdentitySource{source}},
				sources: []identityAttempt{*attempt},
			}, nil
		}
	}
	if unavailable != nil {
		return nil, unavailable
	}
	return nil, ErrAdminRequired
}

type destination struct {
	group      Group
	catalog    Catalog
	recipients []string
	changed    bool
}

func (tx *transaction) migrate(ctx context.Context, dir *securefile.StoreDir, admin *objectReader, policy *CreationPolicy) error {
	old := make(map[string]Group)
	digests := make(map[ID]Digest)
	for i, group := range tx.start.manifest.Groups {
		old[group.RuleID] = group
		digests[group.GroupID] = tx.start.ruleDigests[i]
	}
	byRule := make(map[string]*destination)
	byID := make(map[ID]*destination)
	for _, rule := range policy.rules {
		placement := rule.placement
		group, exists := old[placement.RuleID]
		if !exists {
			group = Group{RuleID: placement.RuleID, GroupID: NewID()}
		}
		dst := &destination{
			group: group, recipients: placement.Recipients,
			changed: !exists || digests[group.GroupID] != placement.Digest,
			catalog: Catalog{Version: Version, StoreID: tx.next.StoreID, GroupID: group.GroupID, RecipientDigest: placement.Digest},
		}
		byRule[group.RuleID], byID[group.GroupID] = dst, dst
	}

	// Discover and authenticate the complete source before writing any
	// ciphertext for newly added recipients. Retain metadata only.
	type move struct {
		source entryBinding
		target *destination
		index  int
	}
	var moves []move
	skipped, err := tx.start.scanCatalogs(ctx, dir, admin, func(binding entryBinding) error {
		rule := policy.matchRule(binding.entry.Path)
		if rule == nil {
			return ErrUnmatchedPath
		}
		dst := byRule[rule.placement.RuleID]
		if len(dst.catalog.Entries) >= MaxEntries {
			return ErrTooLarge
		}
		payload, err := tx.start.readPayload(ctx, dir, binding)
		if err != nil {
			return err
		}
		clear(payload.Data)
		tx.originals = append(tx.originals, binding.entry.Payload)
		if binding.group != dst.group.GroupID || binding.digest != dst.catalog.RecipientDigest {
			dst.changed = true
			if src := byID[binding.group]; src != nil {
				src.changed = true
			}
			moves = append(moves, move{binding, dst, len(dst.catalog.Entries)})
		}
		dst.catalog.Entries = append(dst.catalog.Entries, binding.entry)
		return nil
	})
	if err != nil {
		return err
	}
	if skipped.count != 0 {
		return ErrIntegrity
	}
	// Replacements use fixed-width IDs and hashes, so the exact encoded
	// size is already known even before assigning new object references.
	for _, dst := range byRule {
		if dst.changed {
			data, err := dst.catalog.Marshal()
			clear(data)
			if err != nil {
				return err
			}
		}
	}
	for _, m := range moves {
		payload, err := tx.start.readPayload(ctx, dir, m.source)
		if err != nil {
			return err
		}
		payload.GroupID = m.target.group.GroupID
		payload.RecipientDigest = m.target.catalog.RecipientDigest
		encrypted, err := EncryptPayload(ctx, payload, m.target.recipients)
		clear(payload.Data)
		if err != nil {
			return err
		}
		m.target.catalog.Entries[m.index].Payload = tx.stage(objectDir, encrypted)
		// Limit pending ciphertext to 16 payloads. Only the final
		// manifest selects these objects, even across interrupted batches.
		if len(tx.objects)-len(tx.staged) >= 16 {
			if _, err := tx.publish(ctx, nil); err != nil {
				return err
			}
		}
	}
	for _, rule := range policy.rules {
		dst := byRule[rule.placement.RuleID]
		if dst.changed {
			data, err := EncryptCatalog(ctx, dst.catalog, dst.recipients)
			if err != nil {
				return err
			}
			dst.group.Catalog = tx.stage(objectDir, data)
		}
		tx.next.Groups = append(tx.next.Groups, dst.group)
	}
	return nil
}
