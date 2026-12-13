package agestore

import (
	"context"
	"errors"
	"slices"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// RecipientCoverage explains the limit of authenticated recipient digests.
const RecipientCoverage = "complete recipient coverage is not independently provable"

// CheckReport counts authenticated objects. An incomplete check cannot
// classify orphaned payloads. Treat any error as a failed check.
type CheckReport struct {
	CheckedGroups      int
	CheckedPayloads    int
	InaccessibleGroups int
	Orphans            *Orphans
	RecipientCoverage  string
}

// Check authenticates every accessible catalog and payload against a single
// accepted snapshot. It also checks the rule placements, recorded recipient
// digests and evidence from the supplied identities. A matching digest does
// not prove who else can decrypt the ciphertext.
func (s *Store) Check(ctx context.Context, access Access) (CheckReport, error) {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return CheckReport{}, err
	}
	report := CheckReport{RecipientCoverage: RecipientCoverage}
	live := make(map[ID]bool)
	for _, group := range snap.manifest.Groups {
		live[group.Catalog.ID] = true
	}
	err = snap.withReader(ctx, access, func(dir *securefile.StoreDir, reader *objectReader) error {
		skipped, err := snap.scanCatalogs(ctx, dir, reader, func(binding entryBinding) error {
			payload, err := snap.readPayload(ctx, dir, binding)
			if err != nil {
				return err
			}
			clear(payload.Data)
			live[binding.entry.Payload.ID] = true
			report.CheckedPayloads++
			return nil
		})
		if err != nil {
			return err
		}
		report.InaccessibleGroups = skipped.count
		report.CheckedGroups = len(snap.manifest.Groups) - skipped.count
		return skipped.unlockErr
	})
	if err != nil {
		return CheckReport{}, err
	}
	if report.InaccessibleGroups == 0 {
		orphans, err := snap.orphans(ctx, live)
		if err != nil {
			return CheckReport{}, err
		}
		report.Orphans = &orphans
	}
	return report, nil
}

// An unlocked identity can provide positive evidence of a mismatch, even
// though age cannot reveal the entire set of recipients.
func (s *Snapshot) checkRecipient(group Group, reader *objectReader, recipient string, decryptErr error) error {
	if decryptErr != nil && !errors.Is(decryptErr, ErrInaccessible) && !errors.Is(decryptErr, ErrLocked) && !errors.Is(decryptErr, ErrPassphrase) {
		return decryptErr
	}
	for _, rule := range s.policy.rules {
		if rule.placement.RuleID != group.RuleID {
			continue
		}
		if decryptErr == nil {
			if !slices.Contains(rule.placement.Recipients, recipient) {
				return ErrIntegrity
			}
			return nil
		}
		for _, attempt := range reader.sources {
			if attempt.key != nil && slices.Contains(rule.placement.Recipients, attempt.key.Recipient().String()) {
				return ErrIntegrity
			}
		}
		return decryptErr
	}
	return ErrIntegrity
}
