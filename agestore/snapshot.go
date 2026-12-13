package agestore

import (
	"bytes"
	"context"
	"errors"
	"os"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// Snapshot is an immutable view of one manifest and policy. Methods can be
// called concurrently. Files and unlocked identities live only within an
// operation. A manifest replacement makes the snapshot stale.
type Snapshot struct {
	store         *Store
	trust         trustState
	manifest      Manifest
	policy        *CreationPolicy
	rootInfo      os.FileInfo
	manifestInfo  os.FileInfo
	manifestBytes []byte
	ruleDigests   []Digest // parallel to manifest.Groups
}

// StoreID returns the stable ID of the store captured by the snapshot.
func (s *Snapshot) StoreID() ID { return s.manifest.StoreID }

func (s *Snapshot) policyPin() PolicyPin {
	return PolicyPin{StoreID: s.StoreID(), Digest: s.policy.Digest()}
}

func (s *Snapshot) bindRules() error {
	if len(s.manifest.Groups) != len(s.policy.rules) {
		return ErrIntegrity
	}
	digestByRule := make(map[string]Digest, len(s.policy.rules))
	for _, rule := range s.policy.rules {
		digestByRule[rule.placement.RuleID] = rule.placement.Digest
	}
	s.ruleDigests = make([]Digest, len(s.manifest.Groups))
	for i, group := range s.manifest.Groups {
		digest, exists := digestByRule[group.RuleID]
		if !exists {
			return ErrIntegrity
		}
		s.ruleDigests[i] = digest
	}
	return nil
}

// CheckValid verifies that the store directory, manifest identity and exact
// bytes, and referenced policy still match the snapshot. It can be called
// after operation-local work such as signing, before releasing the result.
// Use Complete to exclude cooperating publishers during a short callback.
func (s *Snapshot) CheckValid(ctx context.Context) error {
	dir, err := s.openCurrent(ctx)
	if err != nil {
		return err
	}
	dir.Close()
	return ctx.Err()
}

func (s *Snapshot) openCurrent(ctx context.Context) (*securefile.StoreDir, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := securefile.OpenStore(s.store.root)
	if err != nil {
		return nil, staleSnapshot(ctx, storeFileError(err))
	}
	fail := func(err error) (*securefile.StoreDir, error) {
		dir.Close()
		return nil, staleSnapshot(ctx, err)
	}

	info, err := dir.Stat()
	if err != nil {
		return fail(ErrIO)
	}
	trust, err := s.store.readTrust(ctx)
	if err != nil || trust.revision != s.trust.revision {
		return fail(err)
	}
	if !os.SameFile(s.rootInfo, info) {
		return fail(nil)
	}
	if _, err := readReferenced(ctx, dir, policyDir, policyName(s.manifest.Policy.ID), s.manifest.Policy, MaxPolicyBytes); err != nil {
		return fail(err)
	}
	data, info, err := readManifest(ctx, dir)
	if err != nil {
		return fail(err)
	}
	if !sameManifest(s.manifestInfo, info) || !bytes.Equal(s.manifestBytes, data) {
		return fail(nil)
	}
	// The root may itself have been renamed while its old descriptor
	// remained valid. Confirm the configured path still reaches it.
	current, err := securefile.OpenStore(s.store.root)
	if err != nil {
		return fail(storeFileError(err))
	}
	currentInfo, err := current.Stat()
	current.Close()
	if err != nil {
		return fail(ErrIO)
	}
	if !os.SameFile(s.rootInfo, currentInfo) {
		return fail(nil)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return dir, nil
}

func staleSnapshot(ctx context.Context, reason error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if reason == nil || errors.Is(reason, ErrStaleSnapshot) {
		return ErrStaleSnapshot
	}
	return errors.Join(ErrStaleSnapshot, reason)
}
