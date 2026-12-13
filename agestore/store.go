package agestore

import (
	"bytes"
	"context"
	"errors"
	"os"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

const (
	manifestName = "manifest.json"
	policyDir    = "policies"
	objectDir    = "objects"
)

func policyName(id ID) string { return string(id) + ".yaml" }
func objectName(id ID) string { return string(id) + ".age" }

// PolicyPin identifies a policy the caller has reviewed and accepted for a
// particular store. The read layer keeps this value in memory.
type PolicyPin struct {
	StoreID ID
	Digest  Digest
}

// Options supplies the accepted policy for reads. The zero pin allows
// InspectPolicy so a caller can review the public policy before accepting it.
type Options struct {
	AcceptedPolicy PolicyPin
	// TrustDir is an existing, owner-only directory outside the shared
	// store. Choose either this directory or an explicit AcceptedPolicy.
	TrustDir string
}

// PolicyReview describes the current public policy. Review does not establish
// authorship or accept it for reads.
type PolicyReview struct {
	Pin    PolicyPin
	Policy Policy
	// Previous is the last locally accepted policy, if available.
	Previous       *Policy
	PreviousDigest Digest
	Changed        bool
	// revision prevents a stale review overwriting newer local acceptance.
	revision Digest
}

// Store is a handle to an age store directory. It holds no open
// files or unlocked identities.
type Store struct {
	root     string
	id       ID
	trustDir string
	pin      PolicyPin
	stage    securefile.Stage
}

// Open checks the manifest of a store at a clean absolute path. Policy
// inspection and snapshots read the current files when called.
func Open(ctx context.Context, root string, opts Options) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pin := opts.AcceptedPolicy
	if pin != (PolicyPin{}) && (!pin.StoreID.Valid() || !pin.Digest.Valid()) {
		return nil, ErrInvalidFormat
	}
	dir, err := securefile.OpenStore(root)
	if err != nil {
		return nil, storeFileError(err)
	}
	defer dir.Close()
	data, _, err := readManifest(ctx, dir)
	if err != nil {
		return nil, err
	}
	manifest, err := decodeFormat(ctx, data, validateManifest)
	if err != nil {
		return nil, err
	}
	store := &Store{root: root, id: manifest.StoreID, pin: pin, trustDir: opts.TrustDir}
	if err := store.validateTrustDir(); err != nil {
		return nil, err
	}
	return store, nil
}

// InspectPolicy returns a detached copy of the active public policy for review.
func (s *Store) InspectPolicy(ctx context.Context) (PolicyReview, error) {
	snapshot, err := s.capture(ctx, false)
	if err != nil {
		return PolicyReview{}, err
	}
	return snapshot.review(), nil
}

// Snapshot pins a manifest and the accepted policy for exact reads.
func (s *Store) Snapshot(ctx context.Context) (*Snapshot, error) {
	return s.capture(ctx, true)
}

func (s *Store) capture(ctx context.Context, requirePin bool) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if requirePin && s.trustDir == "" && s.pin == (PolicyPin{}) {
		return nil, ErrUntrusted
	}
	dir, err := securefile.OpenStore(s.root)
	if err != nil {
		return nil, storeFileError(err)
	}
	defer dir.Close()

	rootInfo, err := dir.Stat()
	if err != nil {
		return nil, ErrIO
	}
	data, manifestInfo, err := readManifest(ctx, dir)
	if err != nil {
		return nil, err
	}
	manifest, err := decodeFormat(ctx, data, validateManifest)
	if err != nil {
		return nil, err
	}
	if manifest.StoreID != s.id || requirePin && s.trustDir == "" && manifest.StoreID != s.pin.StoreID {
		return nil, ErrUntrusted
	}
	policyBytes, err := readReferenced(ctx, dir, policyDir, policyName(manifest.Policy.ID), manifest.Policy, MaxPolicyBytes)
	if err != nil {
		return nil, err
	}
	policy, err := ParsePolicy(ctx, bytes.NewReader(policyBytes))
	if err != nil {
		return nil, err
	}
	snapshot := &Snapshot{
		store: s, manifest: manifest, policy: policy, rootInfo: rootInfo,
		manifestInfo: manifestInfo, manifestBytes: data,
	}
	snapshot.trust, err = s.readTrust(ctx)
	if err != nil {
		return nil, err
	}
	if requirePin && snapshot.policyPin() != snapshot.trust.pin {
		return nil, ErrUntrusted
	}
	if err := snapshot.bindRules(); err != nil {
		return nil, err
	}
	if err := snapshot.CheckValid(ctx); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func readManifest(ctx context.Context, dir *securefile.StoreDir) ([]byte, os.FileInfo, error) {
	file, err := dir.OpenFile("", manifestName)
	if err != nil {
		return nil, nil, storeFileError(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, ErrIO
	}
	if info.Size() > MaxManifestBytes {
		return nil, nil, ErrTooLarge
	}
	data, err := readFormat(ctx, file, MaxManifestBytes)
	if err != nil {
		return nil, nil, err
	}
	current, err := dir.OpenFile("", manifestName)
	if err != nil {
		return nil, nil, staleSnapshot(ctx, storeFileError(err))
	}
	defer current.Close()
	next, err := current.Stat()
	if err != nil {
		return nil, nil, ErrIO
	}
	if !sameManifest(info, next) || int64(len(data)) != info.Size() {
		return nil, nil, ErrStaleSnapshot
	}
	return data, info, ctx.Err()
}

func sameManifest(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func readReferenced(ctx context.Context, dir *securefile.StoreDir, directory, name string, ref ObjectRef, max int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := dir.OpenFile(directory, name)
	if err != nil {
		// A referenced object that cannot be opened is never an
		// inaccessible catalog. Its availability is part of the snapshot.
		reason := storeFileError(err)
		if reason == ErrIntegrity {
			return nil, reason
		}
		return nil, errors.Join(ErrIntegrity, reason)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() < 0 {
		return nil, ErrIO
	}
	if info.Size() > int64(max) {
		return nil, ErrTooLarge
	}
	return readObject(ctx, file, int(info.Size()), ref.Hash)
}

func storeFileError(err error) error {
	switch {
	case errors.Is(err, securefile.ErrUnsafe):
		return ErrIntegrity
	case errors.Is(err, securefile.ErrUnsupported):
		return ErrUnsupported
	default:
		return ErrIO
	}
}
