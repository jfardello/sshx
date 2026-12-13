package agestore

import (
	"bytes"
	"context"
	"errors"
	"os"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

type trustState struct {
	pin      PolicyPin
	revision Digest
	policy   *CreationPolicy
}

func (s *Store) validateTrustDir() error {
	if s.trustDir == "" {
		return nil
	}
	if s.pin != (PolicyPin{}) {
		return ErrTrust
	}
	dir, err := securefile.OpenTrust(s.root, s.trustDir)
	if err != nil {
		return ErrTrust
	}
	dir.Close()
	return nil
}

func (s *Store) trustName() string { return string(s.id) + ".policy" }

func (s *Store) readTrust(ctx context.Context) (trustState, error) {
	if s.trustDir == "" {
		return trustState{pin: s.pin}, nil
	}
	dir, err := securefile.OpenTrust(s.root, s.trustDir)
	if err != nil {
		return trustState{}, ErrTrust
	}
	defer dir.Close()
	exists, err := dir.Exists(s.trustName())
	if err != nil {
		return trustState{}, ErrTrust
	}
	if !exists {
		return trustState{}, nil
	}
	file, err := dir.OpenFile("", s.trustName())
	if err != nil {
		return trustState{}, ErrTrust
	}
	defer file.Close()
	data, err := readFormat(ctx, file, MaxPolicyBytes+256)
	if err != nil {
		return trustState{}, errors.Join(ErrTrust, err)
	}
	// The random revision distinguishes a change away and back to the
	// same policy. The hash of the record is the compare-and-update token.
	fields := bytes.SplitN(data, []byte("\n"), 5)
	if len(fields) != 5 || string(fields[0]) != "agestore-trust-v1" ||
		ID(fields[1]) != s.id || !ID(fields[2]).Valid() || Digest(fields[3]) != Hash(fields[4]) {
		return trustState{}, ErrTrust
	}
	policy, err := ParsePolicy(ctx, bytes.NewReader(fields[4]))
	if err != nil {
		return trustState{}, errors.Join(ErrTrust, err)
	}
	if !bytes.Equal(policy.canonical, fields[4]) {
		return trustState{}, ErrTrust
	}
	return trustState{pin: PolicyPin{s.id, policy.Digest()}, revision: Hash(data), policy: policy}, nil
}

func (s *Snapshot) review() PolicyReview {
	return policyReview(s.StoreID(), s.policy, s.trust)
}

func policyReview(id ID, policy *CreationPolicy, trust trustState) PolicyReview {
	pin := PolicyPin{id, policy.Digest()}
	review := PolicyReview{Pin: pin, Policy: policy.Policy(), revision: trust.revision}
	if trust.pin.StoreID == id {
		review.PreviousDigest = trust.pin.Digest
		review.Changed = pin != trust.pin
	}
	if trust.policy != nil {
		old := trust.policy.Policy()
		review.Previous = &old
	}
	return review
}

// trustGate is always taken after the shared store's manifest lock. It also
// serializes local acceptance across separate clones with the same store ID.
type trustGate struct {
	dir  *securefile.StoreDir
	lock *os.File
}

func (s *Store) lockTrust(shared bool) (*trustGate, error) {
	if s.trustDir == "" {
		return nil, nil
	}
	dir, err := securefile.OpenTrust(s.root, s.trustDir)
	if err != nil {
		return nil, ErrTrust
	}
	lock, err := dir.Lock(shared)
	if err != nil {
		dir.Close()
		return nil, publicationError(err)
	}
	return &trustGate{dir, lock}, nil
}

func (g *trustGate) valid() bool { return g == nil || g.dir.ValidGate(g.lock) }

func (g *trustGate) close() {
	if g != nil {
		g.lock.Close()
		g.dir.Close()
	}
}

// AcceptPolicy persists exactly the inspected policy in Options.TrustDir.
// Review the policy and its previous version before calling. Acceptance
// conflicts if either the reviewed policy or previous acceptance changed.
func (s *Store) AcceptPolicy(ctx context.Context, review PolicyReview) error {
	if s.trustDir == "" {
		return ErrTrust
	}
	if review.Pin.StoreID != s.id {
		return ErrConflict
	}
	compiled, err := CompilePolicy(ctx, review.Policy)
	if err != nil {
		return err
	}
	if compiled.Digest() != review.Pin.Digest {
		return ErrConflict
	}
	current, err := s.capture(ctx, false)
	if err != nil {
		return publicationErrorIfStale(err)
	}
	if current.policyPin() != review.Pin || current.trust.revision != review.revision {
		return ErrConflict
	}
	dir, err := current.openCurrent(ctx)
	if err != nil {
		return publicationErrorIfStale(err)
	}
	defer dir.Close()
	lock, err := dir.Lock(true)
	if err != nil {
		return publicationError(err)
	}
	defer lock.Close()
	gate, err := s.lockTrust(false)
	if err != nil {
		return err
	}
	defer gate.close()
	validate := func() error {
		if !dir.ValidGate(lock) || !gate.valid() {
			return ErrConflict
		}
		return publicationErrorIfStale(current.CheckValid(ctx))
	}
	if err := validate(); err != nil {
		return err
	}
	if current.trust.pin == review.Pin {
		return nil
	}
	header := "agestore-trust-v1\n" + string(s.id) + "\n" + string(NewID()) + "\n" + string(review.Pin.Digest) + "\n"
	data := append([]byte(header), compiled.canonical...)
	written, err := gate.dir.Publish(ctx, "", s.trustName(), data, current.trust.revision != "", s.stage, validate)
	if written && err != nil {
		return ErrTrustDurability
	}
	return publicationError(err)
}
