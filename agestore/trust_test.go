package agestore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jfardello/sshx/agestore"
)

func localTrust(t *testing.T, r *repository) agestore.Options {
	t.Helper()
	path := filepath.Join(filepath.Dir(r.root), "trust")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	return agestore.Options{TrustDir: path}
}

func trustedStore(t *testing.T, r *repository, opts agestore.Options) *agestore.Store {
	t.Helper()
	store, err := agestore.Open(t.Context(), r.root, opts)
	if err != nil {
		t.Fatal(err)
	}
	review, err := store.InspectPolicy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if review.Pin != r.pin() {
		t.Fatal("unexpected policy")
	}
	if err := store.AcceptPolicy(t.Context(), review); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestLocalAcceptanceAndRedirection(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	opts := localTrust(t, r)
	store, err := agestore.Open(ctx, r.root, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(ctx); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("first use: %v", err)
	}
	review, err := store.InspectPolicy(ctx)
	if err != nil || review.Previous != nil || review.PreviousDigest != "" || review.Changed {
		t.Fatalf("unexpected first review: %v", err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	store, err = agestore.Open(ctx, r.root, opts)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current, err := store.InspectPolicy(ctx)
	if err != nil || current.Changed || current.Previous == nil || current.PreviousDigest != review.Pin.Digest {
		t.Fatalf("acceptance did not persist: %v", err)
	}
	next := r.policy.Policy()
	next.Rules[0].Recipients = []string{newAgeIdentity(t).Recipient().String()}
	redirect, err := agestore.CompilePolicy(ctx, next)
	if err != nil {
		t.Fatal(err)
	}
	r.writePolicy(redirect)
	r.publish()
	if err := store.AcceptPolicy(ctx, current); !errors.Is(err, agestore.ErrConflict) {
		t.Fatalf("accepted newer policy through stale review: %v", err)
	}
	access := r.access("alice")
	access.Unlock = func(context.Context, agestore.IdentitySource) ([]byte, error) {
		t.Fatal("prompted while policy was untrusted")
		return nil, nil
	}
	if _, err := store.Put(ctx, note("notes/redirect"), nil, access, false); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("redirected write: %v", err)
	}
	if _, err := before.List(ctx, access); !errors.Is(err, agestore.ErrStaleSnapshot) {
		t.Fatalf("stale snapshot: %v", err)
	}
	changed, err := store.InspectPolicy(ctx)
	if err != nil || !changed.Changed || changed.Previous == nil || changed.PreviousDigest != current.Pin.Digest ||
		changed.Previous.Rules[0].Recipients[0] == changed.Policy.Rules[0].Recipients[0] {
		t.Fatalf("missing recipient change: %v", err)
	}
	changed.Policy.Rules[0].Recipients = nil
	if err := store.AcceptPolicy(ctx, changed); !errors.Is(err, agestore.ErrConflict) {
		t.Fatalf("mutated review: %v", err)
	}
}

func TestTrustIsolationAndStoreSwitch(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	opts := localTrust(t, r)
	store := trustedStore(t, r, opts)
	alias := opts.TrustDir + ".link"
	if err := os.Symlink(opts.TrustDir, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{alias, r.root, filepath.Join(r.root, "policies"), filepath.Dir(r.root)} {
		if _, err := agestore.Open(ctx, r.root, agestore.Options{TrustDir: path}); !errors.Is(err, agestore.ErrTrust) {
			t.Fatalf("accepted unsafe trust path %q: %v", path, err)
		}
	}
	original := r.manifest.StoreID
	r.manifest.StoreID = agestore.NewID()
	r.publish()
	if _, err := store.InspectPolicy(ctx); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("handle followed switched store: %v", err)
	}
	other, err := agestore.Open(ctx, r.root, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Snapshot(ctx); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("reused trust for different store: %v", err)
	}
	r.manifest.StoreID = original
	r.publish()
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(opts.TrustDir, string(original)+".policy")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(ctx); !errors.Is(err, agestore.ErrTrust) {
		t.Fatalf("unsafe trust file: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := snap.CheckValid(ctx); !errors.Is(err, agestore.ErrStaleSnapshot) {
		t.Fatalf("trust removal did not stale snapshot: %v", err)
	}
}

func TestTrustAcrossClonesAndCompletion(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	opts := localTrust(t, r)
	store := trustedStore(t, r, opts)
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clone := r.root + "-clone"
	if err := os.CopyFS(clone, os.DirFS(r.root)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(clone, "manifest.json.lock"), 0600); err != nil {
		t.Fatal(err)
	}
	copyStore, err := agestore.Open(ctx, clone, opts)
	if err != nil {
		t.Fatal(err)
	}
	policy := r.policy.Policy()
	policy.Rules[1].Path = "^ops/"
	_, review, err := copyStore.ApplyPolicy(ctx, policy, r.access("admin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := snap.Complete(ctx, func() error {
		if err := copyStore.AcceptPolicy(ctx, review); !errors.Is(err, agestore.ErrBusy) {
			t.Fatalf("acceptance bypassed completion gate: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	previousReview, err := store.InspectPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := copyStore.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	if err := snap.CheckValid(ctx); !errors.Is(err, agestore.ErrStaleSnapshot) {
		t.Fatalf("clone acceptance did not invalidate snapshot: %v", err)
	}
	if err := store.AcceptPolicy(ctx, previousReview); !errors.Is(err, agestore.ErrConflict) {
		t.Fatalf("old local review replaced newer acceptance: %v", err)
	}
	if _, err := store.Snapshot(ctx); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("stale clone still trusted: %v", err)
	}
}
