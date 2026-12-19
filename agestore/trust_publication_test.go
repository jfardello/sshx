//go:build linux || darwin

package agestore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrationAndAcceptancePublicationFailures(t *testing.T) {
	ctx := t.Context()
	pinned, access := writableStore(t)
	trustDir := filepath.Join(filepath.Dir(pinned.root), "trust")
	if err := os.Mkdir(trustDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, pinned.root, Options{TrustDir: trustDir})
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.InspectPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptPolicy(ctx, first); err != nil {
		t.Fatal(err)
	}
	add, err := store.Put(ctx, testRecord(), []byte("before"), access, false)
	if err != nil {
		t.Fatal(err)
	}
	old, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, member, err := GenerateIdentity(ctx, IdentityOptions{Unencrypted: true})
	defer clear(key)
	if err != nil {
		t.Fatal(err)
	}
	next := old.policy.Policy()
	next.Rules[0].Recipients = []string{member}
	failAt := func(number int, stage string) {
		count := 0
		store.stage = func(op string) error {
			if op == stage {
				count++
				if count == number {
					return ErrIO
				}
			}
			return nil
		}
	}
	// The payload, catalog and public policy are durable before the manifest.
	failAt(4, "rename")
	result, _, err := store.ApplyPolicy(ctx, next, access)
	if !errors.Is(err, ErrIO) || result.State != Unchanged || len(result.Unreferenced) != 3 {
		t.Fatalf("migration failure outcome: %+v %v", result, err)
	}
	data, err := old.Read(ctx, add.Ref, access)
	defer clear(data)
	if err != nil || string(data) != "before" {
		t.Fatalf("previous snapshot unusable: %v", err)
	}
	failAt(4, "directory-sync")
	result, review, err := store.ApplyPolicy(ctx, next, access)
	if !errors.Is(err, ErrIO) || result.State != PublishedDurabilityUncertain || !review.Changed {
		t.Fatalf("migration durability outcome: %+v %v", result, err)
	}
	failAt(1, "rename")
	if err := store.AcceptPolicy(ctx, review); !errors.Is(err, ErrIO) {
		t.Fatalf("local publication failure: %v", err)
	}
	if _, err := store.Snapshot(ctx); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("failed acceptance changed trust or rolled back manifest: %v", err)
	}
	stillActive, err := store.InspectPolicy(ctx)
	if err != nil || stillActive.Pin != review.Pin || stillActive.PreviousDigest != first.Pin.Digest {
		t.Fatalf("wrong policy after acceptance failure: %v", err)
	}
	failAt(1, "directory-sync")
	if err := store.AcceptPolicy(ctx, review); !errors.Is(err, ErrTrustDurability) {
		t.Fatalf("missing acceptance durability warning: %v", err)
	}
	if _, err := store.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestTrustChangedDuringPublication(t *testing.T) {
	ctx := t.Context()
	pinned, access := writableStore(t)
	dir := filepath.Join(filepath.Dir(pinned.root), "trust")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, pinned.root, Options{TrustDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	review, err := store.InspectPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	start, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	renames := 0
	store.stage = func(op string) error {
		if op == "rename" {
			renames++
			if renames == 3 {
				return os.Remove(filepath.Join(dir, store.trustName()))
			}
		}
		return nil
	}
	result, err := store.Put(ctx, testRecord(), []byte("unpublished"), access, false)
	if !errors.Is(err, ErrConflict) || result.State != Unchanged {
		t.Fatalf("trust removal did not block publication: %+v %v", result, err)
	}
	if err := start.CheckValid(ctx); !errors.Is(err, ErrStaleSnapshot) {
		t.Fatalf("snapshot survived trust removal: %v", err)
	}
	inspection, err := store.InspectPolicy(ctx)
	if err != nil || inspection.Pin != review.Pin {
		t.Fatalf("unexpected active policy: %v", err)
	}
}
