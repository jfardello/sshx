package agestore_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/jfardello/sshx/agestore"
)

func activeManifest(t *testing.T, root string) agestore.Manifest {
	t.Helper()
	f, err := os.Open(filepath.Join(root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := agestore.ParseManifest(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPolicyRemovalAndHistory(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	store := trustedStore(t, r, localTrust(t, r))
	next := r.policy.Policy()
	next.Rules[0].Recipients = nil
	result, review, err := store.ApplyPolicy(ctx, next, r.access("admin"))
	if err != nil || result.State != agestore.Published || !review.Changed || review.PreviousDigest != r.pin().Digest {
		t.Fatalf("apply: %+v %v", result, err)
	}
	if _, err := store.Snapshot(ctx); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("implicitly accepted new policy: %v", err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	m := activeManifest(t, r.root)
	if m.Groups[1] != r.manifest.Groups[1] || m.Groups[0].GroupID != r.manifest.Groups[0].GroupID ||
		m.Groups[0].Catalog == r.manifest.Groups[0].Catalog {
		t.Fatal("affected and unaffected catalog references incorrect")
	}
	cipher := func(ref agestore.ObjectRef) *bytes.Reader {
		t.Helper()
		data, err := os.ReadFile(r.objectPath(ref.ID))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(data)
	}
	alice, admin := r.access("alice"), r.access("admin")
	alice.StoreRoot, admin.StoreRoot = r.root, r.root
	catRef := m.Groups[0].Catalog
	if _, err := agestore.DecryptCatalog(ctx, cipher(catRef), catRef.Hash, alice); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("removed recipient decrypted new catalog: %v", err)
	}
	catalog, err := agestore.DecryptCatalog(ctx, cipher(catRef), catRef.Hash, admin)
	if err != nil {
		t.Fatal(err)
	}
	newRef := catalog.Entries[0].Payload
	oldRef := r.catalogs[0].Entries[0].Payload
	if newRef == oldRef {
		t.Fatal("old payload reused")
	}
	if _, err := agestore.DecryptPayload(ctx, cipher(newRef), newRef.Hash, alice); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("removed recipient decrypted new payload: %v", err)
	}
	old, err := agestore.DecryptPayload(ctx, cipher(oldRef), oldRef.Hash, alice)
	defer clear(old.Data)
	if err != nil || !bytes.Equal(old.Data, r.payloads[0].Data) {
		t.Fatalf("historical ciphertext changed: %v", err)
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := snap.Read(ctx, r.ref(0), admin)
	defer clear(got)
	if err != nil || !bytes.Equal(got, old.Data) {
		t.Fatalf("stable ID or contents lost: %v", err)
	}
	report, err := store.Check(ctx, admin)
	if err != nil || report.Orphans == nil || len(report.Orphans.Objects) != 2 || len(report.Orphans.Policies) != 1 {
		t.Fatalf("unexpected history report: %+v %v", report, err)
	}
}

func TestOnlyCurrentAdminsCanMigrate(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	store := trustedStore(t, r, localTrust(t, r))
	next := r.policy.Policy()
	next.Admins = next.Rules[0].Recipients
	for _, access := range []agestore.Access{r.access("alice"), r.access("alice", "bob"), r.access("carol"), {}} {
		if result, _, err := store.ApplyPolicy(ctx, next, access); result.State != agestore.Unchanged || !errors.Is(err, agestore.ErrAdminRequired) {
			t.Fatalf("non-admin migration: %+v %v", result, err)
		}
	}
	// The candidate administrator cannot authorize even a malformed proposal.
	invalid := next
	invalid.Admins = nil
	if _, _, err := store.ApplyPolicy(ctx, invalid, r.access("alice")); !errors.Is(err, agestore.ErrAdminRequired) {
		t.Fatalf("validated proposed administrators before authorization: %v", err)
	}
	if _, _, err := store.ApplyPolicy(ctx, invalid, r.access("admin")); !errors.Is(err, agestore.ErrInvalidFormat) {
		t.Fatalf("invalid policy: %v", err)
	}
	_, review, err := store.ApplyPolicy(ctx, next, r.access("alice", "admin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	report, err := store.Check(ctx, r.access("alice"))
	if err != nil || report.CheckedGroups != 2 || report.CheckedPayloads != 2 {
		t.Fatalf("new administrator lacks full access: %+v %v", report, err)
	}
	report, err = store.Check(ctx, r.access("admin"))
	if err != nil || report.InaccessibleGroups != 2 || report.CheckedPayloads != 0 {
		t.Fatalf("old administrator retained access: %+v %v", report, err)
	}
}

func TestMigrateBetweenRules(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	store := trustedStore(t, r, localTrust(t, r))
	next := r.policy.Policy()
	next.Rules[0].Path = "^unmatched/"
	next.Rules[1].Path = "^ops/"
	if result, _, err := store.ApplyPolicy(ctx, next, r.access("admin")); !errors.Is(err, agestore.ErrUnmatchedPath) || result.State != agestore.Unchanged {
		t.Fatalf("unmatched migration: %+v %v", result, err)
	}
	next.Rules = append([]agestore.Rule{{ID: "new", Path: "^notes/", Recipients: next.Rules[1].Recipients}}, next.Rules...)
	_, review, err := store.ApplyPolicy(ctx, next, r.access("admin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, err := snap.Read(ctx, r.ref(0), r.access("bob"))
	defer clear(data)
	if err != nil || !bytes.Equal(data, r.payloads[0].Data) {
		t.Fatalf("new group did not receive entry: %v", err)
	}
	if _, err := snap.Read(ctx, r.ref(0), r.access("alice")); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("former group retained moved entry: %v", err)
	}
	if result, _, err := store.ApplyPolicy(ctx, next, r.access("admin")); err != nil || result.State != agestore.Unchanged || snap.CheckValid(ctx) != nil {
		t.Fatalf("no-op changed snapshot: %v", err)
	}
}

func TestCheckAndMigrationRejectCorruptPayload(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	store := trustedStore(t, r, localTrust(t, r))
	for _, tc := range []struct {
		name    string
		checked int
	}{{"admin", 2}, {"alice", 1}, {"carol", 0}} {
		report, err := store.Check(ctx, r.access(tc.name))
		if err != nil || report.CheckedPayloads != tc.checked || report.InaccessibleGroups != 2-tc.checked ||
			(report.Orphans != nil) != (tc.checked == 2) || report.RecipientCoverage != "complete recipient coverage is not independently provable" {
			t.Fatalf("%s check: %+v %v", tc.name, report, err)
		}
	}
	if err := os.Truncate(r.objectPath(r.catalogs[1].Entries[0].Payload.ID), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Check(ctx, r.access("admin")); !errors.Is(err, agestore.ErrIntegrity) {
		t.Fatalf("corruption hidden: %v", err)
	}
	if _, err := store.Check(ctx, r.access("alice")); err != nil {
		t.Fatalf("opened inaccessible payload: %v", err)
	}
	next := r.policy.Policy()
	next.Rules[0].Recipients = nil
	result, _, err := store.ApplyPolicy(ctx, next, r.access("admin"))
	if !errors.Is(err, agestore.ErrIntegrity) || result.State != agestore.Unchanged || activeManifest(t, r.root).Generation != r.manifest.Generation {
		t.Fatalf("migrated despite corrupt unchanged group: %+v %v", result, err)
	}
}

func TestMigrationAcrossBatches(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	store := trustedStore(t, r, localTrust(t, r))
	admin := r.access("admin")
	for i := 0; i < 17; i++ {
		if _, err := store.Put(ctx, note(fmt.Sprintf("notes/item-%d", i)), []byte("example"), admin, false); err != nil {
			t.Fatal(err)
		}
	}
	next := r.policy.Policy()
	next.Rules[0].Recipients = nil
	next.Rules[1].Path = "^absent/"
	before, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	result, _, err := store.ApplyPolicy(ctx, next, admin)
	if !errors.Is(err, agestore.ErrUnmatchedPath) || len(result.Unreferenced) != 0 || before.CheckValid(ctx) != nil {
		t.Fatalf("interrupted batch: %+v %v", result, err)
	}
	next.Rules[1].Path = "^ops/"
	_, review, err := store.ApplyPolicy(ctx, next, admin)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	report, err := store.Check(ctx, admin)
	if err != nil || report.CheckedPayloads != 19 {
		t.Fatalf("batch migration: %+v %v", report, err)
	}
}
