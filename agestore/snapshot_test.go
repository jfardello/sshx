package agestore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jfardello/sshx/agestore"
)

func TestSnapshotVerifiesAuthenticatedBindings(t *testing.T) {
	for _, name := range []string{"store", "group", "entry", "path", "type", "metadata", "recipients"} {
		t.Run(name, func(t *testing.T) {
			r := makeRepository(t)
			p := r.payloads[0]
			recipients := r.placement(p.Path).Recipients
			switch name {
			case "store":
				p.StoreID = agestore.NewID()
			case "group":
				p.GroupID = agestore.NewID()
			case "entry":
				p.EntryID = agestore.NewID()
			case "path":
				p.Path = "notes/substitution"
			case "type":
				p.Type = "example.other"
			case "metadata":
				p.Metadata = map[string]string{"target": "altered"}
			case "recipients":
				placement := r.placement(r.payloads[1].Path)
				p.RecipientDigest, recipients = placement.Digest, placement.Recipients
			}
			catalog := r.catalogs[0]
			catalog.Entries[0].Payload = r.writePayload(p, recipients)
			r.manifest.Groups[0].Catalog = r.writeCatalog(catalog, r.placement(r.payloads[0].Path).Recipients)
			r.publish()
			snap := r.snapshot()
			// The catalog is well-formed and the bytes match the new hash.
			// The repeated fields of the decrypted payload are the evidence.
			if got, err := snap.List(t.Context(), r.access("admin")); err != nil || len(got.Entries) != 2 {
				t.Fatalf("catalog fixture rejected: %v", err)
			}
			if got, err := snap.Read(t.Context(), r.ref(0), r.access("admin")); !errors.Is(err, agestore.ErrIntegrity) || got != nil {
				t.Fatalf("substituted %s was accepted: %v", name, err)
			}
		})
	}
}

func TestSnapshotRejectsInconsistentCatalogs(t *testing.T) {
	for _, name := range []string{"first match changed", "duplicate ID", "duplicate object", "recipient digest", "unknown rule", "missing rule"} {
		t.Run(name, func(t *testing.T) {
			r := makeRepository(t)
			catalog := r.catalogs[1]
			recipients := r.placement(r.payloads[1].Path).Recipients
			switch name {
			case "first match changed":
				catalog.Entries[0].Path = "notes/first-match"
			case "duplicate ID":
				catalog.Entries[0].ID = r.ref(0).EntryID
			case "duplicate object":
				catalog.Entries[0].Payload = r.catalogs[0].Entries[0].Payload
			case "recipient digest":
				placement := r.placement(r.payloads[0].Path)
				catalog.RecipientDigest, recipients = placement.Digest, placement.Recipients
			case "unknown rule":
				r.manifest.Groups[1].RuleID = "unknown"
			case "missing rule":
				r.manifest.Groups = r.manifest.Groups[:1]
			}
			if len(r.manifest.Groups) == 2 {
				r.manifest.Groups[1].Catalog = r.writeCatalog(catalog, recipients)
			}
			r.publish()
			store := r.handle(r.pin())
			snap, err := store.Snapshot(t.Context())
			if name == "unknown rule" || name == "missing rule" {
				if !errors.Is(err, agestore.ErrIntegrity) || snap != nil {
					t.Fatalf("invalid manifest-to-rule binding: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := snap.List(t.Context(), r.access("admin")); !errors.Is(err, agestore.ErrIntegrity) || len(got.Entries) != 0 {
				t.Fatalf("inconsistent catalog leaked entries or returned wrong error: %v", err)
			}
		})
	}
}

func TestSnapshotPolicyReviewAndPin(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	unpinned := r.handle(agestore.PolicyPin{})
	review, err := unpinned.InspectPolicy(ctx)
	if err != nil || review.Pin != r.pin() {
		t.Fatalf("policy review: %v", err)
	}
	for _, pin := range []agestore.PolicyPin{
		{},
		{StoreID: agestore.NewID(), Digest: review.Pin.Digest},
		{StoreID: review.Pin.StoreID, Digest: agestore.Hash([]byte("different"))},
	} {
		if snap, err := r.handle(pin).Snapshot(ctx); !errors.Is(err, agestore.ErrUntrusted) || snap != nil {
			t.Fatalf("unaccepted policy permitted a snapshot: %v", err)
		}
	}
	store := r.handle(review.Pin)
	snap, err := store.Snapshot(ctx)
	if err != nil || snap.StoreID() != r.manifest.StoreID {
		t.Fatalf("pinned snapshot: %v", err)
	}
	// A semantically different policy can still be inspected after the
	// change. The old pin does not accept the new canonical digest.
	cfg := review.Policy
	cfg.Rules[1].Path = "^ops/"
	next, err := agestore.CompilePolicy(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.writePolicy(next)
	r.manifest.Generation = agestore.NewID()
	r.publish()
	if err := snap.CheckValid(ctx); !errors.Is(err, agestore.ErrStaleSnapshot) {
		t.Fatalf("old pin's snapshot remained valid: %v", err)
	}
	if _, err := store.Snapshot(ctx); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("changed policy was accepted: %v", err)
	}
	if review, err := store.InspectPolicy(ctx); err != nil || review.Pin.Digest != next.Digest() {
		t.Fatalf("cannot inspect changed policy: %v", err)
	}
}

func TestSnapshotRechecksAfterManifestReplacement(t *testing.T) {
	for _, operation := range []string{"list", "resolve", "read"} {
		t.Run(operation, func(t *testing.T) {
			r := makeRepository(t)
			snap := r.snapshot()
			entered := make(chan struct{})
			release := make(chan struct{})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			access := r.access("alice")
			access.Unlock = func(ctx context.Context, _ agestore.IdentitySource) ([]byte, error) {
				close(entered)
				select {
				case <-release:
					return []byte("alice test passphrase"), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			type result struct {
				err      error
				released bool
			}
			output := make(chan result, 1)
			go func() {
				switch operation {
				case "list":
					list, err := snap.List(ctx, access)
					output <- result{err, len(list.Entries) > 0}
				case "resolve":
					ref, err := snap.ResolvePath(ctx, r.payloads[0].Path, access)
					output <- result{err, ref.EntryID != ""}
				case "read":
					data, err := snap.Read(ctx, r.ref(0), access)
					defer clear(data)
					output <- result{err, data != nil}
				}
			}()
			select {
			case <-entered:
			case got := <-output:
				t.Fatalf("operation exited before unlock: %v", got.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			// Publish identical manifest bytes on a new inode. A snapshot
			// tracks opened-object identity as well as byte equality.
			r.publish()
			close(release)
			select {
			case got := <-output:
				if !errors.Is(got.err, agestore.ErrStaleSnapshot) || got.released {
					t.Fatalf("stale %s released a result or returned wrong error: %v", operation, got.err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if err := snap.CheckValid(t.Context()); !errors.Is(err, agestore.ErrStaleSnapshot) {
				t.Fatalf("stale snapshot passed completion check: %v", err)
			}
			if err := r.snapshot().CheckValid(t.Context()); err != nil {
				t.Fatalf("new snapshot: %v", err)
			}
		})
	}
}

func TestSnapshotChecksExactManifestBytesAndPolicy(t *testing.T) {
	for _, name := range []string{"manifest bytes", "store directory", "policy object"} {
		t.Run(name, func(t *testing.T) {
			r := makeRepository(t)
			snap := r.snapshot()
			switch name {
			case "manifest bytes":
				path := filepath.Join(r.root, "manifest.json")
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				r.manifest.Generation = agestore.NewID()
				data, err := r.manifest.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				writeIdentity(t, path, data)
				// Leave inode, size and timestamps intact so that checking
				// only metadata would miss the replacement.
				if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
					t.Fatal(err)
				}
			case "store directory":
				old := r.root + ".old"
				if err := os.Rename(r.root, old); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(r.root, 0700); err != nil {
					t.Fatal(err)
				}
				// Preserve the manifest inode and policy objects inside
				// the new root so only the directory identity has changed.
				for _, item := range []string{"manifest.json", "policies", "objects"} {
					if err := os.Rename(filepath.Join(old, item), filepath.Join(r.root, item)); err != nil {
						t.Fatal(err)
					}
				}
			case "policy object":
				path := filepath.Join(r.root, "policies", string(r.manifest.Policy.ID)+".yaml")
				writeIdentity(t, path, []byte("changed"))
			}
			if err := snap.CheckValid(t.Context()); !errors.Is(err, agestore.ErrStaleSnapshot) {
				t.Fatalf("changed %s did not invalidate snapshot: %v", name, err)
			}
		})
	}
}

func TestSnapshotUnlockIsOperationScopedAndCanceled(t *testing.T) {
	r := makeRepository(t)
	snap := r.snapshot()
	access := r.access("alice")
	calls := 0
	access.Unlock = func(context.Context, agestore.IdentitySource) ([]byte, error) {
		calls++
		return []byte("alice test passphrase"), nil
	}
	for i := 1; i <= 2; i++ {
		data, err := snap.Read(t.Context(), r.ref(0), access)
		clear(data)
		if err != nil || calls != i {
			t.Fatalf("read %d called unlock %d times: %v", i, calls, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	passphrase := []byte("alice test passphrase")
	access.Unlock = func(context.Context, agestore.IdentitySource) ([]byte, error) {
		cancel()
		return passphrase, nil
	}
	if data, err := snap.Read(ctx, r.ref(0), access); data != nil || !errors.Is(err, context.Canceled) || !allZero(passphrase) {
		t.Fatalf("canceled read released bytes or kept passphrase: %v", err)
	}
	if err := snap.CheckValid(t.Context()); err != nil {
		t.Fatalf("canceled operation invalidated an unchanged snapshot: %v", err)
	}
}

func TestOpenRejectsUnsafeManifest(t *testing.T) {
	for _, name := range []string{"merge markers", "symlink", "oversize", "traversal"} {
		t.Run(name, func(t *testing.T) {
			r := makeRepository(t)
			path := filepath.Join(r.root, "manifest.json")
			var want error
			switch name {
			case "merge markers":
				r.publishBytes([]byte("<<<<<<< HEAD\n{}\n=======\n{}\n>>>>>>> other\n"))
				want = agestore.ErrInvalidFormat
			case "symlink":
				alias := path + ".real"
				if err := os.Rename(path, alias); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(alias, path); err != nil {
					t.Fatal(err)
				}
				want = agestore.ErrIntegrity
			case "oversize":
				r.publishBytes(make([]byte, agestore.MaxManifestBytes+1))
				want = agestore.ErrTooLarge
			case "traversal":
				data, err := r.manifest.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				r.publishBytes(bytes.Replace(data, []byte(r.manifest.Policy.ID), []byte("../outside"), 1))
				want = agestore.ErrInvalidFormat
			}
			if store, err := agestore.Open(t.Context(), r.root, agestore.Options{}); store != nil || !errors.Is(err, want) {
				t.Fatalf("opened %s manifest: %v", name, err)
			}
		})
	}
}

func FuzzSnapshotManifest(f *testing.F) {
	// Stable IDs make this fixture usable across fuzz worker processes.
	storeID := agestore.ID("00000000000000000000000000000001")
	policyID := agestore.ID("00000000000000000000000000000002")
	policyBytes := []byte(`{"version":1,"admins":["age1cy0su9fwf3gf9mw868g5yut09p6nytfmmnktexz2ya5uqg9vl9sss4euqm"],"rules":[]}`)
	manifest := agestore.Manifest{Version: 1, StoreID: storeID, Generation: agestore.ID("00000000000000000000000000000003"),
		Policy: agestore.ObjectRef{ID: policyID, Hash: agestore.Hash(policyBytes)}}
	seed, err := manifest.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte("<<<<<<< HEAD"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > agestore.MaxManifestBytes+1 {
			return
		}
		root, _ := identityPaths(t)
		policyDir := filepath.Join(root, "policies")
		if err := os.Mkdir(policyDir, 0700); err != nil {
			t.Fatal(err)
		}
		writeIdentity(t, filepath.Join(policyDir, string(policyID)+".yaml"), policyBytes)
		writeIdentity(t, filepath.Join(root, "manifest.json"), data)
		ctx := t.Context()
		store, err := agestore.Open(ctx, root, agestore.Options{
			AcceptedPolicy: agestore.PolicyPin{StoreID: storeID, Digest: agestore.Hash(policyBytes)},
		})
		if err != nil {
			return
		}
		snap, err := store.Snapshot(ctx)
		if err != nil {
			if bytes.Equal(data, seed) {
				t.Fatalf("valid seed failed to open: %v", err)
			}
			return
		}
		list, err := snap.List(ctx, agestore.Access{})
		if err != nil || len(list.Entries) != 0 || list.InaccessibleGroups != 0 {
			t.Fatalf("unexpected result for an empty policy: %+v, %v", list, err)
		}
	})
}
