package agestore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/jfardello/sshx/agestore"
)

type repository struct {
	t          *testing.T
	root       string
	manifest   agestore.Manifest
	policy     *agestore.CreationPolicy
	identities map[string]string
	catalogs   []agestore.Catalog
	payloads   []agestore.Payload
}

func makeRepository(t *testing.T) *repository {
	t.Helper()
	root, _ := identityPaths(t)
	repo := &repository{t: t, root: root, identities: make(map[string]string)}
	for _, dir := range []string{"objects", "policies"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	recipients := make(map[string]string)
	for _, name := range []string{"alice", "bob", "carol", "admin"} {
		path := filepath.Join(filepath.Dir(root), name+".identity")
		if name == "alice" {
			// A cheap upstream test fixture lets us pause during unlock.
			id := newAgeIdentity(t)
			p, err := age.NewScryptRecipient("alice test passphrase")
			if err != nil {
				t.Fatal(err)
			}
			p.SetWorkFactor(5)
			text := []byte(id.String())
			defer clear(text)
			writeIdentity(t, path, upstreamEncrypt(t, text, true, p))
			recipients[name] = id.Recipient().String()
		} else {
			recipient, err := agestore.GenerateIdentityFile(ctx, root, path, agestore.IdentityOptions{Unencrypted: true})
			if err != nil {
				t.Fatal(err)
			}
			recipients[name] = recipient
		}
		repo.identities[name] = path
	}
	policy, err := agestore.CompilePolicy(ctx, agestore.Policy{
		Version: 1, Admins: []string{recipients["admin"]},
		Rules: []agestore.Rule{
			{ID: "notes", Path: "^notes/", Recipients: []string{recipients["alice"]}},
			{ID: "general", Path: "^", Recipients: []string{recipients["bob"]}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	repo.policy = policy
	repo.manifest = agestore.Manifest{Version: 1, StoreID: agestore.NewID(), Generation: agestore.NewID()}
	repo.writePolicy(policy)
	for _, path := range []string{"notes/alice-private", "ops/bob-private"} {
		placement := repo.placement(path)
		payload := agestore.Payload{
			Version: 1, StoreID: repo.manifest.StoreID, GroupID: agestore.NewID(), EntryID: agestore.NewID(),
			Type: "fixture.secret", Path: path, Metadata: map[string]string{"target": path + ".secret-target"},
			RecipientDigest: placement.Digest, Data: []byte(path + ".secret-payload"),
		}
		repo.payloads = append(repo.payloads, payload)
		catalog := agestore.Catalog{
			Version: 1, StoreID: payload.StoreID, GroupID: payload.GroupID, RecipientDigest: placement.Digest,
			Entries: []agestore.Entry{{
				ID: payload.EntryID, Type: payload.Type, Path: path, Metadata: payload.Metadata,
				Payload: repo.writePayload(payload, placement.Recipients),
			}},
		}
		repo.catalogs = append(repo.catalogs, catalog)
		repo.manifest.Groups = append(repo.manifest.Groups, agestore.Group{
			RuleID: placement.RuleID, GroupID: catalog.GroupID, Catalog: repo.writeCatalog(catalog, placement.Recipients),
		})
	}
	repo.publish()
	t.Cleanup(func() {
		for _, p := range repo.payloads {
			clear(p.Data)
		}
	})
	return repo
}

func (r *repository) placement(path string) agestore.Placement {
	r.t.Helper()
	p, err := r.policy.Match(path)
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *repository) objectPath(id agestore.ID) string {
	return filepath.Join(r.root, "objects", string(id)+".age")
}

func (r *repository) writeObject(data []byte) agestore.ObjectRef {
	r.t.Helper()
	id := agestore.NewID()
	writeIdentity(r.t, r.objectPath(id), data)
	return agestore.ObjectRef{ID: id, Hash: agestore.Hash(data)}
}

func (r *repository) writeCatalog(catalog agestore.Catalog, recipients []string) agestore.ObjectRef {
	r.t.Helper()
	ciphertext, err := agestore.EncryptCatalog(r.t.Context(), catalog, recipients)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.writeObject(ciphertext)
}

func (r *repository) writePayload(payload agestore.Payload, recipients []string) agestore.ObjectRef {
	r.t.Helper()
	ciphertext, err := agestore.EncryptPayload(r.t.Context(), payload, recipients)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.writeObject(ciphertext)
}

func (r *repository) writePolicy(policy *agestore.CreationPolicy) {
	r.t.Helper()
	id := agestore.NewID()
	data := policy.Canonical()
	writeIdentity(r.t, filepath.Join(r.root, "policies", string(id)+".yaml"), data)
	r.manifest.Policy = agestore.ObjectRef{ID: id, Hash: agestore.Hash(data)}
}

func (r *repository) publish() {
	r.t.Helper()
	data, err := r.manifest.Marshal()
	if err != nil {
		r.t.Fatal(err)
	}
	r.publishBytes(data)
}

func (r *repository) publishBytes(data []byte) {
	r.t.Helper()
	// Rename a new inode over the active manifest, as a writer would.
	temp := filepath.Join(r.root, "manifest.next")
	writeIdentity(r.t, temp, data)
	if err := os.Rename(temp, filepath.Join(r.root, "manifest.json")); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repository) access(names ...string) agestore.Access {
	access := agestore.Access{}
	for _, name := range names {
		access.Identities = append(access.Identities, agestore.IdentitySource{Path: r.identities[name]})
		if name == "alice" {
			access.Unlock = func(context.Context, agestore.IdentitySource) ([]byte, error) {
				return []byte("alice test passphrase"), nil
			}
		}
	}
	return access
}

func (r *repository) pin() agestore.PolicyPin {
	return agestore.PolicyPin{StoreID: r.manifest.StoreID, Digest: r.policy.Digest()}
}

func (r *repository) handle(pin agestore.PolicyPin) *agestore.Store {
	r.t.Helper()
	store, err := agestore.Open(r.t.Context(), r.root, agestore.Options{AcceptedPolicy: pin})
	if err != nil {
		r.t.Fatal(err)
	}
	return store
}

func (r *repository) snapshot() *agestore.Snapshot {
	r.t.Helper()
	snapshot, err := r.handle(r.pin()).Snapshot(r.t.Context())
	if err != nil {
		r.t.Fatal(err)
	}
	return snapshot
}

func (r *repository) ref(i int) agestore.Ref {
	return agestore.Ref{StoreID: r.manifest.StoreID, EntryID: r.payloads[i].EntryID}
}

func TestSnapshotAccessAndConfidentiality(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	snapshot := r.snapshot()
	tests := []struct {
		who     string
		entries []int
		skipped int
	}{
		{"alice", []int{0}, 1},
		{"bob", []int{1}, 1},
		{"carol", nil, 2},
		{"admin", []int{0, 1}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.who, func(t *testing.T) {
			access := r.access(tc.who)
			got, err := snapshot.List(ctx, access)
			if err != nil || len(got.Entries) != len(tc.entries) || got.InaccessibleGroups != tc.skipped {
				t.Fatalf("listing counts: entries=%d skipped=%d err=%v", len(got.Entries), got.InaccessibleGroups, err)
			}
			for i, index := range tc.entries {
				p := r.payloads[index]
				entry := got.Entries[i]
				if entry.Ref != r.ref(index) || entry.Path != p.Path || entry.Type != p.Type || !reflect.DeepEqual(entry.Metadata, p.Metadata) {
					t.Fatal("listing has incorrect entry metadata")
				}
				ref, err := snapshot.ResolvePath(ctx, entry.Path, access)
				if err != nil || ref != r.ref(index) {
					t.Fatalf("resolve path: %v", err)
				}
				data, err := snapshot.Read(ctx, ref, access)
				if err != nil || !bytes.Equal(data, p.Data) {
					t.Fatalf("read: %v", err)
				}
				clear(data)
				entry.Metadata["target"] = "changed in caller"
			}
			for i, p := range r.payloads {
				if slices.Contains(tc.entries, i) {
					continue
				}
				if got, err := snapshot.Read(ctx, r.ref(i), access); got != nil || !errors.Is(err, agestore.ErrInaccessible) || strings.Contains(err.Error(), p.Path) {
					t.Fatalf("read of inaccessible entry: %v", err)
				}
			}
		})
	}
	if _, err := snapshot.ResolvePath(ctx, "notes/missing", r.access("alice")); !errors.Is(err, agestore.ErrNotFound) {
		t.Fatalf("miss in an accessible group: %v", err)
	}
	if _, err := snapshot.ResolvePath(ctx, r.payloads[1].Path, r.access("alice")); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("lookup in an inaccessible group: %v", err)
	}
	if _, err := snapshot.ResolvePath(ctx, "missing", r.access("admin")); !errors.Is(err, agestore.ErrNotFound) {
		t.Fatalf("admin missing lookup: %v", err)
	}
	mismatched := agestore.Ref{StoreID: agestore.NewID(), EntryID: r.ref(0).EntryID}
	if _, err := snapshot.Read(ctx, mismatched, r.access("admin")); !errors.Is(err, agestore.ErrNotFound) {
		t.Fatalf("wrong store lookup: %v", err)
	}
	locked := r.access("alice")
	locked.Unlock = nil
	if _, err := snapshot.Read(ctx, r.ref(0), locked); !errors.Is(err, agestore.ErrLocked) {
		t.Fatalf("noninteractive exact read: %v", err)
	}
	got, err := snapshot.List(ctx, locked)
	if err != nil || len(got.Entries) != 0 || got.InaccessibleGroups != 2 {
		t.Fatalf("noninteractive counts: %+v, %v", got, err)
	}

	// All Git-visible paths and their contents lack entry metadata.
	if err := filepath.WalkDir(r.root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, p := range r.payloads {
			for _, secret := range []string{p.Path, p.Type, p.Metadata["target"], string(p.Data)} {
				if strings.Contains(path, secret) || bytes.Contains(data, []byte(secret)) {
					return errors.New("plaintext entry data or metadata in store")
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotListNeverReadsPayloads(t *testing.T) {
	r := makeRepository(t)
	snap := r.snapshot()
	if err := os.Remove(r.objectPath(r.catalogs[0].Entries[0].Payload.ID)); err != nil {
		t.Fatal(err)
	}
	listing, err := snap.List(t.Context(), r.access("admin"))
	if err != nil || len(listing.Entries) != 2 {
		t.Fatalf("listing depended on payload: %v", err)
	}
	if data, err := snap.Read(t.Context(), r.ref(0), r.access("admin")); data != nil || !errors.Is(err, agestore.ErrIntegrity) {
		t.Fatalf("missing referenced payload: %v", err)
	}
}

func TestSnapshotRejectsChangedObjects(t *testing.T) {
	for _, name := range []string{"swapped catalog", "truncated catalog", "truncated payload", "malformed inaccessible catalog", "symlink payload", "hard link catalog", "symlink object directory", "writable object"} {
		t.Run(name, func(t *testing.T) {
			r := makeRepository(t)
			catalog := r.objectPath(r.manifest.Groups[0].Catalog.ID)
			payload := r.objectPath(r.catalogs[0].Entries[0].Payload.ID)
			access := r.access("admin")
			list := true
			switch name {
			case "swapped catalog":
				// Update the published hash to match the substituted object.
				// The catalog's authenticated group ID must still reject it.
				r.manifest.Groups[0].Catalog = r.manifest.Groups[1].Catalog
				r.manifest.Groups[1].Catalog = r.writeCatalog(r.catalogs[1], r.placement(r.payloads[1].Path).Recipients)
				r.publish()
			case "truncated catalog":
				if err := os.Truncate(catalog, 20); err != nil {
					t.Fatal(err)
				}
			case "truncated payload":
				list = false
				if err := os.Truncate(payload, 20); err != nil {
					t.Fatal(err)
				}
			case "malformed inaccessible catalog":
				access = r.access("carol")
				r.manifest.Groups[0].Catalog = r.writeObject([]byte("not an age file"))
				r.publish()
			case "symlink payload":
				list = false
				alias := payload + ".other"
				if err := os.Rename(payload, alias); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(alias, payload); err != nil {
					t.Fatal(err)
				}
			case "hard link catalog":
				if err := os.Link(catalog, catalog+".duplicate"); err != nil {
					t.Fatal(err)
				}
			case "symlink object directory":
				dir := filepath.Dir(catalog)
				alias := dir + ".elsewhere"
				if err := os.Rename(dir, alias); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(alias, dir); err != nil {
					t.Fatal(err)
				}
			case "writable object":
				if err := os.Chmod(catalog, 0666); err != nil {
					t.Fatal(err)
				}
			}
			snap := r.snapshot()
			if list {
				got, err := snap.List(t.Context(), access)
				if !errors.Is(err, agestore.ErrIntegrity) || len(got.Entries) != 0 {
					t.Fatalf("corrupt catalog returned entries or wrong error: %v", err)
				}
			} else if data, err := snap.Read(t.Context(), r.ref(0), access); data != nil || !errors.Is(err, agestore.ErrIntegrity) {
				t.Fatalf("corrupt payload returned data or wrong error: %v", err)
			}
		})
	}
}
