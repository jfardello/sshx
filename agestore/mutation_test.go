package agestore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfardello/sshx/agestore"
)

func note(path string) agestore.Entry {
	return agestore.Entry{Path: path, Type: "example.note", Metadata: map[string]string{"label": "confidential-note-label"}}
}

func TestStoreMutationLifecycle(t *testing.T) {
	root, identity := identityPaths(t)
	ctx := t.Context()
	admin, err := agestore.GenerateIdentityFile(ctx, root, identity, agestore.IdentityOptions{Unencrypted: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg := agestore.Policy{Version: 1, Admins: []string{admin}, Rules: []agestore.Rule{{ID: "notes", Path: "^notes/"}}}
	store, result, review, err := agestore.Init(ctx, root, cfg, agestore.Options{})
	if err != nil || result.State != agestore.Published {
		t.Fatalf("init: %+v %v", result, err)
	}
	if _, err := store.Snapshot(ctx); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatalf("initialization implicitly accepted policy: %v", err)
	}
	if _, result, _, err := agestore.Init(ctx, root, cfg, agestore.Options{}); !errors.Is(err, agestore.ErrExists) || result.State != agestore.Unchanged {
		t.Fatalf("reinitialized store: %v", err)
	}
	store, err = agestore.Open(ctx, root, agestore.Options{AcceptedPolicy: review.Pin})
	if err != nil {
		t.Fatal(err)
	}
	access := agestore.Access{Identities: []agestore.IdentitySource{{Path: identity}}}
	entry := note("notes/sensitive-name")
	secret := []byte("synthetic-secret-material")
	if _, err := store.Put(ctx, entry, secret, access, true); !errors.Is(err, agestore.ErrNotFound) {
		t.Fatalf("replace created missing entry: %v", err)
	}
	for path, want := range map[string]error{"other": agestore.ErrUnmatchedPath, "notes/../bad": agestore.ErrInvalidPath} {
		if _, err := store.Put(ctx, note(path), secret, access, false); !errors.Is(err, want) {
			t.Fatalf("put %q: %v", path, err)
		}
	}
	add, err := store.Put(ctx, entry, secret, access, false)
	if err != nil || add.State != agestore.Published || !add.Ref.EntryID.Valid() || add.Ref.StoreID != review.Pin.StoreID {
		t.Fatalf("add: %+v %v", add, err)
	}
	if _, err := store.Put(ctx, entry, secret, access, false); !errors.Is(err, agestore.ErrExists) {
		t.Fatalf("duplicate add: %v", err)
	}
	if _, err := store.DeletePath(ctx, "notes/sensitive", access); !errors.Is(err, agestore.ErrNotFound) {
		t.Fatalf("prefix delete: %v", err)
	}
	second, err := store.Put(ctx, note(entry.Path+"/child"), secret, access, false)
	if err != nil {
		t.Fatal(err)
	}
	maximum := bytes.Repeat([]byte{1}, agestore.MaxPayloadBytes)
	replaced, err := store.Put(ctx, entry, maximum, access, true)
	if err != nil || replaced.Ref != add.Ref {
		t.Fatalf("replacement lost stable reference: %v", err)
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, err := snap.Read(ctx, add.Ref, access)
	if err != nil || !bytes.Equal(data, maximum) {
		t.Fatalf("replacement: %v", err)
	}
	clear(data)
	if _, err := store.DeletePath(ctx, entry.Path, access); err != nil {
		t.Fatal(err)
	}
	if err := snap.Complete(ctx, func() error { t.Fatal("stale callback"); return nil }); !errors.Is(err, agestore.ErrStaleSnapshot) {
		t.Fatalf("completion: %v", err)
	}
	current, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	list, err := current.List(ctx, access)
	if err != nil || len(list.Entries) != 1 || list.Entries[0].Ref != second.Ref {
		t.Fatalf("unrelated child changed: %v", err)
	}
	if _, err := store.Delete(ctx, second.Ref, access); err != nil {
		t.Fatal(err)
	}
	ignore, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil || !strings.Contains(string(ignore), "manifest.json.lock") || !strings.Contains(string(ignore), ".agestore-*.tmp") {
		t.Fatalf("missing ignore rules: %v", err)
	}
	if err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, marker := range []string{entry.Path, entry.Metadata["label"], string(secret), "AGE-SECRET-KEY-"} {
			if bytes.Contains(data, []byte(marker)) || strings.Contains(path, marker) {
				return errors.New("plaintext or identity in store")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMutationPreservesInaccessibleGroups(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	store := r.handle(r.pin())
	alice := r.access("alice")
	if _, err := store.Put(ctx, note("ops/denied"), nil, alice, false); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("inaccessible add: %v", err)
	}
	if _, err := store.DeletePath(ctx, r.payloads[1].Path, alice); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("inaccessible delete: %v", err)
	}
	if _, err := store.Delete(ctx, r.ref(0), alice); err != nil {
		t.Fatal(err)
	}
	snap := r.snapshot()
	if _, err := snap.Unreferenced(ctx, alice); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("partial orphan scan: %v", err)
	}
	report, err := snap.Unreferenced(ctx, r.access("admin"))
	if err != nil || len(report.Objects) != 2 || len(report.Policies) != 0 {
		t.Fatalf("orphan report: %+v %v", report, err)
	}
	for _, id := range report.Objects {
		if _, err := os.Stat(r.objectPath(id)); err != nil {
			t.Fatalf("deleted historical object: %v", err)
		}
	}
	data, err := snap.Read(ctx, r.ref(1), r.access("bob"))
	defer clear(data)
	if err != nil || !bytes.Equal(data, r.payloads[1].Data) {
		t.Fatalf("unrelated entry lost: %v", err)
	}
}

func TestCompletionExcludesWriters(t *testing.T) {
	r := makeRepository(t)
	ctx := t.Context()
	snap := r.snapshot()
	other := r.handle(r.pin())
	err := snap.Complete(ctx, func() error {
		result, err := other.DeletePath(ctx, r.payloads[0].Path, r.access("admin"))
		if !errors.Is(err, agestore.ErrBusy) || result.State != agestore.Unchanged {
			t.Fatalf("writer passed shared gate: %v", err)
		}
		return r.snapshot().Complete(ctx, func() error { return nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Delete(ctx, r.ref(0), r.access("admin")); err != nil {
		t.Fatalf("lock leaked: %v", err)
	}
}

func TestConcurrentDeleteDuringUnlock(t *testing.T) {
	for _, writer := range []bool{false, true} {
		name := "reader"
		if writer {
			name = "writer"
		}
		t.Run(name, func(t *testing.T) {
			r := makeRepository(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			store := r.handle(r.pin())
			snap := r.snapshot()
			entered, resume := make(chan struct{}), make(chan struct{})
			access := r.access("alice")
			access.Unlock = func(ctx context.Context, _ agestore.IdentitySource) ([]byte, error) {
				close(entered)
				select {
				case <-resume:
					return []byte("alice test passphrase"), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			done := make(chan error, 1)
			go func() {
				if writer {
					_, err := store.Put(ctx, note(r.payloads[0].Path), []byte("stale"), access, true)
					done <- err
					return
				}
				data, err := snap.Read(ctx, r.ref(0), access)
				if data != nil {
					clear(data)
					err = errors.New("released stale data")
				}
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("premature return: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if _, err := store.Delete(ctx, r.ref(0), r.access("admin")); err != nil {
				t.Fatal(err)
			}
			close(resume)
			want := agestore.ErrStaleSnapshot
			if writer {
				want = agestore.ErrConflict
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("got %v want %v", err, want)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if _, err := r.snapshot().Read(ctx, r.ref(0), r.access("admin")); !errors.Is(err, agestore.ErrNotFound) {
				t.Fatalf("deleted entry resurrected: %v", err)
			}
		})
	}
}
