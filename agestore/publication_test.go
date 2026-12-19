//go:build linux || darwin

package agestore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func writableStore(t *testing.T) (*Store, Access) {
	t.Helper()
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, path := filepath.Join(parent, "store"), filepath.Join(parent, "key")
	ctx := t.Context()
	admin, err := GenerateIdentityFile(ctx, root, path, IdentityOptions{Unencrypted: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _, review, err := Init(ctx, root, Policy{Version: Version, Admins: []string{admin}, Rules: []Rule{{ID: "default", Path: "^"}}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, root, Options{AcceptedPolicy: review.Pin})
	if err != nil {
		t.Fatal(err)
	}
	return store, Access{Identities: []IdentitySource{{Path: path}}}
}

func testRecord() Entry {
	return Entry{Type: "test.note", Path: "private/record", Metadata: map[string]string{}}
}

func TestPublicationFailureBoundaries(t *testing.T) {
	store, access := writableStore(t)
	ctx := t.Context()
	record := testRecord()
	add, err := store.Put(ctx, record, []byte("before"), access, false)
	if err != nil {
		t.Fatal(err)
	}
	for i, target := range []string{"payload", "catalog", "manifest"} {
		for _, stage := range []string{"create", "write", "sync", "close", "rename", "directory-sync"} {
			t.Run(target+"/"+stage, func(t *testing.T) {
				before, err := store.Snapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				index := -1
				store.stage = func(op string) error {
					if op == "create" {
						index++
					}
					if index == i && op == stage {
						return errors.New("injected failure")
					}
					return nil
				}
				result, err := store.Put(ctx, record, []byte("after"), access, true)
				store.stage = nil
				if !errors.Is(err, ErrIO) {
					t.Fatalf("fault did not propagate: %v", err)
				}
				want := "before"
				if i == 2 && stage == "directory-sync" {
					want = "after"
					if result.State != PublishedDurabilityUncertain || result.Ref != add.Ref || len(result.Unreferenced) != 0 {
						t.Fatalf("post-publication outcome: %+v", result)
					}
				} else {
					orphans := i
					if stage == "directory-sync" {
						orphans++
					}
					if result.State != Unchanged || len(result.Unreferenced) != orphans || before.CheckValid(ctx) != nil {
						t.Fatalf("pre-publication outcome: %+v", result)
					}
				}
				current, err := store.Snapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				data, err := current.Read(ctx, add.Ref, access)
				defer clear(data)
				if err != nil || string(data) != want {
					t.Fatalf("unexpected active generation: %v", err)
				}
			})
		}
	}
}

func TestPublicationCancellationAndExternalConflict(t *testing.T) {
	for _, action := range []string{"cancel", "external rename", "swap lock", "cancel after rename"} {
		t.Run(action, func(t *testing.T) {
			store, access := writableStore(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			manifest := filepath.Join(store.root, manifestName)
			old, err := os.ReadFile(manifest)
			if err != nil {
				t.Fatal(err)
			}
			index := 0
			store.stage = func(op string) error {
				if op == "create" {
					index++
				}
				if index != 3 {
					return nil
				}
				if action == "cancel after rename" && op == "directory-sync" {
					cancel()
				}
				if op != "rename" {
					return nil
				}
				switch action {
				case "cancel":
					cancel()
				case "external rename":
					if err := os.WriteFile(manifest+".external", old, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(manifest+".external", manifest); err != nil {
						t.Fatal(err)
					}
				case "swap lock":
					if err := os.Rename(manifest+".lock", manifest+".oldlock"); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			result, err := store.Put(ctx, testRecord(), []byte("data"), access, false)
			if action == "cancel after rename" {
				if result.State != Published || err != nil {
					t.Fatalf("lost published outcome: %+v %v", result, err)
				}
				return
			}
			want := ErrConflict
			if action == "cancel" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || result.State != Unchanged {
				t.Fatalf("outcome: %+v %v", result, err)
			}
			current, err := os.ReadFile(manifest)
			if err != nil || !bytes.Equal(old, current) {
				t.Fatal("overwrote starting manifest")
			}
		})
	}
}

func TestCrashBeforePublication(t *testing.T) {
	if os.Getenv("SSHX_AGESTORE_CRASH_CHILD") == "1" {
		args := os.Args[len(os.Args)-4:]
		store, err := Open(t.Context(), args[0], Options{AcceptedPolicy: PolicyPin{StoreID: ID(args[1]), Digest: Digest(args[2])}})
		if err != nil {
			t.Fatal(err)
		}
		renames := 0
		store.stage = func(op string) error {
			if op == "rename" {
				renames++
				if renames == 3 {
					os.Exit(92)
				}
			}
			return nil
		}
		_, err = store.Put(t.Context(), testRecord(), []byte("interrupted"), Access{Identities: []IdentitySource{{Path: args[3]}}}, false)
		t.Fatalf("expected crash: %v", err)
	}
	store, access := writableStore(t)
	ctx := t.Context()
	start, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCrashBeforePublication$", "--", store.root,
		string(store.pin.StoreID), string(store.pin.Digest), access.Identities[0].Path)
	child.Env = append(os.Environ(), "SSHX_AGESTORE_CRASH_CHILD=1")
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 92 {
		t.Fatalf("child did not reach crash point: %v %s", err, out)
	}
	list, err := start.List(ctx, access)
	if err != nil || len(list.Entries) != 0 {
		t.Fatalf("crash changed active manifest: %v", err)
	}
	report, err := start.Unreferenced(ctx, access)
	if err != nil || len(report.Objects) != 2 {
		t.Fatalf("lost orphan report: %+v %v", report, err)
	}
	if _, err := store.Put(ctx, testRecord(), []byte("retry"), access, false); err != nil {
		t.Fatalf("lock survived crash: %v", err)
	}
}

func TestConcurrentWriterLock(t *testing.T) {
	store, access := writableStore(t)
	ctx := t.Context()
	other, err := Open(ctx, store.root, Options{AcceptedPolicy: store.pin})
	if err != nil {
		t.Fatal(err)
	}
	store.stage = func(op string) error {
		if op != "create" {
			return nil
		}
		_, err := other.Put(ctx, testRecord(), nil, access, false)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("second writer was not excluded: %v", err)
		}
		return nil
	}
	if _, err := store.Put(ctx, testRecord(), nil, access, false); err != nil {
		t.Fatal(err)
	}
}

func TestUnsafePublicationTargets(t *testing.T) {
	for _, name := range []string{"permissive lock", "symlink lock", "hardlinked lock", "altered temporary manifest", "replaced objects directory"} {
		t.Run(name, func(t *testing.T) {
			store, access := writableStore(t)
			ctx := t.Context()
			start, err := store.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(store.root, "manifest.json.lock")
			switch name {
			case "permissive lock":
				err = os.Chmod(lock, 0644)
			case "symlink lock":
				if err = os.Rename(lock, lock+".other"); err == nil {
					err = os.Symlink(lock+".other", lock)
				}
			case "hardlinked lock":
				err = os.Link(lock, lock+".other")
			default:
				renames := 0
				store.stage = func(op string) error {
					if op == "rename" {
						renames++
					}
					if op != "rename" || renames != 3 {
						return nil
					}
					if name == "altered temporary manifest" {
						names, err := filepath.Glob(filepath.Join(store.root, ".agestore-*.tmp"))
						if err != nil || len(names) != 1 {
							t.Fatalf("unexpected staging files: %v", err)
						}
						return os.WriteFile(names[0], []byte("{}"), 0600)
					}
					path := filepath.Join(store.root, objectDir)
					if err := os.Rename(path, path+".old"); err != nil {
						t.Fatal(err)
					}
					return os.Mkdir(path, 0700)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := store.Put(ctx, testRecord(), nil, access, false)
			if !errors.Is(err, ErrIntegrity) || result.State != Unchanged {
				t.Fatalf("unsafe publication: %+v %v", result, err)
			}
			if err := start.CheckValid(ctx); err != nil {
				t.Fatalf("starting manifest changed: %v", err)
			}
		})
	}
}
