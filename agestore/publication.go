package agestore

import (
	"context"
	"errors"
	"os"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// Publication is the outcome of publishing the active manifest.
type Publication uint8

const (
	Unchanged Publication = iota
	Published
	PublishedDurabilityUncertain
)

// MutationResult reports the manifest outcome even on error. Ref identifies
// the added, replaced or deleted entry after publication. Unreferenced lists
// immutable objects this attempt published before an unsuccessful commit.
type MutationResult struct {
	State        Publication
	Ref          Ref
	Unreferenced []ObjectRef
}

type stagedObject struct {
	directory string
	ref       ObjectRef
	data      []byte
}

type transaction struct {
	store   *Store
	start   *Snapshot
	next    Manifest
	objects []stagedObject
	ref     Ref
}

func (o stagedObject) name() string {
	if o.directory == policyDir {
		return policyName(o.ref.ID)
	}
	return objectName(o.ref.ID)
}

func (tx *transaction) stage(directory string, data []byte) ObjectRef {
	ref := ObjectRef{ID: NewID(), Hash: Hash(data)}
	tx.objects = append(tx.objects, stagedObject{directory, ref, data})
	return ref
}

func publicationError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, securefile.ErrBusy):
		return ErrBusy
	case errors.Is(err, securefile.ErrExists):
		return ErrExists
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, ErrStaleSnapshot), errors.Is(err, ErrConflict):
		return ErrConflict
	case errors.Is(err, ErrExists), errors.Is(err, ErrIntegrity), errors.Is(err, ErrTooLarge):
		return err
	default:
		return storeFileError(err)
	}
}

func (tx *transaction) verifyStart(ctx context.Context, dir *securefile.StoreDir, lock *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !dir.ValidGate(lock) {
		return ErrConflict
	}
	if tx.start != nil {
		return publicationError(tx.start.CheckValid(ctx))
	}
	exists, err := dir.Exists(manifestName)
	if err != nil {
		return publicationError(err)
	}
	if exists {
		return ErrExists
	}
	return nil
}

func (tx *transaction) commit(ctx context.Context) (MutationResult, error) {
	var result MutationResult
	manifest, err := tx.next.Marshal()
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	open := securefile.OpenStore
	if tx.start == nil {
		open = securefile.CreateStore
	}
	dir, err := open(tx.store.root)
	if err != nil {
		return result, publicationError(err)
	}
	defer dir.Close()
	lock, err := dir.Lock(false)
	if err != nil {
		return result, publicationError(err)
	}
	defer lock.Close()
	if err := tx.verifyStart(ctx, dir, lock); err != nil {
		return result, err
	}
	if tx.start == nil {
		if err := prepareLayout(ctx, dir); err != nil {
			return result, publicationError(err)
		}
	}
	for _, object := range tx.objects {
		written, err := dir.Publish(ctx, object.directory, object.name(), object.data, false, tx.store.stage, nil)
		if written {
			result.Unreferenced = append(result.Unreferenced, object.ref)
		}
		if err != nil {
			return result, publicationError(err)
		}
	}
	validate := func() error {
		// Reopen via the store root to catch a changed child directory or
		// damaged immutable object before selecting the new generation.
		if tx.start != nil {
			// A directory substitution must not silently drop preserved
			// catalogs, including groups the writer cannot decrypt.
			for _, group := range tx.start.manifest.Groups {
				if _, err := readReferenced(ctx, dir, objectDir, objectName(group.Catalog.ID), group.Catalog, MaxArmoredCatalog); err != nil {
					return err
				}
			}
		}
		for _, object := range tx.objects {
			if _, err := readReferenced(ctx, dir, object.directory, object.name(), object.ref, len(object.data)); err != nil {
				return err
			}
		}
		return tx.verifyStart(ctx, dir, lock)
	}
	published, err := dir.Publish(ctx, "", manifestName, manifest, tx.start != nil, tx.store.stage, validate)
	if published {
		result = MutationResult{State: Published, Ref: tx.ref}
		if err != nil {
			result.State = PublishedDurabilityUncertain
		}
	}
	return result, publicationError(err)
}

const localIgnores = "/manifest.json.lock\n.agestore-*.tmp\n"

func prepareLayout(ctx context.Context, dir *securefile.StoreDir) error {
	for _, name := range []string{objectDir, policyDir} {
		if err := dir.EnsureDir(name); err != nil {
			return err
		}
	}
	exists, err := dir.Exists(".gitignore")
	if err != nil || exists {
		return err
	}
	_, err = dir.Publish(ctx, "", ".gitignore", []byte(localIgnores), false, nil, nil)
	return err
}

// Complete runs a short noninteractive callback under the shared publication
// lock after rechecking the snapshot. Discard any result if Complete fails.
func (s *Snapshot) Complete(ctx context.Context, use func() error) error {
	if use == nil {
		return ErrInvalidFormat
	}
	dir, err := s.openCurrent(ctx)
	if err != nil {
		return err
	}
	defer dir.Close()
	lock, err := dir.Lock(true)
	if err != nil {
		return publicationError(err)
	}
	defer lock.Close()
	check := func() error {
		if !dir.ValidGate(lock) {
			return ErrStaleSnapshot
		}
		return s.CheckValid(ctx)
	}
	if err := check(); err != nil {
		return err
	}
	if err := use(); err != nil {
		return err
	}
	return check()
}
