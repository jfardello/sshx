package agestore

import (
	"context"
	"errors"
	"slices"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// Init creates a new store with an empty encrypted catalog for each rule.
// The parent must exist. Review and accept the returned policy
// before accessing entries. Inspect State even on error.
func Init(ctx context.Context, root string, policy Policy, opts Options) (*Store, MutationResult, PolicyReview, error) {
	if opts.AcceptedPolicy != (PolicyPin{}) {
		return nil, MutationResult{}, PolicyReview{}, ErrUntrusted
	}
	compiled, err := CompilePolicy(ctx, policy)
	if err != nil {
		return nil, MutationResult{}, PolicyReview{}, err
	}
	store := &Store{root: root, id: NewID(), trustDir: opts.TrustDir}
	if err := store.validateTrustDir(); err != nil {
		return nil, MutationResult{}, PolicyReview{}, err
	}
	tx := transaction{store: store, next: Manifest{Version: Version, StoreID: store.id, Generation: NewID()}}
	tx.next.Policy = tx.stage(policyDir, compiled.Canonical())
	for _, rule := range compiled.rules {
		placement := rule.placement
		id := NewID()
		catalog := Catalog{Version: Version, StoreID: tx.next.StoreID, GroupID: id, RecipientDigest: placement.Digest}
		data, err := EncryptCatalog(ctx, catalog, placement.Recipients)
		if err != nil {
			return nil, MutationResult{}, PolicyReview{}, err
		}
		tx.next.Groups = append(tx.next.Groups, Group{RuleID: placement.RuleID, GroupID: id, Catalog: tx.stage(objectDir, data)})
	}
	result, err := tx.commit(ctx)
	if result.State == Unchanged {
		return nil, result, PolicyReview{}, err
	}
	review := PolicyReview{Pin: PolicyPin{StoreID: tx.next.StoreID, Digest: compiled.Digest()}, Policy: compiled.Policy()}
	return store, result, review, err
}

// Put adds an entry at its exact logical path. With replace set, the path
// must already exist and retains its entry ID. Supply only Type, Path and
// Metadata. The caller retains ownership of data.
func (s *Store) Put(ctx context.Context, entry Entry, data []byte, access Access, replace bool) (MutationResult, error) {
	if entry.ID != "" || entry.Payload != (ObjectRef{}) {
		return MutationResult{}, ErrInvalidFormat
	}
	if len(data) > MaxPayloadBytes {
		return MutationResult{}, ErrTooLarge
	}
	if _, err := validateEntry(entry.Type, entry.Path, entry.Metadata); err != nil {
		return MutationResult{}, err
	}
	return s.mutate(ctx, access, change{entry: entry, data: data, replace: replace})
}

// Delete removes an exact store and entry reference from the active catalog.
// Previously published ciphertext remains available for in-flight readers.
func (s *Store) Delete(ctx context.Context, ref Ref, access Access) (MutationResult, error) {
	if !ref.StoreID.Valid() || !ref.EntryID.Valid() {
		return MutationResult{}, ErrInvalidFormat
	}
	return s.mutate(ctx, access, change{remove: true, ref: ref})
}

// DeletePath resolves and removes an exact logical path in one transaction.
func (s *Store) DeletePath(ctx context.Context, path string, access Access) (MutationResult, error) {
	if err := ValidatePath(path); err != nil {
		return MutationResult{}, err
	}
	return s.mutate(ctx, access, change{remove: true, entry: Entry{Path: path}})
}

type change struct {
	entry           Entry
	data            []byte
	replace, remove bool
	ref             Ref
}

func (s *Store) mutate(ctx context.Context, access Access, edit change) (MutationResult, error) {
	start, err := s.Snapshot(ctx)
	if err != nil {
		return MutationResult{}, publicationErrorIfStale(err)
	}
	if edit.ref.StoreID != "" && edit.ref.StoreID != start.StoreID() {
		return MutationResult{}, ErrNotFound
	}
	next := start.manifest
	next.Groups = slices.Clone(next.Groups)
	next.Generation = NewID()
	tx := transaction{store: s, start: start, next: next}
	err = start.withReader(ctx, access, func(dir *securefile.StoreDir, reader *objectReader) error {
		if edit.ref.EntryID != "" {
			binding, err := start.find(ctx, dir, reader, edit.ref.EntryID)
			if err != nil {
				return err
			}
			edit.entry.Path = binding.entry.Path
		}
		rule := start.policy.matchRule(edit.entry.Path)
		if rule == nil {
			return ErrUnmatchedPath
		}
		for i, group := range start.manifest.Groups {
			if group.RuleID != rule.placement.RuleID {
				continue
			}
			catalog, _, err := start.readCatalog(ctx, dir, reader, group, rule.placement.Digest)
			if err != nil {
				return err
			}
			return tx.editCatalog(ctx, i, catalog, rule.placement.Recipients, edit)
		}
		return ErrIntegrity
	})
	if err != nil {
		return MutationResult{}, publicationErrorIfStale(err)
	}
	return tx.commit(ctx)
}

func publicationErrorIfStale(err error) error {
	if errors.Is(err, ErrStaleSnapshot) {
		return ErrConflict
	}
	return err
}

func (tx *transaction) editCatalog(ctx context.Context, group int, catalog Catalog, recipients []string, edit change) error {
	index := slices.IndexFunc(catalog.Entries, func(e Entry) bool { return e.Path == edit.entry.Path })
	if index < 0 && (edit.remove || edit.replace) {
		return ErrNotFound
	}
	if index >= 0 && !edit.remove && !edit.replace {
		return ErrExists
	}
	if index < 0 && len(catalog.Entries) >= MaxEntries {
		return ErrTooLarge
	}
	entry := edit.entry
	if index >= 0 {
		entry.ID = catalog.Entries[index].ID
	} else {
		entry.ID = NewID()
	}
	tx.ref = Ref{StoreID: catalog.StoreID, EntryID: entry.ID}
	if edit.remove {
		if edit.ref.EntryID != "" && edit.ref != tx.ref {
			return ErrConflict
		}
		catalog.Entries = slices.Delete(catalog.Entries, index, index+1)
	} else {
		payload := Payload{
			Version: Version, StoreID: catalog.StoreID, GroupID: catalog.GroupID, EntryID: entry.ID,
			Type: entry.Type, Path: entry.Path, Metadata: entry.Metadata,
			RecipientDigest: catalog.RecipientDigest, Data: edit.data,
		}
		data, err := EncryptPayload(ctx, payload, recipients)
		if err != nil {
			return err
		}
		entry.Payload = tx.stage(objectDir, data)
		if index >= 0 {
			catalog.Entries[index] = entry
		} else {
			catalog.Entries = append(catalog.Entries, entry)
		}
	}
	data, err := EncryptCatalog(ctx, catalog, recipients)
	if err != nil {
		return err
	}
	tx.next.Groups[group].Catalog = tx.stage(objectDir, data)
	return nil
}
