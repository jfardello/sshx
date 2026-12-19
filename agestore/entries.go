package agestore

import (
	"context"
	"errors"
	"slices"
	"strings"

	"filippo.io/age"
	"github.com/jfardello/sshx/agestore/internal/agecrypto"
	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// EntryInfo returns application metadata and an exact reference without
// exposing payload bytes or internal object paths.
type EntryInfo struct {
	Ref      Ref
	Path     string
	Type     string
	Metadata map[string]string
}

// Listing contains the accessible entries and a count of the groups the
// supplied identities could not unlock. Entries are sorted by logical path.
type Listing struct {
	Entries            []EntryInfo
	InaccessibleGroups int
	// Locked indicates at least one group needed an unavailable or rejected passphrase.
	Locked bool
}

// List opens only catalogs. Unavailable identities may produce a partial
// listing. A missing, corrupt, or unsafe catalog fails the entire operation.
func (s *Snapshot) List(ctx context.Context, access Access) (Listing, error) {
	var listing Listing
	err := s.withReader(ctx, access, func(dir *securefile.StoreDir, reader *objectReader) error {
		skipped, err := s.scanCatalogs(ctx, dir, reader, func(binding entryBinding) error {
			entry := binding.entry
			listing.Entries = append(listing.Entries, EntryInfo{
				Ref:  Ref{StoreID: s.StoreID(), EntryID: entry.ID},
				Path: entry.Path, Type: entry.Type, Metadata: entry.Metadata,
			})
			return nil
		})
		listing.InaccessibleGroups = skipped.count
		listing.Locked = skipped.unlockErr != nil
		if err == nil {
			slices.SortFunc(listing.Entries, func(a, b EntryInfo) int { return strings.Compare(a.Path, b.Path) })
		}
		return err
	})
	if err != nil {
		return Listing{}, err
	}
	return listing, nil
}

// ResolvePath looks up a normalized logical path in the catalog selected
// by its creation rule. It returns an exact reference for use with Read.
func (s *Snapshot) ResolvePath(ctx context.Context, path string, access Access) (Ref, error) {
	ref, _, err := s.resolvePath(ctx, path, "", access)
	return ref, err
}

// ReadTypedPath resolves one exact path and reads its typed payload in the
// same identity lifetime. Clear the returned buffer after use.
func (s *Snapshot) ReadTypedPath(ctx context.Context, path, kind string, access Access) (Ref, []byte, error) {
	if kind == "" {
		return Ref{}, nil, ErrInvalidFormat
	}
	return s.resolvePath(ctx, path, kind, access)
}

func (s *Snapshot) resolvePath(ctx context.Context, path, kind string, access Access) (Ref, []byte, error) {
	if err := ValidatePath(path); err != nil {
		return Ref{}, nil, err
	}
	var ref Ref
	var data []byte
	err := s.withReader(ctx, access, func(dir *securefile.StoreDir, reader *objectReader) error {
		rule := s.policy.matchRule(path)
		if rule == nil {
			return ErrNotFound
		}
		for i, group := range s.manifest.Groups {
			if group.RuleID != rule.placement.RuleID {
				continue
			}
			catalog, key, err := s.readCatalog(ctx, dir, reader, group, s.ruleDigests[i])
			if err != nil {
				return err
			}
			for _, entry := range catalog.Entries {
				if entry.Path == path {
					if kind != "" {
						if entry.Type != kind {
							return ErrNotFound
						}
						payload, err := s.readPayload(ctx, dir, entryBinding{entry: entry, group: group.GroupID, digest: s.ruleDigests[i], key: key})
						if err != nil {
							return err
						}
						data = payload.Data
					}
					ref = Ref{StoreID: s.StoreID(), EntryID: entry.ID}
					return nil
				}
			}
			return ErrNotFound
		}
		return ErrIntegrity
	})
	if err != nil {
		clear(data)
		return Ref{}, nil, err
	}
	return ref, data, nil
}

// Read reads only the payload selected by an exact reference. It checks all
// authenticated bindings and snapshot validity before releasing bytes.
// The caller owns the returned buffer and should clear it after use.
func (s *Snapshot) Read(ctx context.Context, ref Ref, access Access) ([]byte, error) {
	return s.read(ctx, ref, "", access)
}

// ReadTyped checks the catalog type before opening the payload. A different
// type is treated as absent from the requested set of entries.
func (s *Snapshot) ReadTyped(ctx context.Context, ref Ref, kind string, access Access) ([]byte, error) {
	if kind == "" {
		return nil, ErrInvalidFormat
	}
	return s.read(ctx, ref, kind, access)
}

func (s *Snapshot) read(ctx context.Context, ref Ref, kind string, access Access) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ref.StoreID.Valid() || !ref.EntryID.Valid() {
		return nil, ErrInvalidFormat
	}
	if ref.StoreID != s.StoreID() {
		return nil, ErrNotFound
	}
	var result []byte
	err := s.withReader(ctx, access, func(dir *securefile.StoreDir, reader *objectReader) error {
		binding, err := s.find(ctx, dir, reader, ref.EntryID)
		if err != nil {
			return err
		}
		if kind != "" && binding.entry.Type != kind {
			return ErrNotFound
		}
		payload, err := s.readPayload(ctx, dir, binding)
		if err != nil {
			return err
		}
		result = payload.Data
		return nil
	})
	if err != nil {
		clear(result)
		return nil, err
	}
	return result, nil
}

func (s *Snapshot) readPayload(ctx context.Context, dir *securefile.StoreDir, binding entryBinding) (Payload, error) {
	object := binding.entry.Payload
	ciphertext, err := readReferenced(ctx, dir, objectDir, objectName(object.ID), object, MaxArmoredPayload)
	if err != nil {
		return Payload{}, err
	}
	raw, err := decodeObjectArmor(ctx, ciphertext)
	if err != nil {
		return Payload{}, err
	}
	data, err := decryptWithKey(ctx, raw, binding.key, MaxEnvelopeBytes)
	if errors.Is(err, agecrypto.ErrNoMatch) {
		// A recipient of the catalog should also be able to decrypt
		// its payload. Reuse the same key without asking again.
		return Payload{}, ErrIntegrity
	}
	if err != nil {
		return Payload{}, err
	}
	defer clear(data)
	payload, err := decodePayload(ctx, data)
	if err != nil {
		return Payload{}, errors.Join(ErrIntegrity, err)
	}
	if payload.StoreID != s.StoreID() || payload.GroupID != binding.group ||
		payload.RecipientDigest != binding.digest || !payload.matchesEntry(binding.entry) {
		clear(payload.Data)
		return Payload{}, ErrIntegrity
	}
	return payload, nil
}

// withReader scopes file handles and identity attempts to a public operation.
// Even a lookup that found nothing must recheck the manifest.
func (s *Snapshot) withReader(ctx context.Context, access Access, use func(*securefile.StoreDir, *objectReader) error) error {
	if access.StoreRoot != "" && access.StoreRoot != s.store.root {
		return ErrIdentity
	}
	access.StoreRoot = s.store.root
	reader, err := newObjectReader(ctx, access)
	if err != nil {
		return err
	}
	dir, err := s.openCurrent(ctx)
	if err != nil {
		return err
	}
	defer dir.Close()
	result := use(dir, reader)
	if errors.Is(result, context.Canceled) || errors.Is(result, context.DeadlineExceeded) {
		return result
	}
	if err := s.CheckValid(ctx); err != nil {
		return err
	}
	return result
}

type entryBinding struct {
	entry  Entry
	group  ID
	digest Digest
	key    *age.X25519Identity
}

type skippedGroups struct {
	count     int
	unlockErr error
}

func (s *Snapshot) find(ctx context.Context, dir *securefile.StoreDir, reader *objectReader, id ID) (entryBinding, error) {
	var found entryBinding
	skipped, err := s.scanCatalogs(ctx, dir, reader, func(binding entryBinding) error {
		if binding.entry.ID == id {
			found = binding
		}
		return nil
	})
	switch {
	case err != nil:
		return entryBinding{}, err
	case found.entry.ID != "":
		return found, nil
	case skipped.unlockErr != nil:
		return entryBinding{}, skipped.unlockErr
	case skipped.count > 0:
		return entryBinding{}, ErrInaccessible
	default:
		return entryBinding{}, ErrNotFound
	}
}

func (s *Snapshot) scanCatalogs(ctx context.Context, dir *securefile.StoreDir, reader *objectReader, visit func(entryBinding) error) (skippedGroups, error) {
	var skipped skippedGroups
	entryIDs := make(map[ID]bool)
	objectIDs := map[ID]bool{s.manifest.Policy.ID: true}
	for _, group := range s.manifest.Groups {
		objectIDs[group.Catalog.ID] = true
	}

	for i, group := range s.manifest.Groups {
		catalog, key, err := s.readCatalog(ctx, dir, reader, group, s.ruleDigests[i])
		switch {
		case errors.Is(err, ErrLocked), errors.Is(err, ErrPassphrase):
			skipped.count++
			if skipped.unlockErr == nil {
				skipped.unlockErr = err
			}
			continue
		case errors.Is(err, ErrInaccessible):
			skipped.count++
			continue
		case err != nil:
			return skippedGroups{}, err
		}
		for _, entry := range catalog.Entries {
			if err := ctx.Err(); err != nil {
				return skippedGroups{}, err
			}
			// Catalog validation rejects duplicate paths and verifies
			// first-match placement. Track collisions across catalogs.
			if entryIDs[entry.ID] || objectIDs[entry.Payload.ID] {
				return skippedGroups{}, ErrIntegrity
			}
			entryIDs[entry.ID], objectIDs[entry.Payload.ID] = true, true
			if err := visit(entryBinding{entry: entry, group: catalog.GroupID, digest: catalog.RecipientDigest, key: key}); err != nil {
				return skippedGroups{}, err
			}
		}
	}
	return skipped, nil
}

func (s *Snapshot) readCatalog(ctx context.Context, dir *securefile.StoreDir, reader *objectReader, group Group, digest Digest) (Catalog, *age.X25519Identity, error) {
	ciphertext, err := readReferenced(ctx, dir, objectDir, objectName(group.Catalog.ID), group.Catalog, MaxArmoredCatalog)
	if err != nil {
		return Catalog{}, nil, err
	}
	data, key, err := reader.decrypt(ctx, ciphertext, MaxCatalogBytes)
	defer clear(data)
	var recipient string
	if key != nil {
		recipient = key.Recipient().String()
	}
	if err := s.checkRecipient(group, reader, recipient, err); err != nil {
		return Catalog{}, nil, err
	}
	catalog, err := decodeFormat(ctx, data, validateCatalog)
	if err != nil {
		return Catalog{}, nil, errors.Join(ErrIntegrity, err)
	}
	if catalog.StoreID != s.StoreID() || catalog.GroupID != group.GroupID || catalog.RecipientDigest != digest {
		return Catalog{}, nil, ErrIntegrity
	}
	for _, entry := range catalog.Entries {
		if err := ctx.Err(); err != nil {
			return Catalog{}, nil, err
		}
		rule := s.policy.matchRule(entry.Path)
		if rule == nil || rule.placement.RuleID != group.RuleID {
			return Catalog{}, nil, ErrIntegrity
		}
	}
	return catalog, key, nil
}
