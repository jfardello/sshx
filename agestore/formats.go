package agestore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"

	"github.com/jfardello/sshx/agestore/internal/format"
)

// ObjectRef binds a library-owned object ID to the hash of its exact bytes.
type ObjectRef struct {
	ID   ID     `json:"id"`
	Hash Digest `json:"hash"`
}

// Group binds a creation rule to its catalog object.
type Group struct {
	RuleID  string    `json:"rule_id"`
	GroupID ID        `json:"group_id"`
	Catalog ObjectRef `json:"catalog"`
}

// Manifest is the public index of the immutable objects in one generation.
type Manifest struct {
	Version    int       `json:"version"`
	StoreID    ID        `json:"store_id"`
	Generation ID        `json:"generation"`
	Policy     ObjectRef `json:"policy"`
	Groups     []Group   `json:"groups"`
}

// Entry is an encrypted catalog record. ID remains stable when its payload
// object changes. Metadata must be a non-nil map, even when empty.
type Entry struct {
	ID       ID                `json:"id"`
	Type     string            `json:"type"`
	Path     string            `json:"path"`
	Metadata map[string]string `json:"metadata"`
	Payload  ObjectRef         `json:"payload"`
}

// Catalog lists the entries in one access group. Its serialized contents
// belong inside an encrypted object.
type Catalog struct {
	Version         int     `json:"version"`
	StoreID         ID      `json:"store_id"`
	GroupID         ID      `json:"group_id"`
	RecipientDigest Digest  `json:"recipient_digest"`
	Entries         []Entry `json:"entries"`
}

// Payload holds the application bytes and repeats the fields checked by
// CheckBinding. Its serialized contents belong inside an encrypted object.
type Payload struct {
	Version         int               `json:"version"`
	StoreID         ID                `json:"store_id"`
	GroupID         ID                `json:"group_id"`
	EntryID         ID                `json:"entry_id"`
	Type            string            `json:"type"`
	Path            string            `json:"path"`
	Metadata        map[string]string `json:"metadata"`
	RecipientDigest Digest            `json:"recipient_digest"`
	Data            []byte            `json:"data"`
}

func ParseManifest(ctx context.Context, r io.Reader) (Manifest, error) {
	data, err := readFormat(ctx, r, MaxManifestBytes)
	if err != nil {
		return Manifest{}, err
	}
	return decodeFormat(ctx, data, validateManifest)
}

func (m Manifest) Marshal() ([]byte, error) {
	if err := validateManifest(m); err != nil {
		return nil, err
	}
	if m.Groups == nil {
		m.Groups = []Group{}
	}
	return marshalFormat(m, MaxManifestBytes)
}

// ParseCatalog validates a decrypted catalog. The caller retains ownership of
// the input and must clear any sensitive plaintext it holds.
func ParseCatalog(ctx context.Context, r io.Reader) (Catalog, error) {
	data, err := readFormat(ctx, r, MaxCatalogBytes)
	if err != nil {
		return Catalog{}, err
	}
	defer clear(data)
	return decodeFormat(ctx, data, validateCatalog)
}

func (c Catalog) Marshal() ([]byte, error) {
	if err := validateCatalog(c); err != nil {
		return nil, err
	}
	if c.Entries == nil {
		c.Entries = []Entry{}
	}
	return marshalFormat(c, MaxCatalogBytes)
}

// ParsePayload validates a decrypted payload envelope. The caller owns Data
// on success and should clear it after use.
func ParsePayload(ctx context.Context, r io.Reader) (Payload, error) {
	data, err := readFormat(ctx, r, MaxEnvelopeBytes)
	if err != nil {
		return Payload{}, err
	}
	defer clear(data)
	return decodePayload(ctx, data)
}

func (p Payload) Marshal() ([]byte, error) {
	if err := validatePayload(p); err != nil {
		return nil, err
	}
	if p.Data == nil {
		p.Data = []byte{}
	}
	return marshalFormat(p, MaxEnvelopeBytes)
}

// CheckBinding compares the duplicated envelope fields with the catalog entry.
// The caller checks the exact armored object's hash against Entry.Payload.
func (p Payload) CheckBinding(c Catalog, entryID ID) error {
	if c.StoreID != p.StoreID || c.GroupID != p.GroupID || c.RecipientDigest != p.RecipientDigest || entryID != p.EntryID {
		return ErrIntegrity
	}
	for _, entry := range c.Entries {
		if p.matchesEntry(entry) {
			return nil
		}
	}
	return ErrIntegrity
}

func (p Payload) matchesEntry(entry Entry) bool {
	return p.EntryID == entry.ID && p.Type == entry.Type && p.Path == entry.Path && equalMetadata(p.Metadata, entry.Metadata)
}

func equalMetadata(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if other, ok := b[key]; !ok || other != value {
			return false
		}
	}
	return true
}

func validateManifest(m Manifest) error {
	if m.Version != Version {
		return ErrVersion
	}
	if len(m.Groups) > MaxRules {
		return ErrTooLarge
	}
	if !m.StoreID.Valid() || !m.Generation.Valid() || !m.Policy.valid() {
		return ErrInvalidFormat
	}
	groups, rules := make(map[ID]bool), make(map[string]bool)
	objects := map[ID]bool{m.Policy.ID: true}
	for _, g := range m.Groups {
		if !validRuleID(g.RuleID) || !g.GroupID.Valid() || !g.Catalog.valid() || rules[g.RuleID] || groups[g.GroupID] || objects[g.Catalog.ID] {
			return ErrInvalidFormat
		}
		rules[g.RuleID], groups[g.GroupID], objects[g.Catalog.ID] = true, true, true
	}
	return nil
}

func (r ObjectRef) valid() bool { return r.ID.Valid() && r.Hash.Valid() }

func validateCatalog(c Catalog) error {
	if c.Version != Version {
		return ErrVersion
	}
	if len(c.Entries) > MaxEntries {
		return ErrTooLarge
	}
	if !c.StoreID.Valid() || !c.GroupID.Valid() || !c.RecipientDigest.Valid() {
		return ErrInvalidFormat
	}
	ids, objects, paths := make(map[ID]bool), make(map[ID]bool), make(map[string]bool)
	total := 0
	for _, e := range c.Entries {
		if !e.ID.Valid() || !e.Payload.valid() || ids[e.ID] || paths[e.Path] || objects[e.Payload.ID] {
			return ErrInvalidFormat
		}
		n, err := validateEntry(e.Type, e.Path, e.Metadata)
		if err != nil {
			return err
		}
		total += n + len(e.Path)
		if total > MaxCatalogBytes {
			return ErrTooLarge
		}
		ids[e.ID], objects[e.Payload.ID], paths[e.Path] = true, true, true
	}
	return nil
}

func validatePayload(p Payload) error {
	if p.Version != Version {
		return ErrVersion
	}
	if len(p.Data) > MaxPayloadBytes {
		return ErrTooLarge
	}
	if !p.StoreID.Valid() || !p.GroupID.Valid() || !p.EntryID.Valid() || !p.RecipientDigest.Valid() {
		return ErrInvalidFormat
	}
	_, err := validateEntry(p.Type, p.Path, p.Metadata)
	return err
}

var entryType = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)+$`)

func validateEntry(typ, path string, metadata map[string]string) (int, error) {
	if len(typ) > 128 {
		return 0, ErrTooLarge
	}
	if !entryType.MatchString(typ) || metadata == nil {
		return 0, ErrInvalidFormat
	}
	if err := ValidatePath(path); err != nil {
		return 0, err
	}
	total := 0
	for key, value := range metadata {
		if len(key) > MaxMetadataBytes-total || len(value) > MaxMetadataBytes-total-len(key) {
			return 0, ErrTooLarge
		}
		if !utf8.ValidString(key) || !utf8.ValidString(value) {
			return 0, ErrInvalidFormat
		}
		total += len(key) + len(value) + 1
		if total > MaxMetadataBytes {
			return 0, ErrTooLarge
		}
	}
	encoded, err := marshalFormat(metadata, MaxMetadataBytes)
	defer clear(encoded)
	return len(encoded), err
}

func readFormat(ctx context.Context, r io.Reader, limit int) ([]byte, error) {
	data, err := format.Read(ctx, r, limit)
	if errors.Is(err, format.ErrRead) {
		err = ErrIO
	}
	return data, err
}

func marshalFormat(value any, limit int) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, ErrInvalidFormat
	}
	if len(data) > limit {
		clear(data)
		return nil, ErrTooLarge
	}
	return data, nil
}

func decodeFormat[T any](ctx context.Context, data []byte, validate func(T) error) (T, error) {
	var value, zero T
	if err := format.DecodeJSON(data, &value); err != nil {
		return zero, err
	}
	if err := validate(value); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return value, nil
}

func decodePayload(ctx context.Context, data []byte) (Payload, error) {
	var p Payload
	err := format.DecodeJSON(data, &p)
	if err == nil {
		err = validatePayload(p)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		clear(p.Data)
		return Payload{}, err
	}
	return p, nil
}
