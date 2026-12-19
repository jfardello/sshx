package agestore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"

	"filippo.io/age"

	"github.com/jfardello/sshx/agestore/internal/agecrypto"
)

// EncryptCatalog validates, serializes and encrypts the complete catalog to
// the supplied X25519 recipients. Callers derive them from their accepted policy.
func EncryptCatalog(ctx context.Context, catalog Catalog, recipients []string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := catalog.Marshal()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return encryptObject(ctx, data, catalog.RecipientDigest, recipients, MaxArmoredCatalog)
}

// EncryptPayload validates, serializes and encrypts the complete payload.
// Payload.Data is borrowed until the operation returns.
func EncryptPayload(ctx context.Context, payload Payload, recipients []string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := payload.Marshal()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return encryptObject(ctx, data, payload.RecipientDigest, recipients, MaxArmoredPayload)
}

func encryptObject(ctx context.Context, data []byte, digest Digest, recipients []string, limit int) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, ErrInvalidFormat
	}
	if len(recipients) > MaxGroupRecipients {
		return nil, ErrTooLarge
	}
	// Only canonical X25519 strings have length 62. Check first so
	// computing the digest cannot copy arbitrarily large supplied strings.
	for _, recipient := range recipients {
		if len(recipient) != 62 {
			return nil, ErrInvalidFormat
		}
	}
	sorted := slices.Clone(recipients)
	slices.Sort(sorted)
	if hashRecipients(sorted) != digest {
		return nil, ErrIntegrity
	}
	ciphertext, err := agecrypto.EncryptObject(ctx, data, recipients, limit)
	if errors.Is(err, agecrypto.ErrRecipient) {
		err = ErrInvalidFormat
	}
	return ciphertext, err
}

// DecryptCatalog authenticates and validates an armored catalog. If supplied,
// expected must be the hash of the exact armored object bytes.
func DecryptCatalog(ctx context.Context, r io.Reader, expected Digest, access Access) (Catalog, error) {
	data, err := decryptObject(ctx, r, expected, access, MaxArmoredCatalog, MaxCatalogBytes)
	if err != nil {
		return Catalog{}, err
	}
	defer clear(data)
	return decodeFormat(ctx, data, validateCatalog)
}

// DecryptPayload authenticates and validates an armored payload. If supplied,
// expected must be the hash of the exact armored object bytes. CheckBinding
// connects the result to its catalog entry. The caller owns Data on success.
func DecryptPayload(ctx context.Context, r io.Reader, expected Digest, access Access) (Payload, error) {
	data, err := decryptObject(ctx, r, expected, access, MaxArmoredPayload, MaxEnvelopeBytes)
	if err != nil {
		return Payload{}, err
	}
	defer clear(data)
	return decodePayload(ctx, data)
}

// objectReader keeps successful and failed unlock attempts only for the
// duration of one public operation, across its catalogs and payload.
type objectReader struct {
	access  Access
	sources []identityAttempt
}

type identityAttempt struct {
	loaded bool
	key    *age.X25519Identity
	err    error
}

func newObjectReader(ctx context.Context, access Access) (*objectReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(access.Identities) > MaxIdentitySources {
		return nil, ErrTooLarge
	}
	paths := make(map[string]bool, len(access.Identities))
	for _, source := range access.Identities {
		if paths[source.Path] {
			return nil, ErrIdentity
		}
		paths[source.Path] = true
	}
	return &objectReader{access: access, sources: make([]identityAttempt, len(access.Identities))}, nil
}

func decryptObject(ctx context.Context, r io.Reader, expected Digest, access Access, armoredLimit, plainLimit int) ([]byte, error) {
	reader, err := newObjectReader(ctx, access)
	if err != nil {
		return nil, err
	}
	ciphertext, err := readObject(ctx, r, armoredLimit, expected)
	if err != nil {
		return nil, err
	}
	data, _, err := reader.decrypt(ctx, ciphertext, plainLimit)
	return data, err
}

func decodeObjectArmor(ctx context.Context, ciphertext []byte) ([]byte, error) {
	raw, err := agecrypto.DecodeArmor(ctx, ciphertext)
	if errors.Is(err, agecrypto.ErrCiphertext) {
		return nil, ErrIntegrity
	}
	return raw, err
}

func (o *objectReader) decrypt(ctx context.Context, ciphertext []byte, plainLimit int) ([]byte, *age.X25519Identity, error) {
	raw, err := decodeObjectArmor(ctx, ciphertext)
	if err != nil {
		return nil, nil, err
	}
	// Check the public envelope before asking for identities. This also
	// distinguishes an invalid header when no identity can authenticate it.
	header, err := age.ExtractHeader(bytes.NewReader(raw))
	const nonceAndTagBytes = 32
	if err != nil || len(raw)-len(header) < nonceAndTagBytes {
		return nil, nil, ErrIntegrity
	}
	var unavailable error
	for i := range o.access.Identities {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		attempt := o.load(ctx, i)
		if errors.Is(attempt.err, ErrLocked) || errors.Is(attempt.err, ErrPassphrase) {
			unavailable = errors.Join(unavailable, attempt.err)
			continue
		}
		if attempt.err != nil {
			return nil, nil, attempt.err
		}
		data, err := decryptWithKey(ctx, raw, attempt.key, plainLimit)
		if errors.Is(err, agecrypto.ErrNoMatch) {
			continue
		}
		return data, attempt.key, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if unavailable != nil {
		return nil, nil, unavailable
	}
	return nil, nil, ErrInaccessible
}

func decryptWithKey(ctx context.Context, raw []byte, key *age.X25519Identity, plainLimit int) ([]byte, error) {
	data, err := agecrypto.Decrypt(ctx, raw, key, plainLimit)
	if errors.Is(err, agecrypto.ErrCiphertext) {
		err = ErrIntegrity
	}
	return data, err
}

// readObject checks optional exact ciphertext bindings before decryption.
func readObject(ctx context.Context, r io.Reader, max int, digest Digest) ([]byte, error) {
	ciphertext, err := readFormat(ctx, r, max)
	if err != nil {
		return nil, err
	}
	if digest != "" && (!digest.Valid() || Hash(ciphertext) != digest) {
		return nil, ErrIntegrity
	}
	return ciphertext, nil
}

func (o *objectReader) load(ctx context.Context, i int) *identityAttempt {
	attempt := &o.sources[i]
	if !attempt.loaded {
		attempt.key, attempt.err = loadIdentity(ctx, o.access.StoreRoot, o.access.Identities[i], o.access.Unlock)
		attempt.loaded = true
	}
	return attempt
}
