package agestore

import (
	"context"
	"errors"
	"io"
	"slices"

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

func decryptObject(ctx context.Context, r io.Reader, expected Digest, access Access, armoredLimit, plainLimit int) ([]byte, error) {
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
	ciphertext, err := readObject(ctx, r, armoredLimit, expected)
	if err != nil {
		return nil, err
	}
	raw, err := agecrypto.DecodeArmor(ctx, ciphertext)
	if errors.Is(err, agecrypto.ErrCiphertext) {
		return nil, ErrIntegrity
	}
	if err != nil {
		return nil, err
	}
	var unavailable error
	for _, source := range access.Identities {
		identity, err := loadIdentity(ctx, access.StoreRoot, source, access.Unlock)
		if errors.Is(err, ErrLocked) || errors.Is(err, ErrPassphrase) {
			unavailable = errors.Join(unavailable, err)
			continue
		}
		if err != nil {
			return nil, err
		}
		data, err := agecrypto.Decrypt(ctx, raw, identity, plainLimit)
		switch {
		case errors.Is(err, agecrypto.ErrNoMatch):
			continue
		case errors.Is(err, agecrypto.ErrCiphertext):
			return nil, ErrIntegrity
		default:
			return data, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if unavailable != nil {
		return nil, unavailable
	}
	return nil, ErrInaccessible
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
