package agestore

import (
	"context"
	"errors"

	"filippo.io/age"
	"github.com/jfardello/sshx/agestore/internal/agecrypto"
	"github.com/jfardello/sshx/agestore/internal/format"
	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// IdentityOptions controls protection of a newly generated X25519 identity.
type IdentityOptions struct {
	// Passphrase is borrowed until generation returns. The caller clears it.
	Passphrase []byte
	// Unencrypted explicitly opts out of passphrase protection.
	Unencrypted bool
}

// UnlockFunc transfers the returned mutable passphrase to the library to clear,
// including when an error is returned. Calls are made at most once per source
// per operation. It should return promptly when ctx is canceled. A nil
// callback never prompts.
type UnlockFunc func(ctx context.Context, source IdentitySource) ([]byte, error)

// IdentitySource names a file containing one X25519 identity.
type IdentitySource struct {
	Path string
}

// Access specifies ordered identity sources. StoreRoot and source paths must
// be clean, absolute paths with no symlink components.
// A source must reside outside StoreRoot. The library never discovers files.
type Access struct {
	StoreRoot  string
	Identities []IdentitySource
	Unlock     UnlockFunc
}

// GenerateIdentity returns caller-owned bytes and the corresponding recipient.
// Protected output is armored age scrypt. Clear the bytes after use.
func GenerateIdentity(ctx context.Context, opts IdentityOptions) ([]byte, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if len(opts.Passphrase) > MaxPassphraseBytes {
		return nil, "", ErrTooLarge
	}
	if opts.Unencrypted && len(opts.Passphrase) != 0 ||
		!opts.Unencrypted && !agecrypto.ValidPassphrase(opts.Passphrase, MaxPassphraseBytes) {
		return nil, "", ErrPassphrase
	}
	data, recipient, err := agecrypto.GenerateIdentity(ctx, opts.Unencrypted, opts.Passphrase, ScryptWorkFactor, MaxEncryptedIdentity)
	return data, recipient, identityError(err)
}

// GenerateIdentityFile securely writes a new identity outside storeRoot and
// returns its recipient. An existing destination is never replaced. Protected
// file operations are currently available on Linux and macOS.
func GenerateIdentityFile(ctx context.Context, storeRoot, path string, opts IdentityOptions) (string, error) {
	data, recipient, err := GenerateIdentity(ctx, opts)
	if err != nil {
		return "", err
	}
	defer clear(data)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := securefile.Create(ctx, storeRoot, path, data); err != nil {
		return "", identityError(err)
	}
	return recipient, nil
}

// IdentityRecipient derives the public recipient from a supplied, unlocked
// private identity without retaining or returning that private identity.
func IdentityRecipient(ctx context.Context, storeRoot string, source IdentitySource, unlock UnlockFunc) (string, error) {
	identity, err := loadIdentity(ctx, storeRoot, source, unlock)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return identity.Recipient().String(), nil
}

func loadIdentity(ctx context.Context, storeRoot string, source IdentitySource, unlock UnlockFunc) (*age.X25519Identity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := securefile.Open(storeRoot, source.Path)
	if err != nil {
		return nil, identityError(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, ErrIO
	}
	if info.Size() > MaxEncryptedIdentity {
		return nil, ErrTooLarge
	}
	data, err := readFormat(ctx, file, MaxEncryptedIdentity)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	raw, encrypted, err := agecrypto.IdentityEnvelope(ctx, data)
	if err != nil {
		return nil, identityError(err)
	}
	if !encrypted {
		if len(data) > MaxIdentityText {
			return nil, ErrTooLarge
		}
		identity, err := agecrypto.ParseIdentity(data)
		return identity, identityError(err)
	}
	var callback agecrypto.Unlock
	if unlock != nil {
		callback = func(ctx context.Context) ([]byte, error) { return unlock(ctx, source) }
	}
	identity, err := agecrypto.UnlockIdentity(ctx, raw, callback, ScryptWorkFactor, MaxPassphraseBytes, MaxIdentityText)
	return identity, identityError(err)
}

func identityError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, format.ErrTooLarge):
		return ErrTooLarge
	case errors.Is(err, agecrypto.ErrLocked):
		return ErrLocked
	case errors.Is(err, agecrypto.ErrPassphrase):
		return ErrPassphrase
	case errors.Is(err, agecrypto.ErrWorkFactor):
		return ErrWorkFactor
	case errors.Is(err, securefile.ErrIO):
		return ErrIO
	case errors.Is(err, securefile.ErrExists):
		return ErrExists
	case errors.Is(err, securefile.ErrUnsupported):
		return ErrUnsupported
	default:
		return ErrIdentity
	}
}
