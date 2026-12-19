package agecrypto

import (
	"bytes"
	"context"
	"errors"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/jfardello/sshx/agestore/internal/format"
)

var (
	ErrCiphertext = errors.New("invalid age ciphertext")
	ErrRecipient  = errors.New("invalid X25519 age recipient")
	ErrNoMatch    = errors.New("no matching age identity")
)

func parseRecipient(value string) (*age.X25519Recipient, error) {
	if len(value) != 62 {
		return nil, ErrRecipient
	}
	recipient, err := age.ParseX25519Recipient(value)
	if err != nil || recipient.String() != value {
		return nil, ErrRecipient
	}
	return recipient, nil
}

func ValidRecipient(value string) bool {
	recipient, err := parseRecipient(value)
	if err != nil {
		return false
	}
	// The upstream parser checks the representation. Wrapping a dummy key
	// also rejects low-order points which X25519 cannot use for encryption.
	_, err = recipient.Wrap(make([]byte, 16))
	return err == nil
}

func EncryptObject(ctx context.Context, data []byte, values []string, limit int) ([]byte, error) {
	recipients := make([]age.Recipient, 0, len(values))
	seen := make(map[string]bool)
	for _, value := range values {
		if seen[value] {
			return nil, ErrRecipient
		}
		recipient, err := parseRecipient(value)
		if err != nil {
			return nil, err
		}
		recipients = append(recipients, recipient)
		seen[value] = true
	}
	out, err := encrypt(ctx, data, limit, recipients...)
	if errors.Is(err, ErrCiphertext) {
		err = ErrRecipient
	}
	return out, err
}

func encrypt(ctx context.Context, data []byte, limit int, recipients ...age.Recipient) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	armored := armor.NewWriter(&out)
	writer, err := age.Encrypt(armored, recipients...)
	if err == nil {
		_, err = writer.Write(data)
	}
	if err == nil {
		err = writer.Close()
	}
	if err == nil {
		err = armored.Close()
	}
	if cancel := ctx.Err(); cancel != nil {
		return nil, cancel
	}
	if err != nil {
		return nil, ErrCiphertext
	}
	if out.Len() > limit {
		return nil, format.ErrTooLarge
	}
	return out.Bytes(), nil
}

func IdentityEnvelope(ctx context.Context, data []byte) (raw []byte, encrypted bool, err error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte(armor.Header)) {
		raw, err := DecodeArmor(ctx, data)
		return raw, true, err
	}
	if bytes.HasPrefix(data, []byte("age-encryption.org/v1\n")) {
		return data, true, nil
	}
	return nil, false, nil
}

func DecodeArmor(ctx context.Context, data []byte) ([]byte, error) {
	raw, err := format.Read(ctx, armor.NewReader(bytes.NewReader(data)), len(data))
	if errors.Is(err, format.ErrRead) {
		err = ErrCiphertext
	}
	return raw, err
}

func Decrypt(ctx context.Context, raw []byte, identity age.Identity, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reader, err := age.Decrypt(bytes.NewReader(raw), identity)
	if cancel := ctx.Err(); cancel != nil {
		return nil, cancel
	}
	switch {
	case errors.Is(err, ErrWorkFactor), errors.Is(err, ErrLocked), errors.Is(err, ErrPassphrase),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, format.ErrTooLarge):
		return nil, err
	case errors.Is(err, age.ErrIncorrectIdentity):
		return nil, ErrNoMatch
	case err != nil:
		return nil, ErrCiphertext
	}
	data, err := format.Read(ctx, reader, limit)
	if errors.Is(err, format.ErrRead) {
		err = ErrCiphertext
	}
	return data, err
}
