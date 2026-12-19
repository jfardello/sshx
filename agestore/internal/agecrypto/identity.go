package agecrypto

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/jfardello/sshx/agestore/internal/format"
)

var (
	ErrIdentity   = errors.New("invalid X25519 identity")
	ErrLocked     = errors.New("encrypted age identity requires an unlock callback")
	ErrPassphrase = errors.New("age identity passphrase rejected or unavailable")
	ErrWorkFactor = errors.New("age identity exceeds the scrypt work limit")
)

// kdfSlot bounds concurrent expensive work even across independently created
// access values. Unlock callbacks run outside the slot.
var kdfSlot = make(chan struct{}, 1)

func acquireKDF(ctx context.Context) (func(), error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case kdfSlot <- struct{}{}:
	}
	release := func() { <-kdfSlot }
	if err := ctx.Err(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func GenerateIdentity(ctx context.Context, unencrypted bool, passphrase []byte, factor, encryptedLimit int) ([]byte, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, "", ErrIdentity
	}
	key := identity.String()
	text := make([]byte, len(key)+1)
	copy(text, key)
	text[len(key)] = '\n'
	if unencrypted {
		if err := ctx.Err(); err != nil {
			clear(text)
			return nil, "", err
		}
		return text, identity.Recipient().String(), nil
	}
	defer clear(text)
	release, err := acquireKDF(ctx)
	if err != nil {
		return nil, "", err
	}
	defer release()
	protector, err := age.NewScryptRecipient(string(passphrase))
	if err != nil {
		return nil, "", ErrPassphrase
	}
	protector.SetWorkFactor(factor)
	out, err := encrypt(ctx, text, encryptedLimit, protector)
	if err != nil {
		return nil, "", err
	}
	return out, identity.Recipient().String(), nil
}

func ParseIdentity(text []byte) (*age.X25519Identity, error) {
	// Accept age-keygen's comments and blank lines, with exactly one key
	// per configured source. Do not copy entire private files into strings.
	if !utf8.Valid(text) {
		return nil, ErrIdentity
	}
	var identity *age.X25519Identity
	for line := range bytes.SplitSeq(text, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if identity != nil || len(line) != 74 {
			return nil, ErrIdentity
		}
		var err error
		identity, err = age.ParseX25519Identity(string(line))
		if err != nil {
			return nil, ErrIdentity
		}
	}
	if identity == nil {
		return nil, ErrIdentity
	}
	return identity, nil
}

func ValidPassphrase(passphrase []byte, max int) bool {
	return len(passphrase) != 0 && len(passphrase) <= max && utf8.Valid(passphrase)
}

type Unlock func(context.Context) ([]byte, error)

func UnlockIdentity(ctx context.Context, raw []byte, unlock Unlock, factor, maxPassphrase, textLimit int) (*age.X25519Identity, error) {
	handler := protectedIdentity{ctx: ctx, unlock: unlock, factor: factor, maxPassphrase: maxPassphrase}
	text, err := Decrypt(ctx, raw, handler, textLimit)
	if err != nil {
		if errors.Is(err, ErrNoMatch) {
			return nil, ErrPassphrase
		}
		return nil, err
	}
	defer clear(text)
	return ParseIdentity(text)
}

type protectedIdentity struct {
	ctx           context.Context
	unlock        Unlock
	factor        int
	maxPassphrase int
}

func (p protectedIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	// Inspect the parsed header before asking for a passphrase or doing KDF
	// work. Upstream independently enforces the same upper limit.
	if len(stanzas) != 1 || stanzas[0].Type != "scrypt" {
		return nil, ErrCiphertext
	}
	stanza := stanzas[0]
	if len(stanza.Args) != 2 || len(stanza.Body) != 32 {
		return nil, ErrCiphertext
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(stanza.Args[0])
	if err != nil || len(salt) != 16 {
		return nil, ErrCiphertext
	}
	work, err := strconv.Atoi(stanza.Args[1])
	if err != nil || strconv.Itoa(work) != stanza.Args[1] || work < 1 {
		return nil, ErrCiphertext
	}
	if work > p.factor {
		return nil, ErrWorkFactor
	}
	if p.unlock == nil {
		return nil, ErrLocked
	}
	if err := p.ctx.Err(); err != nil {
		return nil, err
	}
	passphrase, err := p.unlock(p.ctx)
	defer clear(passphrase)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, context.Canceled
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, ErrPassphrase
	}
	if len(passphrase) > p.maxPassphrase {
		return nil, format.ErrTooLarge
	}
	if !ValidPassphrase(passphrase, p.maxPassphrase) {
		return nil, ErrPassphrase
	}
	release, err := acquireKDF(p.ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	identity, err := age.NewScryptIdentity(string(passphrase))
	if err != nil {
		return nil, ErrPassphrase
	}
	identity.SetMaxWorkFactor(p.factor)
	key, err := identity.Unwrap(stanzas)
	if cancel := p.ctx.Err(); cancel != nil {
		clear(key)
		return nil, cancel
	}
	return key, err
}
