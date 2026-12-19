package agestore_test

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/jfardello/sshx/agestore"
)

func TestArmoredObjectsAndUpstreamAge(t *testing.T) {
	ctx := t.Context()
	root, path := identityPaths(t)
	id := newAgeIdentity(t)
	text := []byte(id.String() + "\n")
	defer clear(text)
	writeIdentity(t, path, text)
	recipient := id.Recipient().String()
	policy, err := agestore.CompilePolicy(ctx, agestore.Policy{Version: 1, Admins: []string{recipient}, Rules: []agestore.Rule{{ID: "notes", Path: "^notes/"}}})
	if err != nil {
		t.Fatal(err)
	}
	placement, err := policy.Match("notes/first")
	if err != nil {
		t.Fatal(err)
	}
	_, catalog, payload := fixture()
	catalog.RecipientDigest, payload.RecipientDigest = placement.Digest, placement.Digest
	payload.Data = bytes.Repeat([]byte{0, 0x80, 0xff, 1}, agestore.MaxPayloadBytes/4)
	defer clear(payload.Data)
	ciphertext, err := agestore.EncryptPayload(ctx, payload, placement.Recipients)
	if err != nil {
		t.Fatal(err)
	}
	catalog.Entries[0].Payload.Hash = agestore.Hash(ciphertext)
	cipherCatalog, err := agestore.EncryptCatalog(ctx, catalog, placement.Recipients)
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := age.Decrypt(armor.NewReader(bytes.NewReader(ciphertext)), id)
	if err != nil {
		t.Fatal(err)
	}
	wireData, err := io.ReadAll(upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wireData)
	upstreamCipher := upstreamEncrypt(t, wireData, true, id.Recipient())
	access := agestore.Access{StoreRoot: root, Identities: []agestore.IdentitySource{{Path: path}}}
	gotC, err := agestore.DecryptCatalog(ctx, bytes.NewReader(cipherCatalog), agestore.Hash(cipherCatalog), access)
	if err != nil || !reflect.DeepEqual(gotC, catalog) {
		t.Fatalf("decrypt catalog: %v", err)
	}
	for _, input := range [][]byte{ciphertext, upstreamCipher} {
		gotP, err := agestore.DecryptPayload(ctx, bytes.NewReader(input), agestore.Hash(input), access)
		if err != nil || !reflect.DeepEqual(gotP, payload) {
			t.Fatalf("decrypt payload: %v", err)
		}
		clear(gotP.Data)
		if err := gotP.CheckBinding(gotC, payload.EntryID); err != nil {
			t.Fatal(err)
		}
	}

	wrong := newAgeIdentity(t)
	wrongText := []byte(wrong.String())
	defer clear(wrongText)
	wrongPath := path + ".wrong"
	writeIdentity(t, wrongPath, wrongText)
	wrongAccess := agestore.Access{StoreRoot: root, Identities: []agestore.IdentitySource{{Path: wrongPath}}}
	if _, err := agestore.DecryptPayload(ctx, bytes.NewReader(ciphertext), "", wrongAccess); !errors.Is(err, agestore.ErrInaccessible) {
		t.Fatalf("wrong identity reported %v", err)
	}
	wrongAccess.Identities = append(wrongAccess.Identities, access.Identities...)
	if p, err := agestore.DecryptPayload(ctx, bytes.NewReader(ciphertext), "", wrongAccess); err != nil {
		t.Fatalf("failed to try second configured identity: %v", err)
	} else {
		clear(p.Data)
	}
	tooMany := agestore.Access{Identities: make([]agestore.IdentitySource, agestore.MaxIdentitySources+1)}
	if _, err := agestore.DecryptPayload(ctx, bytes.NewReader(ciphertext), "", tooMany); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("too many identity sources reported %v", err)
	}
	if _, err := agestore.DecryptPayload(ctx, bytes.NewReader(ciphertext), agestore.Hash([]byte("wrong")), access); !errors.Is(err, agestore.ErrIntegrity) {
		t.Fatalf("wrong object hash reported %v", err)
	}
	if _, err := agestore.DecryptPayload(ctx, bytes.NewReader(ciphertext[:len(ciphertext)-40]), "", access); !errors.Is(err, agestore.ErrIntegrity) {
		t.Fatalf("truncated armor reported %v", err)
	}
	if _, err := agestore.DecryptPayload(ctx, bytes.NewReader(append(bytes.Clone(ciphertext), 'x')), "", access); !errors.Is(err, agestore.ErrIntegrity) {
		t.Fatalf("trailing data reported %v", err)
	}
	if _, err := agestore.DecryptPayload(ctx, bytes.NewReader(make([]byte, agestore.MaxArmoredPayload+1)), "", access); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("oversized armored payload reported %v", err)
	}
	if _, err := agestore.DecryptCatalog(ctx, bytes.NewReader(make([]byte, agestore.MaxArmoredCatalog+1)), "", access); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("oversized armored catalog reported %v", err)
	}
	raw, err := io.ReadAll(armor.NewReader(bytes.NewReader(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	var tampered bytes.Buffer
	armorWriter := armor.NewWriter(&tampered)
	if _, err := armorWriter.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := armorWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := agestore.DecryptPayload(ctx, &tampered, "", access); !errors.Is(err, agestore.ErrIntegrity) || out.Data != nil {
		t.Fatalf("tampered final chunk released data or reported the wrong error: %v", err)
	}
	malformed := upstreamEncrypt(t, []byte(`{"version":1,"version":1}`), true, id.Recipient())
	if out, err := agestore.DecryptPayload(ctx, bytes.NewReader(malformed), "", access); !errors.Is(err, agestore.ErrInvalidFormat) || out.Data != nil {
		t.Fatalf("authenticated malformed envelope was not rejected: %v", err)
	}
	huge := upstreamEncrypt(t, make([]byte, agestore.MaxEnvelopeBytes+1), true, id.Recipient())
	if _, err := agestore.DecryptPayload(ctx, bytes.NewReader(huge), "", access); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("oversized authenticated plaintext reported %v", err)
	}
	if _, err := agestore.EncryptPayload(ctx, payload, []string{wrong.Recipient().String()}); !errors.Is(err, agestore.ErrIntegrity) {
		t.Fatalf("encrypted to a recipient mismatching the binding: %v", err)
	}
}
