package agestore_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/jfardello/sshx/agestore"
)

func identityPaths(t *testing.T) (root, path string) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("secure identity files are implemented on Linux and macOS")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(dir, "store")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root, filepath.Join(dir, "identity")
}

func writeIdentity(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
}

func upstreamEncrypt(t *testing.T, plain []byte, armored bool, recipients ...age.Recipient) []byte {
	t.Helper()
	var out bytes.Buffer
	dst := io.Writer(&out)
	if armored {
		dst = armor.NewWriter(dst)
	}
	writer, err := age.Encrypt(dst, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if armored {
		if err := dst.(io.Closer).Close(); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

func TestProtectedIdentityInteroperatesWithAge(t *testing.T) {
	root, path := identityPaths(t)
	ctx := t.Context()
	passphrase := []byte("smoke identity passphrase")
	defer clear(passphrase)
	contents, recipient, err := agestore.GenerateIdentity(ctx, agestore.IdentityOptions{Passphrase: passphrase})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(contents, []byte(armor.Header)) {
		t.Fatal("protected generation did not return armored age")
	}
	raw, err := io.ReadAll(armor.NewReader(bytes.NewReader(contents)))
	if err != nil {
		t.Fatal(err)
	}
	header, err := age.ExtractHeader(bytes.NewReader(raw))
	if err != nil || !bytes.Contains(header, []byte(" 18\n")) {
		t.Fatalf("generated work factor is not 18: %v", err)
	}
	upstream, err := age.NewScryptIdentity(string(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	upstream.SetMaxWorkFactor(agestore.ScryptWorkFactor)
	cleartext, err := age.Decrypt(bytes.NewReader(raw), upstream)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := io.ReadAll(cleartext)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	key, err := age.ParseX25519Identity(strings.TrimSpace(string(secret)))
	if err != nil || key.Recipient().String() != recipient {
		t.Fatal("upstream age could not recover the generated identity")
	}

	writeIdentity(t, path, contents)
	source := agestore.IdentitySource{Path: path}
	if _, err := agestore.IdentityRecipient(ctx, root, source, nil); !errors.Is(err, agestore.ErrLocked) {
		t.Fatalf("noninteractive access reported %v", err)
	}

	// Import binary ciphertext from upstream using a cheap test-only factor.
	protector, err := age.NewScryptRecipient(string(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	protector.SetWorkFactor(5)
	writeIdentity(t, path, upstreamEncrypt(t, secret, false, protector))
	calls := 0
	owned := bytes.Clone(passphrase)
	got, err := agestore.IdentityRecipient(ctx, root, source, func(_ context.Context, gotSource agestore.IdentitySource) ([]byte, error) {
		calls++
		if gotSource != source {
			t.Fatal("unlock received the wrong identity source")
		}
		return owned, nil
	})
	if err != nil || got != recipient || calls != 1 || !allZero(owned) {
		t.Fatalf("upstream identity import failed or did not clear the callback buffer: calls=%d err=%v", calls, err)
	}

	wrong := []byte("wrong passphrase")
	_, err = agestore.IdentityRecipient(ctx, root, source, func(context.Context, agestore.IdentitySource) ([]byte, error) {
		calls++
		return wrong, nil
	})
	if !errors.Is(err, agestore.ErrPassphrase) || calls != 2 || !allZero(wrong) {
		t.Fatalf("wrong passphrase was not rejected and cleared once: calls=%d err=%v", calls, err)
	}
}

func allZero(data []byte) bool {
	return bytes.Equal(data, make([]byte, len(data)))
}

func TestIdentityGenerationAndIsolation(t *testing.T) {
	ctx := t.Context()
	root, path := identityPaths(t)
	if _, _, err := agestore.GenerateIdentity(ctx, agestore.IdentityOptions{}); !errors.Is(err, agestore.ErrPassphrase) {
		t.Fatalf("generation accepted no passphrase: %v", err)
	}
	if _, _, err := agestore.GenerateIdentity(ctx, agestore.IdentityOptions{Passphrase: make([]byte, agestore.MaxPassphraseBytes+1)}); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("generation accepted oversized passphrase: %v", err)
	}
	opts := agestore.IdentityOptions{Unencrypted: true}
	recipient, err := agestore.GenerateIdentityFile(ctx, root, path, opts)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("new identity did not have mode 0600: %v", err)
	}
	if _, err := agestore.GenerateIdentityFile(ctx, root, path, opts); !errors.Is(err, agestore.ErrExists) {
		t.Fatalf("identity overwrite reported %v", err)
	}
	source := agestore.IdentitySource{Path: path}
	if got, err := agestore.IdentityRecipient(ctx, root, source, nil); err != nil || got != recipient {
		t.Fatalf("existing identity changed: %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(contents)
	inside := filepath.Join(root, "inside")
	writeIdentity(t, inside, contents)
	if _, err := agestore.IdentityRecipient(ctx, root, agestore.IdentitySource{Path: inside}, nil); !errors.Is(err, agestore.ErrIdentity) {
		t.Fatalf("accepted identity inside store: %v", err)
	}
	if _, err := agestore.GenerateIdentityFile(ctx, root, filepath.Join(root, "new"), opts); !errors.Is(err, agestore.ErrIdentity) {
		t.Fatalf("generated identity inside store: %v", err)
	}
	alias := filepath.Join(filepath.Dir(path), "store-alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := agestore.IdentityRecipient(ctx, alias, agestore.IdentitySource{Path: inside}, nil); !errors.Is(err, agestore.ErrIdentity) {
		t.Fatalf("accepted symlinked store root: %v", err)
	}
	if _, err := agestore.IdentityRecipient(ctx, root, agestore.IdentitySource{Path: filepath.Join(alias, "inside")}, nil); !errors.Is(err, agestore.ErrIdentity) {
		t.Fatalf("accepted symlinked ancestor: %v", err)
	}
	link := path + ".symlink"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := agestore.IdentityRecipient(ctx, root, agestore.IdentitySource{Path: link}, nil); !errors.Is(err, agestore.ErrIdentity) {
		t.Fatalf("accepted symlinked identity: %v", err)
	}
	if _, err := agestore.GenerateIdentityFile(ctx, root, link, opts); !errors.Is(err, agestore.ErrExists) {
		t.Fatalf("replaced existing symlink: %v", err)
	}
	hardlink := path + ".hardlink"
	if err := os.Link(path, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, err := agestore.IdentityRecipient(ctx, root, source, nil); !errors.Is(err, agestore.ErrIdentity) {
		t.Fatalf("accepted hard-linked identity: %v", err)
	}
	if err := os.Remove(hardlink); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := agestore.IdentityRecipient(ctx, root, source, nil); !errors.Is(err, agestore.ErrIdentity) {
		t.Fatalf("accepted permissive identity: %v", err)
	}
}

func TestIdentityLimitsAndCancellation(t *testing.T) {
	ctx := t.Context()
	root, path := identityPaths(t)
	source := agestore.IdentitySource{Path: path}
	text, _, err := agestore.GenerateIdentity(ctx, agestore.IdentityOptions{Unencrypted: true})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(text)
	protector, err := age.NewScryptRecipient("synthetic passphrase")
	if err != nil {
		t.Fatal(err)
	}
	protector.SetWorkFactor(5)
	neverUnlock := func(context.Context, agestore.IdentitySource) ([]byte, error) {
		t.Fatal("prompted for rejected identity")
		return nil, nil
	}
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"excessive scrypt", upstreamEncrypt(t, text, true, expensiveStanza{}), agestore.ErrWorkFactor},
		{"oversized ciphertext", bytes.Repeat([]byte("c"), agestore.MaxEncryptedIdentity+1), agestore.ErrTooLarge},
		{"oversized raw text", bytes.Repeat([]byte("c"), agestore.MaxIdentityText+1), agestore.ErrTooLarge},
		{"duplicate keys", bytes.Repeat(text, 2), agestore.ErrIdentity},
		{"not scrypt", upstreamEncrypt(t, text, true, newAgeIdentity(t).Recipient()), agestore.ErrIdentity},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			writeIdentity(t, path, tc.data)
			if _, err := agestore.IdentityRecipient(ctx, root, source, neverUnlock); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	writeIdentity(t, path, upstreamEncrypt(t, bytes.Repeat([]byte("x"), agestore.MaxIdentityText+1), true, protector))
	if _, err := agestore.IdentityRecipient(ctx, root, source, func(context.Context, agestore.IdentitySource) ([]byte, error) {
		return []byte("synthetic passphrase"), nil
	}); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("decoded identity exceeded its limit: %v", err)
	}
	writeIdentity(t, path, upstreamEncrypt(t, text, true, protector))
	if _, err := agestore.IdentityRecipient(ctx, root, source, func(context.Context, agestore.IdentitySource) ([]byte, error) {
		return make([]byte, agestore.MaxPassphraseBytes+1), nil
	}); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("oversized callback passphrase: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	passphrase := []byte("synthetic passphrase")
	if _, err := agestore.IdentityRecipient(cancelled, root, source, func(context.Context, agestore.IdentitySource) ([]byte, error) {
		cancel()
		return passphrase, nil
	}); !errors.Is(err, context.Canceled) || !allZero(passphrase) {
		t.Fatalf("callback cancellation was not honored and cleared: %v", err)
	}
	if _, err := agestore.IdentityRecipient(ctx, root, source, func(context.Context, agestore.IdentitySource) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("callback deadline was hidden: %v", err)
	}
	if _, _, err := agestore.GenerateIdentity(cancelled, agestore.IdentityOptions{Unencrypted: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled generation: %v", err)
	}
}

// A valid age header with a costly scrypt stanza, assembled without running
// a costly KDF in the test. The loader must reject it before any prompt.
type expensiveStanza struct{}

func (expensiveStanza) Wrap(_ []byte) ([]*age.Stanza, error) {
	return []*age.Stanza{{
		Type: "scrypt",
		Args: []string{base64.RawStdEncoding.EncodeToString(make([]byte, 16)), strconv.Itoa(agestore.ScryptWorkFactor + 1)},
		Body: make([]byte, 32),
	}}, nil
}
