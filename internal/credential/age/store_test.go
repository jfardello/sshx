package age_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/credential"
	"github.com/jfardello/sshx/internal/credential/age"
	"github.com/jfardello/sshx/internal/keystore"
)

func fixture(t *testing.T, protected bool) config.AgeOverrides {
	t.Helper()
	ctx := t.Context()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", base)
	root, key := filepath.Join(base, "repository"), filepath.Join(base, "private-identity")
	trust, err := config.AgeTrustDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(trust, 0700); err != nil {
		t.Fatal(err)
	}
	opts := agestore.IdentityOptions{Unencrypted: !protected}
	if protected {
		opts.Passphrase = []byte("fixture password")
	}
	recipient, err := agestore.GenerateIdentityFile(ctx, root, key, opts)
	if err != nil {
		t.Fatal(err)
	}
	policy := agestore.Policy{Version: agestore.Version, Admins: []string{recipient}, Rules: []agestore.Rule{{ID: "all", Path: "^"}}}
	store, _, review, err := agestore.Init(ctx, root, policy, agestore.Options{TrustDir: trust})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.AgeOverrides{Store: &root, IdentityFiles: []string{key}}
	if _, err := age.Open(ctx, cfg, nil); !errors.Is(err, agestore.ErrUntrusted) {
		t.Fatal("unreviewed policy", err)
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestExactReferencesAndSnapshot(t *testing.T) {
	ctx := t.Context()
	cfg := fixture(t, false)
	writer, err := age.Open(ctx, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	password, err := writer.Put(ctx, credential.WriteEntry{Kind: credential.Password, Path: "team/server", Target: "alice@host"}, []byte("secret"))
	if err != nil || !password.Published {
		t.Fatal(password, err)
	}
	key, err := writer.Put(ctx, credential.WriteEntry{Kind: credential.SSHKey, Path: "team/key"}, []byte("raw\nkey\n"))
	if err != nil || !key.Published {
		t.Fatal(key, err)
	}
	reader, err := age.Open(ctx, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	refs, err := reader.Search(ctx, credential.Query{})
	if err != nil || len(refs) != 1 {
		t.Fatal(refs, err)
	}
	ref := refs[0]
	if ref.ID != password.Ref.ID || ref.Collection != password.Ref.Collection || !agestore.ID(ref.ID).Valid() || !agestore.ID(ref.Collection).Valid() || ref.Label != "team/server" || ref.Target != "alice@host" {
		t.Fatal(ref)
	}
	for _, q := range []string{ref.Label, ref.Target, "server"} {
		matches, err := credential.Match(q, refs)
		if err != nil || len(matches) != 1 || matches[0].ID != ref.ID {
			t.Fatal(matches, err)
		}
	}
	if matches, err := credential.Match(ref.ID, refs); err != nil || len(matches) != 0 {
		t.Fatal("ID treated as query", err)
	}
	ref.Label = "team/key"
	data, err := reader.Secret(ctx, ref, credential.ReadOptions{})
	if err != nil || string(data) != "secret" {
		t.Fatal("password read", err)
	}
	clear(data)
	for _, bad := range []credential.Ref{key.Ref, {Backend: credential.BackendAge, ID: "team/server", Collection: ref.Collection}, {Backend: credential.BackendAge, ID: ref.ID, Collection: string(agestore.NewID())}, {Backend: credential.BackendGopass, ID: ref.ID, Collection: ref.Collection}} {
		if data, err := reader.Secret(ctx, bad, credential.ReadOptions{}); data != nil || err != credential.ErrReference {
			t.Fatal("invalid reference", err)
		}
	}
	keys, err := keystore.OpenConfigured(ctx, credential.BackendAge, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	if _, ok := keys.(credential.KeyCacheProvider); ok {
		t.Fatal("unexpected cache support")
	}
	if data, err := keys.KeyMaterial(ctx, ref); data != nil || err != credential.ErrReference {
		t.Fatal("password used as key", err)
	}
	data, err = keys.KeyMaterial(ctx, key.Ref)
	if err != nil || string(data) != "raw\nkey\n" {
		t.Fatal("key read", err)
	}
	clear(data)
	snap := keys.(credential.SnapshotStore)
	if err := snap.Complete(ctx, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if result, err := writer.Delete(ctx, key.Ref); err != nil || !result.Published {
		t.Fatal(result, err)
	}
	if err := snap.Complete(ctx, func() error { t.Fatal("stale snapshot used"); return nil }); err != credential.ErrProviderChanged {
		t.Fatal(err)
	}
	if data, err := reader.Secret(ctx, ref, credential.ReadOptions{}); data != nil || err != credential.ErrProviderChanged {
		t.Fatal("stale password", err)
	}
}

func TestExplicitUnlockAndSanitization(t *testing.T) {
	cfg := fixture(t, true)
	ctx := t.Context()
	calls := 0
	unlock := func(context.Context, agestore.IdentitySource) ([]byte, error) {
		calls++
		return []byte("fixture password"), nil
	}
	writer, err := age.Open(ctx, cfg, unlock)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Search(ctx, credential.Query{}); err != credential.ErrLocked || calls != 0 {
		t.Fatal(err, calls)
	}
	key, err := writer.Put(ctx, credential.WriteEntry{Kind: credential.SSHKey, Path: "test"}, []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, callback := range []agestore.UnlockFunc{nil, func(context.Context, agestore.IdentitySource) ([]byte, error) {
		return nil, errors.New("sensitive detail")
	}, unlock} {
		keys, err := keystore.OpenConfigured(ctx, credential.BackendAge, cfg, callback)
		if err != nil {
			t.Fatal(err)
		}
		before := calls
		data, err := keys.KeyMaterial(ctx, key.Ref)
		keys.Close()
		if calls == before {
			if err != credential.ErrLocked || data != nil {
				t.Fatal("unsanitized error", err)
			}
		} else if err != nil || string(data) != "key" {
			t.Fatal("unlock", err)
		}
		clear(data)
	}
	if calls < 2 {
		t.Fatal("missing explicit unlock")
	}
	cfg.IdentityFiles = []string{*cfg.Store + "/sensitive detail"}
	if _, err := age.Open(ctx, cfg, nil); err == nil || strings.Contains(err.Error(), "sensitive detail") {
		t.Fatal("path disclosure", err)
	}
}
