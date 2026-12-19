package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfardello/sshx/agestore"
)

func TestLifecycle(t *testing.T) {
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSharedStore(t *testing.T) {
	ctx := t.Context()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	root := filepath.Join(dir, "store")
	opts := agestore.Options{TrustDir: filepath.Join(dir, "trust")}
	check(t, os.Mkdir(opts.TrustDir, 0700))
	access := map[string]agestore.Access{}
	recipients := map[string]string{}
	for _, name := range []string{"admin", "alice", "bob", "carol"} {
		path := filepath.Join(dir, name)
		recipients[name], err = agestore.GenerateIdentityFile(ctx, root, path, agestore.IdentityOptions{Unencrypted: true})
		check(t, err)
		access[name] = agestore.Access{Identities: []agestore.IdentitySource{{Path: path}}}
	}
	policy := agestore.Policy{Version: agestore.Version, Admins: []string{recipients["admin"]}, Rules: []agestore.Rule{
		{ID: "production", Path: "^prod/", Recipients: []string{recipients["alice"], recipients["bob"]}},
		{ID: "development", Path: "^dev/", Recipients: []string{recipients["carol"]}},
	}}
	store, _, review, err := agestore.Init(ctx, root, policy, opts)
	check(t, err)
	check(t, store.AcceptPolicy(ctx, review))
	password := agestore.Entry{Path: "prod/private-name", Type: "example.password", Metadata: map[string]string{"target": "private-user@production.invalid"}}
	key := agestore.Entry{Path: "dev/hidden-key", Type: "example.key", Metadata: map[string]string{"target": "dev-user@development.invalid"}}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(private)
	check(t, err)
	raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	first, next := []byte("fixture-password-initial"), []byte("fixture-password-rotated")
	prod, err := store.Put(ctx, password, first, access["alice"], false)
	check(t, err)
	dev, err := store.Put(ctx, key, raw, access["carol"], false)
	check(t, err)
	manifest := filepath.Join(root, "manifest.json")
	old, err := os.ReadFile(manifest)
	check(t, err)
	_, err = store.Put(ctx, password, next, access["bob"], true)
	check(t, err)
	snap, err := store.Snapshot(ctx)
	check(t, err)
	for name, who := range access {
		list, err := snap.List(ctx, who)
		check(t, err)
		want := map[string][]byte{}
		if name != "carol" {
			want[password.Path] = next
		}
		if name == "admin" || name == "carol" {
			want[key.Path] = raw
		}
		if len(list.Entries) != len(want) || list.InaccessibleGroups != 2-len(want) {
			t.Fatalf("%s: wrong visibility", name)
		}
		for _, entry := range list.Entries {
			got, err := snap.Read(ctx, entry.Ref, who)
			check(t, err)
			if want[entry.Path] == nil || !bytes.Equal(got, want[entry.Path]) {
				t.Fatalf("%s: unexpected entry or contents", name)
			}
			delete(want, entry.Path)
		}
		if name != "admin" {
			hidden := dev.Ref
			if name == "carol" {
				hidden = prod.Ref
			}
			got, err := snap.Read(ctx, hidden, who)
			if got != nil || !errors.Is(err, agestore.ErrInaccessible) {
				t.Fatalf("%s: inaccessible reference returned %v", name, err)
			}
		}
	}
	report, err := store.Check(ctx, access["admin"])
	check(t, err)
	if report.CheckedGroups != 2 || report.CheckedPayloads != 2 || report.Orphans == nil || len(report.Orphans.Objects) < 2 {
		t.Fatal("expected two catalogs, two payloads and superseded objects")
	}
	scanGit(t, root, 4+len(report.Orphans.Objects), first, next, raw, der, private.Seed(), []byte("PRIVATE KEY"), []byte("AGE-SECRET-KEY-"),
		[]byte(password.Path), []byte(key.Path), []byte(password.Metadata["target"]), []byte(key.Metadata["target"]))

	// A policy pin invalidates neither old ciphertext nor a complete same-policy replay.
	check(t, os.WriteFile(manifest, old, 0600))
	if !errors.Is(snap.CheckValid(ctx), agestore.ErrStaleSnapshot) {
		t.Fatal("snapshot survived manifest replacement")
	}
	reopened, err := agestore.Open(ctx, root, opts)
	check(t, err)
	replayed, err := reopened.Snapshot(ctx)
	check(t, err)
	got, err := replayed.Read(ctx, prod.Ref, access["bob"])
	check(t, err)
	if !bytes.Equal(got, first) {
		t.Fatal("expected historical password after replay")
	}
}

func scanGit(t *testing.T, root string, wantObjects int, markers ...[]byte) {
	t.Helper()
	git := func(args ...string) []byte {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = root
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.Output()
		check(t, err)
		return out
	}
	git("init", "--quiet", "--template=")
	files := git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
	var objects, policies int
	var manifest bool
	for _, path := range strings.Split(strings.TrimSuffix(string(files), "\x00"), "\x00") {
		data, err := os.ReadFile(filepath.Join(root, path))
		check(t, err)
		switch {
		case path == "manifest.json":
			manifest = true
		case strings.HasPrefix(path, "policies/"):
			policies++
		case strings.HasPrefix(path, "objects/"):
			if !bytes.HasPrefix(data, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
				t.Fatal("expected an armored age object")
			}
			objects++
		case path == "manifest.json.lock":
			t.Fatal("writer lock visible to Git")
		}
		for _, marker := range markers {
			encoded := []byte(base64.RawStdEncoding.EncodeToString(marker))
			for _, value := range [][]byte{marker, encoded} {
				if bytes.Contains(data, value) || bytes.Contains([]byte(path), value) {
					t.Fatal("Git-visible store leaked a fixture secret or private metadata")
				}
			}
		}
	}
	// Include superseded objects, not just the two current payloads and catalogs.
	if !manifest || policies == 0 || objects != wantObjects {
		t.Fatal("incomplete Git-visible store scan")
	}
}
