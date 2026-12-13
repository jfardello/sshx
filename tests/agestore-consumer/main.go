// The smoke consumer can run with go run . from this separate module.
package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"

	"github.com/jfardello/sshx/agestore"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	dir, err := os.MkdirTemp("", "agestore-consumer-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	root := filepath.Join(dir, "store")
	adminPath, readerPath := filepath.Join(dir, "admin"), filepath.Join(dir, "reader")
	opts := agestore.IdentityOptions{Unencrypted: true}
	admin, err := agestore.GenerateIdentityFile(ctx, root, adminPath, opts)
	if err != nil {
		return err
	}
	reader, err := agestore.GenerateIdentityFile(ctx, root, readerPath, opts)
	if err != nil {
		return err
	}
	policy := agestore.Policy{
		Version: agestore.Version,
		Admins:  []string{admin},
		Rules:   []agestore.Rule{{ID: "notes", Path: "^notes/", Recipients: []string{reader}}},
	}
	options := agestore.Options{TrustDir: filepath.Join(dir, "trust")}
	if err := os.Mkdir(options.TrustDir, 0700); err != nil {
		return err
	}
	store, initResult, review, err := agestore.Init(ctx, root, policy, options)
	if err != nil {
		return err
	}
	if initResult.State != agestore.Published {
		return errors.New("initialization was not published")
	}
	// The example owns both identities and knows the policy it expects.
	expected, err := agestore.CompilePolicy(ctx, policy)
	if err != nil {
		return err
	}
	if review.Pin.Digest != expected.Digest() {
		return errors.New("unexpected initial policy")
	}
	if err := store.AcceptPolicy(ctx, review); err != nil {
		return err
	}
	store, err = agestore.Open(ctx, root, options)
	if err != nil {
		return err
	}
	path := "notes/example"
	secret := []byte("example")
	defer clear(secret)
	entry := agestore.Entry{Path: path, Type: "example.note", Metadata: map[string]string{"label": "example"}}
	adminAccess := agestore.Access{Identities: []agestore.IdentitySource{{Path: adminPath}}}
	added, err := store.Put(ctx, entry, secret, adminAccess, false)
	if err != nil {
		return err
	}
	snapshot, err := store.Snapshot(ctx)
	if err != nil {
		return err
	}
	access := agestore.Access{Identities: []agestore.IdentitySource{{Path: readerPath}}}
	list, err := snapshot.List(ctx, access)
	if err != nil {
		return err
	}
	want := added.Ref
	if len(list.Entries) != 1 || list.Entries[0].Ref != want || list.Entries[0].Path != path ||
		list.Entries[0].Type != entry.Type || list.Entries[0].Metadata["label"] != "example" || list.InaccessibleGroups != 0 {
		return errors.New("public API returned unexpected metadata")
	}
	ref, err := snapshot.ResolvePath(ctx, path, access)
	if err != nil {
		return err
	}
	result, err := snapshot.Read(ctx, ref, access)
	if err != nil {
		return err
	}
	defer clear(result)
	if ref != want || !bytes.Equal(secret, result) {
		return errors.New("public API round trip changed the entry")
	}
	replacement := []byte("revised")
	defer clear(replacement)
	replaced, err := store.Put(ctx, entry, replacement, access, true)
	if err != nil {
		return err
	}
	if replaced.Ref != ref || !errors.Is(snapshot.CheckValid(ctx), agestore.ErrStaleSnapshot) {
		return errors.New("replacement changed the reference or left a stale snapshot valid")
	}
	current, err := store.Snapshot(ctx)
	if err != nil {
		return err
	}
	data, err := current.Read(ctx, ref, adminAccess)
	if err != nil {
		return err
	}
	defer clear(data)
	if !bytes.Equal(data, replacement) {
		return errors.New("replacement did not reach the administrator")
	}
	// Removing the reader changes both the catalog and payload recipients.
	policy.Rules[0].Recipients = nil
	_, change, err := store.ApplyPolicy(ctx, policy, adminAccess)
	if err != nil {
		return err
	}
	expected, err = agestore.CompilePolicy(ctx, policy)
	if err != nil {
		return err
	}
	if !change.Changed || change.Pin.Digest != expected.Digest() || change.PreviousDigest != review.Pin.Digest {
		return errors.New("unexpected policy change")
	}
	if err := store.AcceptPolicy(ctx, change); err != nil {
		return err
	}
	report, err := store.Check(ctx, access)
	if err != nil {
		return err
	}
	if report.InaccessibleGroups != 1 || report.CheckedPayloads != 0 {
		return errors.New("removed reader retained access")
	}
	report, err = store.Check(ctx, adminAccess)
	if err != nil {
		return err
	}
	if report.CheckedPayloads != 1 || report.InaccessibleGroups != 0 {
		return errors.New("administrator could not check the migrated entry")
	}
	if _, err := store.Delete(ctx, ref, adminAccess); err != nil {
		return err
	}
	current, err = store.Snapshot(ctx)
	if err != nil {
		return err
	}
	list, err = current.List(ctx, adminAccess)
	if err != nil {
		return err
	}
	if len(list.Entries) != 0 {
		return errors.New("deleted entry still visible")
	}
	return nil
}
