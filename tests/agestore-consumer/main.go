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
	policy, err := agestore.CompilePolicy(ctx, agestore.Policy{
		Version: agestore.Version,
		Admins:  []string{admin},
		Rules:   []agestore.Rule{{ID: "notes", Path: "^notes/", Recipients: []string{reader}}},
	})
	if err != nil {
		return err
	}
	path := "notes/example"
	placement, err := policy.Match(path)
	if err != nil {
		return err
	}
	secret := []byte("example")
	defer clear(secret)
	payload := agestore.Payload{
		Version: agestore.Version, StoreID: agestore.NewID(), GroupID: agestore.NewID(),
		EntryID: agestore.NewID(), Path: path, Type: "example.note",
		Metadata: map[string]string{"label": "example"}, RecipientDigest: placement.Digest, Data: secret,
	}
	if err := writeFixture(ctx, root, policy, placement, payload); err != nil {
		return err
	}

	// Pin the policy we created. Other consumers can use InspectPolicy to
	// present the public policy to their user before obtaining acceptance.
	pin := agestore.PolicyPin{StoreID: payload.StoreID, Digest: policy.Digest()}
	store, err := agestore.Open(ctx, root, agestore.Options{AcceptedPolicy: pin})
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
	want := agestore.Ref{StoreID: payload.StoreID, EntryID: payload.EntryID}
	if len(list.Entries) != 1 || list.Entries[0].Ref != want || list.Entries[0].Path != path ||
		list.Entries[0].Type != payload.Type || list.Entries[0].Metadata["label"] != "example" || list.InaccessibleGroups != 0 {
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
	return snapshot.CheckValid(ctx)
}

// Fixture assembly writes the v1 layout in a disposable directory. Store
// transactions will replace this when the public mutation API is available.
func writeFixture(ctx context.Context, root string, policy *agestore.CreationPolicy, placement agestore.Placement, payload agestore.Payload) error {
	objects, policies := filepath.Join(root, "objects"), filepath.Join(root, "policies")
	for _, dir := range []string{root, objects, policies} {
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	write := func(directory, suffix string, data []byte) (agestore.ObjectRef, error) {
		id := agestore.NewID()
		err := os.WriteFile(filepath.Join(directory, string(id)+suffix), data, 0600)
		return agestore.ObjectRef{ID: id, Hash: agestore.Hash(data)}, err
	}
	payloadBytes, err := agestore.EncryptPayload(ctx, payload, placement.Recipients)
	if err != nil {
		return err
	}
	payloadRef, err := write(objects, ".age", payloadBytes)
	if err != nil {
		return err
	}
	catalog := agestore.Catalog{
		Version: agestore.Version, StoreID: payload.StoreID, GroupID: payload.GroupID, RecipientDigest: placement.Digest,
		Entries: []agestore.Entry{{
			ID: payload.EntryID, Type: payload.Type, Path: payload.Path, Metadata: payload.Metadata, Payload: payloadRef,
		}},
	}
	catalogBytes, err := agestore.EncryptCatalog(ctx, catalog, placement.Recipients)
	if err != nil {
		return err
	}
	catalogRef, err := write(objects, ".age", catalogBytes)
	if err != nil {
		return err
	}
	policyRef, err := write(policies, ".yaml", policy.Canonical())
	if err != nil {
		return err
	}
	manifest, err := (agestore.Manifest{
		Version: agestore.Version, StoreID: payload.StoreID, Generation: agestore.NewID(), Policy: policyRef,
		Groups: []agestore.Group{{RuleID: placement.RuleID, GroupID: payload.GroupID, Catalog: catalogRef}},
	}).Marshal()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, "manifest.json"), manifest, 0600)
}
