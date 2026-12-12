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
	root, identity := filepath.Join(dir, "store"), filepath.Join(dir, "identity")
	recipient, err := agestore.GenerateIdentityFile(ctx, root, identity, agestore.IdentityOptions{Unencrypted: true})
	if err != nil {
		return err
	}
	policy, err := agestore.CompilePolicy(ctx, agestore.Policy{
		Version: agestore.Version,
		Admins:  []string{recipient},
		Rules:   []agestore.Rule{{ID: "notes", Path: "^notes/"}},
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
		Metadata: map[string]string{}, RecipientDigest: placement.Digest, Data: secret,
	}
	armored, err := agestore.EncryptPayload(ctx, payload, placement.Recipients)
	if err != nil {
		return err
	}
	access := agestore.Access{StoreRoot: root, Identities: []agestore.IdentitySource{{Path: identity}}}
	result, err := agestore.DecryptPayload(ctx, bytes.NewReader(armored), agestore.Hash(armored), access)
	if err != nil {
		return err
	}
	defer clear(result.Data)
	if !bytes.Equal(secret, result.Data) || result.EntryID != payload.EntryID || result.Type != payload.Type {
		return errors.New("public API round trip changed the entry")
	}
	return nil
}
