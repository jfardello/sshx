package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/credential"
	"github.com/jfardello/sshx/internal/credential/age"
	"github.com/jfardello/sshx/internal/promptzenity"
	"golang.org/x/crypto/ssh"
)

func TestAgeAgentFreshSigning(t *testing.T) {
	ctx := t.Context()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", dir)
	trust, err := config.AgeTrustDir()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(trust, 0700); err != nil {
		t.Fatal(err)
	}
	root, key := filepath.Join(dir, "store"), filepath.Join(dir, "identity")
	admin, err := agestore.GenerateIdentityFile(ctx, root, key, agestore.IdentityOptions{Passphrase: []byte("outer")})
	if err != nil {
		t.Fatal(err)
	}
	repo, _, review, err := agestore.Init(ctx, root, agestore.Policy{Version: 1, Admins: []string{admin}, Rules: []agestore.Rule{{ID: "all", Path: "^"}}}, agestore.Options{TrustDir: trust})
	if err != nil {
		t.Fatal(err)
	}
	if err = repo.AcceptPolicy(ctx, review); err != nil {
		t.Fatal(err)
	}
	cfg := config.AgeOverrides{Store: &root, IdentityFiles: []string{key}}
	access := age.Access(cfg, func(context.Context, agestore.IdentitySource) ([]byte, error) { return []byte("outer"), nil })
	host := bindingSigner(t)
	record, raw := policyRecord(t, host.PublicKey())
	priv, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("inner"))
	if err != nil {
		t.Fatal(err)
	}
	entry := agestore.Entry{Path: "team/key", Type: "sshx.ssh-key", Metadata: map[string]string{}}
	result, err := repo.Put(ctx, entry, pem.EncodeToMemory(block), access, false)
	if err != nil {
		t.Fatal(err)
	}
	record.Backend = credential.BackendAge
	record.Collection, record.Reference = string(result.Ref.StoreID), string(result.Ref.EntryID)
	for _, bad := range []string{"", "team/key", "ABCDEF"} {
		invalid := record
		invalid.Reference = bad
		if _, err := parseAgentRegistry(policyJSON(t, invalid)); err == nil {
			t.Fatal("bad entry ID accepted")
		}
		invalid = record
		invalid.Collection = bad
		if _, err := parseAgentRegistry(policyJSON(t, invalid)); err == nil {
			t.Fatal("bad store ID accepted")
		}
	}
	pub := policyPublic(t, record)
	data := authData(pub, nil, pub.Type())
	a, _ := policyConnection(t, record, nil, host)
	server := &agentServer{keys: a.keys}
	if err = server.SetCacheTTL(time.Minute); err != nil {
		t.Fatal(err)
	}
	opens := 0
	server.SetAgeStoreOpener(func(ctx context.Context, ask func(context.Context, int) ([]byte, error)) (credential.KeyStore, error) {
		opens++
		var unlock agestore.UnlockFunc
		if ask != nil {
			unlock = func(ctx context.Context, _ agestore.IdentitySource) ([]byte, error) { return ask(ctx, 1) }
		}
		return age.Open(ctx, cfg, unlock)
	})
	if _, err = a.List(); err != nil || opens != 0 {
		t.Fatal("listing opened age", err)
	}
	if _, err = a.Sign(pub, []byte("wrong destination")); err == nil || opens != 0 {
		t.Fatal("unauthorized read")
	}
	if _, err = a.Sign(pub, data); err == nil {
		t.Fatal("missing helper accepted")
	}
	calls := 0
	cancel, change := true, false
	var returned [][]byte
	a.keys.prompt = &agentPrompter{ask: func(ctx context.Context, r agentPromptRequest) ([]byte, error) {
		calls++
		if cancel {
			return nil, context.Canceled
		}
		if r.Destination.Username != "alice" {
			t.Fatal("lost destination")
		}
		pass := "outer"
		switch r.Operation {
		case "age-unlock":
			if r.Version != 3 || r.IdentityIndex != 1 {
				t.Fatal("invalid unlock context")
			}
		case "passphrase":
			if r.Version != 1 || r.IdentityIndex != 0 {
				t.Fatal("wrong inner protocol")
			}
			pass = "inner"
			if change {
				_, wrong := testAgentKey(t)
				if _, err := repo.Put(ctx, entry, wrong, access, true); err != nil {
					t.Fatal(err)
				}
			}
		default:
			t.Fatal("unexpected operation")
		}
		input, _ := json.Marshal(r)
		var output bytes.Buffer
		if err := promptzenity.Serve(ctx, bytes.NewReader(input), &output, wireDialogs{approve: true, password: []byte(pass)}); err != nil {
			t.Fatal(err)
		}
		if r.Version == 3 {
			replay := bytes.Replace(output.Bytes(), []byte(`"version":3`), []byte(`"version":1`), 1)
			if _, err := decodeAgentPrompt(replay, r); err == nil {
				t.Fatal("v1 response accepted")
			}
		}
		b, err := decodeAgentPrompt(output.Bytes(), r)
		returned = append(returned, b)
		return b, err
	}}
	if _, err = a.Sign(pub, data); err == nil || calls != 1 {
		t.Fatal("cancellation ignored")
	}
	cancel = false
	for i := 0; i < 2; i++ {
		sig, err := a.Sign(pub, data)
		if err != nil || pub.Verify(data, sig) != nil {
			t.Fatal("signing failed", err)
		}
	}
	if calls != 5 || opens != 4 || len(a.keys.cache.entries) != 0 {
		t.Fatal("unexpected caching", opens, calls)
	}
	for _, pass := range returned {
		if !bytes.Equal(pass, make([]byte, len(pass))) {
			t.Fatal("retained passphrase")
		}
	}
	change = true
	if sig, err := a.Sign(pub, data); err == nil || sig != nil || calls != 7 {
		t.Fatal("stale signature escaped", calls)
	}
	if sig, err := a.Sign(pub, data); err == nil || sig != nil {
		t.Fatal("wrong key accepted")
	}
	record.Collection = string(agestore.NewID())
	other, _ := policyConnection(t, record, nil, host)
	other.keys.openAge = a.keys.openAge
	other.keys.prompt = a.keys.prompt
	before := calls
	if _, err := other.Sign(pub, data); err == nil || calls != before {
		t.Fatal("wrong store prompted or signed")
	}
}
