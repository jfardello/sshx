package agestore_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/jfardello/sshx/agestore"
)

func newAgeIdentity(t testing.TB) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPolicyOrderAndCanonicalization(t *testing.T) {
	ctx := t.Context()
	admin := newAgeIdentity(t).Recipient().String()
	member := newAgeIdentity(t).Recipient().String()
	extraAdmin := newAgeIdentity(t).Recipient().String()
	yaml := fmt.Sprintf(`version: 1
admins: [%s, %s]
rules:
  - id: private
    path: "^work/private/"
    recipients: [%s, %s]
  - id: work
    path: "^work/"
    recipients: [%s]
`, extraAdmin, admin, member, admin, member)
	policy, err := agestore.ParsePolicy(ctx, strings.NewReader(yaml))
	if err != nil {
		t.Fatal(err)
	}
	placement, err := policy.Match("work/private/é")
	want := []string{admin, extraAdmin, member}
	slices.Sort(want)
	if err != nil || placement.RuleID != "private" || !slices.Equal(placement.Recipients, want) {
		t.Fatalf("private placement = %+v, %v", placement, err)
	}
	placement.Recipients[0] = ""
	normal, err := policy.Match("work/readme")
	if err != nil || normal.RuleID != "work" || normal.Digest != placement.Digest {
		t.Fatalf("work placement = %+v, %v", normal, err)
	}
	if _, err := policy.Match("personal/note"); !errors.Is(err, agestore.ErrUnmatchedPath) {
		t.Fatalf("unmatched path: %v", err)
	}
	cfg := policy.Policy()
	slices.Reverse(cfg.Admins)
	slices.Reverse(cfg.Rules[0].Recipients)
	same, err := agestore.CompilePolicy(ctx, cfg)
	if err != nil || !bytes.Equal(policy.Canonical(), same.Canonical()) {
		t.Fatalf("canonicalization depends on recipient order: %v", err)
	}
	canonical := policy.Canonical()
	parsed, err := agestore.ParsePolicy(ctx, bytes.NewReader(canonical))
	if err != nil || parsed.Digest() != policy.Digest() {
		t.Fatalf("canonical policy round trip: %v", err)
	}
	cfg.Rules[0].Recipients[0] = ""
	canonical[0] = 0
	if policy.Policy().Rules[0].Recipients[0] == "" || policy.Canonical()[0] != '{' {
		t.Fatal("returned policy can mutate compiled policy")
	}
}

func TestPolicyRejectsInvalidInput(t *testing.T) {
	admin := newAgeIdentity(t).Recipient().String()
	base := fmt.Sprintf("version: 1\nadmins: [%s]\nrules: [{id: work, path: '^work/', recipients: []}]\n", admin)
	tests := []struct {
		name, input string
		want        error
	}{
		{"duplicate field", base + "admins: []\n", agestore.ErrInvalidFormat},
		{"duplicate admin", strings.Replace(base, admin, admin+", "+admin, 1), agestore.ErrInvalidFormat},
		{"duplicate member", strings.Replace(base, "recipients: []", "recipients: ["+admin+", "+admin+"]", 1), agestore.ErrInvalidFormat},
		{"duplicate rule", strings.Replace(base, "}]", "}, {id: work, path: x, recipients: []}]", 1), agestore.ErrInvalidFormat},
		{"missing admins", strings.Replace(base, "admins: ["+admin+"]\n", "", 1), agestore.ErrInvalidFormat},
		{"empty admins", strings.Replace(base, admin, "", 1), agestore.ErrInvalidFormat},
		{"unknown field", base + "extra: 1\n", agestore.ErrInvalidFormat},
		{"unknown version", strings.Replace(base, "version: 1", "version: 2", 1), agestore.ErrVersion},
		{"implicit number syntax", strings.Replace(base, "version: 1", "version: 0x1", 1), agestore.ErrInvalidFormat},
		{"string version", strings.Replace(base, "version: 1", "version: '1'", 1), agestore.ErrInvalidFormat},
		{"null", strings.Replace(base, "recipients: []", "recipients: null", 1), agestore.ErrInvalidFormat},
		{"invalid recipient", strings.Replace(base, admin, "ssh-ed25519", 1), agestore.ErrInvalidFormat},
		{"invalid regex", strings.Replace(base, "^work/", "[", 1), agestore.ErrInvalidFormat},
		{"traversal rule ID", strings.Replace(base, "id: work", "id: ../work", 1), agestore.ErrInvalidFormat},
		{"anchor", strings.Replace(base, "admins: [", "admins: &members [", 1), agestore.ErrInvalidFormat},
		{"merge", strings.Replace(base, "id: work", "<<: {id: work}", 1), agestore.ErrInvalidFormat},
		{"two documents", base + "---\n" + base, agestore.ErrInvalidFormat},
		{"conflict", "<<<<<<< ours\n" + base, agestore.ErrInvalidFormat},
		{"oversize", base + strings.Repeat(" ", agestore.MaxPolicyBytes), agestore.ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := agestore.ParsePolicy(t.Context(), strings.NewReader(tc.input)); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLogicalPath(t *testing.T) {
	for _, path := range []string{"work/a", "work/.env", "例/🚀"} {
		if err := agestore.ValidatePath(path); err != nil {
			t.Errorf("%q: %v", path, err)
		}
	}
	for _, path := range []string{"", "/absolute", "a//b", "a/", "a/../b", ".", "a/.", "a\\b", "a\x7fb", "a\xff", "C:/file"} {
		if !errors.Is(agestore.ValidatePath(path), agestore.ErrInvalidPath) {
			t.Errorf("accepted %q", path)
		}
	}
	if !errors.Is(agestore.ValidatePath(strings.Repeat("x", agestore.MaxPathBytes+1)), agestore.ErrTooLarge) {
		t.Fatal("accepted oversized path")
	}
}

func FuzzPolicy(f *testing.F) {
	admin := newAgeIdentity(f).Recipient().String()
	f.Add([]byte(fmt.Sprintf("version: 1\nadmins: [%s]\nrules: []\n", admin)))
	f.Add([]byte("version: 1\na: &a [*a]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := agestore.ParsePolicy(context.Background(), bytes.NewReader(data))
		if err != nil {
			return
		}
		next, err := agestore.ParsePolicy(t.Context(), bytes.NewReader(p.Canonical()))
		if err != nil || next.Digest() != p.Digest() {
			t.Fatalf("accepted policy has unstable canonical form: %v", err)
		}
	})
}

func TestPolicyRecipientAndRuleLimits(t *testing.T) {
	recipients := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = newAgeIdentity(t).Recipient().String()
		}
		return out
	}
	admins := recipients(agestore.MaxAdmins)
	members := recipients(agestore.MaxRuleRecipients)
	rules := []agestore.Rule{{ID: "notes", Path: "^notes/", Recipients: members}}
	ctx := t.Context()
	policy, err := agestore.CompilePolicy(ctx, agestore.Policy{Version: 1, Admins: admins, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	placement, err := policy.Match("notes/first")
	if err != nil || len(placement.Recipients) != agestore.MaxGroupRecipients {
		t.Fatalf("maximum recipient union: %d, %v", len(placement.Recipients), err)
	}
	_, _, payload := fixture()
	payload.RecipientDigest = placement.Digest
	payload.Data = make([]byte, agestore.MaxPayloadBytes)
	armored, err := agestore.EncryptPayload(ctx, payload, placement.Recipients)
	if err != nil || len(armored) > agestore.MaxArmoredPayload {
		t.Fatalf("armored payload with maximum recipients and data: %d bytes, %v", len(armored), err)
	}
	extra := newAgeIdentity(t).Recipient().String()
	for _, policy := range []agestore.Policy{
		{Version: 1, Admins: append(slices.Clone(admins), extra), Rules: rules},
		{Version: 1, Admins: admins, Rules: make([]agestore.Rule, agestore.MaxRules+1)},
		{Version: 1, Admins: admins, Rules: []agestore.Rule{
			{ID: "notes", Path: "^notes/", Recipients: append(slices.Clone(members), extra)},
		}},
	} {
		if _, err := agestore.CompilePolicy(ctx, policy); !errors.Is(err, agestore.ErrTooLarge) {
			t.Fatalf("policy count limit returned %v", err)
		}
	}
}
