package agestore_test

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jfardello/sshx/agestore"
)

func fixture() (agestore.Manifest, agestore.Catalog, agestore.Payload) {
	store, group, entry := agestore.NewID(), agestore.NewID(), agestore.NewID()
	ref := func() agestore.ObjectRef {
		return agestore.ObjectRef{ID: agestore.NewID(), Hash: agestore.Hash([]byte("fixture"))}
	}
	manifest := agestore.Manifest{Version: 1, StoreID: store, Generation: agestore.NewID(), Policy: ref(),
		Groups: []agestore.Group{{RuleID: "notes", GroupID: group, Catalog: ref()}}}
	metadata := map[string]string{"label": "📓"}
	recipientDigest := agestore.Hash([]byte("recipients"))
	catalog := agestore.Catalog{Version: 1, StoreID: store, GroupID: group, RecipientDigest: recipientDigest,
		Entries: []agestore.Entry{{ID: entry, Type: "example.note", Path: "notes/first", Metadata: metadata, Payload: ref()}}}
	payload := agestore.Payload{Version: 1, StoreID: store, GroupID: group, EntryID: entry, RecipientDigest: recipientDigest,
		Type: "example.note", Path: "notes/first", Metadata: metadata, Data: []byte{1}}
	return manifest, catalog, payload
}

func TestFormatsAndBindings(t *testing.T) {
	ctx := t.Context()
	m, c, p := fixture()
	mb, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cb, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	pb, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	gotM, err := agestore.ParseManifest(ctx, bytes.NewReader(mb))
	if err != nil || !reflect.DeepEqual(gotM, m) {
		t.Fatalf("manifest round trip: %v", err)
	}
	gotC, err := agestore.ParseCatalog(ctx, bytes.NewReader(cb))
	if err != nil || !reflect.DeepEqual(gotC, c) {
		t.Fatalf("catalog round trip: %v", err)
	}
	gotP, err := agestore.ParsePayload(ctx, bytes.NewReader(pb))
	if err != nil || !reflect.DeepEqual(gotP, p) {
		t.Fatalf("payload round trip: %v", err)
	}
	defer clear(gotP.Data)
	if err := gotP.CheckBinding(gotC, p.EntryID); err != nil {
		t.Fatal(err)
	}
	gotP.Metadata["label"] = "changed"
	if !errors.Is(gotP.CheckBinding(gotC, p.EntryID), agestore.ErrIntegrity) {
		t.Fatal("accepted substituted metadata")
	}
	m.Groups = append(m.Groups, m.Groups[0])
	if _, err := m.Marshal(); !errors.Is(err, agestore.ErrInvalidFormat) {
		t.Fatal("accepted duplicate group")
	}
	duplicate := c.Entries[0]
	duplicate.ID = agestore.NewID()
	duplicate.Payload.ID = agestore.NewID()
	c.Entries = append(c.Entries, duplicate)
	if _, err := c.Marshal(); !errors.Is(err, agestore.ErrInvalidFormat) {
		t.Fatal("accepted duplicate path")
	}
}

func TestStrictPayloadFields(t *testing.T) {
	_, _, payload := fixture()
	data, err := payload.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	base := string(data)
	tests := []struct {
		find, replace string
		want          error
	}{
		{`"version":1`, `"version":2`, agestore.ErrVersion},
		{`"version":1`, `"Version":1`, agestore.ErrInvalidFormat},
		{`"path":`, `"unknown":0,"path":`, agestore.ErrInvalidFormat},
		{`"path":`, `"path":"one","\u0070ath":`, agestore.ErrInvalidFormat},
		{`"data":"AQ=="`, `"data":null`, agestore.ErrInvalidFormat},
		{`,"data":"AQ=="`, "", agestore.ErrInvalidFormat},
		{`"data":"AQ=="`, `"data":"AR=="`, agestore.ErrInvalidFormat},
		{`"data":"AQ=="`, `"data":"AQ==\n"`, agestore.ErrInvalidFormat},
		{`"label":"📓"`, `"label":null`, agestore.ErrInvalidFormat},
		{`"label":"📓"`, `"label":"\ud800"`, agestore.ErrInvalidFormat},
		{`"label":"📓"`, `"label":"\ud83d\udcd3"`, nil},
		{`"label":"📓"`, `"label":"\\ud800"`, nil},
		{`"notes/first"`, `"notes/../outside"`, agestore.ErrInvalidPath},
		{string(payload.GroupID), "../other", agestore.ErrInvalidFormat},
		{base, base + " {}", agestore.ErrInvalidFormat},
	}
	for _, tc := range tests {
		if !strings.Contains(base, tc.find) {
			t.Fatalf("fixture missing %q", tc.find)
		}
		data := strings.Replace(base, tc.find, tc.replace, 1)
		result, err := agestore.ParsePayload(t.Context(), strings.NewReader(data))
		clear(result.Data)
		if !errors.Is(err, tc.want) {
			t.Errorf("replacement %q: got %v, want %v", tc.replace, err, tc.want)
		}
	}
}

func TestFormatLimits(t *testing.T) {
	ctx := t.Context()
	m, c, p := fixture()
	p.Data = make([]byte, agestore.MaxPayloadBytes)
	p.Path = strings.Repeat("x", agestore.MaxPathBytes)
	p.Metadata = map[string]string{"note": strings.Repeat("x", agestore.MaxMetadataBytes-len(`{"note":""}`))}
	data, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := agestore.ParsePayload(ctx, bytes.NewReader(data))
	if err != nil || len(got.Data) != agestore.MaxPayloadBytes {
		t.Fatalf("maximal payload did not round trip: %v", err)
	}
	clear(got.Data)
	p.Data = append(p.Data, 1)
	if _, err := p.Marshal(); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("raw payload limit: %v", err)
	}
	p.Data = nil
	p.Metadata["note"] = strings.Repeat("\x00", agestore.MaxMetadataBytes/2)
	if _, err := p.Marshal(); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("encoded metadata limit: %v", err)
	}
	m.Groups = make([]agestore.Group, agestore.MaxRules+1)
	if _, err := m.Marshal(); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("group limit: %v", err)
	}
	c.Entries = make([]agestore.Entry, agestore.MaxEntries+1)
	if _, err := c.Marshal(); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("entry limit: %v", err)
	}
	if _, err := agestore.ParseCatalog(ctx, strings.NewReader(strings.Repeat(" ", agestore.MaxCatalogBytes+1))); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("catalog bytes limit: %v", err)
	}
	if _, err := agestore.ParseManifest(ctx, strings.NewReader(strings.Repeat(" ", agestore.MaxManifestBytes+1))); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("manifest bytes limit: %v", err)
	}
	if _, err := agestore.ParsePayload(ctx, strings.NewReader(strings.Repeat(" ", agestore.MaxEnvelopeBytes+1))); !errors.Is(err, agestore.ErrTooLarge) {
		t.Fatalf("envelope bytes limit: %v", err)
	}
}

func FuzzFormats(f *testing.F) {
	m, c, p := fixture()
	for kind, marshal := range []func() ([]byte, error){m.Marshal, c.Marshal, p.Marshal} {
		data, err := marshal()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(kind), data)
		f.Add(uint8(kind), []byte(`{"version":1,"version":2}`))
	}
	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
		var marshal func() ([]byte, error)
		var err error
		input := bytes.NewReader(data)
		switch kind % 3 {
		case 0:
			var m agestore.Manifest
			m, err = agestore.ParseManifest(t.Context(), input)
			marshal = m.Marshal
		case 1:
			var c agestore.Catalog
			c, err = agestore.ParseCatalog(t.Context(), input)
			marshal = c.Marshal
		case 2:
			var p agestore.Payload
			p, err = agestore.ParsePayload(t.Context(), input)
			defer clear(p.Data)
			marshal = p.Marshal
		}
		if err == nil {
			data, err := marshal()
			clear(data)
			if err != nil && !errors.Is(err, agestore.ErrTooLarge) {
				t.Fatalf("parsed object failed to marshal: %v", err)
			}
		}
	})
}
