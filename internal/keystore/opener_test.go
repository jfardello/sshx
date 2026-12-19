package keystore

import (
	"context"
	"testing"

	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/credential"
)

func TestOpenRejectsFallbackAndSupportsGopass(t *testing.T) {
	if _, err := Open(context.Background(), credential.BackendAuto); err == nil {
		t.Fatal("automatic backend fallback accepted")
	}
	store, err := Open(context.Background(), credential.BackendGopass)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestConfiguredOpenerNeverFallsBack(t *testing.T) {
	cfg := config.AgeOverrides{IdentityFiles: []string{"invalid"}}
	for _, backend := range []credential.Backend{credential.BackendAuto, credential.BackendAge, "unknown"} {
		if store, err := OpenConfigured(t.Context(), backend, cfg, nil); store != nil || err == nil {
			t.Fatal("unexpected fallback", backend)
		}
	}
	store, err := OpenConfigured(t.Context(), credential.BackendGopass, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, ok := store.(credential.WritableStore); ok {
		t.Fatal("unexpected write support")
	}
}
