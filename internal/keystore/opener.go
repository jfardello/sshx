package keystore

import (
	"context"
	"errors"
	"io"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/credential"
	"github.com/jfardello/sshx/internal/credential/age"
	"github.com/jfardello/sshx/internal/credential/gopass"
	"github.com/jfardello/sshx/internal/credential/secretservice"
)

var errUnsupportedBackend = errors.New("unsupported key credential backend")

// Open creates one exact, non-fallback key-material store for a signing job.
func Open(ctx context.Context, backend credential.Backend) (credential.KeyStore, error) {
	switch backend {
	case credential.BackendGopass:
		return gopass.New(io.Discard), nil
	case credential.BackendSecretService:
		return secretservice.New(ctx)
	default:
		return nil, errUnsupportedBackend
	}
}

// OpenConfigured binds age reads and credential.SnapshotStore.Complete to
// one snapshot. A nil unlock forbids interaction. Other backends ignore age.
func OpenConfigured(ctx context.Context, backend credential.Backend, cfg config.AgeOverrides, unlock agestore.UnlockFunc) (credential.KeyStore, error) {
	if backend != credential.BackendAge {
		return Open(ctx, backend)
	}
	store, err := age.Open(ctx, cfg, unlock)
	if err != nil {
		return nil, err
	}
	return store, nil
}
