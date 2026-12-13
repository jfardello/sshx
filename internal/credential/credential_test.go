package credential

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestSelectCredentialStoreUsesExplicitGopass(t *testing.T) {
	gopass := &recordingStore{}
	secretServiceCalls := 0

	store, err := Select(context.Background(),
		credentialBackendGopass,
		"linux",
		gopass,
		func(context.Context) (credentialStore, error) {
			secretServiceCalls++
			return &recordingStore{}, nil
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if store.store != gopass || store.backend != credentialBackendGopass {
		t.Fatal("explicit gopass did not select the gopass store")
	}
	if secretServiceCalls != 0 {
		t.Fatalf("Secret Service provider calls = %d, want 0", secretServiceCalls)
	}
}

func TestSelectCredentialStoreUsesAvailableSecretService(t *testing.T) {
	gopass := &recordingStore{}
	secretService := &recordingStore{}

	store, err := Select(context.Background(),
		credentialBackendAuto,
		"linux",
		gopass,
		func(context.Context) (credentialStore, error) {
			return secretService, nil
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if store.store != secretService || store.backend != credentialBackendSecretService {
		t.Fatal("auto did not select the available Secret Service store")
	}
}

func TestSelectCredentialStoreAutoUsesGopassOffLinux(t *testing.T) {
	gopass := &recordingStore{}
	providerCalls := 0

	store, err := Select(context.Background(),
		credentialBackendAuto,
		"darwin",
		gopass,
		func(context.Context) (credentialStore, error) {
			providerCalls++
			return &recordingStore{}, nil
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if store.store != gopass || store.backend != credentialBackendGopass {
		t.Fatalf("selection = %#v, want gopass", store)
	}
	if providerCalls != 0 {
		t.Fatalf("Secret Service provider calls = %d, want 0", providerCalls)
	}
}

func TestSelectCredentialStoreExplicitSecretServiceIgnoresAutoPlatformPolicy(t *testing.T) {
	secretService := &recordingStore{}
	providerCalls := 0

	store, err := Select(context.Background(),
		credentialBackendSecretService,
		"darwin",
		&recordingStore{},
		func(context.Context) (credentialStore, error) {
			providerCalls++
			return secretService, nil
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if store.store != secretService || store.backend != credentialBackendSecretService {
		t.Fatalf("selection = %#v, want Secret Service", store)
	}
	if providerCalls != 1 {
		t.Fatalf("Secret Service provider calls = %d, want 1", providerCalls)
	}
}

func TestSelectCredentialStoreAutoFallsBackOnlyWhenUnavailable(t *testing.T) {
	gopass := &recordingStore{}

	store, err := Select(context.Background(),
		credentialBackendAuto,
		"linux",
		gopass,
		func(context.Context) (credentialStore, error) {
			return nil, newCredentialBackendUnavailableError(
				credentialBackendSecretService,
				errors.New("session bus is unavailable"),
			)
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if store.store != gopass || store.backend != credentialBackendGopass {
		t.Fatal("auto did not fall back to gopass")
	}

	providerErr := errors.New("provider denied access")
	store, err = Select(context.Background(),
		credentialBackendAuto,
		"linux",
		gopass,
		func(context.Context) (credentialStore, error) {
			return nil, providerErr
		},
		nil,
	)
	if !errors.Is(err, providerErr) {
		t.Fatalf("error = %v, want provider error", err)
	}
	if store.store != nil {
		t.Fatal("auto selected a store after a non-unavailable provider error")
	}
}

func TestSelectCredentialStoreReportsUnavailableSecretService(t *testing.T) {
	store, err := Select(context.Background(),
		credentialBackendSecretService,
		"linux",
		&recordingStore{},
		nil,
		nil,
	)
	if store.store != nil {
		t.Fatal("unexpected Secret Service store")
	}
	if !isCredentialBackendUnavailable(err) {
		t.Fatalf("error = %v, want backend-unavailable error", err)
	}
	if !strings.Contains(err.Error(), "provider is not configured") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCredentialBackendUnavailableErrorUnwrapsCause(t *testing.T) {
	cause := errors.New("missing session bus")
	err := newCredentialBackendUnavailableError(credentialBackendSecretService, cause)

	if !errors.Is(err, cause) {
		t.Fatalf("error %v does not unwrap its cause", err)
	}
	if !isCredentialBackendUnavailable(err) {
		t.Fatalf("error %v was not classified as unavailable", err)
	}
}
