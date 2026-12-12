package agecrypto

import (
	"context"
	"errors"
	"testing"
)

func TestKDFSlotHonorsCancellation(t *testing.T) {
	ctx := t.Context()
	release, err := acquireKDF(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	waiting, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := acquireKDF(waiting); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller made it past occupied KDF gate: %v", err)
	}
}
