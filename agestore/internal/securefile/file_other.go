//go:build !linux && !darwin

package securefile

import (
	"context"
	"os"
)

func Open(_, _ string) (*os.File, error) { return nil, ErrUnsupported }

func Create(_ context.Context, _, _ string, _ []byte) error { return ErrUnsupported }
