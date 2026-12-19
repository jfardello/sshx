//go:build !linux && !darwin

package securefile

import (
	"context"
	"os"
)

type StoreDir struct{}

func OpenStore(_ string) (*StoreDir, error) { return nil, ErrUnsupported }

func (*StoreDir) Close() error { return nil }

func (*StoreDir) Stat() (os.FileInfo, error) { return nil, ErrUnsupported }

func (*StoreDir) OpenFile(_, _ string) (*os.File, error) { return nil, ErrUnsupported }

func CreateStore(string) (*StoreDir, error)                                    { return nil, ErrUnsupported }
func (*StoreDir) Lock(bool) (*os.File, error)                                  { return nil, ErrUnsupported }
func (*StoreDir) ValidGate(*os.File) bool                                      { return false }
func (*StoreDir) Exists(string) (bool, error)                                  { return false, ErrUnsupported }
func (*StoreDir) EnsureDir(string) error                                       { return ErrUnsupported }
func (*StoreDir) VisitNames(context.Context, string, func(string) error) error { return ErrUnsupported }
func (*StoreDir) Publish(context.Context, string, string, []byte, bool, Stage, func() error) (bool, error) {
	return false, ErrUnsupported
}

func OpenTrust(string, string) (*StoreDir, error) { return nil, ErrUnsupported }
