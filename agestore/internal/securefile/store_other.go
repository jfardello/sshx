//go:build !linux && !darwin

package securefile

import "os"

type StoreDir struct{}

func OpenStore(_ string) (*StoreDir, error) { return nil, ErrUnsupported }

func (*StoreDir) Close() error { return nil }

func (*StoreDir) Stat() (os.FileInfo, error) { return nil, ErrUnsupported }

func (*StoreDir) OpenFile(_, _ string) (*os.File, error) { return nil, ErrUnsupported }
