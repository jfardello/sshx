// Package securefile handles identity files independently of sshx's storage.
package securefile

import "errors"

var (
	ErrUnsafe      = errors.New("unsafe identity path")
	ErrExists      = errors.New("identity file exists")
	ErrIO          = errors.New("identity file operation failed")
	ErrUnsupported = errors.New("secure identity files unsupported")
)
