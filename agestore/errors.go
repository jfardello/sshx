package agestore

import (
	"errors"

	"github.com/jfardello/sshx/agestore/internal/format"
)

var (
	ErrAdminRequired   = errors.New("current age store administrator identity required")
	ErrTrust           = errors.New("invalid or unavailable local age store trust state")
	ErrTrustDurability = errors.New("policy acceptance published but durability uncertain")
	ErrBusy            = errors.New("age store publication lock busy")
	ErrConflict        = errors.New("age store changed during mutation")
	ErrInvalidFormat   = format.ErrInvalidFormat
	ErrVersion         = errors.New("unsupported age store format version")
	ErrInvalidPath     = errors.New("invalid age store logical path")
	ErrTooLarge        = format.ErrTooLarge
	ErrUnmatchedPath   = errors.New("no creation rule matches the path")
	ErrLocked          = errors.New("encrypted age identity requires an unlock callback")
	ErrIdentity        = errors.New("invalid or unsafe age identity")
	ErrPassphrase      = errors.New("age identity passphrase rejected or unavailable")
	ErrWorkFactor      = errors.New("age identity exceeds the scrypt work limit")
	ErrInaccessible    = errors.New("no supplied age identity can decrypt this object")
	ErrIntegrity       = errors.New("age store object integrity check failed")
	ErrIO              = errors.New("age store I/O operation failed")
	ErrExists          = errors.New("age store entry or file already exists")
	ErrUnsupported     = errors.New("secure age store files are unsupported on this platform")
	ErrUntrusted       = errors.New("age store policy has not been accepted")
	ErrStaleSnapshot   = errors.New("age store snapshot is stale")
	ErrNotFound        = errors.New("age store entry not found")
)
