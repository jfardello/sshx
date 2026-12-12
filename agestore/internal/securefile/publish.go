package securefile

import "errors"

var ErrBusy = errors.New("store publication lock busy")

// Stage identifies a filesystem operation for per-transaction fault injection.
type Stage func(operation string) error

const LockName = "manifest.json.lock"
