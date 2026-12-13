package credential

import "context"

// SnapshotStore lets a signing job validate its result under the same
// publication gate as the read. The callback must be short and nonblocking.
type SnapshotStore interface {
	KeyStore
	Complete(context.Context, func() error) error
}

type EntryKind string

const (
	Password EntryKind = "sshx.secret"
	SSHKey   EntryKind = "sshx.ssh-key"
)

type WriteEntry struct {
	Kind    EntryKind
	Path    string
	Target  string
	Replace bool
}

// WriteResult remains meaningful on error. Never retry a published change.
type WriteResult struct {
	Ref                 Ref
	Published           bool
	DurabilityUncertain bool
}

// WritableStore is optional. Paths are creation inputs, never read/delete IDs.
type WritableStore interface {
	BackendStore
	Put(context.Context, WriteEntry, []byte) (WriteResult, error)
	Delete(context.Context, Ref) (WriteResult, error)
}
