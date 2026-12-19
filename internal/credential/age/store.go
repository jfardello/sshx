// Package age adapts a single explicitly configured age repository to sshx.
package age

import (
	"bytes"
	"context"
	"errors"

	"github.com/jfardello/sshx/agestore"
	"github.com/jfardello/sshx/internal/config"
	"github.com/jfardello/sshx/internal/credential"
)

// Store is scoped to one job. Reopen after mutation to see the new snapshot.
type Store struct {
	repo     *agestore.Store
	snapshot *agestore.Snapshot
	access   agestore.Access
}

var _ credential.WritableStore = (*Store)(nil)
var _ credential.SnapshotStore = (*Store)(nil)

// Open never prompts. Passing unlock explicitly authorizes interaction for
// key and write operations. Password operations also require caller opt-in.
func Open(ctx context.Context, cfg config.AgeOverrides, unlock agestore.UnlockFunc) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Store == nil || len(cfg.IdentityFiles) == 0 {
		return nil, errors.New("age requires age.store and age.identity-files")
	}
	trust, err := config.AgeTrustDir()
	if err != nil {
		return nil, err
	}
	repo, err := agestore.Open(ctx, *cfg.Store, agestore.Options{TrustDir: trust})
	if err != nil {
		return nil, sanitize(err)
	}
	snapshot, err := repo.Snapshot(ctx)
	if err != nil {
		return nil, sanitize(err)
	}
	return &Store{repo: repo, snapshot: snapshot, access: Access(cfg, unlock)}, nil
}

// Access maps ordered sources for both provider and management operations.
func Access(cfg config.AgeOverrides, unlock agestore.UnlockFunc) agestore.Access {
	access := agestore.Access{Unlock: unlock}
	for _, path := range cfg.IdentityFiles {
		access.Identities = append(access.Identities, agestore.IdentitySource{Path: path})
	}
	return access
}

func (s *Store) Close() error { return nil }

func (s *Store) Complete(ctx context.Context, use func() error) error {
	return sanitize(s.snapshot.Complete(ctx, use))
}

func (s *Store) readAccess(interactive bool) agestore.Access {
	a := s.access
	if !interactive {
		a.Unlock = nil
	}
	return a
}

func reference(ref agestore.Ref) credential.Ref {
	return credential.Ref{Backend: credential.BackendAge, Collection: string(ref.StoreID), ID: string(ref.EntryID)}
}

func (s *Store) exact(ref credential.Ref) (agestore.Ref, error) {
	id := agestore.ID(ref.ID)
	if ref.Backend != credential.BackendAge || ref.Collection != string(s.snapshot.StoreID()) || !id.Valid() {
		return agestore.Ref{}, credential.ErrReference
	}
	return agestore.Ref{StoreID: s.snapshot.StoreID(), EntryID: id}, nil
}

func (s *Store) Search(ctx context.Context, q credential.Query) ([]credential.Ref, error) {
	if q.Collection != "" && q.Collection != string(s.snapshot.StoreID()) {
		return nil, credential.ErrReference
	}
	listing, err := s.snapshot.List(ctx, s.readAccess(q.AllowInteraction))
	if err != nil {
		return nil, sanitize(err)
	}
	var refs []credential.Ref
	for _, item := range listing.Entries {
		if item.Type != string(credential.Password) {
			continue
		}
		ref := reference(item.Ref)
		ref.Label = item.Path
		ref.Attributes = map[string]string{"sshx.target": item.Metadata["sshx.target"]}
		ref.Target, err = credential.Target(ref, "")
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	if len(refs) == 0 && listing.Locked {
		return nil, credential.ErrLocked
	}
	return refs, nil
}

func (s *Store) read(ctx context.Context, ref credential.Ref, kind credential.EntryKind, access agestore.Access) ([]byte, error) {
	exact, err := s.exact(ref)
	if err != nil {
		return nil, err
	}
	data, err := s.snapshot.ReadTyped(ctx, exact, string(kind), access)
	if err != nil {
		return nil, sanitize(err)
	}
	if kind == credential.Password && !validPassword(data) {
		clear(data)
		return nil, credential.ErrRead
	}
	return data, nil
}

func validPassword(data []byte) bool { return len(data) > 0 && !bytes.ContainsAny(data, "\x00\r\n") }

func (s *Store) Secret(ctx context.Context, ref credential.Ref, opts credential.ReadOptions) ([]byte, error) {
	return s.read(ctx, ref, credential.Password, s.readAccess(opts.AllowInteraction))
}

func (s *Store) KeyMaterial(ctx context.Context, ref credential.Ref) ([]byte, error) {
	return s.read(ctx, ref, credential.SSHKey, s.access)
}

func (s *Store) Put(ctx context.Context, in credential.WriteEntry, data []byte) (credential.WriteResult, error) {
	entry := agestore.Entry{Path: in.Path, Type: string(in.Kind), Metadata: map[string]string{}}
	switch in.Kind {
	case credential.Password:
		entry.Metadata["sshx.target"] = in.Target
		if _, err := credential.Target(credential.Ref{Backend: credential.BackendAge, Attributes: entry.Metadata}, ""); err != nil || !validPassword(data) {
			return credential.WriteResult{}, credential.ErrReference
		}
	case credential.SSHKey:
		if in.Target != "" || len(data) == 0 {
			return credential.WriteResult{}, credential.ErrReference
		}
	default:
		return credential.WriteResult{}, credential.ErrReference
	}
	return result(s.repo.Put(ctx, entry, data, s.access, in.Replace))
}

func (s *Store) Delete(ctx context.Context, ref credential.Ref) (credential.WriteResult, error) {
	exact, err := s.exact(ref)
	if err != nil {
		return credential.WriteResult{}, err
	}
	return result(s.repo.Delete(ctx, exact, s.access))
}

func result(r agestore.MutationResult, err error) (credential.WriteResult, error) {
	var out credential.WriteResult
	if r.State != agestore.Unchanged {
		out.Published = true
		out.DurabilityUncertain = r.State == agestore.PublishedDurabilityUncertain
		out.Ref = reference(r.Ref)
	}
	return out, sanitize(err)
}

func sanitize(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, agestore.ErrLocked), errors.Is(err, agestore.ErrPassphrase), errors.Is(err, agestore.ErrInaccessible):
		return credential.ErrLocked
	case errors.Is(err, agestore.ErrStaleSnapshot), errors.Is(err, agestore.ErrConflict):
		return credential.ErrProviderChanged
	case errors.Is(err, agestore.ErrTooLarge):
		return credential.ErrTooLarge
	case errors.Is(err, agestore.ErrNotFound), errors.Is(err, agestore.ErrInvalidPath):
		return credential.ErrReference
	}
	// Preserve only fixed, actionable diagnostics, never the underlying error chain.
	for _, known := range []error{agestore.ErrTrust, agestore.ErrUntrusted, agestore.ErrBusy, agestore.ErrAdminRequired, agestore.ErrExists, agestore.ErrUnmatchedPath} {
		if errors.Is(err, known) {
			return known
		}
	}
	return credential.ErrRead
}

// RegistrationKey resolves a logical path once. Subsequent reads use only IDs.
func (s *Store) RegistrationKey(ctx context.Context, path string) (credential.Ref, []byte, error) {
	ref, data, err := s.snapshot.ReadTypedPath(ctx, path, string(credential.SSHKey), s.access)
	if err != nil {
		return credential.Ref{}, nil, sanitize(err)
	}
	return reference(ref), data, nil
}
