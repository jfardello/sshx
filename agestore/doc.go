// Package agestore provides the experimental version 1 formats, creation rules,
// encryption and identity handling for an age store. Policy is strict YAML
// with version, admins and ordered rules (id, path regexp and recipients).
// Manifests and authenticated envelopes are JSON. Policy and recipient
// digests are computed from canonical JSON. Applications define the type
// and metadata for entries, which hold opaque bytes.
//
// Callers choose store and identity paths and supply any interaction explicitly.
// Protect generated identity bytes and decrypted payloads, and clear them when
// finished. The library clears mutable secret buffers it owns. Go strings,
// encoding and parser allocations, age objects and upstream buffers cannot
// reliably be erased. The library serializes scrypt work within the process.
// Cancellation prevents new work and suppresses canceled results. An upstream
// scrypt call already in progress runs to completion. Version 1 uses X25519,
// which provides classical security without post-quantum resistance.
//
// A store uses manifest.json as its active index, policies/<id>.yaml for
// immutable public policies, and objects/<id>.age for immutable armored
// catalogs and payloads. Each object name uses a fresh opaque ID.
// Policy can be inspected without identities. Opening a snapshot for reads
// requires an explicit policy pin for that store ID. Snapshot.List decrypts
// catalogs for metadata, and Snapshot.Read resolves an exact Ref and
// authenticates its payload. Both recheck snapshot validity before returning.
// Linux and macOS support secure on-disk reads.
//
// Hashes and authenticated envelopes detect substitution against trusted
// references. They do not authenticate the writer or prove the complete set of
// recipients. Callers manage policy acceptance outside the shared store.
//
// Init creates a store below an existing parent and returns its policy for
// explicit review. Open with the accepted pin to use Put, Delete or DeletePath.
// Writers prepare encryption before taking manifest.json.lock. They fail fast
// with ErrBusy on contention or ErrConflict if the starting snapshot changed.
// Check MutationResult.State even on error. PublishedDurabilityUncertain means
// the manifest is visible but its final directory sync failed. Reinspect the
// store before deciding how to recover.
//
// Init creates a .gitignore when absent. Existing ignore files are preserved.
// In that case include /manifest.json.lock and .agestore-*.tmp in local rules.
// Unreferenced reports historical and interrupted objects. Physical cleanup
// requires an offline store with no readers or writers. Removing a reference
// cannot revoke access to earlier ciphertext or copies in version history.
package agestore
