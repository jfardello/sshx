// Package agestore provides the experimental version 1 formats, creation rules,
// encryption and identity handling for an age store. Policy is strict YAML
// with version, admins and ordered rules (id, path regexp and recipients).
// Manifests and authenticated envelopes are JSON. Policy and recipient
// digests are computed from canonical JSON. Applications define the type
// and metadata for entries, which hold opaque bytes.
//
// # Reuse and compatibility
//
// Import github.com/jfardello/sshx/agestore. The separate module under
// tests/agestore-consumer demonstrates the lifecycle without sshx configuration,
// a running agent or a credential provider. Init and Open take explicit paths.
// A policy maps logical paths to readers. Access supplies the identities
// available for one operation. Administrators are recipients of every group.
//
// The Go API is experimental. Version identifies the storage format independently
// of sshx releases. Reject unknown versions and preserve application-defined
// entry types and metadata. A change of Go module path requires no re-encryption.
// To extract the library, move the entire agestore tree including internal
// packages and tests, update its import prefix and the consumer's module
// requirement, then run go mod tidy and the consumer against the new module.
// Verify existing v1 stores before publishing a standalone release.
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
// requires a locally accepted policy for that store ID. Snapshot.List decrypts
// catalogs for metadata, and Snapshot.Read resolves an exact Ref and
// authenticates its payload. Both recheck snapshot validity before returning.
// Linux and macOS support secure on-disk reads.
//
// Hashes and authenticated envelopes detect substitution against trusted
// references. They do not authenticate the writer or prove the complete set of
// recipients. Store.Check authenticates accessible catalogs and payloads and
// reports inaccessible groups separately. Only complete checks classify orphans.
//
// # Local policy trust
//
// Set Options.TrustDir to an existing private directory (0700) outside the
// repository. Keep it local across updates. A store ID selects one acceptance
// record, shared by clones with that ID. Alternatively, supply AcceptedPolicy
// when the application manages its own immutable pin.
//
// InspectPolicy returns the current policy and the previous local version for
// review. Verify the store ID, administrators, rule order and recipients using
// a trusted source before calling AcceptPolicy. Acceptance records the reviewed
// canonical digest. It provides neither signed authorship nor rollback protection.
// Reinspect after a conflict. Treat ErrTrustDurability as a visible local
// acceptance whose final directory sync failed.
//
// # Changing access
//
// ApplyPolicy requires a current administrator identity. It re-encrypts affected
// objects and publishes a new manifest. Inspect its result and review the new
// policy before separately accepting it. Other clones must also review changes.
// A failed local acceptance leaves the published generation in place.
//
// A removed recipient may retain plaintext, old ciphertext or Git history.
// Rotate exposed passwords and tokens. Revoke affected SSH keys on remote
// systems and replace them with fresh keys. Re-encryption cannot revoke copies
// of old secrets. Treat staged ciphertext as visible to its intended recipients
// even if a filesystem failure prevents final manifest publication.
//
// Init creates a store below an existing parent and returns its policy for
// explicit review. With TrustDir, call AcceptPolicy on the returned store.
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
