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
// These primitives do not manage store publication or establish trust in a
// policy. Hashes and authenticated envelopes detect substitution when checked
// against a trusted reference. They do not authenticate the writer or prove
// the complete set of recipients.
package agestore
