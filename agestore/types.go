package agestore

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ID is an opaque 128-bit identifier in lowercase hexadecimal.
type ID string

func NewID() ID {
	var raw [16]byte
	rand.Read(raw[:])
	return ID(hex.EncodeToString(raw[:]))
}

func (id ID) Valid() bool { return isLowerHex(string(id), 32) }

// Digest is a lowercase hexadecimal SHA-256 digest.
type Digest string

func Hash(data []byte) Digest {
	sum := sha256.Sum256(data)
	return Digest(hex.EncodeToString(sum[:]))
}

func (d Digest) Valid() bool { return isLowerHex(string(d), 64) }

func isLowerHex(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for _, b := range []byte(s) {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

// Ref identifies an entry independently of its logical path.
type Ref struct {
	StoreID ID
	EntryID ID
}

// ValidatePath accepts normalized, relative, slash-separated logical paths.
func ValidatePath(path string) error {
	if len(path) > MaxPathBytes {
		return ErrTooLarge
	}
	if len(path) >= 2 && path[1] == ':' &&
		(path[0] >= 'a' && path[0] <= 'z' || path[0] >= 'A' && path[0] <= 'Z') {
		return ErrInvalidPath
	}
	if !utf8.ValidString(path) || strings.ContainsRune(path, '\\') || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return ErrInvalidPath
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." || part == ".." {
			return ErrInvalidPath
		}
	}
	return nil
}
