//go:build linux || darwin

package securefile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func Open(storeRoot, path string) (*os.File, error) {
	parent, name, err := openIdentityParent(storeRoot, path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fileError(err)
	}
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		unix.Close(fd)
		return nil, ErrIO
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&07777&^0600 != 0 ||
		info.Uid != uint32(os.Geteuid()) || info.Nlink != 1 || !safeACL(fd) {
		unix.Close(fd)
		return nil, ErrUnsafe
	}
	return os.NewFile(uintptr(fd), name), nil
}

func Create(ctx context.Context, storeRoot, path string, contents []byte) error {
	parent, name, err := openIdentityParent(storeRoot, path)
	if err != nil {
		return err
	}
	defer unix.Close(parent)

	var nonce [16]byte
	rand.Read(nonce[:])
	staged := ".agestore-identity-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(parent, staged, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fileError(err)
	}
	defer unix.Unlinkat(parent, staged, 0)
	if err := unix.Fchmod(fd, 0600); err != nil {
		unix.Close(fd)
		return ErrIO
	}
	if !safeACL(fd) {
		unix.Close(fd)
		return ErrUnsafe
	}
	file := os.NewFile(uintptr(fd), staged)
	_, err = file.Write(contents)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return ErrIO
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Link publishes the complete file without following or replacing an
	// existing destination, including a dangling symlink.
	return fileError(unix.Linkat(parent, staged, parent, name, 0))
}

func openIdentityParent(storeRoot, path string) (int, string, error) {
	if !cleanAbsolute(storeRoot) || !cleanAbsolute(path) || path == "/" {
		return -1, "", ErrUnsafe
	}
	rel, err := filepath.Rel(storeRoot, path)
	if err != nil || rel != ".." && !strings.HasPrefix(rel, "../") {
		return -1, "", ErrUnsafe
	}
	// An existing root must be a real directory, not an alias for the
	// identity directory. Allow a future store below an existing ancestor.
	storeFD, storeInfo, err := walk(storeRoot, true, nil)
	if err != nil {
		return -1, "", err
	}
	if storeFD >= 0 {
		unix.Close(storeFD)
	}
	parent, _, err := walk(filepath.Dir(path), false, storeInfo)
	return parent, filepath.Base(path), err
}

func cleanAbsolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

// walk opens each component without following links and verifies the opened
// directory. An optional excluded inode also catches aliasing by mount points.
func walk(path string, allowMissing bool, excluded *unix.Stat_t) (int, *unix.Stat_t, error) {
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return -1, nil, ErrIO
	}
	fail := func(err error) (int, *unix.Stat_t, error) {
		unix.Close(fd)
		return -1, nil, err
	}
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil {
		return fail(ErrIO)
	}
	rootUID := info.Uid
	if info.Mode&0022 != 0 || !safeACL(fd) {
		return fail(ErrUnsafe)
	}
	if path != "/" {
		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		for i, part := range parts {
			next, err := unix.Openat(fd, part, dirFlags, 0)
			if err != nil {
				if allowMissing && errors.Is(err, unix.ENOENT) {
					return fail(nil)
				}
				return fail(fileError(err))
			}
			unix.Close(fd)
			fd = next
			if unix.Fstat(fd, &info) != nil {
				return fail(ErrIO)
			}
			if excluded != nil && info.Dev == excluded.Dev && info.Ino == excluded.Ino {
				return fail(ErrUnsafe)
			}
			trustedOwner := info.Uid == rootUID || info.Uid == uint32(os.Geteuid())
			stickyAncestor := i < len(parts)-1 && info.Uid == rootUID && info.Mode&unix.S_ISVTX != 0
			if !trustedOwner || info.Mode&0022 != 0 && !stickyAncestor || !safeACL(fd) {
				return fail(ErrUnsafe)
			}
		}
	}
	return fd, &info, nil
}

func fileError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return ErrExists
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.EACCES):
		return ErrUnsafe
	default:
		return ErrIO
	}
}
