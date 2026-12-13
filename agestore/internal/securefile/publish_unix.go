//go:build linux || darwin

package securefile

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// CreateStore opens or creates the final component under a trusted parent.
func CreateStore(root string) (*StoreDir, error) {
	if !cleanAbsolute(root) || root == "/" {
		return nil, ErrUnsafe
	}
	if dir, err := OpenStore(root); err == nil {
		return dir, nil
	}
	parent, _, err := walk(filepath.Dir(root), false, nil)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	name := filepath.Base(root)
	if err := unix.Mkdirat(parent, name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fileError(err)
	}
	if unix.Fsync(parent) != nil {
		return nil, ErrIO
	}
	return OpenStore(root)
}

func (s *StoreDir) Lock(shared bool) (*os.File, error) {
	flags := unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_CREAT | unix.O_RDWR
	fd, err := unix.Openat(int(s.dir.Fd()), LockName, flags, 0600)
	if err != nil {
		return nil, fileError(err)
	}
	lock := os.NewFile(uintptr(fd), LockName)
	mode := unix.LOCK_EX
	if shared {
		mode = unix.LOCK_SH
	}
	if !s.validLock(lock) {
		lock.Close()
		return nil, ErrUnsafe
	}
	if err := unix.Flock(fd, mode|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrIO
	}
	if !s.validLock(lock) {
		lock.Close()
		return nil, ErrUnsafe
	}
	return lock, nil
}

func (s *StoreDir) validLock(lock *os.File) bool {
	info, err := lock.Stat()
	if err != nil || info.Mode().Perm()&0077 != 0 || s.owner != uint32(os.Geteuid()) {
		return false
	}
	return s.sameFile(LockName, info)
}

func (s *StoreDir) sameFile(name string, info os.FileInfo) bool {
	current, err := s.OpenFile("", name)
	if err != nil {
		return false
	}
	defer current.Close()
	next, err := current.Stat()
	return err == nil && os.SameFile(info, next)
}

// ValidGate checks both the locked inode and the configured directory path.
func (s *StoreDir) ValidGate(lock *os.File) bool {
	current, err := OpenStore(s.dir.Name())
	if err != nil {
		return false
	}
	defer current.Close()
	a, err := current.Stat()
	if err != nil {
		return false
	}
	b, err := s.Stat()
	return err == nil && os.SameFile(a, b) && s.validLock(lock)
}

func (s *StoreDir) Exists(name string) (bool, error) {
	if !component(name) {
		return false, ErrUnsafe
	}
	var info unix.Stat_t
	err := unix.Fstatat(int(s.dir.Fd()), name, &info, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return err == nil, fileError(err)
}

func (s *StoreDir) child(name string) (*StoreDir, error) {
	if !component(name) {
		return nil, ErrUnsafe
	}
	fd, err := unix.Openat(int(s.dir.Fd()), name, dirFlags, 0)
	if err != nil {
		return nil, fileError(err)
	}
	if err := s.check(fd, unix.S_IFDIR); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &StoreDir{dir: os.NewFile(uintptr(fd), name), owner: s.owner}, nil
}

func (s *StoreDir) EnsureDir(name string) error {
	if !component(name) {
		return ErrUnsafe
	}
	err := unix.Mkdirat(int(s.dir.Fd()), name, 0700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return fileError(err)
	}
	dir, err := s.child(name)
	if err != nil {
		return err
	}
	dir.Close()
	return fileError(s.dir.Sync())
}

// VisitNames enumerates in bounded batches through a validated descriptor.
func (s *StoreDir) VisitNames(ctx context.Context, directory string, visit func(string) error) error {
	dir, err := s.child(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := dir.dir.Readdirnames(128)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrIO
		}
		for _, name := range names {
			if err := visit(name); err != nil {
				return err
			}
		}
	}
}

// Publish writes and syncs a private temporary file before renaming it.
// Only the active manifest and private policy records may be replaced. The bool records
// the rename even when the subsequent directory sync fails.
func (s *StoreDir) Publish(ctx context.Context, directory, name string, data []byte, replace bool, stage Stage, validate func() error) (bool, error) {
	replaceable := name == "manifest.json" && !s.trust || s.trust && strings.HasSuffix(name, ".policy")
	if !component(name) || replace && (directory != "" || !replaceable) {
		return false, ErrUnsafe
	}
	target := s
	if directory != "" {
		child, err := s.child(directory)
		if err != nil {
			return false, err
		}
		defer child.Close()
		target = child
	}
	check := func(op string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if stage != nil {
			return stage(op)
		}
		return nil
	}
	if err := check("create"); err != nil {
		return false, err
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	temp := ".agestore-" + hex.EncodeToString(nonce[:]) + ".tmp"
	parent := int(target.dir.Fd())
	fd, err := unix.Openat(parent, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return false, fileError(err)
	}
	file := os.NewFile(uintptr(fd), temp)
	published := false
	defer func() {
		if !published {
			unix.Unlinkat(parent, temp, 0)
		}
	}()
	info, err := file.Stat()
	if err != nil || info.Mode().Perm() != 0600 || target.check(fd, unix.S_IFREG) != nil {
		file.Close()
		return false, ErrUnsafe
	}
	if err = check("write"); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = check("sync")
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = check("close")
	}
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, ErrIO
	}
	if err := check("rename"); err != nil {
		return false, err
	}
	if !target.verifyTemp(temp, info, data) {
		return false, ErrUnsafe
	}
	if validate != nil {
		if err := validate(); err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if replace {
		err = unix.Renameat(parent, temp, parent, name)
	} else {
		err = renameNew(parent, temp, name)
	}
	if err != nil {
		return false, fileError(err)
	}
	published = true
	// Always attempt durability after publication, even on cancellation.
	if stage != nil {
		if err := stage("directory-sync"); err != nil {
			return true, err
		}
	}
	return true, fileError(target.dir.Sync())
}

// verifyTemp checks the staged inode and bytes after closing the writer.
// Bound the reread even if another process extends the file.
func (s *StoreDir) verifyTemp(name string, info os.FileInfo, data []byte) bool {
	file, err := s.OpenFile("", name)
	if err != nil {
		return false
	}
	defer file.Close()
	next, err := file.Stat()
	if err != nil || !os.SameFile(info, next) || next.Mode().Perm() != 0600 || next.Size() != int64(len(data)) {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, int64(len(data))+1))
	want := sha256.Sum256(data)
	return err == nil && n == int64(len(data)) && bytes.Equal(h.Sum(nil), want[:])
}
