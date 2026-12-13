//go:build linux || darwin

package securefile

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// StoreDir owns the opened store directory for one operation.
type StoreDir struct {
	dir   *os.File
	owner uint32
	trust bool
}

func OpenStore(root string) (*StoreDir, error) {
	if !cleanAbsolute(root) || root == "/" {
		return nil, ErrUnsafe
	}
	fd, stat, err := walk(root, false, nil)
	if err != nil {
		return nil, err
	}
	return &StoreDir{dir: os.NewFile(uintptr(fd), root), owner: stat.Uid}, nil
}

func (s *StoreDir) Close() error { return s.dir.Close() }

func (s *StoreDir) Stat() (os.FileInfo, error) { return s.dir.Stat() }

// OpenFile opens one fixed component in the root, or in one fixed child
// directory. Callers supply library-owned names and validated object IDs.
func (s *StoreDir) OpenFile(directory, name string) (*os.File, error) {
	if !component(name) || directory != "" && !component(directory) {
		return nil, ErrUnsafe
	}
	parent := int(s.dir.Fd())
	if directory != "" {
		fd, err := unix.Openat(parent, directory, dirFlags, 0)
		if err != nil {
			return nil, fileError(err)
		}
		defer unix.Close(fd)
		if err := s.check(fd, unix.S_IFDIR); err != nil {
			return nil, err
		}
		parent = fd
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fileError(err)
	}
	if err := s.check(fd, unix.S_IFREG); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (s *StoreDir) check(fd int, kind uint32) error {
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil {
		return ErrIO
	}
	if uint32(info.Mode)&unix.S_IFMT != kind || info.Uid != s.owner || info.Mode&0022 != 0 ||
		s.trust && info.Mode&0077 != 0 || kind == unix.S_IFREG && info.Nlink != 1 || !safeACL(fd) {
		return ErrUnsafe
	}
	return nil
}

func component(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

// OpenTrust requires a dedicated private directory outside the shared store.
// Compare opened ancestors as well as paths to reject filesystem aliases.
func OpenTrust(root, path string) (*StoreDir, error) {
	if !cleanAbsolute(root) || !cleanAbsolute(path) || path == "/" || root == "/" ||
		root == path || strings.HasPrefix(path, root+"/") || strings.HasPrefix(root, path+"/") {
		return nil, ErrUnsafe
	}
	storeFD, excluded, err := walk(root, true, nil)
	if err != nil {
		return nil, err
	}
	if storeFD >= 0 {
		unix.Close(storeFD)
	}
	fd, st, err := walk(path, false, excluded)
	if err != nil {
		return nil, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		unix.Close(fd)
		return nil, ErrUnsafe
	}
	return &StoreDir{dir: os.NewFile(uintptr(fd), path), owner: st.Uid, trust: true}, nil
}
