package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/jfardello/sshx/agestore"
)

type AgeOverrides struct {
	Store         *string  `yaml:"store"`
	IdentityFiles []string `yaml:"identity-files"`
}

// Validate permits setting the store and identities in either order.
func (a AgeOverrides) Validate() error {
	valid := func(p string) bool {
		return filepath.IsAbs(p) && filepath.Clean(p) == p && strings.IndexFunc(p, unicode.IsControl) < 0
	}
	if a.Store != nil && (!valid(*a.Store) || *a.Store == "/") {
		return errors.New("age.store requires a clean absolute directory path")
	}
	if a.IdentityFiles != nil && (len(a.IdentityFiles) == 0 || len(a.IdentityFiles) > agestore.MaxIdentitySources) {
		return errors.New("invalid number of age.identity-files")
	}
	seen := map[string]bool{}
	for _, p := range a.IdentityFiles {
		if !valid(p) || p == "/" || seen[p] {
			return errors.New("age.identity-files requires distinct clean absolute file paths")
		}
		if a.Store != nil && (p == *a.Store || strings.HasPrefix(p, *a.Store+string(filepath.Separator))) {
			return errors.New("age.identity-files must be outside age.store")
		}
		seen[p] = true
	}
	return nil
}

// AgeTrustDir returns the local policy pin directory. Opening a store never
// creates trust state or accepts a policy.
func AgeTrustDir() (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return "", errors.New("cannot locate age trust directory")
		}
		base = filepath.Join(home, ".local", "state")
	}
	if !filepath.IsAbs(base) {
		return "", errors.New("age requires an absolute XDG_STATE_HOME")
	}
	return filepath.Join(base, "sshx", "age", "trust"), nil
}
