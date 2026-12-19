package agestore

import (
	"context"
	"slices"
	"strings"

	"github.com/jfardello/sshx/agestore/internal/securefile"
)

// Orphans lists immutable objects outside the active manifest and catalogs.
// It includes superseded generations and abandoned writes. Objects may still
// be in use by readers or referenced by history. This report is informational.
type Orphans struct {
	Policies []ID
	Objects  []ID
}

// Unreferenced requires access to every catalog. It never removes files and
// excludes temporary names. The report is current at the completion gate.
func (s *Snapshot) Unreferenced(ctx context.Context, access Access) (Orphans, error) {
	live := make(map[ID]bool)
	for _, group := range s.manifest.Groups {
		live[group.Catalog.ID] = true
	}
	err := s.withReader(ctx, access, func(dir *securefile.StoreDir, reader *objectReader) error {
		skipped, err := s.scanCatalogs(ctx, dir, reader, func(binding entryBinding) error {
			live[binding.entry.Payload.ID] = true
			return nil
		})
		if err != nil {
			return err
		}
		if skipped.unlockErr != nil {
			return skipped.unlockErr
		}
		if skipped.count != 0 {
			return ErrInaccessible
		}
		return nil
	})
	if err != nil {
		return Orphans{}, err
	}
	return s.orphans(ctx, live)
}

func (s *Snapshot) orphans(ctx context.Context, live map[ID]bool) (Orphans, error) {
	var report Orphans
	err := s.Complete(ctx, func() error {
		dir, err := securefile.OpenStore(s.store.root)
		if err != nil {
			return storeFileError(err)
		}
		defer dir.Close()
		collect := func(directory, suffix string, output *[]ID) error {
			err := dir.VisitNames(ctx, directory, func(name string) error {
				raw, ok := strings.CutSuffix(name, suffix)
				id := ID(raw)
				if !ok || !id.Valid() {
					return nil
				}
				if directory == policyDir && id == s.manifest.Policy.ID || directory == objectDir && live[id] {
					return nil
				}
				file, err := dir.OpenFile(directory, name)
				if err != nil {
					return err
				}
				file.Close()
				*output = append(*output, id)
				return nil
			})
			if err != nil {
				return publicationError(err)
			}
			slices.Sort(*output)
			return nil
		}
		if err := collect(policyDir, ".yaml", &report.Policies); err != nil {
			return err
		}
		return collect(objectDir, ".age", &report.Objects)
	})
	if err != nil {
		return Orphans{}, err
	}
	return report, nil
}
