//go:build windows

package cli

import (
	"errors"
	"fmt"
	"os"
)

// displacedSuffix marks the running binary moved aside during a Windows update.
// It remains on disk until the next update removes it.
const displacedSuffix = ".old"

// replaceBinary moves the running binary aside and puts the new one in its place.
//
// Windows holds the running image open without delete sharing, so renaming the
// staged file directly onto self fails with a sharing violation. Renaming the
// running executable itself is allowed (the kernel handle follows the file, not
// the name); the displaced .old file is swept on the next update.
func replaceBinary(self, staged string) error {
	displaced := self + displacedSuffix

	if err := os.Rename(self, displaced); err != nil {
		return fmt.Errorf("%w: cannot move the running binary aside: %v", ErrNotWritable, err)
	}

	if err := os.Rename(staged, self); err != nil {
		if restored := os.Rename(displaced, self); restored != nil {
			return fmt.Errorf("%w: the update failed and %s could not be restored: %v",
				ErrNotWritable, self, errors.Join(err, restored))
		}
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}

	return nil
}

// sweep removes a leftover .old executable displaced by a previous update.
// Called before downloading so a file locked by another running gping process
// fails fast before pulling the release archive.
func sweep(self string) error {
	displaced := self + displacedSuffix

	if err := os.Remove(displaced); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s is left over from an earlier update and cannot be removed; "+
			"close any other running gping: %v", ErrNotWritable, displaced, err)
	}

	return nil
}
