//go:build !windows

package cli

import (
	"fmt"
	"os"
)

// replaceBinary renames the staged binary over the running one atomically.
//
// Safe on Unix because files are addressed by inode: the running process keeps
// the inode it opened, the directory entry is repointed, and the old inode is
// reclaimed once the last process holding it exits.
func replaceBinary(self, staged string) error {
	if err := os.Rename(staged, self); err != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	return nil
}

// sweep is a no-op on Unix where atomic rename leaves no displaced file behind.
func sweep(string) error {
	return nil
}
