//go:build !unix

package render

import "os"

// WatchResize is a no-op on non-Unix platforms.
func WatchResize() (<-chan os.Signal, func()) {
	return nil, func() {}
}
