//go:build windows

package gping

import "os"

func watchResize() (<-chan os.Signal, func()) {
	return nil, func() {}
}
