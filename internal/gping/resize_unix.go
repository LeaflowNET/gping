//go:build !windows

package gping

import (
	"os"
	"os/signal"
	"syscall"
)

func watchResize() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGWINCH)
	return ch, func() { signal.Stop(ch) }
}
