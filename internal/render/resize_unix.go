//go:build unix

package render

import (
	"os"
	"os/signal"
	"syscall"
)

// WatchResize returns a channel signaled whenever the terminal receives SIGWINCH.
func WatchResize() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGWINCH)
	return ch, func() {
		signal.Stop(ch)
	}
}
