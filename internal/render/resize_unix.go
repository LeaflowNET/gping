//go:build unix

package render

import (
	"os"
	"os/signal"
	"syscall"
)

// WatchResize returns a channel signaled whenever the terminal receives SIGWINCH.
// fd is unused on Unix because the kernel delivers resizes as a signal.
func WatchResize(_ int) (<-chan struct{}, func()) {
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGWINCH)
	ch := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-sig:
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}()
	return ch, func() {
		signal.Stop(sig)
		close(done)
	}
}
