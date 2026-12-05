//go:build !unix

package render

import (
	"time"

	"golang.org/x/term"
)

// resizePollInterval bounds how quickly a console resize is noticed without SIGWINCH.
const resizePollInterval = 250 * time.Millisecond

// WatchResize polls the console width of fd and signals the returned channel when it changes.
// Windows has no SIGWINCH, so polling is the only option that does not consume stdin.
func WatchResize(fd int) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		last, _, _ := term.GetSize(fd)
		t := time.NewTicker(resizePollInterval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				w, _, err := term.GetSize(fd)
				if err != nil || w == last {
					continue
				}
				last = w
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}()
	return ch, func() { close(done) }
}
