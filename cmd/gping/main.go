// Command gping is the multi-call Leaflow Ping global network CLI suite
// (gping / ghttp / gmtr / gtcp / gdns) sharing login state with leaflow CLI.
package main

import (
	"os"

	"github.com/LeaflowNET/gping/internal/gping"
)

var version = "dev"

func main() {
	os.Exit(gping.Main(os.Args, version, os.Stdin, os.Stdout, os.Stderr))
}
