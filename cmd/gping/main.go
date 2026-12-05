// Command gping is the multi-call Leaflow Ping global network CLI suite
// (gping / ghttp / gmtr / gtcp / gdns) sharing login state with leaflow CLI.
package main

import (
	"os"

	"github.com/LeaflowNET/gping/internal/cli"
)

var version = "dev"

func main() {
	os.Exit(cli.Main(os.Args, version, os.Stdin, os.Stdout, os.Stderr))
}
