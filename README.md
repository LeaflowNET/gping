# gping

Multi-call global network diagnostics CLI suite (`gping`, `ghttp`, `gmtr`, `gtcp`, `gdns`) and pure-Go SDK for [ping.je](https://ping.je) and Leaflow Ping.

`gping` is a pure API client targeting the public [ping.je](https://ping.je) API (`https://api.ping.je`) and the commercial Leaflow Ping API (`https://ping.leaflow.cloud`). Login state is shared seamlessly with the [`leaflow`](https://github.com/LeaflowNET/leaflow) CLI (`~/.config/leaflow/config.yaml` and OS keychain).

Geographic and ASN data supplied by ping.je includes DB-IP City Lite and ASN Lite. [DB-IP](https://db-ip.com/) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Commands

A single binary acts as five tools via symlinks (created automatically by the installer or `gping install-links`), or via explicit subcommands (`gping <mode>`):

| Command | Subcommand | Description |
| --- | --- | --- |
| `gping` | `gping ping` | Global ICMP ping (`-c 0` or `-t` for continuous ping with sparklines) |
| `ghttp` | `gping http` | Global HTTP/1.1, HTTP/2, HTTP/3 timing waterfall & TLS inspection |
| `gmtr` | `gping mtr` | Global MTR hop-by-hop route trace |
| `gtcp` | `gping tcp` | Global TCP handshake check |
| `gdns` | `gping dns` | Global DNS lookup (UDP / `--tcp` / `--dot` / `--dnssec`) |

## Install

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/LeaflowNET/gping/main/install.sh | sh
```

On Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/LeaflowNET/gping/main/install.ps1 | iex
```

Both installers verify the downloaded archive against `checksums.txt` and set up `ghttp`, `gmtr`, `gtcp`, and `gdns` aliases alongside `gping`.

| Env var | Description |
| --- | --- |
| `GPING_VERSION` | Release version to install (default: latest) |
| `GPING_INSTALL_DIR` | Target directory (default: `~/.local/bin` or `%LOCALAPPDATA%\Programs\gping`) |
| `GPING_NO_LINKS` | Set to `1` to skip creating `ghttp`/`gmtr`/`gtcp`/`gdns` links |
| `GPING_NO_PATH` | Set to `1` to skip editing user `PATH` (`install.ps1`) |
| `GPING_UNINSTALL` | Set to `1` to uninstall |
| `GPING_PURGE` | Set to `1` with uninstall to also remove shared Leaflow credentials/config |

With Go:

```sh
go install github.com/LeaflowNET/gping/cmd/gping@latest
gping install-links
```

## Quick Start

```sh
# Global ICMP ping
gping 1.1.1.1
gping 1.1.1.1 --country CN,HK --max-nodes 12

# Continuous ping with live terminal table & sparklines
gping -t 1.1.1.1

# Synchronous / script-friendly output
gping --wait 10 1.1.1.1
gping --mode stream 1.1.1.1
gping --json --wait 10 1.1.1.1 | jq .summary
gping --jsonl 1.1.1.1
gping --markdown --wait 10 1.1.1.1

# HTTP / TLS / HTTP3 timing waterfall
ghttp https://example.com --http3 -v
ghttp https://example.com --slow        # Staggered slow mode (WAF/rate-limit friendly, HTTP only)
ghttp https://example.com -X HEAD -H "Accept: application/json"

# MTR route trace (requires explicit node selection; interactive picker in TTY)
gmtr 1.1.1.1 --node <node-ulid>
gmtr 1.1.1.1 --country HK             # Interactive picker filtered to HK nodes in TTY

# TCP handshake check
gtcp 1.1.1.1:443
gtcp example.com -p 443

# DNS lookup (supports dig-style @resolver and record type)
gdns example.com AAAA
gdns @1.1.1.1:853 one.one.one.one HTTPS --dot

# List available probe nodes (includes clickable sponsor links in OSC-8 terminals)
gping nodes
```

## Go SDK

The root package `github.com/LeaflowNET/gping` is a lightweight pure-Go HTTP/WebSocket SDK with **no** CLI, terminal, or OS keychain dependencies:

```sh
go get github.com/LeaflowNET/gping@latest
```

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/LeaflowNET/gping"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	client := gping.NewClient()
	res, err := client.Ping(ctx, "1.1.1.1",
		gping.WithCountries("HK", "JP", "SG"),
		gping.WithMaxNodes(5),
		gping.WithCount(4),
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d/%d ok · %s\n", res.Summary.Succeeded, res.Summary.Dispatched, res.WebURL)
}
```

### Streaming Samples & Shorthand Helpers

`Client` provides `Ping`, `HTTP`, `MTR`, `TCP`, `DNS`, and generic `Run`, as well as low-level API methods (`ListNodes`, `CreateDispatch`, `GetDispatchSamples`, `HeartbeatDispatch`, `CloseDispatch`, `StreamRealtime`, `BuildWebURL`):

```go
res, err := client.Run(ctx, gping.DispatchRequest{
	ProbeType: gping.ProbeHTTP,
	Target:    "https://example.com",
	Options:   &gping.DispatchOptions{HTTPVersion: "http3"},
}, gping.WithOnSample(func(sm gping.NodeSample, state *gping.RunState) {
	fmt.Printf("%s ok=%v terminal=%v\n", state.NodeDisplayName(sm.NodeID), sm.Succeeded, sm.Terminal)
}))
```

### Shared Leaflow Auth (`github.com/LeaflowNET/gping/auth`)

Pass `gping.WithToken(tok)` or `gping.WithProject(projectID, scopedToken)` for static tokens, or wire the optional `auth` package to reuse `~/.config/leaflow` credentials:

```go
cfg, err := auth.LoadConfig("")
mgr, err := auth.NewManager(cfg, "", "", nil)
client := gping.NewClient(gping.WithTokenSource(mgr))
```

## Package Layout

```text
.
├── *.go               # Public root SDK (github.com/LeaflowNET/gping) — zero CLI/keyring deps
├── auth/              # Optional public auth package (github.com/LeaflowNET/gping/auth)
├── cmd/gping/         # Thin CLI entrypoint
└── internal/
    ├── cli/           # Protected multi-call flag parsing & subcommands
    └── render/        # Protected ANSI live TUI, stream & Markdown formatters
```

## Authentication (CLI)

Anonymous probing works out of the box against `https://api.ping.je`.

Sign in once for higher quotas or commercial project probing (shared with `leaflow login`):

```sh
gping login            # Browser OIDC PKCE flow
gping login --device   # Device authorization flow (for SSH / headless hosts)
gping whoami           # Inspect active auth mode, account, and endpoints
gping logout           # Revoke and clear shared credentials
```

For commercial project probes (including private RFC 1918 targets on project nodes):

```sh
gping --project <project-id> --private 10.0.0.1
```

In CI, pass an IAM scoped token via `LEAFLOW_TOKEN` (or `--token`). Pass `--anon` to force anonymous mode even when logged in. Override the API endpoint with `--api` or `GPING_API_URL`.

## Self-Update

Check for or install the latest verified GitHub release (verifies SHA-256 against `checksums.txt` before atomically replacing the binary, matching `leaflow update`):

```sh
gping update --check           # Check whether a newer release is available
gping update                   # Download, verify, and atomically replace gping
gping update --version v0.3.2  # Install a specific release tag
gping update --json            # Machine-readable status output
```

Aliases `upgrade` and `self-update` are also accepted. Running via a symlink (`gmtr update`, `ghttp update`) resolves and replaces the underlying `gping` binary while keeping all sibling links intact.

## Exit Codes

Exit codes follow the [`leaflow`](https://github.com/LeaflowNET/leaflow) CLI contract. Errors are always written to `stderr` (`{"error": ...}` when `--json` is set):

- `0` — Success (all dispatched nodes succeeded)
- `1` — Partial probe failure, timeout, or general runtime error
- `2` — Usage error (unknown flag, missing target, invalid combination, extra argument)
- `3` — Authentication required or missing/invalid credentials / project
- `4` — Permission denied (forbidden target/project or read-only binary directory)
- `5` — Resource not found
- `6` — Request validation failure
- `7` — Service-side API error (rate limit, 5xx)
- `130` — Interrupted (`SIGINT` / `SIGTERM`)

## Uninstall

```sh
gping uninstall
```

Pass `--dry-run` to preview what will be removed. By default, shared `~/.config/leaflow` credentials and `config.yaml` are preserved so the `leaflow` CLI stays signed in. Pass `--purge-auth` or `--purge` to remove shared credentials/config as well.

Or via the installer script:

```sh
curl -fsSL https://raw.githubusercontent.com/LeaflowNET/gping/main/install.sh | sh -s -- --uninstall
```

---

*ping.je invites you to join the global probe network — https://ping.je/account*

## License

[MIT](./LICENSE)
