// Package cli implements the multi-call gping command-line interface
// (gping, ghttp, gmtr, gtcp, gdns) on top of the public gping and gping/auth SDKs.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/LeaflowNET/gping"
	"github.com/LeaflowNET/gping/auth"
	"github.com/LeaflowNET/gping/internal/render"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

var multiCallAliases = []string{"gping", "ghttp", "gmtr", "gtcp", "gdns"}

// ResolveInvocation inspects argv[0] and argv[1] to pick the action and remaining args.
// Supports both symlink multi-call (`ghttp https://example.com`) and explicit subcommands
// (`gping http https://example.com`, `gping login`, `gping nodes`).
func ResolveInvocation(argv []string) (binName, action string, rest []string) {
	if len(argv) == 0 {
		return "gping", "ping", nil
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(argv[0]), ".exe"))
	switch base {
	case "ghttp":
		action = "http"
	case "gmtr":
		action = "mtr"
	case "gtcp":
		action = "tcp"
	case "gdns":
		action = "dns"
	default:
		base = "gping"
		action = "ping"
	}
	rest = argv[1:]
	if len(rest) == 1 && (rest[0] == "--version" || rest[0] == "-V") {
		return base, "version", nil
	}
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		switch strings.ToLower(rest[0]) {
		case "ping", "http", "mtr", "tcp", "dns", "login", "logout", "whoami", "nodes", "install-links", "uninstall", "update", "version", "help":
			action = strings.ToLower(rest[0])
			rest = rest[1:]
		case "upgrade", "self-update":
			action = "update"
			rest = rest[1:]
		}
	}
	return base, action, rest
}

type commonFlags struct {
	configPath        string
	ctxName           string
	apiURL            string
	projectID         string
	token             string
	anon              bool
	noColor           bool
	allowInsecureHTTP bool
}

func bindCommonFlags(fs *pflag.FlagSet, cf *commonFlags) {
	fs.StringVar(&cf.configPath, "config", "", "Path to shared leaflow config.yaml (default ~/.config/leaflow/config.yaml)")
	fs.StringVar(&cf.ctxName, "context", "", "Leaflow config context name")
	fs.StringVar(&cf.apiURL, "api", "", "Override Ping API base URL (or set GPING_API_URL)")
	fs.StringVar(&cf.projectID, "project", "", "Commercial Leaflow project ID (uses IAM ScopedToken & ping.leaflow.cloud)")
	fs.StringVar(&cf.token, "token", "", "Explicit Bearer token override")
	fs.BoolVar(&cf.anon, "anon", false, "Force anonymous mode even when logged in")
	fs.BoolVar(&cf.noColor, "no-color", false, "Disable ANSI colors")
	fs.BoolVar(&cf.allowInsecureHTTP, "allow-insecure-http", false, "Allow sending Bearer tokens over non-loopback plaintext http:// URLs")
}

// Main runs the gping multi-call CLI and returns the leaflow-compatible exit code.
func Main(argv []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	binName, action, rest := ResolveInvocation(argv)
	if version == "" {
		version = "dev"
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch action {
	case "help":
		printRootUsage(stdout, binName, version)
		return ExitOK
	case "version":
		fmt.Fprintf(stdout, "%s %s (Leaflow Ping multi-call CLI: gping, ghttp, gmtr, gtcp, gdns)\n", binName, version)
		return ExitOK
	case "login":
		return runLogin(ctx, binName, rest, version, stdout, stderr)
	case "logout":
		return runLogout(ctx, binName, rest, stdout, stderr)
	case "whoami":
		return runWhoami(ctx, binName, rest, stdout, stderr)
	case "nodes":
		return runNodes(ctx, binName, rest, version, stdout, stderr)
	case "update":
		return runUpdate(ctx, binName, rest, version, stdout, stderr)
	case "install-links":
		return runInstallLinks(binName, argv[0], rest, stdout, stderr)
	case "uninstall":
		return runUninstall(ctx, binName, argv[0], rest, stdin, stdout, stderr)
	case "ping", "http", "mtr", "tcp", "dns":
		return runProbe(ctx, binName, action, rest, version, stdin, stdout, stderr)
	default:
		return reportUsage(stderr, hasJSONFlag(rest), fmt.Sprintf("unknown command %q", action), fmt.Sprintf("run '%s help' for usage", binName))
	}
}

func buildClient(cf commonFlags, requireProject bool, version string) (*gping.Client, *auth.LeaflowConfig, *auth.Manager, error) {
	cfg, err := auth.LoadConfig(cf.configPath)
	if err != nil {
		return nil, nil, nil, err
	}
	httpCl := &http.Client{Timeout: 45 * time.Second}
	authMgr, err := auth.NewManager(cfg, cf.ctxName, cf.projectID, httpCl)
	if err != nil {
		return nil, nil, nil, err
	}
	authMgr.AllowInsecureHTTP = cf.allowInsecureHTTP
	eff := cfg.EffectiveContext(cf.ctxName, cf.projectID)

	apiOverride := strings.TrimSpace(cf.apiURL)
	if apiOverride == "" {
		apiOverride = strings.TrimSpace(os.Getenv("GPING_API_URL"))
	}
	isInsecureCustomAPI := apiOverride != "" && strings.HasPrefix(strings.ToLower(apiOverride), "http://")

	mode := gping.CallerAnonymous
	projectID := strings.TrimSpace(cf.projectID)
	hasEnvToken := strings.TrimSpace(os.Getenv(gping.EnvToken)) != ""

	if !cf.anon {
		switch {
		case projectID != "":
			mode = gping.CallerCommercial
		case requireProject:
			mode = gping.CallerCommercial
			projectID = eff.Project
		case hasEnvToken && cf.token == "":
			mode = gping.CallerCommercial
			projectID = eff.Project
		case strings.TrimSpace(cf.token) != "":
			mode = gping.CallerAccount
		case !isInsecureCustomAPI:
			if creds, lErr := authMgr.LoadSnapshot(); lErr == nil && (creds.AccountToken != "" || creds.RefreshToken != "") {
				mode = gping.CallerAccount
			}
		}
	}

	if mode == gping.CallerCommercial && projectID == "" && !hasEnvToken && strings.TrimSpace(cf.token) == "" {
		return nil, nil, nil, auth.ErrNeedProject
	}

	apiBase := apiOverride
	if apiBase == "" {
		if mode == gping.CallerCommercial {
			apiBase = eff.ResolveServiceURL("ping", gping.DefaultProjectAPI)
		} else {
			apiBase = eff.ResolveServiceURL("ping-public", gping.DefaultPublicAPI)
		}
	}

	webBase := strings.TrimSpace(os.Getenv("GPING_WEB_URL"))
	if webBase == "" {
		webBase = gping.DefaultWebBase
	}

	opts := []gping.ClientOption{
		gping.WithBaseURL(apiBase),
		gping.WithWebBaseURL(webBase),
		gping.WithHTTPClient(httpCl),
		gping.WithUserAgent("gping/" + version),
		gping.WithAllowInsecureHTTP(cf.allowInsecureHTTP),
	}
	if mode != gping.CallerAnonymous {
		opts = append(opts, gping.WithTokenSource(authMgr))
	}
	opts = append(opts, gping.WithMode(mode))
	cl := gping.NewClient(opts...)
	cl.ProjectID = projectID
	cl.StaticToken = strings.TrimSpace(cf.token)
	return cl, cfg, authMgr, nil
}

func detectTTY(w io.Writer, noColorFlag bool) (isTTY, useColor bool, width int) {
	width = 112
	if f, ok := w.(*os.File); ok {
		fd := int(f.Fd())
		if term.IsTerminal(fd) && !strings.EqualFold(os.Getenv("TERM"), "dumb") {
			isTTY = true
			if tw, _, err := term.GetSize(fd); err == nil && tw >= 40 {
				width = tw
			}
		}
	}
	useColor = isTTY && !noColorFlag && os.Getenv("NO_COLOR") == "" && os.Getenv("CLICOLOR") != "0"
	return isTTY, useColor, width
}

func isInteractiveReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func promptSelectMTRNode(in io.Reader, out io.Writer, nodes []gping.NodeInfo) (gping.NodeInfo, error) {
	if len(nodes) == 0 {
		return gping.NodeInfo{}, errors.New("no online MTR-capable probe nodes match your filters")
	}
	fmt.Fprintln(out, "Select a probe node for MTR (auto-assignment is disabled):")
	for i, n := range nodes {
		cc := gping.DerefString(n.Location.CountryCode)
		if cc == "" {
			cc = "--"
		}
		car := ""
		if len(n.Network.Carriers) > 0 {
			cb := n.Network.Carriers[0]
			car = firstNonEmpty(cb.ShortName, cb.DisplayName, cb.Code)
		}
		car = firstNonEmpty(car, gping.DerefString(n.Network.PrimaryCarrierCode), gping.DerefString(n.Network.ISPName))
		meta := ""
		if car != "" {
			meta = " · " + car
		}
		if spName, _, ok := gping.CleanNodeSponsor(n.Sponsor); ok {
			meta += " · sponsor: " + spName
		}
		fmt.Fprintf(out, "  [%d] %s %s%s (%s)\n", i+1, cc, n.Name, meta, n.ID)
	}
	reader := bufio.NewReader(in)
	for {
		fmt.Fprintf(out, "Choose node [1-%d] (q to cancel): ", len(nodes))
		line, err := reader.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return gping.NodeInfo{}, errors.New("selection cancelled")
		}
		choice := strings.TrimSpace(line)
		if choice == "" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "quit") {
			return gping.NodeInfo{}, errors.New("selection cancelled")
		}
		if idx, pErr := strconv.Atoi(choice); pErr == nil && idx >= 1 && idx <= len(nodes) {
			return nodes[idx-1], nil
		}
		for _, n := range nodes {
			if strings.EqualFold(choice, n.ID) || strings.EqualFold(choice, n.Name) {
				return n, nil
			}
		}
		fmt.Fprintf(out, "Invalid choice %q — enter a number between 1 and %d, a node ID, or q.\n", choice, len(nodes))
	}
}

func runProbe(ctx context.Context, binName, probeType string, args []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := pflag.NewFlagSet(binName+" "+probeType, pflag.ContinueOnError)
	fs.SetOutput(stderr)
	var cf commonFlags
	bindCommonFlags(fs, &cf)

	// Selector flags
	var countries, regions, carriers, continents, excludes, nodeIDs, scopes []string
	var maxNodes int
	var strategy string
	fs.StringSliceVar(&countries, "country", nil, "Target node ISO 3166-1 country codes (e.g. CN,HK,US)")
	fs.StringSliceVar(&regions, "region", nil, "Target node ISO 3166-2 region codes (e.g. CN-GD,US-CA)")
	fs.StringSliceVar(&carriers, "carrier", nil, "Target carrier codes (e.g. cn.telecom,cn.unicom,cn.mobile,cn.bgp)")
	fs.StringSliceVar(&continents, "continent", nil, "Target continent codes (e.g. AS,EU,NA)")
	fs.StringSliceVar(&excludes, "exclude", nil, "Excluded country codes")
	fs.StringSliceVar(&nodeIDs, "node", nil, "Explicit node ULID(s)")
	fs.StringSliceVar(&scopes, "scope", nil, "Commercial node scopes: official,contributed,project")
	fs.IntVar(&maxNodes, "max-nodes", 0, "Maximum nodes to dispatch (1..120)")
	fs.StringVar(&strategy, "strategy", "", "Selection strategy: per_region_carrier|global_balanced|per_country")

	// Commercial flags
	var allowPrivate, saveRun bool
	var runLabel string
	fs.BoolVar(&allowPrivate, "private", false, "Allow private/RFC1918 targets (requires --project & project nodes)")
	fs.BoolVar(&saveRun, "save", false, "Persist commercial ProbeRun snapshot (requires --project)")
	fs.StringVar(&runLabel, "label", "", "Optional label when saving commercial ProbeRun")

	// Output & terminal control flags
	var modeStr, sortBy string
	var waitSec int
	var altScreen, asJSON, asJSONL, asMarkdown, verbose bool
	fs.StringVar(&modeStr, "mode", "auto", "Output mode: auto|live|stream")
	fs.IntVarP(&waitSec, "wait", "w", 0, "Synchronous wait in seconds (0..30; omit value for 10s)")
	if f := fs.Lookup("wait"); f != nil {
		f.NoOptDefVal = "10"
	}
	fs.BoolVar(&altScreen, "alt-screen", false, "Render live view in alternate terminal screen buffer")
	fs.BoolVar(&asJSON, "json", false, "Print full structured JSON output")
	fs.BoolVar(&asJSONL, "jsonl", false, "Stream one JSON event line per sample")
	fs.BoolVar(&asMarkdown, "markdown", false, "Print GitHub-flavored Markdown table")
	fs.StringVar(&sortBy, "sort", "rtt", "Sort rows by: rtt|country|name")
	fs.BoolVarP(&verbose, "verbose", "v", false, "Show extra details (TLS certificate, redirect URL, body size)")

	// Common IP/timeout flags
	var ipv4Only, ipv6Only bool
	var timeoutMs, intervalMs int
	fs.BoolVarP(&ipv4Only, "ipv4", "4", false, "Force IPv4 target resolution")
	fs.BoolVarP(&ipv6Only, "ipv6", "6", false, "Force IPv6 target resolution")
	fs.IntVar(&timeoutMs, "timeout", 0, "Per-probe timeout in milliseconds (500..30000)")
	fs.IntVarP(&intervalMs, "interval", "i", 0, "Interval between packets/cycles in milliseconds")

	// Ping flags
	var count, payloadSize int
	var continuous bool
	fs.IntVarP(&count, "count", "c", 4, "ICMP echo count (1..20; 0 enables continuous ping)")
	fs.IntVarP(&payloadSize, "size", "s", 56, "ICMP payload size in bytes (0..1400)")
	fs.BoolVarP(&continuous, "continuous", "t", false, "Run continuous ping stream until Ctrl+C")

	// MTR flags
	var maxHops, cycles int
	fs.IntVar(&maxHops, "max-hops", 0, "MTR maximum TTL hops (1..64)")
	fs.IntVar(&cycles, "cycles", 0, "MTR trace cycles (1..20)")

	// TCP flags
	var tcpPort int
	fs.IntVarP(&tcpPort, "port", "p", 0, "TCP destination port (1..65535)")

	// DNS flags
	var dnsType, dnsResolver string
	var dnsTCP, dnsDoT, dnssec bool
	fs.StringVar(&dnsType, "type", "", "DNS record type (A,AAAA,CNAME,MX,TXT,NS,SOA,PTR,CAA,SRV,HTTPS)")
	fs.StringVar(&dnsResolver, "resolver", "", "DNS resolver address (also supports @1.1.1.1)")
	fs.BoolVar(&dnsTCP, "tcp", false, "Use DNS over TCP")
	fs.BoolVar(&dnsDoT, "dot", false, "Use DNS over TLS (DoT)")
	fs.BoolVar(&dnssec, "dnssec", false, "Request DNSSEC DO bit")

	// HTTP flags
	var httpMethod, userAgent, referer, cookie, bodyData, contentType string
	var customHeaders []string
	var http1, http2, http3, httpSlow bool
	var maxRedirects int
	fs.StringVarP(&httpMethod, "method", "X", "", "HTTP request method (GET,HEAD,POST,PUT,DELETE,OPTIONS)")
	fs.StringArrayVarP(&customHeaders, "header", "H", nil, "Custom HTTP header 'Name: Value' (repeatable)")
	fs.StringVarP(&userAgent, "user-agent", "A", "", "Custom HTTP User-Agent")
	fs.StringVarP(&referer, "referer", "e", "", "HTTP Referer header")
	fs.StringVarP(&cookie, "cookie", "b", "", "HTTP Cookie header")
	fs.StringVarP(&bodyData, "data", "d", "", "HTTP request body")
	fs.StringVar(&contentType, "content-type", "", "HTTP Content-Type header")
	fs.BoolVar(&http1, "http1", false, "Force HTTP/1.1")
	fs.BoolVar(&http2, "http2", false, "Force HTTP/2")
	fs.BoolVar(&http3, "http3", false, "Force HTTP/3 (QUIC)")
	fs.BoolVar(&httpSlow, "slow", false, "Stagger HTTP node dispatch to avoid triggering target WAF/rate limits (HTTP only)")
	fs.IntVar(&maxRedirects, "max-redirects", 5, "Maximum HTTP redirects to follow (0..10; 0 disables)")

	cmdPath := commandDisplay(binName, probeType)
	usage := func(w io.Writer) {
		printProbeUsage(w, cmdPath, probeType, fs)
	}
	if ok, code := parseFlags(fs, args, normalizeWaitArgsForFlags(args, fs), cmdPath, usage, stdout, stderr); !ok {
		return code
	}

	pos := fs.Args()
	// Support dig-style `gdns @1.1.1.1 example.com AAAA`
	if probeType == gping.ProbeDNS {
		var cleanPos []string
		for _, a := range pos {
			if strings.HasPrefix(a, "@") && len(a) > 1 && dnsResolver == "" {
				dnsResolver = strings.TrimPrefix(a, "@")
				continue
			}
			cleanPos = append(cleanPos, a)
		}
		pos = cleanPos
		if len(pos) >= 2 && dnsType == "" {
			dnsType = strings.ToUpper(pos[1])
		}
	}
	if len(pos) == 0 {
		return reportUsage(stderr, asJSON, "missing target", fmt.Sprintf("example: %s (run '%s --help' for usage)", probeExample(cmdPath, probeType), cmdPath))
	}
	maxPos := 1
	if probeType == gping.ProbeDNS {
		maxPos = 2
	}
	if ok, code := rejectExtraArgs(pos, args, maxPos, cmdPath, stderr); !ok {
		return code
	}
	target := strings.TrimSpace(pos[0])
	if probeType == gping.ProbeDNS && isIPLiteral(target) {
		return reportUsage(stderr, asJSON,
			fmt.Sprintf("dns queries require a domain name, not an IP address (%s)", target),
			"pass a domain like 'example.com' (for reverse PTR, use .in-addr.arpa or .ip6.arpa)")
	}

	if ipv4Only && ipv6Only {
		return reportUsage(stderr, asJSON, "-4 and -6 cannot be combined", fmt.Sprintf("pass only one of -4 or -6 (run '%s --help' for usage)", cmdPath))
	}
	if probeType == gping.ProbePing && (continuous || (fs.Changed("count") && count == 0)) {
		probeType = gping.ProbeContinuousPing
	}
	if httpSlow && probeType != gping.ProbeHTTP {
		return reportUsage(stderr, asJSON, "--slow is only supported for http probes", "use 'ghttp --slow <url>'")
	}
	waitChanged := fs.Changed("wait")
	if waitChanged {
		if waitSec < 0 || waitSec > 30 {
			return reportUsage(stderr, asJSON, "--wait must be between 0 and 30 seconds", "")
		}
		if probeType == gping.ProbeContinuousPing && waitSec > 0 {
			return reportUsage(stderr, asJSON, "--wait cannot be used with continuous_ping", "")
		}
	}

	requireProject := allowPrivate || saveRun || len(scopes) > 0
	client, _, _, err := buildClient(cf, requireProject, version)
	if err != nil {
		return reportError(stderr, asJSON, err)
	}

	opts := &gping.DispatchOptions{}
	hasOpts := false
	if ipv4Only {
		opts.IPVersion = "ipv4"
		hasOpts = true
	} else if ipv6Only {
		opts.IPVersion = "ipv6"
		hasOpts = true
	}
	if timeoutMs > 0 {
		opts.TimeoutMs = timeoutMs
		hasOpts = true
	}
	if intervalMs > 0 {
		opts.IntervalMs = intervalMs
		hasOpts = true
	}
	switch probeType {
	case gping.ProbePing:
		if fs.Changed("count") && count > 0 {
			opts.Count = count
			hasOpts = true
		}
		if fs.Changed("size") {
			v := payloadSize
			opts.PayloadBytes = &v
			hasOpts = true
		}
	case gping.ProbeMTR:
		if maxHops > 0 {
			opts.MaxHops = maxHops
			hasOpts = true
		}
		if cycles > 0 {
			opts.Cycles = cycles
			hasOpts = true
		}
	case gping.ProbeTCP:
		if tcpPort > 0 {
			opts.Port = tcpPort
			hasOpts = true
		}
	case gping.ProbeDNS:
		if dnsType != "" {
			opts.DNSRecordType = strings.ToUpper(strings.TrimSpace(dnsType))
			hasOpts = true
		}
		if dnsResolver != "" {
			opts.DNSResolver = strings.TrimSpace(dnsResolver)
			hasOpts = true
		}
		if dnsDoT {
			opts.DNSTransport = "dot"
			hasOpts = true
		} else if dnsTCP {
			opts.DNSTransport = "tcp"
			hasOpts = true
		}
		if dnssec {
			opts.DNSSEC = true
			hasOpts = true
		}
	case gping.ProbeHTTP:
		if httpMethod != "" {
			opts.HTTPMethod = strings.ToUpper(strings.TrimSpace(httpMethod))
			hasOpts = true
		}
		if userAgent != "" {
			opts.UserAgent = userAgent
			hasOpts = true
		}
		if referer != "" {
			opts.Referer = referer
			hasOpts = true
		}
		if cookie != "" {
			opts.Cookie = cookie
			hasOpts = true
		}
		if bodyData != "" {
			opts.Body = bodyData
			hasOpts = true
		}
		if contentType != "" {
			opts.ContentType = contentType
			hasOpts = true
		}
		if http3 {
			opts.HTTPVersion = "http3"
			hasOpts = true
		} else if http2 {
			opts.HTTPVersion = "http2"
			hasOpts = true
		} else if http1 {
			opts.HTTPVersion = "http1"
			hasOpts = true
		}
		if httpSlow {
			opts.HTTPPacing = gping.HTTPPacingSlow
			hasOpts = true
		}
		if fs.Changed("max-redirects") {
			v := maxRedirects
			opts.MaxRedirects = &v
			hasOpts = true
		}
		for _, rawH := range customHeaders {
			k, v, ok := strings.Cut(rawH, ":")
			if !ok || strings.TrimSpace(k) == "" {
				return reportUsage(stderr, asJSON, fmt.Sprintf("invalid -H header %q", rawH), "expected format 'Name: Value'")
			}
			opts.CustomHeaders = append(opts.CustomHeaders, gping.HTTPHeader{
				Name:  strings.TrimSpace(k),
				Value: strings.TrimSpace(v),
			})
			hasOpts = true
		}
	}

	cleanedNodeIDs := cleanUpper(nodeIDs, false)
	if probeType == gping.ProbeMTR {
		if len(cleanedNodeIDs) > 1 && client.Mode != gping.CallerCommercial {
			return reportUsage(stderr, asJSON, "mtr supports only 1 probe node at a time", "pass a single --node <id>")
		}
		if len(cleanedNodeIDs) == 0 {
			outIsTTY, _, _ := detectTTY(stdout, cf.noColor)
			errIsTTY, _, _ := detectTTY(stderr, cf.noColor)
			if !isInteractiveReader(stdin) || (!outIsTTY && !errIsTTY) {
				return reportUsage(stderr, asJSON, "mtr requires selecting a specific probe node via --node <id> (auto-assignment is disabled)", "run 'gping nodes --probe mtr' to list available nodes")
			}
			listCtx, listCancel := context.WithTimeout(ctx, 10*time.Second)
			candidates, lErr := client.ListNodes(listCtx, gping.NodeFilter{
				Scopes:          cleanUpper(scopes, false),
				Online:          true,
				SchedulableOnly: true,
				ProbeType:       gping.ProbeMTR,
				Limit:           200,
			})
			listCancel()
			if lErr != nil {
				return reportError(stderr, asJSON, fmt.Errorf("failed to list MTR nodes: %w", lErr))
			}
			cSet := toStringSet(cleanUpper(countries, true))
			xSet := toStringSet(cleanUpper(excludes, true))
			rSet := toStringSet(cleanUpper(regions, true))
			ctSet := toStringSet(cleanUpper(continents, true))
			carSet := toStringSet(cleanUpper(carriers, false))
			var filtered []gping.NodeInfo
			for _, n := range candidates {
				if !n.Online || !n.Schedulable {
					continue
				}
				cc := strings.ToUpper(gping.DerefString(n.Location.CountryCode))
				rc := strings.ToUpper(gping.DerefString(n.Location.RegionCode))
				ct := strings.ToUpper(gping.DerefString(n.Location.ContinentCode))
				if len(cSet) > 0 && !cSet[cc] {
					continue
				}
				if len(xSet) > 0 && xSet[cc] {
					continue
				}
				if len(rSet) > 0 && !rSet[rc] {
					continue
				}
				if len(ctSet) > 0 && !ctSet[ct] {
					continue
				}
				if len(carSet) > 0 && !nodeMatchesCarrier(n, carSet) {
					continue
				}
				filtered = append(filtered, n)
			}
			picked, pErr := promptSelectMTRNode(stdin, stderr, filtered)
			if pErr != nil {
				return reportUsage(stderr, asJSON, pErr.Error(), "")
			}
			cleanedNodeIDs = []string{picked.ID}
			maxNodes = 1
		}
	}

	sel := &gping.DispatchSelector{
		Scopes:            cleanUpper(scopes, false),
		NodeIDs:           cleanedNodeIDs,
		Continents:        cleanUpper(continents, true),
		Countries:         cleanUpper(countries, true),
		ExcludedCountries: cleanUpper(excludes, true),
		Regions:           cleanUpper(regions, true),
		CarrierCodes:      cleanUpper(carriers, false),
		SelectionStrategy: strings.TrimSpace(strategy),
		MaxNodes:          maxNodes,
	}
	if probeType == gping.ProbeMTR && client.Mode != gping.CallerCommercial {
		sel.Continents = nil
		sel.Countries = nil
		sel.ExcludedCountries = nil
		sel.Regions = nil
		sel.CarrierCodes = nil
		sel.MaxNodes = 1
	}
	hasSel := len(sel.Scopes)+len(sel.NodeIDs)+len(sel.Continents)+len(sel.Countries)+
		len(sel.ExcludedCountries)+len(sel.Regions)+len(sel.CarrierCodes) > 0 ||
		sel.SelectionStrategy != "" || sel.MaxNodes > 0

	payload := gping.DispatchRequest{
		ProbeType: probeType,
		Target:    target,
	}
	if hasSel {
		payload.Selector = sel
	}
	if hasOpts {
		payload.Options = opts
	}
	if allowPrivate {
		t := true
		payload.AllowPrivateTargets = &t
	}
	if saveRun {
		t := true
		payload.Save = &t
		payload.Label = runLabel
	}

	isTTY, useColor, width := detectTTY(stdout, cf.noColor)
	effectiveMode := strings.ToLower(strings.TrimSpace(modeStr))
	if effectiveMode == "" || effectiveMode == "auto" {
		if asJSON || asJSONL || asMarkdown {
			effectiveMode = "stream"
		} else if waitChanged {
			effectiveMode = "wait"
		} else if isTTY {
			effectiveMode = "live"
		} else {
			effectiveMode = "stream"
		}
	}
	if waitChanged {
		effectiveMode = "wait"
	}
	if effectiveMode != "live" && effectiveMode != "stream" && effectiveMode != "wait" {
		return reportUsage(stderr, asJSON, fmt.Sprintf("invalid --mode %q", modeStr), "expected auto, live, or stream")
	}

	rs := gping.NewRunState(probeType, target, client.Mode, client.ProjectID, sortBy, verbose)
	var stateMu sync.Mutex

	runOpts := []gping.RunOption{
		gping.WithRunState(rs, &stateMu),
	}
	if waitChanged {
		runOpts = append(runOpts, gping.WithWait(waitSec))
	} else if asJSONL || (effectiveMode == "stream" && !asJSON && !asMarkdown) {
		// Callback runs while stateMu is held inside client.Run, serializing stdout writes.
		runOpts = append(runOpts, gping.WithOnSample(func(sm gping.NodeSample, state *gping.RunState) {
			if asJSONL {
				if raw, mErr := json.Marshal(sm); mErr == nil {
					_, _ = stdout.Write(append(raw, '\n'))
				}
				return
			}
			fmt.Fprintln(stdout, render.FormatStreamLine(state, sm, useColor))
		}))
	}

	if effectiveMode == "live" && isTTY && !asJSON && !asJSONL && !asMarkdown {
		live := render.NewLiveRenderer(stdout, useColor, altScreen, width)
		live.Begin()
		defer live.End("")

		client.OnStatus = func(s string) {
			stateMu.Lock()
			rs.StatusText = s
			stateMu.Unlock()
		}

		resizeFd := -1
		if f, ok := stdout.(*os.File); ok {
			resizeFd = int(f.Fd())
		}
		resizeCh, stopResize := render.WatchResize(resizeFd)
		defer stopResize()

		type runOutcome struct {
			res *gping.RunResult
			err error
		}
		doneCh := make(chan runOutcome, 1)
		go func() {
			res, rErr := client.Run(ctx, payload, runOpts...)
			doneCh <- runOutcome{res: res, err: rErr}
		}()

		ticker := time.NewTicker(85 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case out := <-doneCh:
				if out.err != nil {
					live.End("")
					return reportError(stderr, asJSON, out.err)
				}
				w := live.Width()
				stateMu.Lock()
				rs.Finalize(ctx.Err() != nil)
				finalFrame := render.RenderFrame(rs, useColor, w)
				stateMu.Unlock()
				live.End(finalFrame)
				return exitCodeFor(out.res)
			case <-resizeCh:
				_, _, newW := detectTTY(stdout, cf.noColor)
				live.SetWidth(newW)
			case <-ticker.C:
				w := live.Width()
				stateMu.Lock()
				rs.Tick++
				frame := render.RenderFrame(rs, useColor, w)
				stateMu.Unlock()
				live.Draw(frame)
			}
		}
	}

	res, err := client.Run(ctx, payload, runOpts...)
	if err != nil {
		return reportError(stderr, asJSON, err)
	}

	stateMu.Lock()
	defer stateMu.Unlock()
	if effectiveMode == "wait" {
		return emitFinal(stdout, rs, res, asJSON, asJSONL, asMarkdown, useColor, width)
	}
	if asJSONL {
		return exitCodeFor(res)
	}
	if asJSON || asMarkdown {
		return emitFinal(stdout, rs, res, asJSON, false, asMarkdown, useColor, width)
	}
	_, _ = io.WriteString(stdout, render.RenderStreamFooter(rs, useColor))
	return exitCodeFor(res)
}

func emitFinal(w io.Writer, rs *gping.RunState, res *gping.RunResult, asJSON, asJSONL, asMarkdown, color bool, width int) int {
	switch {
	case asJSON:
		out := struct {
			Dispatch   *gping.Dispatch             `json:"dispatch"`
			Nodes      map[string]gping.NodeInfo   `json:"nodes"`
			Samples    map[string]gping.NodeSample `json:"samples"`
			IPMetadata map[string]gping.IPMetadata `json:"ip_metadata"`
			Summary    gping.Summary               `json:"summary"`
			WebURL     string                      `json:"web_url,omitempty"`
		}{
			Dispatch:   rs.Dispatch,
			Nodes:      rs.Nodes,
			Samples:    rs.Samples,
			IPMetadata: rs.IPMeta,
			Summary:    rs.ComputeSummary(),
			WebURL:     rs.WebURL(),
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	case asJSONL:
		for _, id := range rs.SortedNodeIDs() {
			if sm, ok := rs.Samples[id]; ok {
				if raw, err := json.Marshal(sm); err == nil {
					_, _ = w.Write(append(raw, '\n'))
				}
			}
		}
	case asMarkdown:
		_, _ = io.WriteString(w, render.RenderMarkdown(rs))
	default:
		_, _ = io.WriteString(w, render.RenderFrame(rs, color, width))
	}
	return exitCodeFor(res)
}

func exitCodeFor(res *gping.RunResult) int {
	if res != nil && res.AllSucceeded() {
		return ExitOK
	}
	return ExitPartial
}

func runLogin(ctx context.Context, binName string, args []string, version string, stdout, stderr io.Writer) int {
	cmdPath := commandDisplay(binName, "login")
	fs := pflag.NewFlagSet(cmdPath, pflag.ContinueOnError)
	var cf commonFlags
	bindCommonFlags(fs, &cf)
	var useDevice, noBrowser bool
	var storeMode string
	fs.BoolVar(&useDevice, "device", false, "Use OAuth 2.0 Device Authorization Grant (headless / SSH)")
	fs.BoolVar(&noBrowser, "no-browser", false, "Print sign-in URL without opening the browser")
	fs.StringVar(&storeMode, "credential-store", "", "Credential store mode: auto|keychain|file")
	usage := func(w io.Writer) {
		printSubcommandUsage(w, cmdPath, "Sign in via Leaflow OIDC (shared with leaflow CLI).", fs)
	}
	if ok, code := parseFlags(fs, args, args, cmdPath, usage, stdout, stderr); !ok {
		return code
	}
	if ok, code := rejectExtraArgs(fs.Args(), args, 0, cmdPath, stderr); !ok {
		return code
	}
	cfg, err := auth.LoadConfig(cf.configPath)
	if err != nil {
		return reportError(stderr, false, err)
	}
	if storeMode != "" {
		if _, pErr := auth.ParseStorageMode(storeMode); pErr != nil {
			return reportUsage(stderr, false, pErr.Error(), "expected auto, keychain, or file")
		}
		cfg.CredentialStore = storeMode
		_ = cfg.Save()
	}
	mgr, err := auth.NewManager(cfg, cf.ctxName, cf.projectID, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return reportError(stderr, false, err)
	}
	mgr.AllowInsecureHTTP = cf.allowInsecureHTTP
	_ = version
	var creds *auth.Credentials
	if useDevice || auth.IsHeadlessEnv() {
		creds, err = mgr.LoginDevice(ctx, func(dc *auth.DeviceCode) {
			fmt.Fprintf(stdout, "\nOpen this URL to sign in:\n  %s\n\nEnter code:  %s\n\nWaiting for browser approval…\n",
				firstNonEmpty(dc.CompleteURI, dc.VerificationURI), dc.UserCode)
			if !noBrowser && !auth.IsHeadlessEnv() {
				auth.OpenBrowser(firstNonEmpty(dc.CompleteURI, dc.VerificationURI))
			}
		})
	} else {
		creds, err = mgr.LoginPKCE(ctx, func(target string) {
			fmt.Fprintf(stdout, "Opening browser to sign in (context=%s):\n  %s\n", mgr.ContextName(), target)
			if !noBrowser {
				auth.OpenBrowser(target)
			}
		})
	}
	if err != nil {
		return reportError(stderr, false, err)
	}
	sessionKind := "session"
	if creds.Offline {
		sessionKind = "offline (30d idle)"
	}
	fmt.Fprintf(stdout, "Signed in as %s (%s · store: %s)\n", firstNonEmpty(creds.Account, "leaflow user"), sessionKind, mgr.BackendName())
	fmt.Fprintln(stdout, "Shared automatically with leaflow, gping, ghttp, gmtr, gtcp, and gdns.")
	return ExitOK
}

func runLogout(ctx context.Context, binName string, args []string, stdout, stderr io.Writer) int {
	cmdPath := commandDisplay(binName, "logout")
	fs := pflag.NewFlagSet(cmdPath, pflag.ContinueOnError)
	var cf commonFlags
	bindCommonFlags(fs, &cf)
	usage := func(w io.Writer) {
		printSubcommandUsage(w, cmdPath, "Revoke and clear shared Leaflow credentials.", fs)
	}
	if ok, code := parseFlags(fs, args, args, cmdPath, usage, stdout, stderr); !ok {
		return code
	}
	if ok, code := rejectExtraArgs(fs.Args(), args, 0, cmdPath, stderr); !ok {
		return code
	}
	cfg, err := auth.LoadConfig(cf.configPath)
	if err != nil {
		return reportError(stderr, false, err)
	}
	mgr, err := auth.NewManager(cfg, cf.ctxName, cf.projectID, nil)
	if err != nil {
		return reportError(stderr, false, err)
	}
	mgr.AllowInsecureHTTP = cf.allowInsecureHTTP
	if err := mgr.Logout(ctx); err != nil {
		return reportError(stderr, false, err)
	}
	fmt.Fprintf(stdout, "Logged out of context %q (shared with leaflow CLI).\n", mgr.ContextName())
	return ExitOK
}

func runWhoami(_ context.Context, binName string, args []string, stdout, stderr io.Writer) int {
	cmdPath := commandDisplay(binName, "whoami")
	fs := pflag.NewFlagSet(cmdPath, pflag.ContinueOnError)
	var cf commonFlags
	bindCommonFlags(fs, &cf)
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "Print status as JSON")
	usage := func(w io.Writer) {
		printSubcommandUsage(w, cmdPath, "Show active auth mode, account, and API endpoints.", fs)
	}
	if ok, code := parseFlags(fs, args, args, cmdPath, usage, stdout, stderr); !ok {
		return code
	}
	if ok, code := rejectExtraArgs(fs.Args(), args, 0, cmdPath, stderr); !ok {
		return code
	}
	cfg, err := auth.LoadConfig(cf.configPath)
	if err != nil {
		return reportError(stderr, asJSON, err)
	}
	mgr, err := auth.NewManager(cfg, cf.ctxName, cf.projectID, nil)
	if err != nil {
		return reportError(stderr, asJSON, err)
	}
	creds, loadErr := mgr.LoadSnapshot()
	signedIn := loadErr == nil && creds != nil && (creds.AccountToken != "" || creds.RefreshToken != "")
	envTok := os.Getenv(gping.EnvToken) != ""
	eff := mgr.Effective()

	info := map[string]any{
		"context":          mgr.ContextName(),
		"issuer":           eff.Issuer,
		"client_id":        eff.ClientID,
		"project":          eff.Project,
		"signed_in":        signedIn,
		"env_scoped_token": envTok,
		"credential_store": mgr.BackendName(),
		"public_api":       eff.ResolveServiceURL("ping-public", gping.DefaultPublicAPI),
		"project_api":      eff.ResolveServiceURL("ping", gping.DefaultProjectAPI),
	}
	if signedIn {
		info["account"] = firstNonEmpty(creds.Account, auth.ReadJWTSubject(creds.AccountToken))
		info["offline"] = creds.Offline
		info["account_expires"] = creds.AccountExpires
		if creds.ProjectID != "" {
			info["cached_scoped_project"] = creds.ProjectID
		}
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
		return ExitOK
	}
	fmt.Fprintf(stdout, "Context:  %s\n", mgr.ContextName())
	switch {
	case envTok:
		fmt.Fprintf(stdout, "Auth:     %s (CI scoped token)\n", gping.EnvToken)
	case signedIn:
		fmt.Fprintf(stdout, "Auth:     signed in as %s (offline=%v)\n", firstNonEmpty(creds.Account, auth.ReadJWTSubject(creds.AccountToken), "unknown"), creds.Offline)
		fmt.Fprintf(stdout, "Store:    %s\n", mgr.BackendName())
	default:
		fmt.Fprintln(stdout, "Auth:     anonymous (run `gping login` or `leaflow login` for higher quota)")
	}
	if eff.Project != "" {
		fmt.Fprintf(stdout, "Project:  %s\n", eff.Project)
	}
	fmt.Fprintf(stdout, "Public:   %s\n", info["public_api"])
	fmt.Fprintf(stdout, "Project:  %s\n", info["project_api"])
	return ExitOK
}

func runNodes(ctx context.Context, binName string, args []string, version string, stdout, stderr io.Writer) int {
	cmdPath := commandDisplay(binName, "nodes")
	fs := pflag.NewFlagSet(cmdPath, pflag.ContinueOnError)
	var cf commonFlags
	bindCommonFlags(fs, &cf)
	var country, region, continent, carrier, probeType string
	var scopes []string
	var onlineOnly, asJSON bool
	fs.StringVar(&country, "country", "", "Filter by ISO 3166-1 country code")
	fs.StringVar(&region, "region", "", "Filter by ISO 3166-2 region code")
	fs.StringVar(&continent, "continent", "", "Filter by continent code")
	fs.StringVar(&carrier, "carrier", "", "Filter by carrier code")
	fs.StringVar(&probeType, "probe", "", "Filter by supported probe type")
	fs.StringSliceVar(&scopes, "scope", nil, "Commercial scopes: official,contributed,project")
	fs.BoolVar(&onlineOnly, "online", false, "Only show online nodes")
	fs.BoolVar(&asJSON, "json", false, "Print JSON")
	usage := func(w io.Writer) {
		printSubcommandUsage(w, cmdPath, "List available probe nodes.", fs)
	}
	if ok, code := parseFlags(fs, args, args, cmdPath, usage, stdout, stderr); !ok {
		return code
	}
	if ok, code := rejectExtraArgs(fs.Args(), args, 0, cmdPath, stderr); !ok {
		return code
	}
	cl, _, _, err := buildClient(cf, len(scopes) > 0, version)
	if err != nil {
		return reportError(stderr, asJSON, err)
	}
	nodes, err := cl.ListNodes(ctx, gping.NodeFilter{
		Scopes:        scopes,
		Online:        onlineOnly,
		CountryCode:   country,
		RegionCode:    region,
		ContinentCode: continent,
		CarrierCode:   carrier,
		ProbeType:     probeType,
		Limit:         200,
	})
	if err != nil {
		return reportError(stderr, asJSON, err)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(nodes)
		return ExitOK
	}
	_, useColor, width := detectTTY(stdout, cf.noColor)
	_, _ = io.WriteString(stdout, render.RenderNodesTable(nodes, cl.BaseURL, cl.Mode, useColor, width))
	return ExitOK
}

func runInstallLinks(binName, argv0 string, args []string, stdout, stderr io.Writer) int {
	cmdPath := commandDisplay(binName, "install-links")
	fs := pflag.NewFlagSet(cmdPath, pflag.ContinueOnError)
	var dir string
	var force bool
	fs.StringVar(&dir, "dir", "", "Directory to place symlinks (default: same directory as gping binary)")
	fs.BoolVar(&force, "force", false, "Overwrite existing unrelated files or symlinks")
	usage := func(w io.Writer) {
		printSubcommandUsage(w, cmdPath, "Create ghttp, gmtr, gtcp, and gdns symlinks pointing to gping.", fs)
	}
	if ok, code := parseFlags(fs, args, args, cmdPath, usage, stdout, stderr); !ok {
		return code
	}
	if ok, code := rejectExtraArgs(fs.Args(), args, 0, cmdPath, stderr); !ok {
		return code
	}
	exe, err := os.Executable()
	if err != nil {
		exe = argv0
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return reportError(stderr, false, fmt.Errorf("resolve executable: %w", err))
	}
	// Resolve symlinks first so running `ghttp install-links` on macOS never deletes
	// the real `gping` binary and creates a circular `gping -> ghttp -> gping` loop.
	if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
		exe = resolved
	}
	return installLinksForBinary(exe, dir, force, stdout, stderr)
}

func installLinksForBinary(exe, dir string, force bool, stdout, stderr io.Writer) int {
	realInfo, err := os.Stat(exe)
	if err != nil {
		fmt.Fprintf(stderr, "error: stat binary %s: %v\n", exe, err)
		return ExitUsage
	}
	if dir == "" {
		dir = filepath.Dir(exe)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		fmt.Fprintf(stderr, "error: resolve dir: %v\n", err)
		return ExitUsage
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintf(stderr, "error: create %s: %v\n", dir, err)
		return ExitUsage
	}
	realDir := dir
	if rd, rErr := filepath.EvalSymlinks(dir); rErr == nil {
		realDir = rd
	}
	target := exe
	if filepath.Dir(exe) == realDir {
		target = filepath.Base(exe)
	}
	for _, alias := range multiCallAliases {
		linkPath := filepath.Join(dir, alias)
		if lInfo, lErr := os.Lstat(linkPath); lErr == nil {
			if lInfo.Mode()&os.ModeSymlink == 0 {
				if os.SameFile(realInfo, lInfo) {
					continue
				}
				if !force {
					fmt.Fprintf(stderr, "error: refusing to overwrite existing file %s (pass --force to replace)\n", linkPath)
					return ExitUsage
				}
			} else {
				sameTarget := false
				if tInfo, sErr := os.Stat(linkPath); sErr == nil && os.SameFile(realInfo, tInfo) {
					sameTarget = true
				}
				if !sameTarget && !force {
					fmt.Fprintf(stderr, "error: refusing to overwrite unrelated symlink %s (pass --force to replace)\n", linkPath)
					return ExitUsage
				}
			}
			if err := os.Remove(linkPath); err != nil {
				fmt.Fprintf(stderr, "error: remove %s: %v\n", linkPath, err)
				return ExitUsage
			}
		} else if !os.IsNotExist(lErr) {
			fmt.Fprintf(stderr, "error: stat %s: %v\n", linkPath, lErr)
			return ExitUsage
		}
		if err := os.Symlink(target, linkPath); err != nil {
			fmt.Fprintf(stderr, "error: symlink %s -> %s: %v\n", linkPath, target, err)
			return ExitUsage
		}
		fmt.Fprintf(stdout, "linked %s -> %s\n", linkPath, target)
	}
	return ExitOK
}

// normalizeWaitArgs rewrites `--wait 10` / `-w 10` / `-vw 10` into `...=10` so pflag's
// NoOptDefVal works seamlessly for `--wait 1.1.1.1`, `--wait 10 1.1.1.1`, and `--wait=10 1.1.1.1`.
func normalizeWaitArgs(args []string) []string {
	return normalizeWaitArgsForFlags(args, nil)
}

func normalizeWaitArgsForFlags(args []string, fs *pflag.FlagSet) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "--") && len(a) > 2 {
			if a == "--wait" && i+1 < len(args) && isASCIIInt(args[i+1]) {
				out = append(out, a+"="+args[i+1])
				i++
				continue
			}
			out = append(out, a)
			if !strings.Contains(a, "=") && fs != nil {
				if f := fs.Lookup(a[2:]); f != nil && f.NoOptDefVal == "" && i+1 < len(args) {
					i++
					out = append(out, args[i])
				}
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 && !strings.Contains(a, "=") {
			shorts := a[1:]
			rewroteWait := false
			expectsVal := false
			for j := 0; j < len(shorts); j++ {
				ch := shorts[j : j+1]
				if ch == "w" {
					if j == len(shorts)-1 && i+1 < len(args) && isASCIIInt(args[i+1]) {
						out = append(out, a+"="+args[i+1])
						i++
						rewroteWait = true
					}
					break
				}
				if fs != nil {
					if f := fs.ShorthandLookup(ch); f != nil && f.NoOptDefVal == "" {
						if j == len(shorts)-1 {
							expectsVal = true
						}
						break
					}
				}
			}
			if rewroteWait {
				continue
			}
			out = append(out, a)
			if expectsVal && i+1 < len(args) {
				i++
				out = append(out, args[i])
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func isIPLiteral(raw string) bool {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimRight(s, ".")
	if s == "" {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

func isASCIIInt(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cleanUpper(in []string, upper bool) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if upper {
			s = strings.ToUpper(s)
		}
		out = append(out, s)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func toStringSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

func nodeMatchesCarrier(n gping.NodeInfo, want map[string]bool) bool {
	if pc := strings.TrimSpace(gping.DerefString(n.Network.PrimaryCarrierCode)); pc != "" && want[pc] {
		return true
	}
	for _, c := range n.Network.Carriers {
		if want[strings.TrimSpace(c.Code)] {
			return true
		}
	}
	return false
}

func printRootUsage(w io.Writer, binName, version string) {
	fmt.Fprintf(w, `ping.je — Leaflow Ping global network CLI (%s %s)

Multi-call binary: symlink as gping, ghttp, gmtr, gtcp, or gdns (run "%s install-links").
Login state is shared with "leaflow" CLI (~/.config/leaflow/config.yaml + OS keychain).

Usage:
  gping <target> [flags]                 Global ICMP ping (-c 0 / -t for continuous)
  ghttp <url> [flags]                    Global HTTP/1.1, H2, H3 timing waterfall & TLS
  gmtr  <target> --node <id> [flags]     MTR hop-by-hop route trace (interactive picker in TTY)
  gtcp  <host:port> [flags]              Global TCP handshake check
  gdns  [@resolver] <domain> [type]      Global DNS lookup (UDP / --tcp / --dot)

Subcommands:
  ping | http | mtr | tcp | dns          Explicit probe mode (works via gping <subcommand>)
  nodes                                  List available probe nodes
  login [--device]                       Sign in via Leaflow OIDC (shared with leaflow CLI)
  logout                                 Revoke & clear shared credentials
  whoami                                 Show active auth mode, account, and endpoints
  update [--check] [--version <tag>]     Self-update to the latest verified release (aliases: upgrade, self-update)
  install-links [--dir <path>] [--force] Create ghttp/gmtr/gtcp/gdns symlinks
  uninstall [--purge] [--dry-run]        Remove gping binary and multi-call symlinks (--purge also clears shared login & config.yaml)
  version                                Print CLI version

To update gping, run:
  gping update

Examples:
  gping 1.1.1.1 --country CN,HK --max-nodes 12
  gping -t 1.1.1.1                       Live continuous ping with sparklines
  gping --wait 10 1.1.1.1                Synchronous single-request output (CI/scripts)
  gping --mode stream 1.1.1.1            Append-only log output (no cursor rewrite)
  gping --json --wait 10 1.1.1.1 | jq .summary
  ghttp https://example.com --http3 -v
  ghttp https://example.com --slow       Staggered slow HTTP test (WAF-friendly)
  gdns @1.1.1.1:853 one.one.one.one HTTPS --dot
  gping --project <uuid> --private 10.0.0.1

%s · %s
`, binName, version, binName, gping.InviteText, gping.InviteURL)
}

func probeExample(cmdPath, probeType string) string {
	switch probeType {
	case gping.ProbeHTTP:
		return cmdPath + " https://example.com"
	case gping.ProbeMTR:
		return cmdPath + " 1.1.1.1 --node <id>"
	case gping.ProbeTCP:
		return cmdPath + " 1.1.1.1:443"
	case gping.ProbeDNS:
		return cmdPath + " example.com AAAA"
	default:
		return cmdPath + " 1.1.1.1"
	}
}

func printProbeUsage(w io.Writer, cmdPath, probeType string, fs *pflag.FlagSet) {
	if probeType == gping.ProbeDNS {
		fmt.Fprintf(w, "Usage: %s [@resolver] <domain> [type] [flags]\n\nFlags:\n", cmdPath)
	} else {
		fmt.Fprintf(w, "Usage: %s <target> [flags]\n\nFlags:\n", cmdPath)
	}
	fs.SetOutput(w)
	fs.PrintDefaults()
	fmt.Fprintf(w, "\nSubcommands: nodes, login, logout, whoami, update, install-links, uninstall, version, help\nRun '%s help' for full overview and examples.\n", strings.Fields(cmdPath)[0])
}
