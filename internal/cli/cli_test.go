package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LeaflowNET/gping"
	"github.com/LeaflowNET/gping/auth"
	"github.com/gorilla/websocket"
	"github.com/spf13/pflag"
)

func TestResolveInvocationMultiCall(t *testing.T) {
	cases := []struct {
		argv       []string
		wantBin    string
		wantAction string
		wantRest   []string
	}{
		{[]string{"/usr/local/bin/gping", "1.1.1.1"}, "gping", "ping", []string{"1.1.1.1"}},
		{[]string{"ghttp", "https://example.com"}, "ghttp", "http", []string{"https://example.com"}},
		{[]string{"/opt/bin/gmtr", "1.1.1.1"}, "gmtr", "mtr", []string{"1.1.1.1"}},
		{[]string{"gtcp.exe", "example.com:443"}, "gtcp", "tcp", []string{"example.com:443"}},
		{[]string{"gdns", "example.com", "HTTPS"}, "gdns", "dns", []string{"example.com", "HTTPS"}},
		{[]string{"gping", "http", "https://example.com"}, "gping", "http", []string{"https://example.com"}},
		{[]string{"gping", "login", "--device"}, "gping", "login", []string{"--device"}},
		{[]string{"ghttp", "whoami"}, "ghttp", "whoami", nil},
		{[]string{"gping", "-t", "1.1.1.1"}, "gping", "ping", []string{"-t", "1.1.1.1"}},
		{[]string{"gping", "--version"}, "gping", "version", nil},
		{[]string{"gmtr", "-V"}, "gmtr", "version", nil},
	}
	for _, tc := range cases {
		bin, act, rest := ResolveInvocation(tc.argv)
		if bin != tc.wantBin || act != tc.wantAction || strings.Join(rest, " ") != strings.Join(tc.wantRest, " ") {
			t.Fatalf("ResolveInvocation(%v) = (%q, %q, %v), want (%q, %q, %v)",
				tc.argv, bin, act, rest, tc.wantBin, tc.wantAction, tc.wantRest)
		}
	}
}

func TestEndToEndCLIWaitStreamAndMarkdown(t *testing.T) {
	t.Setenv("LEAFLOW_CONFIG_DIR", t.TempDir())
	t.Setenv("LEAFLOW_TOKEN", "")
	t.Setenv("NO_COLOR", "1")

	var gotPayloadBytesZero atomic.Bool
	var gotWaitTarget string
	var gotWaitParam string
	var gotClosed atomic.Bool
	var wsSrvURL string
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/challenge":
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"id": "01NODE00000000000000000001", "scope": "official", "name": "Hong Kong #1",
					"location": map[string]any{"country_code": "HK"},
					"network":  map[string]any{"primary_carrier_code": "cn.bgp", "supports_ipv4": true},
					"online":   true, "schedulable": true,
				}},
			})
		case r.URL.Path == "/v1/dispatches" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if opts, ok := body["options"].(map[string]any); ok {
				if pb, exists := opts["payload_bytes"]; exists && pb == float64(0) {
					gotPayloadBytesZero.Store(true)
				}
			}
			pt, _ := body["probe_type"].(string)
			if r.URL.Query().Get("wait") != "" && pt == "ping" {
				gotWaitTarget, _ = body["target"].(string)
				gotWaitParam = r.URL.Query().Get("wait")
			}
			resp := map[string]any{
				"id": "abcd1234abcd1234", "viewer_id": "11111111-1111-1111-1111-111111111111",
				"probe_type": pt, "target": body["target"], "canonical_target": body["target"],
				"eligible_node_count": 1, "dispatched_node_count": 1,
				"selection_strategy_applied": "global_balanced",
				"node_ids":                   []string{"01NODE00000000000000000001"},
				"joined":                     false, "heartbeat_seconds": 15,
				"realtime": map[string]any{
					"url": wsSrvURL + "/v1/realtime/ws", "ticket": "tk-1", "topic": "t-1",
					"expires_at": time.Now().Add(time.Minute).UTC(),
				},
			}
			if r.URL.Query().Get("wait") != "" {
				resp["completed"] = true
				resp["ip_metadata"] = map[string]any{
					"1.1.1.1": map[string]any{"ip": "1.1.1.1", "country_code": "AU", "asn": 13335, "org": "Cloudflare"},
				}
				switch pt {
				case "http":
					resp["samples"] = map[string]any{
						"01NODE00000000000000000001": map[string]any{
							"node_id": "01NODE00000000000000000001", "sequence": 1, "terminal": true,
							"emitted_at": time.Now().UTC(), "succeeded": true,
							"http": map[string]any{
								"resolved_ip": "1.1.1.1", "final_url": "https://example.com/", "protocol": "HTTP/2.0",
								"status_code": 200, "content_length": nil, "body_bytes": 1256, "ttfb_ms": 14.2, "total_ms": 22.8,
							},
						},
					}
				default:
					resp["samples"] = map[string]any{
						"01NODE00000000000000000001": map[string]any{
							"node_id": "01NODE00000000000000000001", "sequence": 1, "terminal": true,
							"emitted_at": time.Now().UTC(), "succeeded": true,
							"ping": map[string]any{
								"resolved_ip": "1.1.1.1", "sent_count": 4, "received_count": 4, "lost_count": 0,
								"packet_loss_rate": 0, "min_ms": 11.2, "avg_ms": 12.4, "max_ms": 13.8, "stddev_ms": 0.9,
							},
						},
					}
				}
			}
			_ = json.NewEncoder(w).Encode(resp)
		case strings.HasSuffix(r.URL.Path, "/samples"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true, "probe_type": "ping", "canonical_target": "1.1.1.1",
				"samples": map[string]any{}, "ip_metadata": map[string]any{},
			})
		case strings.HasSuffix(r.URL.Path, ":close"):
			gotClosed.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/v1/realtime/ws":
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			var authMsg map[string]any
			_ = c.ReadJSON(&authMsg)
			_ = c.WriteJSON(map[string]any{"type": "authenticated"})
			var subMsg map[string]any
			_ = c.ReadJSON(&subMsg)
			// Native EventBus batch envelope
			_ = c.WriteJSON(map[string]any{
				"type": "messages",
				"messages": []map[string]any{{
					"data": map[string]any{
						"probe_type": "ping", "node_id": "01NODE00000000000000000001", "sequence": 4,
						"terminal": true, "emitted_at": time.Now().UTC().Format(time.RFC3339Nano), "succeeded": true,
						"result": map[string]any{
							"resolved_ip": "1.1.1.1", "sent_count": 4, "received_count": 4, "lost_count": 0,
							"packet_loss_rate": 0, "min_ms": 9.1, "avg_ms": 10.2, "max_ms": 11.5, "stddev_ms": 0.6,
						},
						"ip_metadata": map[string]any{
							"1.1.1.1": map[string]any{"ip": "1.1.1.1", "country_code": "AU", "asn": 13335, "org": "Cloudflare"},
						},
					},
				}},
			})
			time.Sleep(150 * time.Millisecond)
		}
	}))
	defer srv.Close()
	wsSrvURL = "ws" + strings.TrimPrefix(srv.URL, "http")

	// 1. --wait 5 1.1.1.1 with -s 0
	var out, errBuf bytes.Buffer
	code := Main([]string{"gping", "--api", srv.URL, "--wait", "5", "-s", "0", "1.1.1.1"}, "0.2.0", nil, &out, &errBuf)
	if code != ExitOK || !gotPayloadBytesZero.Load() || gotWaitTarget != "1.1.1.1" || gotWaitParam != "5" {
		t.Fatalf("wait ping failed code=%d payloadZero=%v target=%q wait=%q stderr=%s stdout=%s",
			code, gotPayloadBytesZero.Load(), gotWaitTarget, gotWaitParam, errBuf.String(), out.String())
	}
	for _, want := range []string{"AS13335", "12.4ms", "https://ping.je/ping/1.1.1.1", gping.InviteText} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected %q in output:\n%s", want, out.String())
		}
	}
	for _, spin := range "░⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒" {
		if strings.ContainsRune(out.String(), spin) {
			t.Fatalf("forbidden character %q appeared in output", spin)
		}
	}

	// 2. ghttp --markdown
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"ghttp", "--api", srv.URL, "--wait", "--max-redirects", "0", "--markdown", "https://example.com"}, "0.2.0", nil, &out, &errBuf)
	if code != ExitOK || !strings.Contains(out.String(), "1.2KB") || !strings.Contains(out.String(), "| 200 |") || !strings.Contains(out.String(), "https://ping.je/http/https://example.com") {
		t.Fatalf("ghttp markdown failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 3. Realtime WS stream mode (EventBus batch) closes viewer and emits web link + invite footer
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"gping", "--api", srv.URL, "--mode", "stream", "1.1.1.1"}, "0.2.0", nil, &out, &errBuf)
	if code != ExitOK || !gotClosed.Load() || !strings.Contains(out.String(), "avg=10.2ms") || !strings.Contains(out.String(), "https://ping.je/ping/1.1.1.1") {
		t.Fatalf("stream mode failed code=%d closed=%v out=%s err=%s", code, gotClosed.Load(), out.String(), errBuf.String())
	}

	// 4. --json stays strictly valid JSON and exposes web_url
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"gping", "--api", srv.URL, "--wait", "5", "--json", "1.1.1.1"}, "0.2.0", nil, &out, &errBuf)
	var parsed map[string]any
	if code != ExitOK || json.Unmarshal(out.Bytes(), &parsed) != nil || parsed["web_url"] != "https://ping.je/ping/1.1.1.1" {
		t.Fatalf("json output invalid code=%d out=%s", code, out.String())
	}

	// 5. --anon keeps CallerAnonymous even when TokenSource exists
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"gping", "nodes", "--anon", "--api", srv.URL}, "0.2.0", nil, &out, &errBuf)
	if code != ExitOK || !strings.Contains(out.String(), "(anonymous)") {
		t.Fatalf("expected (anonymous) mode with --anon, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestGpingUninstallSafetyAndPurge(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("LEAFLOW_CONFIG_DIR", cfgDir)
	t.Setenv("LEAFLOW_CREDENTIAL_STORE", "file")
	t.Setenv("LEAFLOW_CONFIG", "")

	binDir := t.TempDir()
	otherDir := t.TempDir()
	binPath := filepath.Join(binDir, "gping")
	decoyTarget := filepath.Join(otherDir, "third-party-http")
	if err := os.WriteFile(binPath, []byte("fake-gping"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoyTarget, []byte("other"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"ghttp", "gmtr", "gtcp", "gdns"} {
		if err := os.Symlink("gping", filepath.Join(binDir, alias)); err != nil {
			t.Fatal(err)
		}
	}
	decoyLink := filepath.Join(otherDir, "ghttp")
	if err := os.Symlink(decoyTarget, decoyLink); err != nil {
		t.Fatal(err)
	}

	cfg, err := auth.LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.EditContext("default").Account = "alice@leaflow.net"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	credFile := filepath.Join(cfgDir, "credentials", "default.json")
	if err := os.MkdirAll(filepath.Dir(credFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credFile, []byte(`{"account_token":"t"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	lockFile := filepath.Join(cfgDir, "renew.default.lock")
	if err := os.WriteFile(lockFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	plan, err := buildUninstallPlan(binPath, binPath, []string{binDir, otherDir}, commonFlags{}, false, false)
	if err != nil {
		t.Fatalf("buildUninstallPlan: %v", err)
	}
	if len(plan.Symlinks) != 4 {
		t.Fatalf("expected 4 matching symlinks, got %v", plan.Symlinks)
	}
	for _, s := range plan.Symlinks {
		if s == decoyLink {
			t.Fatal("decoy symlink must never be included in uninstall plan")
		}
	}

	var out, errBuf bytes.Buffer
	if code := executeGpingUninstall(context.Background(), plan, commonFlags{}, true, true, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("dry-run code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatal("dry-run removed binary")
	}

	out.Reset()
	errBuf.Reset()
	if code := executeGpingUninstall(context.Background(), plan, commonFlags{}, false, true, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("default uninstall code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatal("expected binary removed")
	}
	if _, err := os.Lstat(decoyLink); err != nil {
		t.Fatalf("decoy symlink was removed: %v", err)
	}
	if _, err := os.Stat(credFile); err != nil {
		t.Fatalf("shared leaflow credentials must be preserved without --purge: %v", err)
	}

	if err := os.WriteFile(binPath, []byte("fake-gping"), 0o755); err != nil {
		t.Fatal(err)
	}
	purgePlan, err := buildUninstallPlan(binPath, binPath, []string{binDir}, commonFlags{}, true, true)
	if err != nil {
		t.Fatalf("buildUninstallPlan purge: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := executeGpingUninstall(context.Background(), purgePlan, commonFlags{}, false, true, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("purge uninstall code=%d err=%s", code, errBuf.String())
	}
	for _, gone := range []string{binPath, credFile, lockFile, filepath.Join(cfgDir, "config.yaml")} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed on --purge", gone)
		}
	}
}

func TestInstallLinksAndWaitArgNormalization(t *testing.T) {
	dir := t.TempDir()
	realBin := filepath.Join(dir, "gping")
	if err := os.WriteFile(realBin, []byte("real-gping"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := installLinksForBinary(realBin, dir, false, &out, &errBuf); code != ExitOK {
		t.Fatalf("initial installLinks failed code=%d err=%s", code, errBuf.String())
	}
	thirdParty := filepath.Join(dir, "ghttp")
	_ = os.Remove(thirdParty)
	if err := os.WriteFile(thirdParty, []byte("third-party"), 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := installLinksForBinary(realBin, dir, false, &out, &errBuf); code == ExitOK {
		t.Fatal("expected installLinks to refuse overwriting third-party binary")
	}
	if code := installLinksForBinary(realBin, dir, true, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected --force to succeed, got code=%d err=%s", code, errBuf.String())
	}

	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fs.BoolP("verbose", "v", false, "")
	fs.IntP("wait", "w", 0, "")
	fs.Lookup("wait").NoOptDefVal = "10"
	fs.StringP("data", "d", "", "")
	if got := strings.Join(normalizeWaitArgsForFlags([]string{"-vw", "5", "1.1.1.1"}, fs), "|"); got != "-vw=5|1.1.1.1" {
		t.Fatalf("unexpected -vw rewrite: %s", got)
	}
	if got := strings.Join(normalizeWaitArgsForFlags([]string{"--wait", "-5", "1.1.1.1"}, fs), "|"); got != "--wait=-5|1.1.1.1" {
		t.Fatalf("unexpected negative wait rewrite: %s", got)
	}
	if got := strings.Join(normalizeWaitArgsForFlags([]string{"-d", "-w", "5", "https://example.com"}, fs), "|"); got != "-d|-w|5|https://example.com" {
		t.Fatalf("corrupted -d option value: %s", got)
	}

	// Non-TTY purge without --yes refused; multi-context config.yaml preserved.
	cfgDir := t.TempDir()
	t.Setenv("LEAFLOW_CONFIG_DIR", cfgDir)
	t.Setenv("LEAFLOW_CREDENTIAL_STORE", "file")
	t.Setenv("LEAFLOW_CONFIG", "")
	cfg, _ := auth.LoadConfig("")
	cfg.EditContext("default").Account = "a@leaflow.net"
	cfg.EditContext("prod").Account = "b@leaflow.net"
	_ = cfg.Save()
	uBin := filepath.Join(t.TempDir(), "gping")
	_ = os.WriteFile(uBin, []byte("bin"), 0o755)
	uPlan, err := buildUninstallPlan(uBin, uBin, []string{filepath.Dir(uBin)}, commonFlags{}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if code := executeGpingUninstall(context.Background(), uPlan, commonFlags{}, false, false, strings.NewReader(""), &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage without --yes, got %d", code)
	}
	if code := executeGpingUninstall(context.Background(), uPlan, commonFlags{}, false, true, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("multi-context purge failed code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "config.yaml")); err != nil {
		t.Fatalf("expected shared multi-context config.yaml preserved: %v", err)
	}
}

func TestSlowFlagHTTPOnly(t *testing.T) {
	var gotPacing string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/challenge":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/nodes":
			_, _ = w.Write([]byte(`{"items":[{"id":"01NODE00000000000000000001","scope":"official","name":"cn-gz","sponsor":{"name":"Leaflow","url":"https://leaflow.net"},"location":{"country_code":"CN"},"network":{"supports_ipv4":true},"online":true,"schedulable":true}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/dispatches":
			var body struct {
				Options struct {
					HTTPPacing string `json:"http_pacing"`
				} `json:"options"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotPacing = body.Options.HTTPPacing
			_, _ = w.Write([]byte(`{"id":"01DISP00000000000000000001","viewer_id":"00000000-0000-0000-0000-000000000001","probe_type":"http","target":"https://example.com","canonical_target":"https://example.com/","node_ids":["01NODE00000000000000000001"],"completed":true,"samples":{"01NODE00000000000000000001":{"node_id":"01NODE00000000000000000001","sequence":1,"terminal":true,"succeeded":true,"emitted_at":"2026-12-05T00:00:00Z","http":{"resolved_ip":"93.184.216.34","protocol":"HTTP/2.0","status_code":200,"body_bytes":512,"ttfb_ms":15.0,"total_ms":25.0}}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Rejected on ping, mtr, tcp, dns.
	for _, argv := range [][]string{
		{"gping", "--slow", "1.1.1.1"},
		{"gmtr", "--slow", "1.1.1.1"},
		{"gtcp", "--slow", "1.1.1.1:443"},
		{"gdns", "--slow", "example.com"},
	} {
		var out, errBuf bytes.Buffer
		if code := Main(argv, "0.3.0", nil, &out, &errBuf); code != ExitUsage {
			t.Errorf("argv=%v: got exit %d, want ExitUsage; stderr=%s", argv, code, errBuf.String())
		}
	}

	// Accepted on ghttp, sends http_pacing="slow", renders sponsor & slow web link.
	var out, errBuf bytes.Buffer
	code := Main([]string{"ghttp", "--anon", "--api", srv.URL, "--wait", "5", "--slow", "https://example.com"}, "0.3.0", nil, &out, &errBuf)
	if code != ExitOK || gotPacing != gping.HTTPPacingSlow {
		t.Fatalf("ghttp --slow failed code=%d pacing=%q stderr=%s stdout=%s", code, gotPacing, errBuf.String(), out.String())
	}
	for _, want := range []string{"SLOW", "Leaflow (https://leaflow.net)", "https://ping.je/http/https://example.com?pacing=slow"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected %q in output:\n%s", want, out.String())
		}
	}
}

func TestMTRRequiresExplicitNodeSelection(t *testing.T) {
	var gotNodeIDs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/challenge":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/nodes":
			_, _ = w.Write([]byte(`{"items":[{"id":"01NODE00000000000000000001","scope":"official","name":"hk-1","location":{"country_code":"HK"},"network":{"supports_ipv4":true},"online":true,"schedulable":true}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/dispatches":
			var body struct {
				Selector struct {
					NodeIDs []string `json:"node_ids"`
				} `json:"selector"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotNodeIDs = body.Selector.NodeIDs
			_, _ = w.Write([]byte(`{"id":"01DISP00000000000000000002","viewer_id":"00000000-0000-0000-0000-000000000001","probe_type":"mtr","target":"1.1.1.1","canonical_target":"1.1.1.1","node_ids":["01NODE00000000000000000001"],"completed":true,"samples":{"01NODE00000000000000000001":{"node_id":"01NODE00000000000000000001","sequence":1,"terminal":true,"succeeded":true,"emitted_at":"2026-12-05T00:00:00Z","mtr":{"resolved_ip":"1.1.1.1","hops":[{"hop":1,"ip":"1.1.1.1","sent_count":3,"received_count":3,"lost_count":0,"packet_loss_rate":0,"last_ms":1.2,"avg_ms":1.2,"min_ms":1.1,"max_ms":1.3}]}}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Non-TTY without --node must fail with ExitUsage (never auto-assign).
	var out, errBuf bytes.Buffer
	if code := Main([]string{"gmtr", "--anon", "--api", srv.URL, "1.1.1.1"}, "0.3.1", strings.NewReader(""), &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for gmtr without --node, got %d stderr=%s", code, errBuf.String())
	}
	// Multiple --node IDs on public MTR must fail with ExitUsage.
	errBuf.Reset()
	if code := Main([]string{"gmtr", "--anon", "--api", srv.URL, "--node", "n1,n2", "1.1.1.1"}, "0.3.1", strings.NewReader(""), &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for gmtr with 2 nodes, got %d stderr=%s", code, errBuf.String())
	}
	// Explicit single --node succeeds and sends node_ids=[id].
	out.Reset()
	errBuf.Reset()
	code := Main([]string{"gmtr", "--anon", "--api", srv.URL, "--wait", "5", "--node", "01NODE00000000000000000001", "1.1.1.1"}, "0.3.1", strings.NewReader(""), &out, &errBuf)
	if code != ExitOK || len(gotNodeIDs) != 1 || gotNodeIDs[0] != "01NODE00000000000000000001" {
		t.Fatalf("expected gmtr --node success, code=%d nodeIDs=%v stderr=%s", code, gotNodeIDs, errBuf.String())
	}

	// Interactive promptSelectMTRNode picks chosen index cleanly and honors cancel ('q').
	cc := "HK"
	nodes := []gping.NodeInfo{
		{ID: "01NODE1", Name: "hk-1", Location: gping.NodeLocation{CountryCode: &cc}},
		{ID: "01NODE2", Name: "hk-2", Location: gping.NodeLocation{CountryCode: &cc}},
	}
	var promptOut bytes.Buffer
	picked, err := promptSelectMTRNode(strings.NewReader("2\n"), &promptOut, nodes)
	if err != nil || picked.ID != "01NODE2" {
		t.Fatalf("promptSelectMTRNode picked=%+v err=%v", picked, err)
	}
	if _, err := promptSelectMTRNode(strings.NewReader("q\n"), &promptOut, nodes); err == nil {
		t.Fatalf("expected cancel error on 'q'")
	}
}
