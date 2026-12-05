package gping

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	altcha "github.com/altcha-org/altcha-lib-go/v2"
	"github.com/gorilla/websocket"
	"github.com/spf13/pflag"
	"github.com/zalando/go-keyring"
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
	}
	for _, tc := range cases {
		bin, act, rest := ResolveInvocation(tc.argv)
		if bin != tc.wantBin || act != tc.wantAction || strings.Join(rest, " ") != strings.Join(tc.wantRest, " ") {
			t.Fatalf("ResolveInvocation(%v) = (%q, %q, %v), want (%q, %q, %v)",
				tc.argv, bin, act, rest, tc.wantBin, tc.wantAction, tc.wantRest)
		}
	}
}

type fakeKeyring struct {
	data    map[string]string
	failSet error
}

func (f *fakeKeyring) Get(service, user string) (string, error) {
	v, ok := f.data[service+"/"+user]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}
func (f *fakeKeyring) Set(service, user, pw string) error {
	if f.failSet != nil {
		return f.failSet
	}
	if f.data == nil {
		f.data = map[string]string{}
	}
	f.data[service+"/"+user] = pw
	return nil
}
func (f *fakeKeyring) Delete(service, user string) error {
	delete(f.data, service+"/"+user)
	return nil
}

func TestSharedLeaflowCredentialStoreInterop(t *testing.T) {
	dir := t.TempDir()
	kr := &fakeKeyring{}
	store := newCredentialStoreAt(dir, "default", StorageAuto, kr)

	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	in := &Credentials{
		AccountToken:   "acct-jwt-1",
		AccountExpires: exp,
		RefreshToken:   "ref-tok-1",
		Account:        "alice@leaflow.net",
		Offline:        true,
	}
	if err := store.Save(in); err != nil {
		t.Fatalf("Save keyring: %v", err)
	}
	// Verify exact keyring service name shared with leaflow CLI.
	raw, err := kr.Get("leaflow-cli", "default")
	if err != nil || !strings.Contains(raw, `"account_token":"acct-jwt-1"`) {
		t.Fatalf("unexpected keyring payload: %q err=%v", raw, err)
	}

	// Simulate keychain size limit failure -> falls back to 0600 file and deletes stale keyring entry.
	kr.failSet = errors.New("item too big")
	in.AccountToken = "acct-jwt-2"
	if err := store.Save(in); err != nil {
		t.Fatalf("Save fallback file: %v", err)
	}
	if _, err := kr.Get("leaflow-cli", "default"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("expected stale keyring entry deleted on fallback, got err=%v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "credentials", "default.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 fallback file, got info=%v err=%v", info, err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.AccountToken != "acct-jwt-2" || !loaded.Offline {
		t.Fatalf("unexpected loaded creds: %+v err=%v", loaded, err)
	}

	// Simulate recovery back to keychain -> fallback file must be removed.
	kr.failSet = nil
	in.AccountToken = "acct-jwt-3"
	if err := store.Save(in); err != nil {
		t.Fatalf("Save back to keyring: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "credentials", "default.json")); !os.IsNotExist(err) {
		t.Fatalf("expected fallback file removed after keyring save, err=%v", err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("expected ErrNoCredentials after Clear, got %v", err)
	}
}

func TestConfigRoundTripAndDomainRewrite(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LEAFLOW_CONFIG_DIR", dir)
	t.Setenv("LEAFLOW_CONFIG", "")
	t.Setenv("LEAFLOW_PROJECT", "")
	t.Setenv("LEAFLOW_DOMAIN", "")

	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	ec := cfg.EditContext("staging")
	ec.Domain = "leaflow.test"
	ec.Project = "proj-123"
	cfg.Current = "staging"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := LoadConfig("")
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	eff := reloaded.EffectiveContext("", "")
	if eff.Project != "proj-123" || eff.Issuer != DefaultIssuer || eff.ClientID != DefaultClientID {
		t.Fatalf("unexpected effective context: %+v", eff)
	}
	if got := eff.ResolveServiceURL("ping", DefaultProjectAPI); got != "https://ping.leaflow.test" {
		t.Fatalf("expected rewritten domain, got %q", got)
	}
}

func TestAltchaFetchAndParallelSolve(t *testing.T) {
	const hmacSecret = "gping-test-secret"
	const keySecret = "gping-key-secret"
	derive := altcha.DeriveKeyPBKDF2()

	var enabled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !enabled.Load() {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		counter := 17
		exp := time.Now().UTC().Add(time.Minute)
		ch, err := altcha.CreateChallenge(altcha.CreateChallengeOptions{
			Algorithm:              "PBKDF2/SHA-256",
			DeriveKey:              derive,
			HMACSignatureSecret:    hmacSecret,
			HMACKeySignatureSecret: keySecret,
			Cost:                   20,
			KeyLength:              32,
			Counter:                &counter,
			ExpiresAt:              &exp,
			Data:                   map[string]any{"tier": "anonymous"},
		})
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ch)
	}))
	defer srv.Close()

	// 1. 204 No Content -> empty header
	hdr, err := FetchAndSolveAltcha(context.Background(), srv.Client(), srv.URL, "")
	if err != nil || hdr != "" {
		t.Fatalf("expected empty header on 204, got %q err=%v", hdr, err)
	}

	// 2. 200 OK -> parallel solve verifies cleanly
	enabled.Store(true)
	hdr, err = FetchAndSolveAltcha(context.Background(), srv.Client(), srv.URL, "")
	if err != nil || hdr == "" {
		t.Fatalf("FetchAndSolveAltcha failed: %q err=%v", hdr, err)
	}
	raw, err := base64.StdEncoding.DecodeString(hdr)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	var payload altcha.Payload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	vr, err := altcha.VerifySolution(altcha.VerifySolutionOptions{
		Challenge:              payload.Challenge,
		Solution:               payload.Solution,
		DeriveKey:              derive,
		HMACSignatureSecret:    hmacSecret,
		HMACKeySignatureSecret: keySecret,
	})
	if err != nil || !vr.Verified {
		t.Fatalf("VerifySolution failed: %+v err=%v", vr, err)
	}
}

func TestEndToEndCLIWaitStreamAndRenderer(t *testing.T) {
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
			_ = c.WriteJSON(map[string]any{
				"type": "event", "topic": "t-1",
				"data": map[string]any{
					"probe_type": "ping", "node_id": "01NODE00000000000000000001", "sequence": 1,
					"terminal": true, "emitted_at": time.Now().UTC().Format(time.RFC3339Nano), "succeeded": true,
					"result": map[string]any{
						"resolved_ip": "1.1.1.1", "sent_count": 4, "received_count": 4, "lost_count": 0,
						"packet_loss_rate": 0, "min_ms": 9.1, "avg_ms": 10.2, "max_ms": 11.5, "stddev_ms": 0.6,
					},
					"ip_metadata": map[string]any{
						"1.1.1.1": map[string]any{"ip": "1.1.1.1", "country_code": "AU", "asn": 13335, "org": "Cloudflare"},
					},
				},
			})
			time.Sleep(150 * time.Millisecond)
		}
	}))
	defer srv.Close()
	wsSrvURL = "ws" + strings.TrimPrefix(srv.URL, "http")

	// 1. --wait 5 1.1.1.1 (space-separated) with explicit -s 0 preserves payload_bytes: 0 and target
	var out, errBuf bytes.Buffer
	code := Main([]string{"gping", "--api", srv.URL, "--wait", "5", "-s", "0", "1.1.1.1"}, "0.2.0", nil, &out, &errBuf)
	if code != ExitOK || !gotPayloadBytesZero.Load() || gotWaitTarget != "1.1.1.1" || gotWaitParam != "5" {
		t.Fatalf("wait ping failed code=%d payloadZero=%v target=%q wait=%q stderr=%s stdout=%s",
			code, gotPayloadBytesZero.Load(), gotWaitTarget, gotWaitParam, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "AS13335") || !strings.Contains(out.String(), "12.4ms") {
		t.Fatalf("expected GeoIP ASN and avg ms in output:\n%s", out.String())
	}
	for _, spin := range "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒" {
		if strings.ContainsRune(out.String(), spin) {
			t.Fatalf("spinner character %q must not appear in output", spin)
		}
	}

	// 2. ghttp --markdown handles null content_length + body_bytes
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"ghttp", "--api", srv.URL, "--wait", "--max-redirects", "0", "--markdown", "https://example.com"}, "0.2.0", nil, &out, &errBuf)
	if code != ExitOK || !strings.Contains(out.String(), "1.2KB") || !strings.Contains(out.String(), "| 200 |") {
		t.Fatalf("ghttp markdown failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 3. Realtime WS stream mode uses "sequence" and closes viewer on exit
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"gping", "--api", srv.URL, "--mode", "stream", "1.1.1.1"}, "0.2.0", nil, &out, &errBuf)
	if code != ExitOK || !gotClosed.Load() || !strings.Contains(out.String(), "avg=10.2ms") {
		t.Fatalf("stream mode failed code=%d closed=%v out=%s err=%s", code, gotClosed.Load(), out.String(), errBuf.String())
	}

	// 4. LiveRenderer hides and restores cursor reliably
	var ttyBuf bytes.Buffer
	lr := NewLiveRenderer(&ttyBuf, true, false, 100)
	lr.Begin()
	lr.Draw("line1\nline2\n")
	lr.End("done\n")
	if !strings.Contains(ttyBuf.String(), ansiCursorOff) || !strings.HasSuffix(ttyBuf.String(), ansiCursorOn) {
		t.Fatalf("expected cursor hide and restore escapes in %q", ttyBuf.String())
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

	// Seed shared leaflow config + file credentials + lock file
	cfg, err := LoadConfig("")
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

	// 1. Plan matches only the 4 symlinks pointing to binPath, NOT decoyLink.
	plan, err := buildUninstallPlan(binPath, binPath, []string{binDir, otherDir}, commonFlags{}, false, false)
	if err != nil {
		t.Fatalf("buildUninstallPlan: %v", err)
	}
	if len(plan.Symlinks) != 4 {
		t.Fatalf("expected 4 matching symlinks, got %v", plan.Symlinks)
	}
	for _, s := range plan.Symlinks {
		if s == decoyLink {
			t.Fatalf("decoy symlink must never be included in uninstall plan")
		}
	}

	// 2. Dry-run touches nothing.
	var out, errBuf bytes.Buffer
	if code := executeGpingUninstall(context.Background(), plan, commonFlags{}, true, true, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("dry-run code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("dry-run removed binary")
	}

	// 3. Default uninstall removes binary + matching symlinks, preserves decoy and shared leaflow credentials.
	out.Reset()
	errBuf.Reset()
	if code := executeGpingUninstall(context.Background(), plan, commonFlags{}, false, true, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("default uninstall code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("expected binary removed")
	}
	if _, err := os.Lstat(decoyLink); err != nil {
		t.Fatalf("decoy symlink was removed: %v", err)
	}
	if _, err := os.Stat(credFile); err != nil {
		t.Fatalf("shared leaflow credentials must be preserved without --purge: %v", err)
	}

	// 4. --purge removes shared credentials, lock, config.yaml, and empty dirs cleanly.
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

func TestGpingReviewRegressions(t *testing.T) {
	// 1. LiveRenderer concurrency + Draw-after-End never re-hides cursor.
	var buf bytes.Buffer
	lr := NewLiveRenderer(&buf, true, false, 80)
	lr.Begin()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				lr.SetWidth(80 + (id+j)%20)
				_ = lr.Width()
				lr.Draw("frame\n")
			}
		}(i)
	}
	lr.End("final\n")
	wg.Wait()
	lr.Draw("late-frame\n")
	if !strings.HasSuffix(buf.String(), ansiCursorOn) {
		t.Fatalf("Draw after End re-hid cursor or wrote trailing output: %q", buf.String())
	}

	// 2. installLinksForBinary preserves real binary via symlink and refuses third-party overwrite without --force.
	dir := t.TempDir()
	realBin := filepath.Join(dir, "gping")
	if err := os.WriteFile(realBin, []byte("real-gping"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := installLinksForBinary(realBin, dir, false, &out, &errBuf); code != ExitOK {
		t.Fatalf("initial installLinks failed code=%d err=%s", code, errBuf.String())
	}
	// Replace ghttp with an unrelated binary: must refuse without --force.
	thirdParty := filepath.Join(dir, "ghttp")
	_ = os.Remove(thirdParty)
	if err := os.WriteFile(thirdParty, []byte("third-party"), 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := installLinksForBinary(realBin, dir, false, &out, &errBuf); code == ExitOK {
		t.Fatalf("expected installLinks to refuse overwriting third-party binary")
	}
	got, _ := os.ReadFile(realBin)
	if string(got) != "real-gping" {
		t.Fatalf("real binary was modified: %q", string(got))
	}
	if code := installLinksForBinary(realBin, dir, true, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected --force to succeed, got code=%d err=%s", code, errBuf.String())
	}

	// 3. Transport security blocks non-loopback plaintext http:// bearer leaks.
	if err := validateSafeHTTPURL("http://evil.example/v1/dispatches", false); err == nil {
		t.Fatal("expected error for non-loopback plaintext http://")
	}
	if err := validateSafeHTTPURL("http://127.0.0.1:18280/v1/dispatches", false); err != nil {
		t.Fatalf("loopback http:// should be permitted: %v", err)
	}
	if err := validateSafeHTTPURL("https://api.ping.je/v1/dispatches", false); err != nil {
		t.Fatalf("https:// should be permitted: %v", err)
	}
	if err := validateSafeHTTPURL("http://evil.example/v1/dispatches", true); err != nil {
		t.Fatalf("explicit allowInsecure should permit http://: %v", err)
	}

	// 4. Context name path traversal rejected.
	for _, bad := range []string{"", ".", "..", "../prod", "a/b", `a\b`, "a\x00b"} {
		if err := ValidateContextName(bad); err == nil {
			t.Fatalf("expected ValidateContextName(%q) to fail", bad)
		}
	}

	// 5. normalizeWaitArgsForFlags edge cases (-vw 5, --wait -5, --wait 10000, -d -w 5).
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fs.BoolP("verbose", "v", false, "")
	fs.IntP("wait", "w", 0, "")
	fs.Lookup("wait").NoOptDefVal = "10"
	fs.StringP("data", "d", "", "")
	gotArgs := normalizeWaitArgsForFlags([]string{"-vw", "5", "1.1.1.1"}, fs)
	if strings.Join(gotArgs, "|") != "-vw=5|1.1.1.1" {
		t.Fatalf("unexpected -vw rewrite: %v", gotArgs)
	}
	gotArgs = normalizeWaitArgsForFlags([]string{"--wait", "-5", "1.1.1.1"}, fs)
	if strings.Join(gotArgs, "|") != "--wait=-5|1.1.1.1" {
		t.Fatalf("unexpected negative wait rewrite: %v", gotArgs)
	}
	gotArgs = normalizeWaitArgsForFlags([]string{"--wait", "10000", "1.1.1.1"}, fs)
	if strings.Join(gotArgs, "|") != "--wait=10000|1.1.1.1" {
		t.Fatalf("unexpected large wait rewrite: %v", gotArgs)
	}
	gotArgs = normalizeWaitArgsForFlags([]string{"-d", "-w", "5", "https://example.com"}, fs)
	if strings.Join(gotArgs, "|") != "-d|-w|5|https://example.com" {
		t.Fatalf("corrupted -d option value: %v", gotArgs)
	}

	// 6. ApplySample preserves newer sparkline History on stale backfill sequence.
	rs := NewRunState("continuous_ping", "1.1.1.1", CallerAnonymous, "", "", false)
	rtt1, rtt2 := 10.0, 20.0
	rs.ApplySample(NodeSample{
		NodeID: "n1", Sequence: 2, EmittedAt: time.UnixMilli(2000), Succeeded: true,
		ContinuousPing: &ContinuousPingSample{RttMs: &rtt2},
	})
	if rs.ApplySample(NodeSample{
		NodeID: "n1", Sequence: 1, EmittedAt: time.UnixMilli(1000), Succeeded: true,
		Series: []ContinuousPingPoint{{TimestampMs: 1000, RttMs: &rtt1}},
	}) {
		t.Fatal("stale sequence must return false")
	}
	if len(rs.History["n1"]) != 1 || rs.History["n1"][0].TimestampMs != 2000 {
		t.Fatalf("stale backfill overwrote sparkline history: %+v", rs.History["n1"])
	}

	// 7. Uninstall refuses non-TTY purge without --yes and preserves multi-context config.yaml.
	cfgDir := t.TempDir()
	t.Setenv("LEAFLOW_CONFIG_DIR", cfgDir)
	t.Setenv("LEAFLOW_CREDENTIAL_STORE", "file")
	t.Setenv("LEAFLOW_CONFIG", "")
	cfg, _ := LoadConfig("")
	cfg.EditContext("default").Account = "a@leaflow.net"
	cfg.EditContext("prod").Account = "b@leaflow.net"
	_ = cfg.Save()
	uBin := filepath.Join(t.TempDir(), "gping")
	_ = os.WriteFile(uBin, []byte("bin"), 0o755)
	uPlan, err := buildUninstallPlan(uBin, uBin, []string{filepath.Dir(uBin)}, commonFlags{}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := executeGpingUninstall(context.Background(), uPlan, commonFlags{}, false, false, strings.NewReader(""), &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected non-TTY purge without --yes to fail with ExitUsage, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := executeGpingUninstall(context.Background(), uPlan, commonFlags{}, false, true, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("multi-context purge failed code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "config.yaml")); err != nil {
		t.Fatalf("expected shared multi-context config.yaml to be preserved: %v", err)
	}
}
