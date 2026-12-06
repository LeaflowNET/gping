package gping

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	altcha "github.com/altcha-org/altcha-lib-go/v2"
	"github.com/gorilla/websocket"
)

func TestBuildWebURL(t *testing.T) {
	cases := []struct {
		probe  string
		target string
		opts   *DispatchOptions
		want   string
	}{
		{ProbePing, "1.1.1.1", nil, "https://ping.je/ping/1.1.1.1"},
		{ProbePing, "1.1.1.1", &DispatchOptions{Count: 4, IPVersion: "auto"}, "https://ping.je/ping/1.1.1.1"},
		{ProbePing, "1.1.1.1", &DispatchOptions{Count: 8, IPVersion: "ipv4"}, "https://ping.je/ping/1.1.1.1?count=8&ip=ipv4"},
		{ProbeContinuousPing, "1.1.1.1", nil, "https://ping.je/chart/1.1.1.1"},
		{ProbeHTTP, "https://example.com/a/b?k=1#frag", &DispatchOptions{HTTPVersion: "http3", HTTPMethod: "HEAD"}, "https://ping.je/http/https://example.com/a/b%3Fk=1%23frag?http_version=http3&method=HEAD"},
		{ProbeTCP, "example.com", &DispatchOptions{Port: 443}, "https://ping.je/tcp/example.com:443"},
		{ProbeTCP, "2606:4700:4700::1111", &DispatchOptions{Port: 443}, "https://ping.je/tcp/[2606:4700:4700::1111]:443"},
		{ProbeTCP, "1.1.1.1:80", &DispatchOptions{Port: 443}, "https://ping.je/tcp/1.1.1.1:80"},
		{ProbeDNS, "example.com", &DispatchOptions{DNSRecordType: "AAAA", DNSTransport: "dot", DNSResolver: "1.1.1.1:853"}, "https://ping.je/dns/example.com?resolver=1.1.1.1%3A853&transport=dot&type=AAAA"},
		{ProbeMTR, "1.1.1.1", &DispatchOptions{MaxHops: 20}, "https://ping.je/mtr/1.1.1.1?max_hops=20"},
		{ProbePing, "  ", nil, ""},
	}
	for _, tc := range cases {
		if got := BuildWebURL("", tc.probe, tc.target, tc.opts); got != tc.want {
			t.Fatalf("BuildWebURL(%q, %q, %+v) = %q, want %q", tc.probe, tc.target, tc.opts, got, tc.want)
		}
	}

	rs := NewRunState(ProbePing, "10.0.0.1", CallerCommercial, "proj-1", "rtt", false)
	if got := rs.WebURL(); got != "" {
		t.Fatalf("commercial RunState.WebURL must be empty, got %q", got)
	}
	rsPriv := NewRunState(ProbePing, "10.0.0.1", CallerAccount, "", "rtt", false)
	rsPriv.AllowPrivate = true
	if got := rsPriv.WebURL(); got != "" {
		t.Fatalf("private RunState.WebURL must be empty, got %q", got)
	}
}

func TestDecodeRealtimeFrame(t *testing.T) {
	legacy := []byte(`{"type":"messages","messages":[{"data":{"probe_type":"ping","node_id":"test"}}]}`)
	if evs, _ := DecodeRealtimeFrame(ProbePing, legacy); len(evs) != 0 {
		t.Fatal("accepted an obsolete batch envelope")
	}
	single := []byte(`{"type":"event","data":{"probe_type":"tcp","node_id":"n-sg","sequence":1,"terminal":true,"succeeded":true,"result":{"resolved_ip":"1.1.1.1","port":443,"connected":true,"total_ms":3.2}}}`)
	evs, _ := DecodeRealtimeFrame(ProbeTCP, single)
	if len(evs) != 1 || evs[0].Sample.TCP == nil || !evs[0].Sample.TCP.Connected {
		t.Fatalf("unexpected fallback single event: %+v", evs)
	}
}

func TestSDKRunWithNativeStreamAndFinalBackfill(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var wsURL string
	var wsSent atomic.Bool
	var closed atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/challenge":
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"id": "n-hk", "name": "pingje-cn-hk", "location": map[string]any{"country_code": "HK"}, "online": true, "schedulable": true},
					{"id": "n-bj", "name": "pingje-cn-beijing", "location": map[string]any{"country_code": "CN"}, "online": true, "schedulable": true},
				},
			})
		case r.URL.Path == "/v1/dispatches" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "d-1", "viewer_id": "v-1", "probe_type": "ping", "target": "1.1.1.1", "canonical_target": "1.1.1.1",
				"eligible_node_count": 2, "dispatched_node_count": 2,
				"node_ids":          []string{"n-hk", "n-bj"},
				"heartbeat_seconds": 15,
				"realtime": map[string]any{
					"url": wsURL + "/ws", "ticket": "tk", "topic": "ping.d-1",
					"expires_at": time.Now().Add(time.Minute).UTC(),
				},
			})
		case strings.HasSuffix(r.URL.Path, "/samples"):
			afterWS := wsSent.Load()
			meta := map[string]any{}
			if afterWS {
				meta["1.1.1.1"] = map[string]any{"ip": "1.1.1.1", "country_code": "AU", "city": "South Brisbane", "asn": 13335, "org": "Cloudflare, Inc"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": !afterWS, "probe_type": "ping", "canonical_target": "1.1.1.1",
				"samples": map[string]any{}, "ip_metadata": meta,
			})
		case strings.HasSuffix(r.URL.Path, ":close"):
			closed.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/ws":
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			var msg map[string]any
			_ = c.ReadJSON(&msg)
			_ = c.WriteJSON(map[string]any{"type": "authenticated"})
			_ = c.ReadJSON(&msg)
			// Emit native samples without ip_metadata to verify final enrichment backfill runs automatically.
			wsSent.Store(true)
			_ = c.WriteJSON(map[string]any{"type": "event", "data": map[string]any{
				"probe_type": "ping", "node_id": "n-hk", "sequence": 4, "terminal": true, "succeeded": true,
				"emitted_at": time.Now().UTC().Format(time.RFC3339Nano),
				"result":     map[string]any{"resolved_ip": "1.1.1.1", "sent_count": 4, "received_count": 4, "packet_loss_rate": 0, "min_ms": 1.8, "avg_ms": 2.0, "max_ms": 2.2},
			}})
			_ = c.WriteJSON(map[string]any{"type": "event", "data": map[string]any{
				"probe_type": "ping", "node_id": "n-bj", "sequence": 4, "terminal": true, "succeeded": false,
				"emitted_at": time.Now().UTC().Format(time.RFC3339Nano),
				"result":     map[string]any{"resolved_ip": "1.1.1.1", "sent_count": 4, "received_count": 0, "lost_count": 4, "packet_loss_rate": 1},
			}})
			time.Sleep(200 * time.Millisecond)
		}
	}))
	defer srv.Close()
	wsURL = "ws" + strings.TrimPrefix(srv.URL, "http")

	client := NewClient(WithBaseURL(srv.URL))
	var streamed atomic.Int32
	res, err := client.Ping(context.Background(), "1.1.1.1",
		WithCountries("HK", "CN"),
		WithOnSample(func(sm NodeSample, _ *RunState) {
			streamed.Add(1)
		}),
	)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !closed.Load() {
		t.Fatal("expected viewer lease closed")
	}
	if streamed.Load() != 2 {
		t.Fatalf("expected 2 streamed samples, got %d", streamed.Load())
	}
	if res.Summary.Terminal != 2 || res.Summary.Succeeded != 1 || res.Summary.Failed != 1 {
		t.Fatalf("unexpected summary: %+v", res.Summary)
	}
	if res.Summary.SuccessRate != 0.5 {
		t.Fatalf("expected 0.5 finalized success rate, got %v", res.Summary.SuccessRate)
	}
	if res.AllSucceeded() {
		t.Fatal("expected AllSucceeded() == false on partial failure")
	}
	if res.IPMetadata["1.1.1.1"].Org == nil || *res.IPMetadata["1.1.1.1"].Org != "Cloudflare, Inc" {
		t.Fatalf("expected final backfill to enrich IP metadata, got %+v", res.IPMetadata)
	}
	if res.WebURL != "https://ping.je/ping/1.1.1.1" {
		t.Fatalf("unexpected WebURL: %q", res.WebURL)
	}
}

func TestRunStateStaleOverwriteAndFinalize(t *testing.T) {
	rs := NewRunState(ProbeContinuousPing, "1.1.1.1", CallerAnonymous, "", "", false)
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

	// Non-terminal sample must never overwrite a terminal sample.
	ps := NewRunState(ProbePing, "1.1.1.1", CallerAnonymous, "", "rtt", false)
	ps.AttachDispatch(&Dispatch{ID: "d", ProbeType: ProbePing, Target: "1.1.1.1", NodeIDs: []string{"n1", "n2"}}, nil)
	avg := 2.0
	ps.ApplySample(NodeSample{
		NodeID: "n1", Sequence: 4, Terminal: true, Succeeded: true,
		Ping: &PingSample{SentCount: 4, ReceivedCount: 4, AvgMs: &avg},
	})
	if ps.ApplySample(NodeSample{
		NodeID: "n1", Sequence: 4, Terminal: false, Succeeded: true,
		Ping: &PingSample{SentCount: 1, ReceivedCount: 1, AvgMs: &avg},
	}) {
		t.Fatal("non-terminal sample overwrote terminal sample")
	}
	ps.Finalize(false)
	sum := ps.ComputeSummary()
	if sum.Succeeded != 1 || sum.TimedOut != 1 || sum.Pending != 0 || sum.SuccessRate != 0.5 {
		t.Fatalf("unexpected finalized timeout summary: %+v", sum)
	}
}

func TestValidateSafeHTTPURL(t *testing.T) {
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

	hdr, err := FetchAndSolveAltcha(context.Background(), srv.Client(), srv.URL, "")
	if err != nil || hdr != "" {
		t.Fatalf("expected empty header on 204, got %q err=%v", hdr, err)
	}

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

func TestSponsorSanitizationAndDedup(t *testing.T) {
	if got := SanitizeSponsorName("Leaflow\x1b]8;;https://evil\x07\r\n  Net\x9b"); got != "Leaflow]8;;https://evil Net" {
		t.Fatalf("unexpected sanitized name: %q", got)
	}
	for _, bad := range []string{
		"",
		"javascript:alert(1)",
		"data:text/html,hi",
		"file:///etc/passwd",
		"ftp://example.com",
		"https://leaflow.net\x1b\\bad",
		"https://leaflow.net\x07bad",
		"https://",
	} {
		if got := SanitizeSponsorURL(bad); got != "" {
			t.Errorf("expected SanitizeSponsorURL(%q) == empty, got %q", bad, got)
		}
	}
	if got := SanitizeSponsorURL("https://leaflow.net/path?a=1"); got != "https://leaflow.net/path?a=1" {
		t.Fatalf("unexpected valid url: %q", got)
	}

	goodURL := "https://leaflow.net"
	jsURL := "javascript:alert(1)"
	rs := NewRunState(ProbePing, "1.1.1.1", CallerAnonymous, "", "name", false)
	rs.AttachDispatch(&Dispatch{
		ID: "d-sp", ProbeType: ProbePing, Target: "1.1.1.1",
		NodeIDs: []string{"n1", "n2", "n3"},
	}, map[string]NodeInfo{
		"n1": {ID: "n1", Name: "alpha", Sponsor: &NodeSponsor{Name: "Leaflow"}},
		"n2": {ID: "n2", Name: "beta", Sponsor: &NodeSponsor{Name: "leaflow", URL: &goodURL}},
		"n3": {ID: "n3", Name: "gamma", Sponsor: &NodeSponsor{Name: "EvilLink", URL: &jsURL}},
	})
	uniq := rs.UniqueSponsors()
	if len(uniq) != 2 {
		t.Fatalf("expected 2 unique sponsors, got %+v", uniq)
	}
	if uniq[0].Name != "Leaflow" || DerefString(uniq[0].URL) != goodURL {
		t.Fatalf("expected Leaflow with upgraded URL, got %+v", uniq[0])
	}
	if uniq[1].Name != "EvilLink" || uniq[1].URL != nil {
		t.Fatalf("expected EvilLink with stripped javascript URL, got %+v", uniq[1])
	}
}

func TestSlowModeOptionAndWebURL(t *testing.T) {
	rc := defaultRunConfig()
	WithSlowMode(true)(rc)
	req := DispatchRequest{ProbeType: ProbeHTTP, Target: "https://example.com"}
	rc.applyToRequest(&req)
	if req.Options == nil || req.Options.HTTPPacing != HTTPPacingSlow {
		t.Fatalf("expected http_pacing=slow, got %+v", req.Options)
	}
	gotURL := BuildWebURL(DefaultWebBase, ProbeHTTP, "https://example.com", req.Options)
	if gotURL != "https://ping.je/http/https://example.com?pacing=slow" {
		t.Fatalf("unexpected slow HTTP web url: %q", gotURL)
	}
	fastURL := BuildWebURL(DefaultWebBase, ProbeHTTP, "https://example.com", &DispatchOptions{HTTPPacing: HTTPPacingFast})
	if fastURL != "https://ping.je/http/https://example.com" {
		t.Fatalf("fast pacing should be omitted from web url, got %q", fastURL)
	}
	pingURL := BuildWebURL(DefaultWebBase, ProbePing, "1.1.1.1", &DispatchOptions{HTTPPacing: HTTPPacingSlow})
	if pingURL != "https://ping.je/ping/1.1.1.1" {
		t.Fatalf("non-HTTP probe should never include pacing param, got %q", pingURL)
	}
}

func TestContinuousRunStopsOnServerEnd(t *testing.T) {
	for _, signal := range []string{"inactive snapshot", "expired viewer", "gone snapshot", "transient disconnect"} {
		t.Run(signal, func(t *testing.T) {
			var connections atomic.Int32
			upgrader := websocket.Upgrader{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/dispatches"):
					_ = json.NewEncoder(w).Encode(Dispatch{ID: "d", ViewerID: "v", ProbeType: ProbeContinuousPing, Target: "192.0.2.1", NodeIDs: []string{"n"}, Realtime: RealtimeGrant{URL: "ws://" + r.Host + "/realtime/ws", Topic: "samples", Ticket: "test"}})
				case strings.HasSuffix(r.URL.Path, "/realtime/ws"):
					conn, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer conn.Close()
					attempt := connections.Add(1)
					if _, _, err = conn.ReadMessage(); err != nil {
						return
					}
					if err = conn.WriteJSON(map[string]string{"type": "authenticated"}); err != nil {
						return
					}
					if _, _, err = conn.ReadMessage(); err != nil {
						return
					}
					if signal == "expired viewer" || (signal == "transient disconnect" && attempt == 2) {
						_ = conn.WriteJSON(map[string]string{"type": "error", "message": "dispatch expired"})
					}
				case strings.HasSuffix(r.URL.Path, "/samples"):
					if signal == "gone snapshot" {
						w.WriteHeader(http.StatusGone)
						return
					}
					// A shared dispatch can stay active after this viewer has left.
					_ = json.NewEncoder(w).Encode(SamplesResponse{Active: signal != "inactive snapshot"})
				case strings.HasSuffix(r.URL.Path, ":close"):
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			client := NewClient(WithBaseURL(srv.URL), WithChallengeSolver(func(context.Context, *http.Client, string, string, bool) (string, error) { return "", nil }))
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			_, err := client.Run(ctx, DispatchRequest{ProbeType: ProbeContinuousPing, Target: "192.0.2.1"}, WithFetchNodes(false))
			if err != nil || ctx.Err() != nil {
				t.Fatalf("run failed to stop on server end: err=%v ctx=%v", err, ctx.Err())
			}
			want := int32(1)
			if signal == "transient disconnect" {
				want = 2
			}
			if got := connections.Load(); got != want {
				t.Fatalf("got %d connections, want %d", got, want)
			}
		})
	}
}
