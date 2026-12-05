package render

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/LeaflowNET/gping"
)

func strPtr(s string) *string   { return &s }
func f64Ptr(v float64) *float64 { return &v }
func i64Ptr(v int64) *int64     { return &v }

func TestRenderFrameNoStippleNoSpinnersAndCleanFailureStates(t *testing.T) {
	rs := gping.NewRunState(gping.ProbePing, "1.1.1.1", gping.CallerAccount, "", "rtt", false)
	dir := map[string]gping.NodeInfo{
		"n-hk": {
			ID: "n-hk", Name: "pingje-cn-hk",
			Location: gping.NodeLocation{CountryCode: strPtr("HK")},
			Network:  gping.NodeNetworkSummary{ISPName: strPtr("Byteplus Pte. Ltd.")},
		},
		"n-bj": {
			ID: "n-bj", Name: "pingje-cn-beijing",
			Location: gping.NodeLocation{CountryCode: strPtr("CN")},
			Network:  gping.NodeNetworkSummary{Carriers: []gping.CarrierBrief{{ShortName: "多线 BGP"}}},
		},
		"n-sh": {
			ID: "n-sh", Name: "pingje-cn-shanghai",
			Location: gping.NodeLocation{CountryCode: strPtr("CN")},
			Network:  gping.NodeNetworkSummary{Carriers: []gping.CarrierBrief{{ShortName: "多线 BGP"}}},
		},
	}
	rs.AttachDispatch(&gping.Dispatch{
		ID: "d1", ProbeType: gping.ProbePing, Target: "1.1.1.1",
		NodeIDs: []string{"n-hk", "n-bj", "n-sh"},
	}, dir)
	rs.MergeIPMeta(map[string]gping.IPMetadata{
		"1.1.1.1": {IP: "1.1.1.1", CountryCode: strPtr("AU"), City: strPtr("South Brisbane"), ASN: i64Ptr(13335), Org: strPtr("Cloudflare, Inc")},
	})
	rs.ApplySample(gping.NodeSample{
		NodeID: "n-hk", Sequence: 4, Terminal: true, Succeeded: true,
		Ping: &gping.PingSample{
			ResolvedIP: strPtr("1.1.1.1"), SentCount: 4, ReceivedCount: 4,
			MinMs: f64Ptr(1.9), AvgMs: f64Ptr(2.0), MaxMs: f64Ptr(2.1),
		},
	})
	rs.ApplySample(gping.NodeSample{
		NodeID: "n-bj", Sequence: 4, Terminal: true, Succeeded: false,
		Ping: &gping.PingSample{
			ResolvedIP: strPtr("1.1.1.1"), SentCount: 4, ReceivedCount: 0, LostCount: 4, PacketLossRate: 1.0,
		},
	})

	// 1. Live frame must NOT contain stipple ░, solid █ blocks, or circular spinners.
	liveColored := RenderFrame(rs, true, 148)
	livePlain := StripANSI(liveColored)
	for _, forbidden := range "░█⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒" {
		if strings.ContainsRune(livePlain, forbidden) {
			t.Fatalf("live frame must not contain %q:\n%s", forbidden, livePlain)
		}
	}
	if !strings.Contains(livePlain, "2/3 done") || !strings.Contains(livePlain, "1 fail") {
		t.Fatalf("expected live progress counts in frame:\n%s", livePlain)
	}
	if strings.Contains(livePlain, "100% ok") {
		t.Fatalf("live frame must not claim 100%% ok when a node failed:\n%s", livePlain)
	}
	// No double-dim ANSI (\x1b[2m)
	if strings.Contains(liveColored, "\x1b[2m") {
		t.Fatalf("double-dim \\x1b[2m should not be emitted")
	}

	// 2. Finalized frame (n-sh timed out without sample) must freeze cleanly with zero scan bars.
	rs.Finalize(false)
	finalPlain := StripANSI(RenderFrame(rs, true, 148))
	for _, forbidden := range "░█⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒" {
		if strings.ContainsRune(finalPlain, forbidden) {
			t.Fatalf("final frame must not contain %q:\n%s", forbidden, finalPlain)
		}
	}
	for _, want := range []string{
		"▲ PARTIAL",
		"1/3 ok",
		"1 fail",
		"1 timeout",
		"33%",
		"× no reply (0/4)",
		"× timeout",
		"Byteplus Pte. Ltd.",
		"https://ping.je/ping/1.1.1.1",
		gping.InviteText,
		gping.InviteURL,
	} {
		if !strings.Contains(finalPlain, want) {
			t.Fatalf("expected %q in final frame:\n%s", want, finalPlain)
		}
	}
	// Tick changes must not alter a finalized frame (proves zero lingering animation!).
	rs.Tick += 5
	finalPlain2 := StripANSI(RenderFrame(rs, true, 148))
	if finalPlain != finalPlain2 {
		t.Fatalf("finalized frame changed across ticks (lingering animation!)")
	}

	// 3. Cancelled state marks pending rows as cancelled, never timeout or animated pulse.
	rsCancel := gping.NewRunState(gping.ProbePing, "1.1.1.1", gping.CallerAnonymous, "", "rtt", false)
	rsCancel.AttachDispatch(&gping.Dispatch{ID: "d2", ProbeType: gping.ProbePing, Target: "1.1.1.1", NodeIDs: []string{"n-sh"}}, dir)
	rsCancel.Finalize(true)
	cancelPlain := StripANSI(RenderFrame(rsCancel, false, 112))
	if !strings.Contains(cancelPlain, "■ STOPPED") || !strings.Contains(cancelPlain, "cancelled") {
		t.Fatalf("expected STOPPED/cancelled markers:\n%s", cancelPlain)
	}
}

func TestLiveRendererCursorAndConcurrency(t *testing.T) {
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
	if !strings.Contains(buf.String(), ansiCursorOff) || !strings.HasSuffix(buf.String(), ansiCursorOn) {
		t.Fatalf("expected cursor hide and final restore in %q", buf.String())
	}
}

func TestLiveRendererShrinkRecomputesCursorUp(t *testing.T) {
	var buf bytes.Buffer
	lr := NewLiveRenderer(&buf, false, false, 100)
	lr.Begin()
	// Two full-width rows occupy two physical lines at 100 columns.
	row := strings.Repeat("x", 100)
	lr.Draw(row + "\n" + row + "\n")
	// Shrinking to 50 columns reflows each row onto two lines, so the next redraw must climb four.
	lr.SetWidth(50)
	buf.Reset()
	lr.Draw("next\n")
	if !strings.HasPrefix(buf.String(), "\x1b[4A\r") {
		t.Fatalf("expected cursor-up of 4 after shrink, got %q", buf.String())
	}
	lr.End("")
}

func TestFormatIPWithMetaPutsASNBeforeOrgAndCityLast(t *testing.T) {
	rs := gping.NewRunState(gping.ProbePing, "1.1.1.1", gping.CallerAnonymous, "", "rtt", false)
	rs.MergeIPMeta(map[string]gping.IPMetadata{
		"1.1.1.1": {IP: "1.1.1.1", CountryCode: strPtr("AU"), City: strPtr("South Brisbane"), ASN: i64Ptr(13335), Org: strPtr("Cloudflare, Inc")},
		"9.9.9.9": {IP: "9.9.9.9", CountryCode: strPtr("CH"), Org: strPtr("Quad9")},
	})
	if got, want := formatIPWithMeta(rs, "1.1.1.1", false, 64), "1.1.1.1 (AU · AS13335 Cloudflare, Inc · South Brisbane)"; got != want {
		t.Fatalf("wide: got %q, want %q", got, want)
	}
	// Compact keeps the ASN and drops the org name and city.
	if got, want := formatIPWithMeta(rs, "1.1.1.1", true, 24), "1.1.1.1 (AU · AS13335)"; got != want {
		t.Fatalf("compact: got %q, want %q", got, want)
	}
	// Too narrow for the country as well: the ASN outranks it.
	if got, want := formatIPWithMeta(rs, "1.1.1.1", true, 20), "1.1.1.1 (AS13335)"; got != want {
		t.Fatalf("compact narrow: got %q, want %q", got, want)
	}
	// Without an ASN, compact falls back to the org name.
	if got, want := formatIPWithMeta(rs, "9.9.9.9", true, 20), "9.9.9.9 (CH · Quad9)"; got != want {
		t.Fatalf("compact no-ASN: got %q, want %q", got, want)
	}
	// A narrow wide-mode column drops the city, then shortens the org, keeping the ASN intact.
	if got, want := formatIPWithMeta(rs, "1.1.1.1", false, 34), "1.1.1.1 (AU · AS13335 Cloudflare…)"; got != want {
		t.Fatalf("narrow: got %q, want %q", got, want)
	}
}

func TestSponsorOSC8LinksStripANSIAndMarkdown(t *testing.T) {
	// 1. StripANSI removes both ST-terminated and BEL-terminated OSC-8 links plus CSI codes.
	stLink := "\x1b]8;;https://leaflow.net\x1b\\\x1b[38;5;45;4mLeaflow\x1b[0m\x1b]8;;\x1b\\"
	if got := StripANSI(stLink); got != "Leaflow" {
		t.Fatalf("StripANSI(ST OSC-8) = %q, want Leaflow", got)
	}
	belLink := "\x1b]8;;https://leaflow.net\x07Leaflow\x1b]8;;\x07"
	if got := StripANSI(belLink); got != "Leaflow" {
		t.Fatalf("StripANSI(BEL OSC-8) = %q, want Leaflow", got)
	}

	// 2. RenderFrame shows clickable OSC-8 sponsor link, deduped footer, and preserves SLOW badge on HTTP.
	spURL := "https://leaflow.net"
	badURL := "javascript:alert(1)"
	cc := "CN"
	ip := "93.184.216.34"
	ms := 42.5
	rs := gping.NewRunState(gping.ProbeHTTP, "https://example.com", gping.CallerAnonymous, "", "rtt", false)
	rs.RequestOptions = &gping.DispatchOptions{HTTPPacing: gping.HTTPPacingSlow}
	dir := map[string]gping.NodeInfo{
		"n1": {
			ID: "n1", Name: "cn-guangzhou",
			Location: gping.NodeLocation{CountryCode: &cc},
			Sponsor:  &gping.NodeSponsor{Name: "Leaflow", URL: &spURL},
			Online:   true, Schedulable: true,
		},
		"n2": {
			ID: "n2", Name: "cn-shanghai",
			Location: gping.NodeLocation{CountryCode: &cc},
			Sponsor:  &gping.NodeSponsor{Name: "BadScheme\x1b[31m", URL: &badURL},
			Online:   true, Schedulable: true,
		},
	}
	rs.AttachDispatch(&gping.Dispatch{ID: "d-http", ProbeType: gping.ProbeHTTP, Target: "https://example.com", NodeIDs: []string{"n1", "n2"}}, dir)
	rs.ApplySample(gping.NodeSample{
		NodeID: "n1", Sequence: 1, Terminal: true, Succeeded: true,
		HTTP: &gping.HTTPSample{ResolvedIP: &ip, Protocol: "HTTP/2.0", StatusCode: 200, TotalMs: &ms, TtfbMs: &ms},
	})
	colorFrame := RenderFrame(rs, true, 128)
	if !strings.Contains(colorFrame, "\x1b]8;;https://leaflow.net\x1b\\") {
		t.Fatalf("expected OSC-8 hyperlink for Leaflow in color frame:\n%q", colorFrame)
	}
	if strings.Contains(colorFrame, "javascript:") {
		t.Fatalf("unsafe javascript: URL leaked into frame")
	}
	plain := StripANSI(colorFrame)
	for _, want := range []string{"SLOW", "SPONSOR", "Leaflow", "queued", "https://leaflow.net", "pacing=slow"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("expected %q in plain HTTP slow frame:\n%s", want, plain)
		}
	}
	for _, spin := range "░⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒" {
		if strings.ContainsRune(plain, spin) {
			t.Fatalf("forbidden spinner/stipple glyph %q found in frame", spin)
		}
	}

	// 3. Plain (no-color) frame omits OSC-8 escapes but retains full sponsor URL in footer.
	noColor := RenderFrame(rs, false, 128)
	if strings.Contains(noColor, "\x1b]") {
		t.Fatalf("unexpected OSC escape in no-color output")
	}
	if !strings.Contains(noColor, "Leaflow (https://leaflow.net)") {
		t.Fatalf("expected plain sponsor attribution with URL:\n%s", noColor)
	}

	// 4. Markdown includes escaped [Leaflow](https://leaflow.net) link and slow marker.
	md := RenderMarkdown(rs)
	if !strings.Contains(md, "(slow)") || !strings.Contains(md, "[Leaflow](https://leaflow.net)") || strings.Contains(md, "javascript:") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}

	// 5. RenderNodesTable shows SPONSOR column & OSC-8 link.
	nodesOut := RenderNodesTable([]gping.NodeInfo{dir["n1"], dir["n2"]}, gping.DefaultPublicAPI, gping.CallerAnonymous, true)
	if !strings.Contains(nodesOut, "\x1b]8;;https://leaflow.net\x1b\\") || !strings.Contains(StripANSI(nodesOut), "SPONSOR") {
		t.Fatalf("unexpected nodes table:\n%s", StripANSI(nodesOut))
	}
}

func TestFullWidthTableLayoutAndDNSWrapping(t *testing.T) {
	ccJP, ccCN := "JP", "CN"
	spURL := "https://leaflow.net"
	ispJP := "Back Waves Limited"
	ispCN := "China BGP"
	orgBaidu := "Beijing Baidu Netcom Science Technology Co., Ltd."
	asn := int64(55967)
	city := "Central"
	ccHK := "HK"

	rs := gping.NewRunState(gping.ProbeDNS, "www.baidu.com", gping.CallerAccount, "", "rtt", false)
	dir := map[string]gping.NodeInfo{
		"n1": {
			ID: "n1", Name: "BackWaves JP | TKY | Global 03",
			Location: gping.NodeLocation{CountryCode: &ccJP},
			Network:  gping.NodeNetworkSummary{ISPName: &ispJP, SupportsIPv4: true, SupportsIPv6: true},
			Online:   true, Schedulable: true,
		},
		"n2": {
			ID: "n2", Name: "pingje-cn-guangzhou",
			Location: gping.NodeLocation{CountryCode: &ccCN},
			Network:  gping.NodeNetworkSummary{ISPName: &ispCN, SupportsIPv4: true},
			Sponsor:  &gping.NodeSponsor{Name: "Leaflow", URL: &spURL},
			Online:   true, Schedulable: true,
		},
	}
	rs.AttachDispatch(&gping.Dispatch{ID: "d-dns", ProbeType: gping.ProbeDNS, Target: "www.baidu.com", NodeIDs: []string{"n1", "n2"}}, dir)
	rs.MergeIPMeta(map[string]gping.IPMetadata{
		"103.235.46.96": {IP: "103.235.46.96", CountryCode: &ccHK, City: &city, Org: &orgBaidu, ASN: &asn},
	})
	answers := []gping.DNSRecord{
		{Type: "CNAME", Value: "www.a.shifen.com.", TTL: 1191},
		{Type: "CNAME", Value: "www.wshifen.com.", TTL: 299},
		{Type: "A", Value: "103.235.46.96", TTL: 299},
	}
	rs.ApplySample(gping.NodeSample{
		NodeID: "n1", Sequence: 1, Terminal: true, Succeeded: true,
		DNS: &gping.DNSSample{ResolverUsed: "1.1.1.1", Transport: "udp", Rcode: "NOERROR", QueryMs: 2.04, Answers: answers},
	})
	rs.ApplySample(gping.NodeSample{
		NodeID: "n2", Sequence: 1, Terminal: true, Succeeded: true,
		DNS: &gping.DNSSample{ResolverUsed: "1.1.1.1", Transport: "udp", Rcode: "NOERROR", QueryMs: 50.0, Answers: answers},
	})

	// On a 220-col terminal, node name, carrier + sponsor, and full DNS answers must NOT truncate.
	wide := StripANSI(RenderFrame(rs, false, 220))
	for _, want := range []string{
		"BackWaves JP | TKY | Global 03",
		"Back Waves Limited",
		"China BGP · Leaflow",
		"www.a.shifen.com.",
		"www.wshifen.com.",
		"103.235.46.96",
		"AS55967",
	} {
		if !strings.Contains(wide, want) {
			t.Fatalf("expected full untruncated %q at width=220:\n%s", want, wide)
		}
	}

	// RenderNodesTable expands NAME cleanly when given width=180.
	wideNodes := StripANSI(RenderNodesTable([]gping.NodeInfo{dir["n1"], dir["n2"]}, gping.DefaultPublicAPI, gping.CallerAnonymous, false, 180))
	if !strings.Contains(wideNodes, "BackWaves JP | TKY | Global 03") {
		t.Fatalf("expected full node name in wide nodes table:\n%s", wideNodes)
	}
}
