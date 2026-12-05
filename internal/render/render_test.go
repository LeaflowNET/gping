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
