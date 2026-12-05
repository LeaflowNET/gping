package gping

import (
	"fmt"
	"io"
	"math"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-runewidth"
)

const (
	ansiReset     = "\x1b[0m"
	ansiBold      = "\x1b[1m"
	ansiDim       = "\x1b[2m"
	ansiCyan      = "\x1b[38;5;45m"
	ansiBlue      = "\x1b[38;5;75m"
	ansiViolet    = "\x1b[38;5;141m"
	ansiEmerald   = "\x1b[38;5;42m"
	ansiLime      = "\x1b[38;5;113m"
	ansiAmber     = "\x1b[38;5;214m"
	ansiOrange    = "\x1b[38;5;208m"
	ansiCoral     = "\x1b[38;5;203m"
	ansiSlate     = "\x1b[38;5;244m"
	ansiCursorOff = "\x1b[?25l"
	ansiCursorOn  = "\x1b[?25h"
	ansiAltOn     = "\x1b[?1049h\x1b[H"
	ansiAltOff    = "\x1b[?1049l"
)

var (
	sparkBlocks    = []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}
	progressBlocks = []rune{' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'}
)

// RenderSummary aggregates final latency percentiles and resolved IP distribution.
type RenderSummary struct {
	Dispatched  int            `json:"dispatched"`
	Reported    int            `json:"reported"`
	Terminal    int            `json:"terminal"`
	Succeeded   int            `json:"succeeded"`
	Failed      int            `json:"failed"`
	SuccessRate float64        `json:"success_rate"`
	AvgLossRate float64        `json:"avg_loss_rate"`
	MinMs       *float64       `json:"min_ms"`
	AvgMs       *float64       `json:"avg_ms"`
	P50Ms       *float64       `json:"p50_ms"`
	P75Ms       *float64       `json:"p75_ms"`
	P95Ms       *float64       `json:"p95_ms"`
	MaxMs       *float64       `json:"max_ms"`
	FastestNode string         `json:"fastest_node,omitempty"`
	SlowestNode string         `json:"slowest_node,omitempty"`
	IPCounts    map[string]int `json:"ip_counts,omitempty"`
}

// RunState holds all known nodes, samples, continuous ping history, and enriched IP metadata.
type RunState struct {
	Dispatch   *DispatchResponse
	ProbeType  string
	Target     string
	CallerMode CallerMode
	ProjectID  string
	StartedAt  time.Time
	StatusText string
	Nodes      map[string]NodeInfo
	Order      []string
	Samples    map[string]NodeSample
	History    map[string][]ContinuousPingPoint
	IPMeta     map[string]IPMetadata
	Tick       int
	Done       bool
	SortBy     string
	Verbose    bool
}

func NewRunState(probeType, target string, mode CallerMode, projectID, sortBy string, verbose bool) *RunState {
	return &RunState{
		ProbeType:  probeType,
		Target:     target,
		CallerMode: mode,
		ProjectID:  projectID,
		StartedAt:  time.Now(),
		StatusText: "Preparing…",
		Nodes:      make(map[string]NodeInfo),
		Samples:    make(map[string]NodeSample),
		History:    make(map[string][]ContinuousPingPoint),
		IPMeta:     make(map[string]IPMetadata),
		SortBy:     sortBy,
		Verbose:    verbose,
	}
}

func (rs *RunState) AttachDispatch(d *DispatchResponse, dir map[string]NodeInfo) {
	rs.Dispatch = d
	if d.ProbeType != "" {
		rs.ProbeType = d.ProbeType
	}
	rs.Order = append([]string(nil), d.NodeIDs...)
	for _, id := range d.NodeIDs {
		if info, ok := dir[id]; ok {
			rs.Nodes[id] = info
		} else if _, exists := rs.Nodes[id]; !exists {
			rs.Nodes[id] = NodeInfo{ID: id, Name: shortID(id)}
		}
	}
	rs.MergeIPMeta(d.IPMetadata)
	for _, sm := range d.Samples {
		rs.ApplySample(sm)
	}
	if d.Completed != nil && *d.Completed {
		rs.Done = true
	}
}

func (rs *RunState) MergeIPMeta(m map[string]IPMetadata) {
	for k, v := range m {
		rs.IPMeta[k] = v
	}
}

// ApplySample merges a sample; returns true when it is newer than the currently held sequence.
func (rs *RunState) ApplySample(sm NodeSample) bool {
	if _, exists := rs.Nodes[sm.NodeID]; !exists {
		rs.Nodes[sm.NodeID] = NodeInfo{ID: sm.NodeID, Name: shortID(sm.NodeID)}
		rs.Order = append(rs.Order, sm.NodeID)
	}
	prev, had := rs.Samples[sm.NodeID]
	if had && sm.Sequence > 0 && prev.Sequence > 0 && sm.Sequence < prev.Sequence {
		return false
	}
	if len(sm.Series) > 0 {
		merged := append([]ContinuousPingPoint(nil), sm.Series...)
		lastTs := merged[len(merged)-1].TimestampMs
		for _, pt := range rs.History[sm.NodeID] {
			if pt.TimestampMs > lastTs {
				merged = append(merged, pt)
			}
		}
		if len(merged) > 60 {
			merged = merged[len(merged)-60:]
		}
		rs.History[sm.NodeID] = merged
	}
	isNew := !had || sm.Sequence != prev.Sequence || (sm.Terminal && !prev.Terminal)
	rs.Samples[sm.NodeID] = sm
	if rs.ProbeType == "continuous_ping" && sm.ContinuousPing != nil && isNew && len(sm.Series) == 0 {
		pt := ContinuousPingPoint{
			TimestampMs: sm.EmittedAt.UnixMilli(),
			RttMs:       sm.ContinuousPing.RttMs,
			Lost:        sm.ContinuousPing.Lost || !sm.Succeeded,
		}
		h := append(rs.History[sm.NodeID], pt)
		if len(h) > 60 {
			h = h[len(h)-60:]
		}
		rs.History[sm.NodeID] = h
	}
	if rs.ProbeType != "continuous_ping" && len(rs.Order) > 0 && rs.AllTerminal() {
		rs.Done = true
	}
	return isNew
}

func (rs *RunState) AllTerminal() bool {
	if len(rs.Order) == 0 {
		return false
	}
	for _, id := range rs.Order {
		sm, ok := rs.Samples[id]
		if !ok || !sm.Terminal {
			return false
		}
	}
	return true
}

func (rs *RunState) ComputeSummary() RenderSummary {
	s := RenderSummary{
		Dispatched: len(rs.Order),
		Reported:   len(rs.Samples),
		IPCounts:   make(map[string]int),
	}
	type pair struct {
		name string
		rtt  float64
	}
	var pairs []pair
	var lossSum float64
	var lossCnt int
	for _, id := range rs.Order {
		sm, ok := rs.Samples[id]
		if !ok {
			continue
		}
		if sm.Terminal {
			s.Terminal++
		}
		if sm.Succeeded {
			s.Succeeded++
		} else {
			s.Failed++
		}
		if rtt, ok := rs.primaryLatency(id, sm); ok {
			pairs = append(pairs, pair{name: rs.nodeDisplayName(id), rtt: rtt})
		}
		if loss, ok := rs.lossRate(id, sm); ok {
			lossSum += loss
			lossCnt++
		}
		for _, ip := range sampleResolvedIPs(sm) {
			s.IPCounts[ip]++
		}
	}
	if s.Reported > 0 {
		s.SuccessRate = float64(s.Succeeded) / float64(s.Reported)
	}
	if lossCnt > 0 {
		s.AvgLossRate = lossSum / float64(lossCnt)
	}
	if len(pairs) > 0 {
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].rtt < pairs[j].rtt })
		var total float64
		for _, p := range pairs {
			total += p.rtt
		}
		minV := pairs[0].rtt
		maxV := pairs[len(pairs)-1].rtt
		avgV := total / float64(len(pairs))
		p50 := pairs[percentileIdx(len(pairs), 0.50)].rtt
		p75 := pairs[percentileIdx(len(pairs), 0.75)].rtt
		p95 := pairs[percentileIdx(len(pairs), 0.95)].rtt
		s.MinMs, s.AvgMs, s.MaxMs = &minV, &avgV, &maxV
		s.P50Ms, s.P75Ms, s.P95Ms = &p50, &p75, &p95
		s.FastestNode = pairs[0].name
		s.SlowestNode = pairs[len(pairs)-1].name
	}
	return s
}

func percentileIdx(n int, q float64) int {
	idx := int(math.Ceil(q*float64(n))) - 1
	if idx < 0 {
		return 0
	}
	if idx >= n {
		return n - 1
	}
	return idx
}

func (rs *RunState) nodeDisplayName(id string) string {
	n, ok := rs.Nodes[id]
	if !ok {
		return shortID(id)
	}
	cc := derefStr(n.Location.CountryCode)
	name := strings.TrimSpace(n.Name)
	if name == "" {
		name = shortID(id)
	}
	if cc != "" && !strings.HasPrefix(strings.ToUpper(name), strings.ToUpper(cc)+" ") {
		return strings.ToUpper(cc) + " " + name
	}
	return name
}

func (rs *RunState) carrierLabel(id string) string {
	n, ok := rs.Nodes[id]
	if !ok {
		return "—"
	}
	if len(n.Network.Carriers) > 0 {
		c := n.Network.Carriers[0]
		if c.ShortName != "" {
			return c.ShortName
		}
		if c.DisplayName != "" {
			return c.DisplayName
		}
		if c.Code != "" {
			return c.Code
		}
	}
	if code := derefStr(n.Network.PrimaryCarrierCode); code != "" {
		return code
	}
	if isp := derefStr(n.Network.ISPName); isp != "" {
		return isp
	}
	return "—"
}

func (rs *RunState) formatIPWithMeta(ip string, compact bool) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "—"
	}
	meta, ok := rs.IPMeta[ip]
	if !ok {
		return ip
	}
	var parts []string
	if cc := derefStr(meta.CountryCode); cc != "" {
		if !compact {
			if city := derefStr(meta.City); city != "" {
				parts = append(parts, cc+"·"+city)
			} else {
				parts = append(parts, cc)
			}
		} else {
			parts = append(parts, cc)
		}
	}
	if org := derefStr(meta.Org); org != "" {
		parts = append(parts, truncateWidth(org, 18))
	}
	if meta.ASN != nil && *meta.ASN > 0 {
		parts = append(parts, fmt.Sprintf("AS%d", *meta.ASN))
	}
	if len(parts) == 0 {
		return ip
	}
	return ip + " (" + strings.Join(parts, " · ") + ")"
}

func (rs *RunState) primaryLatency(nodeID string, sm NodeSample) (float64, bool) {
	switch {
	case sm.Ping != nil && sm.Ping.AvgMs != nil:
		return *sm.Ping.AvgMs, true
	case sm.ContinuousPing != nil:
		if hist := rs.History[nodeID]; len(hist) > 0 {
			var sum float64
			var cnt int
			for _, p := range hist {
				if !p.Lost && p.RttMs != nil {
					sum += *p.RttMs
					cnt++
				}
			}
			if cnt > 0 {
				return sum / float64(cnt), true
			}
		}
		if sm.ContinuousPing.RttMs != nil && !sm.ContinuousPing.Lost {
			return *sm.ContinuousPing.RttMs, true
		}
	case sm.TCP != nil && sm.TCP.TotalMs != nil:
		return *sm.TCP.TotalMs, true
	case sm.HTTP != nil && sm.HTTP.TotalMs != nil:
		return *sm.HTTP.TotalMs, true
	case sm.DNS != nil && sm.Succeeded:
		return sm.DNS.QueryMs, true
	case sm.Mtr != nil && len(sm.Mtr.Hops) > 0:
		last := sm.Mtr.Hops[len(sm.Mtr.Hops)-1]
		if last.AvgMs != nil {
			return *last.AvgMs, true
		}
		if last.LastMs != nil {
			return *last.LastMs, true
		}
	}
	return 0, false
}

func (rs *RunState) lossRate(nodeID string, sm NodeSample) (float64, bool) {
	switch {
	case sm.Ping != nil:
		return sm.Ping.PacketLossRate, true
	case sm.ContinuousPing != nil:
		if hist := rs.History[nodeID]; len(hist) > 0 {
			var lost int
			for _, p := range hist {
				if p.Lost {
					lost++
				}
			}
			return float64(lost) / float64(len(hist)), true
		}
		if sm.ContinuousPing.Lost || !sm.Succeeded {
			return 1, true
		}
		return 0, true
	case sm.Mtr != nil && len(sm.Mtr.Hops) > 0:
		return sm.Mtr.Hops[len(sm.Mtr.Hops)-1].PacketLossRate, true
	default:
		if !sm.Succeeded {
			return 1, true
		}
		return 0, true
	}
}

func sampleResolvedIP(sm NodeSample) string {
	switch {
	case sm.Ping != nil:
		return derefStr(sm.Ping.ResolvedIP)
	case sm.ContinuousPing != nil:
		return derefStr(sm.ContinuousPing.ResolvedIP)
	case sm.Mtr != nil:
		return derefStr(sm.Mtr.ResolvedIP)
	case sm.TCP != nil:
		return derefStr(sm.TCP.ResolvedIP)
	case sm.HTTP != nil:
		return derefStr(sm.HTTP.ResolvedIP)
	case sm.DNS != nil:
		for _, a := range sm.DNS.Answers {
			if addr, err := netip.ParseAddr(strings.TrimSpace(a.Value)); err == nil {
				return addr.Unmap().String()
			}
		}
	}
	return ""
}

func sampleResolvedIPs(sm NodeSample) []string {
	if sm.DNS != nil {
		seen := map[string]bool{}
		var out []string
		for _, a := range sm.DNS.Answers {
			if addr, err := netip.ParseAddr(strings.TrimSpace(a.Value)); err == nil {
				s := addr.Unmap().String()
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
		return out
	}
	if ip := sampleResolvedIP(sm); ip != "" {
		return []string{ip}
	}
	return nil
}

func (rs *RunState) sortedNodeIDs() []string {
	ids := append([]string(nil), rs.Order...)
	sortBy := strings.ToLower(strings.TrimSpace(rs.SortBy))
	if sortBy == "" {
		sortBy = "rtt"
	}
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := ids[i], ids[j]
		switch sortBy {
		case "country":
			ca := derefStr(rs.Nodes[a].Location.CountryCode)
			cb := derefStr(rs.Nodes[b].Location.CountryCode)
			if ca != cb {
				return ca < cb
			}
			return rs.nodeDisplayName(a) < rs.nodeDisplayName(b)
		case "name":
			return rs.nodeDisplayName(a) < rs.nodeDisplayName(b)
		default: // rtt: succeeded by latency asc, then failed, then pending
			sa, ha := rs.Samples[a]
			sb, hb := rs.Samples[b]
			if ha != hb {
				return ha
			}
			if !ha {
				return rs.nodeDisplayName(a) < rs.nodeDisplayName(b)
			}
			ra, oka := rs.primaryLatency(a, sa)
			rb, okb := rs.primaryLatency(b, sb)
			if sa.Succeeded != sb.Succeeded {
				return sa.Succeeded
			}
			if oka != okb {
				return oka
			}
			if oka && ra != rb {
				return ra < rb
			}
			return rs.nodeDisplayName(a) < rs.nodeDisplayName(b)
		}
	})
	return ids
}

// LiveRenderer performs flicker-free inline ANSI redraws (or --alt-screen) with guaranteed cursor restore.
type LiveRenderer struct {
	mu         sync.Mutex
	w          io.Writer
	color      bool
	altScreen  bool
	width      int
	prevLines  int
	active     bool
	ended      bool
	cursorHide bool
}

func NewLiveRenderer(w io.Writer, color, altScreen bool, width int) *LiveRenderer {
	if width <= 0 {
		width = 110
	}
	return &LiveRenderer{w: w, color: color, altScreen: altScreen, width: width}
}

func (lr *LiveRenderer) Width() int {
	lr.mu.Lock()
	w := lr.width
	lr.mu.Unlock()
	return w
}

func (lr *LiveRenderer) SetWidth(w int) {
	if w >= 40 {
		lr.mu.Lock()
		lr.width = w
		lr.mu.Unlock()
	}
}

func (lr *LiveRenderer) Begin() {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	lr.ended = false
	lr.beginLocked()
}

func (lr *LiveRenderer) beginLocked() {
	if lr.active {
		return
	}
	lr.active = true
	if lr.altScreen {
		_, _ = io.WriteString(lr.w, ansiAltOn)
	}
	_, _ = io.WriteString(lr.w, ansiCursorOff)
	lr.cursorHide = true
}

// Draw rewrites the live region in place without scrolling history.
func (lr *LiveRenderer) Draw(frame string) {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if lr.ended {
		return
	}
	lr.drawLocked(frame)
}

func (lr *LiveRenderer) drawLocked(frame string) {
	if !lr.active {
		lr.beginLocked()
	}
	lines := strings.Split(strings.TrimSuffix(frame, "\n"), "\n")
	var b strings.Builder
	if lr.altScreen {
		b.WriteString("\x1b[H")
		for _, ln := range lines {
			b.WriteString("\x1b[2K")
			b.WriteString(ln)
			b.WriteByte('\n')
		}
		b.WriteString("\x1b[J")
	} else {
		if lr.prevLines > 0 {
			fmt.Fprintf(&b, "\x1b[%dA\r", lr.prevLines)
		}
		for _, ln := range lines {
			b.WriteString("\x1b[2K")
			b.WriteString(ln)
			b.WriteByte('\n')
		}
		b.WriteString("\x1b[J")
	}
	_, _ = io.WriteString(lr.w, b.String())
	lr.prevLines = countPhysicalLines(lines, lr.width)
}

// End restores the terminal cursor (and exits alt-screen, writing the final frame to stdout).
func (lr *LiveRenderer) End(finalFrame string) {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	lr.ended = true
	if !lr.active {
		return
	}
	if lr.altScreen {
		_, _ = io.WriteString(lr.w, ansiAltOff)
		if lr.cursorHide {
			_, _ = io.WriteString(lr.w, ansiCursorOn)
			lr.cursorHide = false
		}
		if finalFrame != "" {
			_, _ = io.WriteString(lr.w, finalFrame)
			if !strings.HasSuffix(finalFrame, "\n") {
				_, _ = io.WriteString(lr.w, "\n")
			}
		}
	} else {
		if finalFrame != "" {
			lr.drawLocked(finalFrame)
		}
		if lr.cursorHide {
			_, _ = io.WriteString(lr.w, ansiCursorOn)
			lr.cursorHide = false
		}
	}
	lr.active = false
}

// RenderFrame renders the full header + horizontal scan/progress bar + probe table + summary footer.
// Uses NO spinning circles (horizontal shimmer scan bar only).
func RenderFrame(rs *RunState, color bool, width int) string {
	if width <= 0 {
		width = 110
	}
	c := styler{on: color}
	var b strings.Builder

	// Header line
	cmdTag := probeBadge(rs.ProbeType)
	target := rs.Target
	if rs.Dispatch != nil && rs.Dispatch.CanonicalTarget != "" && rs.Dispatch.CanonicalTarget != rs.Target {
		target = fmt.Sprintf("%s %s", rs.Target, c.dim("("+rs.Dispatch.CanonicalTarget+")"))
	}
	modeTag := string(rs.CallerMode)
	if rs.CallerMode == CallerCommercial && rs.ProjectID != "" {
		modeTag = "project:" + shortID(rs.ProjectID)
	}
	elapsed := time.Since(rs.StartedAt).Round(10 * time.Millisecond)
	joinedTag := ""
	if rs.Dispatch != nil && rs.Dispatch.Joined {
		joinedTag = "  " + c.wrap(ansiCyan, "⚡ joined")
	}
	savedTag := ""
	if rs.Dispatch != nil && rs.Dispatch.Saved {
		savedTag = "  " + c.wrap(ansiViolet, "● saved")
	}
	fmt.Fprintf(&b, "%s %s  %s  %s%s%s\n",
		c.bold(c.wrap(ansiCyan, "ping.je")),
		c.wrap(ansiBlue, "["+cmdTag+"]"),
		c.bold(target),
		c.dim(modeTag+" · "+elapsed.String()),
		joinedTag,
		savedTag,
	)

	// Preparing stage (before dispatch response returns) — sleek horizontal scan bar, zero spinner!
	if rs.Dispatch == nil {
		bar := renderScanBar(28, rs.Tick, color)
		fmt.Fprintf(&b, "%s  %s\n", bar, c.dim(rs.StatusText))
		return b.String()
	}

	sum := rs.ComputeSummary()
	if rs.ProbeType == "continuous_ping" {
		status := renderScanBar(18, rs.Tick, color)
		if rs.Done {
			status = c.wrap(ansiEmerald, strings.Repeat("━", 18))
		}
		fmt.Fprintf(&b, "%s  %s\n",
			status,
			c.dim(fmt.Sprintf("%d nodes live · ok %.0f%% · loss %.1f%% · Ctrl+C to stop",
				sum.Dispatched, sum.SuccessRate*100, sum.AvgLossRate*100)),
		)
	} else {
		pbar := renderProgressBar(sum.Terminal, sum.Dispatched, 20, rs.Tick, rs.Done, color)
		avgTxt := "—"
		if sum.AvgMs != nil {
			avgTxt = fmtMs(*sum.AvgMs)
		}
		fmt.Fprintf(&b, "%s  %d/%d nodes · %.0f%% ok · avg %s\n",
			pbar, sum.Terminal, sum.Dispatched, sum.SuccessRate*100, c.rtt(sum.AvgMs, avgTxt),
		)
	}
	b.WriteByte('\n')

	switch rs.ProbeType {
	case "ping":
		renderPingTable(&b, rs, c, width)
	case "continuous_ping":
		renderContinuousPingTable(&b, rs, c, width)
	case "http":
		renderHTTPTable(&b, rs, c, width)
	case "tcp":
		renderTCPTable(&b, rs, c, width)
	case "dns":
		renderDNSTable(&b, rs, c, width)
	case "mtr":
		renderMTRTables(&b, rs, c, width)
	default:
		renderPingTable(&b, rs, c, width)
	}

	if sum.Reported > 0 {
		renderSummaryFooter(&b, rs, sum, c)
	}
	return b.String()
}

func renderPingTable(b *strings.Builder, rs *RunState, c styler, width int) {
	compact := width < 105
	nodeW, carW, ipW, barW := 22, 12, 34, 14
	if compact {
		nodeW, carW, ipW, barW = 16, 10, 22, 8
	}
	maxRtt := maxObservedRTT(rs)
	fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
		c.dim(padRight("NODE", nodeW)),
		c.dim(padRight("CARRIER", carW)),
		c.dim(padRight("RESOLVED IP / GEO", ipW)),
		c.dim(padLeft("LOSS", 6)),
		c.dim(padLeft("MIN", 7)),
		c.dim(padLeft("AVG", 7)),
		c.dim(padLeft("MAX", 7)),
		c.dim(padRight("RTT", barW)),
	)
	for _, id := range rs.sortedNodeIDs() {
		name := padRight(truncateWidth(rs.nodeDisplayName(id), nodeW), nodeW)
		car := c.dim(padRight(truncateWidth(rs.carrierLabel(id), carW), carW))
		sm, ok := rs.Samples[id]
		if !ok {
			fmt.Fprintf(b, "%s  %s  %s\n", name, car, renderRowPulse(14, rs.Tick, c.on))
			continue
		}
		if sm.Ping == nil || !sm.Succeeded {
			errTxt := sampleErrorText(sm)
			lossStr := "100%"
			if sm.Ping != nil {
				lossStr = fmt.Sprintf("%.0f%%", sm.Ping.PacketLossRate*100)
			}
			fmt.Fprintf(b, "%s  %s  %s  %s  %s\n",
				name, car,
				c.dim(padRight(truncateWidth(rs.formatIPWithMeta(sampleResolvedIP(sm), compact), ipW), ipW)),
				c.wrap(ansiCoral, padLeft(lossStr, 6)),
				c.wrap(ansiCoral, errTxt),
			)
			continue
		}
		p := sm.Ping
		ipCol := padRight(truncateWidth(rs.formatIPWithMeta(derefStr(p.ResolvedIP), compact), ipW), ipW)
		lossCol := colorLoss(c, p.PacketLossRate, padLeft(fmt.Sprintf("%.0f%%", p.PacketLossRate*100), 6))
		bar := renderRTTBar(p.AvgMs, maxRtt, barW, c.on)
		fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
			name, car, ipCol, lossCol,
			c.rtt(p.MinMs, padLeft(optMs(p.MinMs), 7)),
			c.bold(c.rtt(p.AvgMs, padLeft(optMs(p.AvgMs), 7))),
			c.rtt(p.MaxMs, padLeft(optMs(p.MaxMs), 7)),
			bar,
		)
	}
}

func renderContinuousPingTable(b *strings.Builder, rs *RunState, c styler, width int) {
	nodeW, carW, ipW, sparkW := 20, 11, 24, 24
	if width < 105 {
		nodeW, carW, ipW, sparkW = 15, 9, 16, 14
	}
	fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
		c.dim(padRight("NODE", nodeW)),
		c.dim(padRight("CARRIER", carW)),
		c.dim(padRight("RESOLVED IP", ipW)),
		c.dim(padLeft("SNT", 4)),
		c.dim(padLeft("LOSS", 6)),
		c.dim(padLeft("LAST", 7)),
		c.dim(padLeft("AVG", 7)),
		c.dim(padRight("HISTORY", sparkW)),
	)
	for _, id := range rs.sortedNodeIDs() {
		name := padRight(truncateWidth(rs.nodeDisplayName(id), nodeW), nodeW)
		car := c.dim(padRight(truncateWidth(rs.carrierLabel(id), carW), carW))
		sm, ok := rs.Samples[id]
		if !ok {
			fmt.Fprintf(b, "%s  %s  %s\n", name, car, renderRowPulse(14, rs.Tick, c.on))
			continue
		}
		hist := rs.History[id]
		sent := len(hist)
		var lost int
		var sum float64
		var okCnt int
		for _, p := range hist {
			if p.Lost || p.RttMs == nil {
				lost++
			} else {
				sum += *p.RttMs
				okCnt++
			}
		}
		var lossRate float64
		if sent > 0 {
			lossRate = float64(lost) / float64(sent)
		}
		var avgPtr *float64
		if okCnt > 0 {
			v := sum / float64(okCnt)
			avgPtr = &v
		}
		var lastPtr *float64
		if sm.ContinuousPing != nil && !sm.ContinuousPing.Lost {
			lastPtr = sm.ContinuousPing.RttMs
		}
		lastTxt := optMs(lastPtr)
		if sm.ContinuousPing != nil && sm.ContinuousPing.Lost {
			lastTxt = "loss"
		}
		ipCol := padRight(truncateWidth(rs.formatIPWithMeta(sampleResolvedIP(sm), true), ipW), ipW)
		fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
			name, car, ipCol,
			padLeft(fmt.Sprintf("%d", sent), 4),
			colorLoss(c, lossRate, padLeft(fmt.Sprintf("%.0f%%", lossRate*100), 6)),
			c.bold(c.rtt(lastPtr, padLeft(lastTxt, 7))),
			c.rtt(avgPtr, padLeft(optMs(avgPtr), 7)),
			renderSparkline(hist, sparkW, c),
		)
	}
}

func renderHTTPTable(b *strings.Builder, rs *RunState, c styler, width int) {
	compact := width < 115
	nodeW, ipW, wfW := 20, 26, 16
	if compact {
		nodeW, ipW, wfW = 15, 18, 10
	}
	maxTotal := maxObservedRTT(rs)
	fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
		c.dim(padRight("NODE", nodeW)),
		c.dim(padLeft("CODE", 4)),
		c.dim(padRight("PROTO", 5)),
		c.dim(padRight("RESOLVED IP / GEO", ipW)),
		c.dim(padLeft("DNS", 6)),
		c.dim(padLeft("TCP", 6)),
		c.dim(padLeft("TLS", 6)),
		c.dim(padLeft("TTFB", 7)),
		c.dim(padLeft("TOTAL", 7)),
		c.dim(padRight("WATERFALL", wfW)),
	)
	var firstTLS *HttpTlsInfo
	for _, id := range rs.sortedNodeIDs() {
		name := padRight(truncateWidth(rs.nodeDisplayName(id), nodeW), nodeW)
		sm, ok := rs.Samples[id]
		if !ok {
			fmt.Fprintf(b, "%s  %s\n", name, renderRowPulse(14, rs.Tick, c.on))
			continue
		}
		if sm.HTTP == nil || !sm.Succeeded {
			fmt.Fprintf(b, "%s  %s  %s\n",
				name,
				c.wrap(ansiCoral, "ERR "),
				c.wrap(ansiCoral, sampleErrorText(sm)),
			)
			continue
		}
		h := sm.HTTP
		if firstTLS == nil && h.TLS != nil {
			firstTLS = h.TLS
		}
		proto := shortProto(h.Protocol)
		ipCol := padRight(truncateWidth(rs.formatIPWithMeta(derefStr(h.ResolvedIP), compact), ipW), ipW)
		fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
			name,
			colorHTTPStatus(c, h.StatusCode),
			c.dim(padRight(proto, 5)),
			ipCol,
			c.dim(padLeft(optMsShort(h.DNSMs), 6)),
			c.dim(padLeft(optMsShort(h.TCPMs), 6)),
			c.dim(padLeft(optMsShort(h.TLSMs), 6)),
			c.rtt(h.TtfbMs, padLeft(optMs(h.TtfbMs), 7)),
			c.bold(c.rtt(h.TotalMs, padLeft(optMs(h.TotalMs), 7))),
			renderHTTPWaterfall(h, maxTotal, wfW, c.on),
		)
		if rs.Verbose {
			sizeTxt := formatBodySize(h.BodyBytes, h.ContentLength)
			fmt.Fprintf(b, "  %s %s · %s · redirects=%d\n",
				c.dim("↳"), c.dim(h.FinalURL), c.dim(sizeTxt), h.RedirectCount)
		}
	}
	if firstTLS != nil && (rs.Verbose || len(rs.Order) <= 8) {
		fmt.Fprintf(b, "\n%s %s · %s · issuer=%s · expires=%s\n",
			c.dim("TLS:"),
			firstTLS.Version,
			firstTLS.CipherSuite,
			truncateWidth(firstTLS.Issuer, 40),
			firstTLS.NotAfter.Format("2006-01-02"),
		)
	}
}

func renderTCPTable(b *strings.Builder, rs *RunState, c styler, width int) {
	compact := width < 100
	nodeW, carW, ipW, barW := 22, 12, 32, 14
	if compact {
		nodeW, carW, ipW, barW = 16, 10, 20, 8
	}
	maxRtt := maxObservedRTT(rs)
	fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
		c.dim(padRight("NODE", nodeW)),
		c.dim(padRight("CARRIER", carW)),
		c.dim(padRight("RESOLVED IP / GEO", ipW)),
		c.dim(padLeft("PORT", 5)),
		c.dim(padRight("STATE", 5)),
		c.dim(padLeft("DNS", 7)),
		c.dim(padLeft("CONN", 7)),
		c.dim(padRight("RTT", barW)),
	)
	for _, id := range rs.sortedNodeIDs() {
		name := padRight(truncateWidth(rs.nodeDisplayName(id), nodeW), nodeW)
		car := c.dim(padRight(truncateWidth(rs.carrierLabel(id), carW), carW))
		sm, ok := rs.Samples[id]
		if !ok {
			fmt.Fprintf(b, "%s  %s  %s\n", name, car, renderRowPulse(14, rs.Tick, c.on))
			continue
		}
		if sm.TCP == nil || !sm.Succeeded || !sm.TCP.Connected {
			portStr := "—"
			if sm.TCP != nil && sm.TCP.Port > 0 {
				portStr = fmt.Sprintf("%d", sm.TCP.Port)
			}
			fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s\n",
				name, car,
				c.dim(padRight(truncateWidth(rs.formatIPWithMeta(sampleResolvedIP(sm), compact), ipW), ipW)),
				padLeft(portStr, 5),
				c.wrap(ansiCoral, "FAIL "),
				c.wrap(ansiCoral, sampleErrorText(sm)),
			)
			continue
		}
		t := sm.TCP
		ipCol := padRight(truncateWidth(rs.formatIPWithMeta(derefStr(t.ResolvedIP), compact), ipW), ipW)
		fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
			name, car, ipCol,
			padLeft(fmt.Sprintf("%d", t.Port), 5),
			c.wrap(ansiEmerald, "OPEN "),
			c.dim(padLeft(optMs(t.DNSMs), 7)),
			c.bold(c.rtt(t.ConnectMs, padLeft(optMs(t.ConnectMs), 7))),
			renderRTTBar(t.TotalMs, maxRtt, barW, c.on),
		)
	}
}

func renderDNSTable(b *strings.Builder, rs *RunState, c styler, width int) {
	nodeW, carW, resW := 20, 11, 18
	ansW := max(24, width-nodeW-carW-resW-26)
	fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s\n",
		c.dim(padRight("NODE", nodeW)),
		c.dim(padRight("CARRIER", carW)),
		c.dim(padRight("RESOLVER", resW)),
		c.dim(padRight("RCODE", 8)),
		c.dim(padLeft("TIME", 7)),
		c.dim("ANSWERS"),
	)
	for _, id := range rs.sortedNodeIDs() {
		name := padRight(truncateWidth(rs.nodeDisplayName(id), nodeW), nodeW)
		car := c.dim(padRight(truncateWidth(rs.carrierLabel(id), carW), carW))
		sm, ok := rs.Samples[id]
		if !ok {
			fmt.Fprintf(b, "%s  %s  %s\n", name, car, renderRowPulse(14, rs.Tick, c.on))
			continue
		}
		if sm.DNS == nil || !sm.Succeeded {
			fmt.Fprintf(b, "%s  %s  %s\n", name, car, c.wrap(ansiCoral, sampleErrorText(sm)))
			continue
		}
		d := sm.DNS
		resCol := padRight(truncateWidth(d.ResolverUsed+" ("+strings.ToUpper(d.Transport)+")", resW), resW)
		rcStyle := ansiEmerald
		if d.Rcode != "NOERROR" {
			rcStyle = ansiCoral
		}
		qms := d.QueryMs
		var ansParts []string
		for _, a := range d.Answers {
			val := a.Value
			if _, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil {
				val = rs.formatIPWithMeta(val, true)
			}
			ansParts = append(ansParts, fmt.Sprintf("%s %s (ttl=%d)", a.Type, val, a.TTL))
		}
		ansTxt := strings.Join(ansParts, ", ")
		if ansTxt == "" {
			ansTxt = "— (0 answers)"
		}
		fmt.Fprintf(b, "%s  %s  %s  %s  %s  %s\n",
			name, car, c.dim(resCol),
			c.wrap(rcStyle, padRight(d.Rcode, 8)),
			c.bold(c.rtt(&qms, padLeft(fmtMs(qms), 7))),
			truncateWidth(ansTxt, ansW),
		)
	}
}

func renderMTRTables(b *strings.Builder, rs *RunState, c styler, width int) {
	hostW := 36
	if width < 100 {
		hostW = 24
	}
	for idx, id := range rs.sortedNodeIDs() {
		if idx > 0 {
			b.WriteByte('\n')
		}
		sm, ok := rs.Samples[id]
		header := fmt.Sprintf("▸ %s  %s", c.bold(rs.nodeDisplayName(id)), c.dim(rs.carrierLabel(id)))
		if !ok {
			fmt.Fprintf(b, "%s  %s\n", header, renderRowPulse(14, rs.Tick, c.on))
			continue
		}
		if sm.Mtr == nil || (!sm.Succeeded && len(sm.Mtr.Hops) == 0) {
			fmt.Fprintf(b, "%s  %s\n", header, c.wrap(ansiCoral, sampleErrorText(sm)))
			continue
		}
		fmt.Fprintf(b, "%s  %s\n", header, c.dim("→ "+rs.formatIPWithMeta(derefStr(sm.Mtr.ResolvedIP), false)))
		fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
			c.dim(padLeft("HOP", 3)),
			c.dim(padRight("HOST / GEO", hostW)),
			c.dim(padLeft("LOSS", 6)),
			c.dim(padLeft("SNT", 3)),
			c.dim(padLeft("LAST", 7)),
			c.dim(padLeft("AVG", 7)),
			c.dim(padLeft("MIN", 7)),
			c.dim(padLeft("MAX", 7)),
			c.dim(padLeft("σ", 6)),
		)
		for _, h := range sm.Mtr.Hops {
			ip := derefStr(h.IP)
			host := "* * *"
			if ip != "" {
				host = rs.formatIPWithMeta(ip, true)
				if hn := derefStr(h.Hostname); hn != "" && hn != ip {
					host = hn + " [" + ip + "]"
				}
			}
			fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
				c.dim(padLeft(fmt.Sprintf("%d", h.Hop), 3)),
				padRight(truncateWidth(host, hostW), hostW),
				colorLoss(c, h.PacketLossRate, padLeft(fmt.Sprintf("%.0f%%", h.PacketLossRate*100), 6)),
				padLeft(fmt.Sprintf("%d", h.SentCount), 3),
				c.rtt(h.LastMs, padLeft(optMs(h.LastMs), 7)),
				c.bold(c.rtt(h.AvgMs, padLeft(optMs(h.AvgMs), 7))),
				c.rtt(h.MinMs, padLeft(optMs(h.MinMs), 7)),
				c.rtt(h.MaxMs, padLeft(optMs(h.MaxMs), 7)),
				c.dim(padLeft(optMsShort(h.StddevMs), 6)),
			)
		}
	}
}

func renderSummaryFooter(b *strings.Builder, rs *RunState, sum RenderSummary, c styler) {
	b.WriteByte('\n')
	rule := strings.Repeat("─", 72)
	fmt.Fprintf(b, "%s\n", c.dim(rule))
	if sum.AvgMs != nil {
		fmt.Fprintf(b, "%s  ok %d/%d · min %s · p50 %s · p75 %s · p95 %s · max %s · avg %s\n",
			c.dim("summary"),
			sum.Succeeded, sum.Dispatched,
			c.rtt(sum.MinMs, fmtMs(*sum.MinMs)),
			c.rtt(sum.P50Ms, fmtMs(*sum.P50Ms)),
			c.rtt(sum.P75Ms, fmtMs(*sum.P75Ms)),
			c.rtt(sum.P95Ms, fmtMs(*sum.P95Ms)),
			c.rtt(sum.MaxMs, fmtMs(*sum.MaxMs)),
			c.bold(c.rtt(sum.AvgMs, fmtMs(*sum.AvgMs))),
		)
		if sum.FastestNode != "" && sum.SlowestNode != "" && sum.FastestNode != sum.SlowestNode {
			fmt.Fprintf(b, "%s  fastest %s (%s) · slowest %s (%s)\n",
				c.dim("range  "),
				sum.FastestNode, c.rtt(sum.MinMs, fmtMs(*sum.MinMs)),
				sum.SlowestNode, c.rtt(sum.MaxMs, fmtMs(*sum.MaxMs)),
			)
		}
	} else {
		fmt.Fprintf(b, "%s  ok %d/%d · failed %d\n", c.dim("summary"), sum.Succeeded, sum.Dispatched, sum.Failed)
	}
	if len(sum.IPCounts) > 0 {
		type ipEntry struct {
			ip    string
			count int
		}
		var list []ipEntry
		for ip, cnt := range sum.IPCounts {
			list = append(list, ipEntry{ip: ip, count: cnt})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].count != list[j].count {
				return list[i].count > list[j].count
			}
			return list[i].ip < list[j].ip
		})
		var parts []string
		for i, e := range list {
			if i >= 4 {
				parts = append(parts, fmt.Sprintf("+%d more", len(list)-i))
				break
			}
			parts = append(parts, fmt.Sprintf("%s ×%d", rs.formatIPWithMeta(e.ip, false), e.count))
		}
		fmt.Fprintf(b, "%s  %s\n", c.dim("targets"), strings.Join(parts, "  |  "))
	}
}

// FormatStreamLine formats a single append-only log/stream line with zero cursor rewind codes.
func FormatStreamLine(rs *RunState, sm NodeSample, color bool) string {
	c := styler{on: color}
	ts := sm.EmittedAt.Local().Format("15:04:05.000")
	name := padRight(truncateWidth(rs.nodeDisplayName(sm.NodeID), 20), 20)
	ipStr := rs.formatIPWithMeta(sampleResolvedIP(sm), true)
	if !sm.Succeeded {
		return fmt.Sprintf("%s  %s  %s  %s",
			c.dim(ts), name, c.dim(ipStr), c.wrap(ansiCoral, "ERR "+sampleErrorText(sm)))
	}
	switch {
	case sm.Ping != nil:
		p := sm.Ping
		return fmt.Sprintf("%s  %s  %s  avg=%s  min=%s  max=%s  loss=%.0f%%",
			c.dim(ts), name, ipStr,
			c.rtt(p.AvgMs, optMs(p.AvgMs)), optMs(p.MinMs), optMs(p.MaxMs), p.PacketLossRate*100)
	case sm.ContinuousPing != nil:
		cp := sm.ContinuousPing
		if cp.Lost {
			return fmt.Sprintf("%s  %s  seq=%d  %s  %s",
				c.dim(ts), name, sm.Sequence, ipStr, c.wrap(ansiCoral, "timeout"))
		}
		return fmt.Sprintf("%s  %s  seq=%d  %s  rtt=%s",
			c.dim(ts), name, sm.Sequence, ipStr, c.rtt(cp.RttMs, optMs(cp.RttMs)))
	case sm.TCP != nil:
		t := sm.TCP
		return fmt.Sprintf("%s  %s  %s:%d  %s  connect=%s  total=%s",
			c.dim(ts), name, ipStr, t.Port, c.wrap(ansiEmerald, "OPEN"),
			c.rtt(t.ConnectMs, optMs(t.ConnectMs)), optMs(t.TotalMs))
	case sm.HTTP != nil:
		h := sm.HTTP
		return fmt.Sprintf("%s  %s  %s %s  %s  ttfb=%s  total=%s  %s",
			c.dim(ts), name, colorHTTPStatus(c, h.StatusCode), shortProto(h.Protocol),
			ipStr, c.rtt(h.TtfbMs, optMs(h.TtfbMs)), c.rtt(h.TotalMs, optMs(h.TotalMs)),
			formatBodySize(h.BodyBytes, h.ContentLength))
	case sm.DNS != nil:
		d := sm.DNS
		var vals []string
		for _, a := range d.Answers {
			vals = append(vals, a.Type+":"+a.Value)
		}
		qms := d.QueryMs
		return fmt.Sprintf("%s  %s  %s  %s  %s  [%s]",
			c.dim(ts), name, d.ResolverUsed, d.Rcode, c.rtt(&qms, fmtMs(qms)), strings.Join(vals, ", "))
	case sm.Mtr != nil:
		hops := len(sm.Mtr.Hops)
		rtt, ok := rs.primaryLatency(sm.NodeID, sm)
		var rp *float64
		if ok {
			rp = &rtt
		}
		return fmt.Sprintf("%s  %s  %s  hops=%d  last_avg=%s",
			c.dim(ts), name, ipStr, hops, c.rtt(rp, optMs(rp)))
	default:
		return fmt.Sprintf("%s  %s  ok", c.dim(ts), name)
	}
}

// RenderMarkdown formats the final run results as a GitHub-flavored Markdown table.
func RenderMarkdown(rs *RunState) string {
	var b strings.Builder
	sum := rs.ComputeSummary()
	fmt.Fprintf(&b, "### `ping.je` %s `%s`\n\n", rs.ProbeType, rs.Target)
	switch rs.ProbeType {
	case "http":
		b.WriteString("| Node | Carrier | Code | Proto | Resolved IP | TTFB | Total | Body |\n")
		b.WriteString("| :--- | :--- | ---: | :--- | :--- | ---: | ---: | ---: |\n")
		for _, id := range rs.sortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok || sm.HTTP == nil || !sm.Succeeded {
				fmt.Fprintf(&b, "| %s | %s | ERR | — | — | — | — | %s |\n", mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), mdEsc(sampleErrorText(sm)))
				continue
			}
			h := sm.HTTP
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s | %s | %s |\n",
				mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), h.StatusCode, shortProto(h.Protocol),
				mdEsc(rs.formatIPWithMeta(derefStr(h.ResolvedIP), true)), optMs(h.TtfbMs), optMs(h.TotalMs),
				formatBodySize(h.BodyBytes, h.ContentLength))
		}
	case "dns":
		b.WriteString("| Node | Carrier | Resolver | Rcode | Time | Answers |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | ---: | :--- |\n")
		for _, id := range rs.sortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok || sm.DNS == nil || !sm.Succeeded {
				fmt.Fprintf(&b, "| %s | %s | — | ERR | — | %s |\n", mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), mdEsc(sampleErrorText(sm)))
				continue
			}
			d := sm.DNS
			var vals []string
			for _, a := range d.Answers {
				vals = append(vals, fmt.Sprintf("`%s %s`", a.Type, a.Value))
			}
			fmt.Fprintf(&b, "| %s | %s | %s (%s) | %s | %s | %s |\n",
				mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), d.ResolverUsed, strings.ToUpper(d.Transport),
				d.Rcode, fmtMs(d.QueryMs), strings.Join(vals, ", "))
		}
	case "tcp":
		b.WriteString("| Node | Carrier | Resolved IP | Port | State | Connect | Total |\n")
		b.WriteString("| :--- | :--- | :--- | ---: | :--- | ---: | ---: |\n")
		for _, id := range rs.sortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok || sm.TCP == nil || !sm.Succeeded || !sm.TCP.Connected {
				fmt.Fprintf(&b, "| %s | %s | %s | — | FAIL | — | %s |\n",
					mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), mdEsc(sampleResolvedIP(sm)), mdEsc(sampleErrorText(sm)))
				continue
			}
			t := sm.TCP
			fmt.Fprintf(&b, "| %s | %s | %s | %d | OPEN | %s | %s |\n",
				mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), mdEsc(rs.formatIPWithMeta(derefStr(t.ResolvedIP), true)),
				t.Port, optMs(t.ConnectMs), optMs(t.TotalMs))
		}
	default:
		b.WriteString("| Node | Carrier | Resolved IP | Loss | Min | Avg | Max |\n")
		b.WriteString("| :--- | :--- | :--- | ---: | ---: | ---: | ---: |\n")
		for _, id := range rs.sortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok {
				fmt.Fprintf(&b, "| %s | %s | — | — | — | — | pending |\n", mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)))
				continue
			}
			if sm.Ping != nil {
				p := sm.Ping
				fmt.Fprintf(&b, "| %s | %s | %s | %.0f%% | %s | %s | %s |\n",
					mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), mdEsc(rs.formatIPWithMeta(derefStr(p.ResolvedIP), true)),
					p.PacketLossRate*100, optMs(p.MinMs), optMs(p.AvgMs), optMs(p.MaxMs))
				continue
			}
			rtt, has := rs.primaryLatency(id, sm)
			var rp *float64
			if has {
				rp = &rtt
			}
			loss, _ := rs.lossRate(id, sm)
			fmt.Fprintf(&b, "| %s | %s | %s | %.0f%% | — | %s | — |\n",
				mdEsc(rs.nodeDisplayName(id)), mdEsc(rs.carrierLabel(id)), mdEsc(rs.formatIPWithMeta(sampleResolvedIP(sm), true)),
				loss*100, optMs(rp))
		}
	}
	if sum.AvgMs != nil {
		fmt.Fprintf(&b, "\n> **Summary**: %d/%d ok · min `%s` · P50 `%s` · P75 `%s` · P95 `%s` · max `%s` · avg `%s`\n",
			sum.Succeeded, sum.Dispatched, fmtMs(*sum.MinMs), fmtMs(*sum.P50Ms), fmtMs(*sum.P75Ms), fmtMs(*sum.P95Ms), fmtMs(*sum.MaxMs), fmtMs(*sum.AvgMs))
	}
	return b.String()
}

// --- Visual building blocks (zero spinners!) ---

// renderScanBar draws a horizontal sliding shimmer/scan bar (no circular spinners).
func renderScanBar(width, tick int, color bool) string {
	if width < 6 {
		width = 6
	}
	period := (width - 3) * 2
	if period <= 0 {
		period = 2
	}
	pos := tick % period
	if pos >= width-3 {
		pos = period - pos
	}
	var b strings.Builder
	for i := 0; i < width; i++ {
		if i >= pos && i < pos+3 {
			if color {
				b.WriteString(ansiCyan + "━" + ansiReset)
			} else {
				b.WriteRune('=')
			}
		} else {
			if color {
				b.WriteString(ansiSlate + "─" + ansiReset)
			} else {
				b.WriteRune('-')
			}
		}
	}
	return b.String()
}

func renderRowPulse(width, tick int, color bool) string {
	return renderScanBar(width, tick, color)
}

func renderProgressBar(done, total, width, tick int, completed, color bool) string {
	if total <= 0 {
		return renderScanBar(width, tick, color)
	}
	if completed || done >= total {
		full := strings.Repeat("█", width)
		if color {
			return ansiEmerald + full + ansiReset
		}
		return full
	}
	ratio := float64(done) / float64(total)
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	units := int(math.Round(ratio * float64(width*8)))
	fullCount := units / 8
	rem := units % 8
	scanPos := fullCount
	if rem > 0 {
		scanPos++
	}
	remain := width - scanPos
	hl := -1
	if remain > 0 {
		hl = scanPos + (tick % remain)
	}
	var b strings.Builder
	for i := 0; i < width; i++ {
		switch {
		case i < fullCount:
			if color {
				b.WriteString(ansiCyan + "█" + ansiReset)
			} else {
				b.WriteRune('#')
			}
		case i == fullCount && rem > 0:
			if color {
				b.WriteString(ansiCyan + string(progressBlocks[rem]) + ansiReset)
			} else {
				b.WriteRune('=')
			}
		case i == hl:
			if color {
				b.WriteString(ansiBlue + "━" + ansiReset)
			} else {
				b.WriteRune('>')
			}
		default:
			if color {
				b.WriteString(ansiSlate + "░" + ansiReset)
			} else {
				b.WriteRune('.')
			}
		}
	}
	return b.String()
}

func renderRTTBar(val *float64, maxVal float64, width int, color bool) string {
	if val == nil || maxVal <= 0 || width <= 0 {
		return ""
	}
	ratio := *val / maxVal
	if ratio > 1 {
		ratio = 1
	}
	if ratio < 0 {
		ratio = 0
	}
	units := max(1, int(math.Round(ratio*float64(width*8))))
	full := units / 8
	rem := units % 8
	var s strings.Builder
	for i := 0; i < full; i++ {
		s.WriteRune('█')
	}
	if rem > 0 && full < width {
		s.WriteRune(progressBlocks[rem])
	}
	bar := s.String()
	if color {
		return rttColor(*val) + bar + ansiReset
	}
	return bar
}

func renderHTTPWaterfall(h *HttpSample, maxTotal float64, width int, color bool) string {
	if h == nil || h.TotalMs == nil || *h.TotalMs <= 0 || width < 4 {
		return ""
	}
	if maxTotal < *h.TotalMs {
		maxTotal = *h.TotalMs
	}
	segs := []struct {
		v   *float64
		col string
		ch  rune
	}{
		{h.DNSMs, ansiBlue, '▬'},
		{h.TCPMs, ansiCyan, '▬'},
		{h.TLSMs, ansiViolet, '▬'},
		{h.TtfbMs, ansiEmerald, '▬'},
		{h.TransferMs, ansiAmber, '▬'},
	}
	totalCells := max(1, int(math.Round((*h.TotalMs/maxTotal)*float64(width))))
	var sumSeg float64
	for _, sg := range segs {
		if sg.v != nil && *sg.v > 0 {
			sumSeg += *sg.v
		}
	}
	if sumSeg <= 0 {
		return renderRTTBar(h.TotalMs, maxTotal, width, color)
	}
	var b strings.Builder
	used := 0
	for _, sg := range segs {
		if sg.v == nil || *sg.v <= 0 || used >= totalCells {
			continue
		}
		n := int(math.Round((*sg.v / sumSeg) * float64(totalCells)))
		if n == 0 && used < totalCells {
			n = 1
		}
		if used+n > totalCells {
			n = totalCells - used
		}
		chunk := strings.Repeat(string(sg.ch), n)
		if color {
			b.WriteString(sg.col + chunk + ansiReset)
		} else {
			b.WriteString(strings.Repeat("=", n))
		}
		used += n
	}
	return b.String()
}

func renderSparkline(hist []ContinuousPingPoint, width int, c styler) string {
	if len(hist) == 0 || width <= 0 {
		return ""
	}
	if len(hist) > width {
		hist = hist[len(hist)-width:]
	}
	minV, maxV := math.MaxFloat64, 0.0
	for _, p := range hist {
		if !p.Lost && p.RttMs != nil {
			if *p.RttMs < minV {
				minV = *p.RttMs
			}
			if *p.RttMs > maxV {
				maxV = *p.RttMs
			}
		}
	}
	span := maxV - minV
	var b strings.Builder
	for _, p := range hist {
		if p.Lost || p.RttMs == nil {
			b.WriteString(c.wrap(ansiCoral, "×"))
			continue
		}
		idx := 3
		if span > 0.01 {
			idx = int(math.Round(((*p.RttMs - minV) / span) * float64(len(sparkBlocks)-1)))
		}
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sparkBlocks) {
			idx = len(sparkBlocks) - 1
		}
		b.WriteString(c.wrap(rttColor(*p.RttMs), string(sparkBlocks[idx])))
	}
	return b.String()
}

type styler struct{ on bool }

func (s styler) wrap(code, text string) string {
	if !s.on || text == "" {
		return text
	}
	return code + text + ansiReset
}
func (s styler) bold(text string) string { return s.wrap(ansiBold, text) }
func (s styler) dim(text string) string  { return s.wrap(ansiDim+ansiSlate, text) }
func (s styler) rtt(v *float64, text string) string {
	if !s.on || v == nil {
		return text
	}
	return rttColor(*v) + text + ansiReset
}

func rttColor(ms float64) string {
	switch {
	case ms < 30:
		return ansiEmerald
	case ms < 80:
		return ansiLime
	case ms < 150:
		return ansiAmber
	case ms < 250:
		return ansiOrange
	default:
		return ansiCoral
	}
}

func colorLoss(c styler, loss float64, text string) string {
	switch {
	case loss <= 0:
		return c.wrap(ansiEmerald, text)
	case loss < 0.25:
		return c.wrap(ansiAmber, text)
	default:
		return c.wrap(ansiCoral, text)
	}
}

func colorHTTPStatus(c styler, code int32) string {
	txt := fmt.Sprintf("%4d", code)
	switch {
	case code >= 200 && code < 300:
		return c.wrap(ansiEmerald, txt)
	case code >= 300 && code < 400:
		return c.wrap(ansiCyan, txt)
	case code >= 400 && code < 500:
		return c.wrap(ansiAmber, txt)
	default:
		return c.wrap(ansiCoral, txt)
	}
}

func maxObservedRTT(rs *RunState) float64 {
	m := 10.0
	for id, sm := range rs.Samples {
		if v, ok := rs.primaryLatency(id, sm); ok && v > m {
			m = v
		}
	}
	return m
}

func fmtMs(ms float64) string {
	switch {
	case ms < 10:
		return fmt.Sprintf("%.2fms", ms)
	case ms < 100:
		return fmt.Sprintf("%.1fms", ms)
	default:
		return fmt.Sprintf("%.0fms", ms)
	}
}

func optMs(p *float64) string {
	if p == nil {
		return "—"
	}
	return fmtMs(*p)
}

func optMsShort(p *float64) string {
	if p == nil {
		return "—"
	}
	if *p < 10 {
		return fmt.Sprintf("%.1fms", *p)
	}
	return fmt.Sprintf("%.0fms", *p)
}

func shortProto(p string) string {
	up := strings.ToUpper(strings.TrimSpace(p))
	switch {
	case strings.HasPrefix(up, "HTTP/3"):
		return "H3"
	case strings.HasPrefix(up, "HTTP/2"):
		return "H2"
	case strings.HasPrefix(up, "HTTP/1.1"):
		return "H1.1"
	case strings.HasPrefix(up, "HTTP/1"):
		return "H1"
	default:
		return truncateWidth(p, 5)
	}
}

func formatBodySize(bodyBytes int64, contentLength *int64) string {
	if contentLength != nil && *contentLength >= 0 {
		if *contentLength == bodyBytes {
			return fmt.Sprintf("%s", humanBytes(bodyBytes))
		}
		return fmt.Sprintf("%s/%s", humanBytes(bodyBytes), humanBytes(*contentLength))
	}
	return humanBytes(bodyBytes)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func sampleErrorText(sm NodeSample) string {
	code := derefStr(sm.ErrorCode)
	msg := derefStr(sm.ErrorMessage)
	if code != "" && msg != "" {
		return code + ": " + truncateWidth(msg, 36)
	}
	if msg != "" {
		return truncateWidth(msg, 42)
	}
	if code != "" {
		return code
	}
	return "failed"
}

func probeBadge(pt string) string {
	switch pt {
	case "continuous_ping":
		return "PING ∞"
	default:
		return strings.ToUpper(pt)
	}
}

func shortID(id string) string {
	if len(id) <= 10 {
		return id
	}
	return id[:10]
}

func mdEsc(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|")
}

func truncateWidth(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	if runewidth.StringWidth(s) <= maxW {
		return s
	}
	if maxW == 1 {
		return "…"
	}
	return runewidth.Truncate(s, maxW, "…")
}

func padRight(s string, w int) string {
	sw := runewidth.StringWidth(s)
	if sw >= w {
		return s
	}
	return s + strings.Repeat(" ", w-sw)
}

func padLeft(s string, w int) string {
	sw := runewidth.StringWidth(s)
	if sw >= w {
		return s
	}
	return strings.Repeat(" ", w-sw) + s
}

func stripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inEsc := false
	for i := 0; i < len(s); i++ {
		if inEsc {
			if (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') {
				inEsc = false
			}
			continue
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			inEsc = true
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func countPhysicalLines(lines []string, width int) int {
	if width <= 0 {
		return len(lines)
	}
	total := 0
	for _, ln := range lines {
		w := runewidth.StringWidth(stripANSI(ln))
		if w == 0 {
			total++
		} else {
			total += (w + width - 1) / width
		}
	}
	return total
}
