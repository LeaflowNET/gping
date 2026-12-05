// Package render provides background-neutral ANSI live rendering, append-only stream
// formatting, and GitHub-flavored Markdown tables for the gping CLI.
package render

import (
	"fmt"
	"io"
	"math"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/LeaflowNET/gping"
	"github.com/mattn/go-runewidth"
)

// Background-neutral foreground-only ANSI codes (no 48;* backgrounds, no double-dimming).
const (
	ansiReset     = "\x1b[0m"
	ansiBold      = "\x1b[1m"
	ansiUnderline = "\x1b[4m"
	ansiCyan      = "\x1b[38;5;45m"
	ansiBlue      = "\x1b[38;5;75m"
	ansiViolet    = "\x1b[38;5;141m"
	ansiEmerald   = "\x1b[38;5;42m"
	ansiLime      = "\x1b[38;5;113m"
	ansiAmber     = "\x1b[38;5;214m"
	ansiOrange    = "\x1b[38;5;208m"
	ansiCoral     = "\x1b[38;5;203m"
	ansiHeader    = "\x1b[38;5;249m"
	ansiMuted     = "\x1b[38;5;245m"
	ansiTrack     = "\x1b[38;5;241m"
	ansiCursorOff = "\x1b[?25l"
	ansiCursorOn  = "\x1b[?25h"
	ansiAltOn     = "\x1b[?1049h\x1b[H"
	ansiAltOff    = "\x1b[?1049l"
)

var sparkBlocks = []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

// LiveRenderer performs flicker-free inline ANSI redraws (or --alt-screen) with guaranteed cursor restore.
type LiveRenderer struct {
	mu         sync.Mutex
	w          io.Writer
	color      bool
	altScreen  bool
	width      int
	prevLines  int
	prevFrame  []string
	active     bool
	ended      bool
	cursorHide bool
}

// NewLiveRenderer constructs a terminal renderer targeting w with initial column width.
func NewLiveRenderer(w io.Writer, color, altScreen bool, width int) *LiveRenderer {
	if width <= 0 {
		width = 112
	}
	return &LiveRenderer{w: w, color: color, altScreen: altScreen, width: width}
}

// Width returns the current tracked terminal width in columns.
func (lr *LiveRenderer) Width() int {
	lr.mu.Lock()
	w := lr.width
	lr.mu.Unlock()
	return w
}

// SetWidth updates the terminal width after a resize event. The terminal reflows the
// previous frame at the new width, so the cursor-up distance for the next redraw is
// recomputed against it; otherwise shrinking leaves stale wrapped rows behind.
func (lr *LiveRenderer) SetWidth(w int) {
	if w < 40 {
		return
	}
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if w == lr.width {
		return
	}
	lr.width = w
	if lr.prevFrame != nil {
		lr.prevLines = countPhysicalLines(lr.prevFrame, w)
	}
}

// Begin hides the cursor and enters the alternate screen buffer when configured.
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
	} else if lr.prevLines > 0 {
		fmt.Fprintf(&b, "\x1b[%dA\r", lr.prevLines)
	}
	for _, ln := range lines {
		b.WriteString("\x1b[2K")
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	b.WriteString("\x1b[J")
	_, _ = io.WriteString(lr.w, b.String())
	lr.prevFrame = lines
	lr.prevLines = countPhysicalLines(lines, lr.width)
}

// End renders finalFrame (if non-empty) and restores cursor visibility and screen state.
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

// RenderFrame renders the header, sleek hairline progress bar, probe table, summary footer,
// canonical ping.je link, and English network invitation. Zero spinning circles or stipple blocks.
func RenderFrame(rs *gping.RunState, color bool, width int) string {
	if width <= 0 {
		width = 112
	}
	c := styler{on: color}
	var b strings.Builder

	// Header line
	cmdTag := probeBadge(rs.ProbeType)
	target := rs.Target
	if rs.Dispatch != nil && rs.Dispatch.CanonicalTarget != "" && rs.Dispatch.CanonicalTarget != rs.Target {
		target = fmt.Sprintf("%s %s", rs.Target, c.muted("("+rs.Dispatch.CanonicalTarget+")"))
	}
	modeTag := string(rs.CallerMode)
	if rs.CallerMode == gping.CallerCommercial && rs.ProjectID != "" {
		modeTag = "project:" + gping.ShortID(rs.ProjectID)
	}
	elapsed := formatElapsed(rs.Elapsed())
	slowTag := ""
	if rs.IsSlowHTTP() {
		slowTag = "  " + c.bold(c.wrap(ansiAmber, "SLOW"))
	}
	joinedTag := ""
	if rs.Dispatch != nil && rs.Dispatch.Joined {
		joinedTag = "  " + c.wrap(ansiCyan, "⚡ joined")
	}
	savedTag := ""
	if rs.Dispatch != nil && rs.Dispatch.Saved {
		savedTag = "  " + c.wrap(ansiViolet, "● saved")
	}
	fmt.Fprintf(&b, "%s  %s  %s  %s%s%s%s\n",
		c.bold(c.wrap(ansiCyan, "ping.je")),
		c.bold(c.wrap(ansiBlue, cmdTag)),
		c.bold(target),
		c.muted("· "+modeTag+" · "+elapsed),
		slowTag,
		joinedTag,
		savedTag,
	)

	// Preparing stage before dispatch response arrives
	if rs.Dispatch == nil {
		badge := c.wrap(ansiCyan, padRight("▸ INIT", 9))
		bar := renderScanBar(22, rs.Tick, color)
		if rs.Done {
			badge = c.wrap(ansiAmber, padRight("■ STOPPED", 9))
			bar = c.track(strings.Repeat("─", 22))
		}
		fmt.Fprintf(&b, "%s  %s  %s\n", badge, bar, c.muted(rs.StatusText))
		return b.String()
	}

	sum := rs.ComputeSummary()
	if rs.ProbeType == gping.ProbeContinuousPing {
		badge := c.wrap(ansiCyan, padRight("▸ LIVE", 9))
		bar := renderScanBar(22, rs.Tick, color)
		tail := " · Ctrl+C to stop"
		if rs.Done {
			badge = c.wrap(ansiAmber, padRight("■ STOPPED", 9))
			bar = renderSegmentedBar(sum.Succeeded, sum.TotalFailed(), sum.Cancelled, sum.Dispatched, 22, color)
			tail = ""
		}
		fmt.Fprintf(&b, "%s  %s  %s\n",
			badge, bar,
			c.muted(fmt.Sprintf("%d nodes · ok %d/%d · loss %.1f%%%s",
				sum.Dispatched, sum.Succeeded, sum.Dispatched, sum.AvgLossRate*100, tail)),
		)
	} else {
		badge := renderStatusBadge(rs, sum, c)
		pbar := renderProgressBar(rs, sum, 22, color)
		metrics := formatHeaderMetrics(rs, sum, c)
		fmt.Fprintf(&b, "%s  %s  %s\n", badge, pbar, metrics)
	}

	var ruleW int
	switch rs.ProbeType {
	case gping.ProbePing:
		ruleW = renderPingTable(&b, rs, c, width)
	case gping.ProbeContinuousPing:
		ruleW = renderContinuousPingTable(&b, rs, c, width)
	case gping.ProbeHTTP:
		ruleW = renderHTTPTable(&b, rs, c, width)
	case gping.ProbeTCP:
		ruleW = renderTCPTable(&b, rs, c, width)
	case gping.ProbeDNS:
		ruleW = renderDNSTable(&b, rs, c, width)
	case gping.ProbeMTR:
		ruleW = renderMTRTables(&b, rs, c, width)
	default:
		ruleW = renderPingTable(&b, rs, c, width)
	}

	if sum.Reported > 0 || rs.Done {
		renderSummaryFooter(&b, rs, sum, c, ruleW)
	}
	return b.String()
}

func renderStatusBadge(rs *gping.RunState, sum gping.Summary, c styler) string {
	if !rs.Done {
		return c.wrap(ansiCyan, padRight("▸ LIVE", 9))
	}
	if rs.Cancelled {
		return c.wrap(ansiAmber, padRight("■ STOPPED", 9))
	}
	if sum.Dispatched > 0 && sum.Succeeded == sum.Dispatched && sum.TotalFailed() == 0 && sum.AvgLossRate < 0.0001 {
		return c.wrap(ansiEmerald, padRight("● DONE", 9))
	}
	if sum.Succeeded > 0 {
		return c.wrap(ansiAmber, padRight("▲ PARTIAL", 9))
	}
	return c.wrap(ansiCoral, padRight("✖ FAILED", 9))
}

func formatHeaderMetrics(rs *gping.RunState, sum gping.Summary, c styler) string {
	var parts []string
	if !rs.Done {
		parts = append(parts, fmt.Sprintf("%d/%d done", sum.Terminal, sum.Dispatched))
		if sum.InFlight > 0 {
			parts = append(parts, c.wrap(ansiCyan, fmt.Sprintf("%d active", sum.InFlight)))
		}
		if sum.Failed > 0 {
			parts = append(parts, c.wrap(ansiCoral, fmt.Sprintf("%d fail", sum.Failed)))
		}
		if sum.AvgMs != nil {
			parts = append(parts, "avg "+c.rtt(sum.AvgMs, fmtMs(*sum.AvgMs)))
		}
		return strings.Join(parts, c.muted(" · "))
	}

	okTxt := fmt.Sprintf("%d/%d ok", sum.Succeeded, sum.Dispatched)
	if sum.Dispatched > 0 && sum.Succeeded == sum.Dispatched && sum.TotalFailed() == 0 {
		okTxt = c.wrap(ansiEmerald, okTxt)
	} else if sum.Succeeded == 0 {
		okTxt = c.wrap(ansiCoral, okTxt)
	}
	parts = append(parts, okTxt)
	if sum.Failed > 0 {
		parts = append(parts, c.wrap(ansiCoral, fmt.Sprintf("%d fail", sum.Failed)))
	}
	if sum.TimedOut > 0 {
		parts = append(parts, c.wrap(ansiCoral, fmt.Sprintf("%d timeout", sum.TimedOut)))
	}
	if sum.Cancelled > 0 {
		parts = append(parts, c.wrap(ansiAmber, fmt.Sprintf("%d cancelled", sum.Cancelled)))
	}
	if sum.Dispatched > 0 {
		pct := math.Round(sum.SuccessRate * 100)
		parts = append(parts, c.muted(fmt.Sprintf("%.0f%%", pct)))
	}
	if sum.AvgMs != nil {
		parts = append(parts, "avg "+c.bold(c.rtt(sum.AvgMs, fmtMs(*sum.AvgMs))))
	}
	return strings.Join(parts, c.muted(" · "))
}

func writeRule(b *strings.Builder, c styler, w int) {
	if w < 40 {
		w = 40
	}
	b.WriteString(c.track(strings.Repeat("─", w)))
	b.WriteByte('\n')
}

func clampWidth(width, minW, maxW int) int {
	if width < minW {
		return minW
	}
	if width > maxW {
		return maxW
	}
	return width
}

func growCol(cur *int, want, maxCap int, extra *int) {
	if *extra <= 0 || want <= *cur {
		return
	}
	target := want
	if maxCap > 0 && target > maxCap {
		target = maxCap
	}
	if target <= *cur {
		return
	}
	add := min(target-*cur, *extra)
	*cur += add
	*extra -= add
}

func measureRowWidths(rs *gping.RunState) (maxNode, maxCar, maxSponsor int) {
	for _, id := range rs.SortedNodeIDs() {
		cc, name := rs.NodeCountryAndName(id)
		nw := runewidth.StringWidth(name)
		if cc != "" {
			nw += 3
		} else {
			nw = runewidth.StringWidth(rs.NodeDisplayName(id))
		}
		if nw > maxNode {
			maxNode = nw
		}

		car := rs.CarrierLabel(id)
		cw := runewidth.StringWidth(car)
		if spName, _, hasSp := rs.Sponsor(id); hasSp {
			sw := runewidth.StringWidth(spName)
			if sw > maxSponsor {
				maxSponsor = sw
			}
			if car == "" || car == "—" {
				cw = sw
			} else {
				cw += runewidth.StringWidth(" · ") + sw
			}
		}
		if cw > maxCar {
			maxCar = cw
		}
	}
	return maxNode, maxCar, maxSponsor
}

func wrapCommaItems(items []string, maxW, maxLines int) []string {
	if len(items) == 0 {
		return []string{"— (0 answers)"}
	}
	if maxW < 12 {
		maxW = 12
	}
	var lines []string
	cur := ""
	for i, item := range items {
		if cur == "" {
			if runewidth.StringWidth(item) > maxW {
				cur = truncateWidth(item, maxW)
			} else {
				cur = item
			}
			continue
		}
		cand := cur + ", " + item
		if runewidth.StringWidth(cand) <= maxW {
			cur = cand
			continue
		}
		if maxLines > 0 && len(lines)+1 >= maxLines {
			rem := len(items) - i
			suffix := fmt.Sprintf(" (+%d more)", rem)
			budget := max(4, maxW-runewidth.StringWidth(suffix))
			lines = append(lines, truncateWidth(cur, budget)+suffix)
			return lines
		}
		lines = append(lines, cur)
		if runewidth.StringWidth(item) > maxW {
			cur = truncateWidth(item, maxW)
		} else {
			cur = item
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func renderPingTable(b *strings.Builder, rs *gping.RunState, c styler, width int) int {
	compact := width < 100
	maxNode, maxCar, _ := measureRowWidths(rs)
	const fixedW = 2 + 6 + 7 + 7 + 7 + 7*2 // icon(2) + LOSS + MIN + AVG + MAX + 7 gaps
	nodeW, carW, ipW, barW := 24, 15, 34, 16
	if compact {
		nodeW, carW, ipW, barW = 18, 10, 20, 10
	} else {
		extra := max(0, width-(fixedW+nodeW+carW+ipW+barW))
		growCol(&carW, maxCar, 48, &extra)
		growCol(&nodeW, maxNode, 48, &extra)
		growCol(&barW, 24, 30, &extra)
		ipW += extra
	}
	totalW := clampWidth(fixedW+nodeW+carW+ipW+barW, 60, width)
	maxRtt := maxObservedRTT(rs)
	expectedCount := rs.ExpectedPingCount()

	writeRule(b, c, totalW)
	fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s\n",
		c.header(padRight("NODE", nodeW)),
		c.header(padRight("CARRIER", carW)),
		c.header(padRight("RESOLVED IP / GEO", ipW)),
		c.header(padLeft("LOSS", 6)),
		c.header(padLeft("MIN", 7)),
		c.header(padLeft("AVG", 7)),
		c.header(padLeft("MAX", 7)),
		c.header(padRight("RTT", barW)),
	)
	writeRule(b, c, totalW)

	for _, id := range rs.SortedNodeIDs() {
		car := formatCarrierCell(rs, id, carW, c)
		sm, ok := rs.Samples[id]
		if !ok {
			if rs.Done {
				icon := c.wrap(ansiCoral, "✖")
				lossCol := c.wrap(ansiCoral, padLeft("100%", 6))
				statusTxt := c.wrap(ansiCoral, "× timeout")
				if rs.Cancelled {
					icon = c.wrap(ansiAmber, "○")
					lossCol = c.muted(padLeft("—", 6))
					statusTxt = c.wrap(ansiAmber, "cancelled")
				}
				fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s  %s  %s\n",
					icon,
					formatNodeCell(rs, id, nodeW, c),
					car,
					c.muted(padRight("—", ipW)),
					lossCol,
					c.muted(padLeft("—", 7)),
					c.muted(padLeft("—", 7)),
					c.muted(padLeft("—", 7)),
					statusTxt,
				)
				continue
			}
			fmt.Fprintf(b, "%s %s  %s  %s\n",
				c.muted("·"),
				formatNodeCell(rs, id, nodeW, c),
				car,
				renderScanBar(min(18, ipW), rs.Tick, c.on),
			)
			continue
		}

		// Failed sample (terminal error, 100% loss, or finalized non-terminal with 0 replies)
		if sm.Ping == nil || rs.NodeEffectiveFailed(sm) {
			icon := c.wrap(ansiCoral, "✖")
			lossStr := "100%"
			if sm.Ping != nil {
				lossStr = fmt.Sprintf("%.0f%%", sm.Ping.PacketLossRate*100)
			}
			errTxt := pingFailureText(rs, sm)
			style := ansiCoral
			if !sm.Terminal && rs.Done && rs.Cancelled {
				icon = c.wrap(ansiAmber, "○")
				style = ansiAmber
			}
			ipStr := formatIPWithMeta(rs, gping.SampleResolvedIP(sm), compact, ipW)
			fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s  %s  %s\n",
				icon,
				formatNodeCell(rs, id, nodeW, c),
				car,
				c.muted(padRight(truncateWidth(ipStr, ipW), ipW)),
				c.wrap(style, padLeft(lossStr, 6)),
				c.muted(padLeft("—", 7)),
				c.muted(padLeft("—", 7)),
				c.muted(padLeft("—", 7)),
				c.wrap(style, truncateWidth(errTxt, max(barW, 18))),
			)
			continue
		}

		p := sm.Ping
		ipStr := formatIPWithMeta(rs, gping.DerefString(p.ResolvedIP), compact, ipW)
		ipCol := padRight(truncateWidth(ipStr, ipW), ipW)
		lossCol := colorLoss(c, p.PacketLossRate, padLeft(fmt.Sprintf("%.0f%%", p.PacketLossRate*100), 6))

		// In-flight with 0 replies so far (packet 1 lost, remaining packets still probing)
		if !sm.Terminal && !rs.Done && p.ReceivedCount == 0 {
			prog := fmt.Sprintf("probing %d/%d", p.SentCount, expectedCount)
			fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s  %s  %s\n",
				c.wrap(ansiAmber, "◦"),
				formatNodeCell(rs, id, nodeW, c),
				car,
				c.muted(ipCol),
				lossCol,
				c.muted(padLeft("—", 7)),
				c.muted(padLeft("—", 7)),
				c.muted(padLeft("—", 7)),
				c.muted(prog),
			)
			continue
		}

		icon := c.wrap(ansiEmerald, "●")
		if !sm.Terminal && !rs.Done {
			icon = c.wrap(ansiCyan, "◦")
		} else if p.PacketLossRate > 0 {
			icon = c.wrap(ansiAmber, "▲")
		}

		var bar string
		if !sm.Terminal && !rs.Done && expectedCount > 1 && p.SentCount > 0 && int(p.SentCount) < expectedCount {
			tag := fmt.Sprintf(" %d/%d", p.SentCount, expectedCount)
			bW := max(4, barW-runewidth.StringWidth(tag))
			bar = renderRTTBar(p.AvgMs, maxRtt, bW, c.on) + c.muted(tag)
		} else {
			bar = renderRTTBar(p.AvgMs, maxRtt, barW, c.on)
		}
		fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s  %s  %s\n",
			icon,
			formatNodeCell(rs, id, nodeW, c),
			car,
			ipCol,
			lossCol,
			c.rtt(p.MinMs, padLeft(optMs(p.MinMs), 7)),
			c.bold(c.rtt(p.AvgMs, padLeft(optMs(p.AvgMs), 7))),
			c.rtt(p.MaxMs, padLeft(optMs(p.MaxMs), 7)),
			bar,
		)
	}
	return totalW
}

func pingFailureText(rs *gping.RunState, sm gping.NodeSample) string {
	code := gping.DerefString(sm.ErrorCode)
	msg := gping.DerefString(sm.ErrorMessage)
	if code != "" || msg != "" {
		return "× " + sampleErrorText(sm)
	}
	if sm.Ping != nil && sm.Ping.SentCount > 0 && sm.Ping.ReceivedCount == 0 {
		if !sm.Terminal && rs.Done {
			if rs.Cancelled {
				return fmt.Sprintf("cancelled (0/%d)", sm.Ping.SentCount)
			}
			return fmt.Sprintf("× timeout (0/%d)", sm.Ping.SentCount)
		}
		return fmt.Sprintf("× no reply (0/%d)", sm.Ping.SentCount)
	}
	return "× failed"
}

func renderContinuousPingTable(b *strings.Builder, rs *gping.RunState, c styler, width int) int {
	compact := width < 102
	maxNode, maxCar, _ := measureRowWidths(rs)
	const fixedW = 2 + 4 + 6 + 7 + 7 + 7*2
	nodeW, carW, ipW, sparkW := 22, 13, 24, 24
	if compact {
		nodeW, carW, ipW, sparkW = 16, 10, 16, 14
	} else {
		extra := max(0, width-(fixedW+nodeW+carW+ipW+sparkW))
		growCol(&carW, maxCar, 48, &extra)
		growCol(&nodeW, maxNode, 48, &extra)
		sparkAdd := min(extra/2, max(0, 60-sparkW))
		sparkW += sparkAdd
		extra -= sparkAdd
		ipW += extra
	}
	totalW := clampWidth(fixedW+nodeW+carW+ipW+sparkW, 60, width)
	writeRule(b, c, totalW)
	fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s\n",
		c.header(padRight("NODE", nodeW)),
		c.header(padRight("CARRIER", carW)),
		c.header(padRight("RESOLVED IP", ipW)),
		c.header(padLeft("SNT", 4)),
		c.header(padLeft("LOSS", 6)),
		c.header(padLeft("LAST", 7)),
		c.header(padLeft("AVG", 7)),
		c.header(padRight("HISTORY", sparkW)),
	)
	writeRule(b, c, totalW)

	for _, id := range rs.SortedNodeIDs() {
		car := formatCarrierCell(rs, id, carW, c)
		sm, ok := rs.Samples[id]
		if !ok {
			fmt.Fprintf(b, "%s %s  %s  %s\n",
				pendingIcon(rs, c),
				formatNodeCell(rs, id, nodeW, c),
				car,
				renderPendingCell(rs, min(16, ipW), c),
			)
			continue
		}
		hist := rs.History[id]
		sent := len(hist)
		var lost, okCnt int
		var sum float64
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
		icon := c.wrap(ansiEmerald, "●")
		if lossRate >= 1.0 && sent > 0 {
			icon = c.wrap(ansiCoral, "✖")
		} else if lossRate > 0 {
			icon = c.wrap(ansiAmber, "▲")
		}
		ipCol := padRight(truncateWidth(formatIPWithMeta(rs, gping.SampleResolvedIP(sm), true, ipW), ipW), ipW)
		fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s  %s  %s\n",
			icon,
			formatNodeCell(rs, id, nodeW, c),
			car, ipCol,
			padLeft(fmt.Sprintf("%d", sent), 4),
			colorLoss(c, lossRate, padLeft(fmt.Sprintf("%.0f%%", lossRate*100), 6)),
			c.bold(c.rtt(lastPtr, padLeft(lastTxt, 7))),
			c.rtt(avgPtr, padLeft(optMs(avgPtr), 7)),
			renderSparkline(hist, sparkW, c),
		)
	}
	return totalW
}

func renderHTTPTable(b *strings.Builder, rs *gping.RunState, c styler, width int) int {
	compact := width < 112
	maxNode, _, maxSp := measureRowWidths(rs)
	showSponsor := len(rs.UniqueSponsors()) > 0 && width >= 108
	spW := 10
	if showSponsor {
		spW = max(7, min(maxSp, 14))
	}
	const baseFixedW = 2 + 4 + 5 + 6 + 6 + 6 + 7 + 7 + 9*2
	nodeW, ipW, wfW := 22, 28, 16
	if compact {
		nodeW, ipW, wfW = 16, 18, 10
	} else {
		used := baseFixedW + nodeW + ipW + wfW
		if showSponsor {
			used += 2 + spW
		}
		extra := max(0, width-used)
		if showSponsor {
			growCol(&spW, maxSp, 28, &extra)
		}
		growCol(&nodeW, maxNode, 48, &extra)
		growCol(&wfW, 24, 30, &extra)
		ipW += extra
		if showSponsor && width < used && ipW > 20 {
			shrink := min(used-width, ipW-20)
			ipW -= shrink
		}
	}
	rawW := baseFixedW + nodeW + ipW + wfW
	if showSponsor {
		rawW += 2 + spW
	}
	totalW := clampWidth(rawW, 60, width)
	maxTotal := maxObservedRTT(rs)

	writeRule(b, c, totalW)
	if showSponsor {
		fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
			c.header(padRight("NODE", nodeW)),
			c.header(padRight("SPONSOR", spW)),
			c.header(padLeft("CODE", 4)),
			c.header(padRight("PROTO", 5)),
			c.header(padRight("RESOLVED IP / GEO", ipW)),
			c.header(padLeft("DNS", 6)),
			c.header(padLeft("TCP", 6)),
			c.header(padLeft("TLS", 6)),
			c.header(padLeft("TTFB", 7)),
			c.header(padLeft("TOTAL", 7)),
			c.header(padRight("WATERFALL", wfW)),
		)
	} else {
		fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
			c.header(padRight("NODE", nodeW)),
			c.header(padLeft("CODE", 4)),
			c.header(padRight("PROTO", 5)),
			c.header(padRight("RESOLVED IP / GEO", ipW)),
			c.header(padLeft("DNS", 6)),
			c.header(padLeft("TCP", 6)),
			c.header(padLeft("TLS", 6)),
			c.header(padLeft("TTFB", 7)),
			c.header(padLeft("TOTAL", 7)),
			c.header(padRight("WATERFALL", wfW)),
		)
	}
	writeRule(b, c, totalW)

	var firstTLS *gping.HTTPTLSInfo
	for _, id := range rs.SortedNodeIDs() {
		spCol := ""
		if showSponsor {
			spCol = "  " + formatSponsorCell(rs.Nodes[id].Sponsor, spW, c)
		}
		sm, ok := rs.Samples[id]
		if !ok {
			if rs.Done {
				tag := c.wrap(ansiCoral, padLeft("TIME", 4))
				if rs.Cancelled {
					tag = c.wrap(ansiAmber, padLeft("STOP", 4))
				}
				fmt.Fprintf(b, "%s %s%s  %s  %s\n",
					pendingIcon(rs, c),
					formatNodeCell(rs, id, nodeW, c),
					spCol,
					tag,
					renderPendingCell(rs, 16, c),
				)
				continue
			}
			pendingBar := renderScanBar(16, rs.Tick, c.on)
			if rs.IsSlowHTTP() {
				pendingBar = c.muted("queued")
			}
			fmt.Fprintf(b, "%s %s%s  %s\n",
				c.muted("·"),
				formatNodeCell(rs, id, nodeW, c),
				spCol,
				pendingBar,
			)
			continue
		}
		if sm.HTTP == nil || !sm.Succeeded {
			fmt.Fprintf(b, "%s %s%s  %s  %s\n",
				c.wrap(ansiCoral, "✖"),
				formatNodeCell(rs, id, nodeW, c),
				spCol,
				c.wrap(ansiCoral, " ERR"),
				c.wrap(ansiCoral, "× "+sampleErrorText(sm)),
			)
			continue
		}
		h := sm.HTTP
		if firstTLS == nil && h.TLS != nil {
			firstTLS = h.TLS
		}
		icon := c.wrap(ansiEmerald, "●")
		if h.StatusCode >= 400 && h.StatusCode < 500 {
			icon = c.wrap(ansiAmber, "▲")
		} else if h.StatusCode >= 500 {
			icon = c.wrap(ansiCoral, "✖")
		}
		proto := shortProto(h.Protocol)
		ipCol := padRight(truncateWidth(formatIPWithMeta(rs, gping.DerefString(h.ResolvedIP), compact, ipW), ipW), ipW)
		fmt.Fprintf(b, "%s %s%s  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
			icon,
			formatNodeCell(rs, id, nodeW, c),
			spCol,
			colorHTTPStatus(c, h.StatusCode),
			c.muted(padRight(proto, 5)),
			ipCol,
			c.muted(padLeft(optMsShort(h.DNSMs), 6)),
			c.muted(padLeft(optMsShort(h.TCPMs), 6)),
			c.muted(padLeft(optMsShort(h.TLSMs), 6)),
			c.rtt(h.TtfbMs, padLeft(optMs(h.TtfbMs), 7)),
			c.bold(c.rtt(h.TotalMs, padLeft(optMs(h.TotalMs), 7))),
			renderHTTPWaterfall(h, maxTotal, wfW, c.on),
		)
		if rs.Verbose {
			sizeTxt := formatBodySize(h.BodyBytes, h.ContentLength)
			fmt.Fprintf(b, "    %s %s · %s · redirects=%d\n",
				c.muted("↳"), c.muted(h.FinalURL), c.muted(sizeTxt), h.RedirectCount)
		}
	}
	if firstTLS != nil && (rs.Verbose || len(rs.Order) <= 8) {
		fmt.Fprintf(b, "\n%s  %s · %s · issuer=%s · expires=%s\n",
			c.header("tls    "),
			firstTLS.Version,
			firstTLS.CipherSuite,
			truncateWidth(firstTLS.Issuer, 44),
			firstTLS.NotAfter.Format("2006-01-02"),
		)
	}
	return totalW
}

func renderTCPTable(b *strings.Builder, rs *gping.RunState, c styler, width int) int {
	compact := width < 100
	maxNode, maxCar, _ := measureRowWidths(rs)
	const fixedW = 2 + 5 + 5 + 7 + 7 + 7*2
	nodeW, carW, ipW, barW := 24, 14, 32, 16
	if compact {
		nodeW, carW, ipW, barW = 16, 10, 20, 10
	} else {
		extra := max(0, width-(fixedW+nodeW+carW+ipW+barW))
		growCol(&carW, maxCar, 48, &extra)
		growCol(&nodeW, maxNode, 48, &extra)
		growCol(&barW, 24, 30, &extra)
		ipW += extra
	}
	totalW := clampWidth(fixedW+nodeW+carW+ipW+barW, 60, width)
	maxRtt := maxObservedRTT(rs)

	writeRule(b, c, totalW)
	fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s\n",
		c.header(padRight("NODE", nodeW)),
		c.header(padRight("CARRIER", carW)),
		c.header(padRight("RESOLVED IP / GEO", ipW)),
		c.header(padLeft("PORT", 5)),
		c.header(padRight("STATE", 5)),
		c.header(padLeft("DNS", 7)),
		c.header(padLeft("CONN", 7)),
		c.header(padRight("RTT", barW)),
	)
	writeRule(b, c, totalW)

	for _, id := range rs.SortedNodeIDs() {
		car := formatCarrierCell(rs, id, carW, c)
		sm, ok := rs.Samples[id]
		if !ok {
			if rs.Done {
				stateCol := c.wrap(ansiCoral, "TIME ")
				if rs.Cancelled {
					stateCol = c.wrap(ansiAmber, "STOP ")
				}
				fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s\n",
					pendingIcon(rs, c),
					formatNodeCell(rs, id, nodeW, c),
					car,
					c.muted(padRight("—", ipW)),
					c.muted(padLeft("—", 5)),
					stateCol,
					renderPendingCell(rs, 16, c),
				)
				continue
			}
			fmt.Fprintf(b, "%s %s  %s  %s\n",
				c.muted("·"),
				formatNodeCell(rs, id, nodeW, c),
				car,
				renderScanBar(min(18, ipW), rs.Tick, c.on),
			)
			continue
		}
		if sm.TCP == nil || !sm.Succeeded || !sm.TCP.Connected {
			portStr := "—"
			if sm.TCP != nil && sm.TCP.Port > 0 {
				portStr = fmt.Sprintf("%d", sm.TCP.Port)
			}
			fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s\n",
				c.wrap(ansiCoral, "✖"),
				formatNodeCell(rs, id, nodeW, c),
				car,
				c.muted(padRight(truncateWidth(formatIPWithMeta(rs, gping.SampleResolvedIP(sm), compact, ipW), ipW), ipW)),
				padLeft(portStr, 5),
				c.wrap(ansiCoral, "FAIL "),
				c.wrap(ansiCoral, "× "+sampleErrorText(sm)),
			)
			continue
		}
		t := sm.TCP
		ipCol := padRight(truncateWidth(formatIPWithMeta(rs, gping.DerefString(t.ResolvedIP), compact, ipW), ipW), ipW)
		fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s  %s  %s\n",
			c.wrap(ansiEmerald, "●"),
			formatNodeCell(rs, id, nodeW, c),
			car, ipCol,
			padLeft(fmt.Sprintf("%d", t.Port), 5),
			c.wrap(ansiEmerald, "OPEN "),
			c.muted(padLeft(optMs(t.DNSMs), 7)),
			c.bold(c.rtt(t.ConnectMs, padLeft(optMs(t.ConnectMs), 7))),
			renderRTTBar(t.TotalMs, maxRtt, barW, c.on),
		)
	}
	return totalW
}

func renderDNSTable(b *strings.Builder, rs *gping.RunState, c styler, width int) int {
	compact := width < 100
	maxNode, maxCar, _ := measureRowWidths(rs)
	maxRes := len("RESOLVER")
	for _, sm := range rs.Samples {
		if sm.DNS != nil {
			rw := runewidth.StringWidth(sm.DNS.ResolverUsed + " (" + strings.ToUpper(sm.DNS.Transport) + ")")
			if rw > maxRes {
				maxRes = rw
			}
		}
	}
	const fixedW = 2 + 8 + 7 + 5*2 // icon(2) + RCODE(8) + TIME(7) + 5 gaps
	nodeW, carW, resW := 22, 14, 15
	minAnsW := 36
	if compact {
		nodeW, carW, resW = 16, 10, 14
		minAnsW = 24
	} else {
		extra := max(0, width-(fixedW+nodeW+carW+resW+minAnsW))
		growCol(&carW, maxCar, 46, &extra)
		growCol(&nodeW, maxNode, 46, &extra)
		growCol(&resW, maxRes, 32, &extra)
	}
	ansW := max(24, width-(fixedW+nodeW+carW+resW))
	totalW := clampWidth(fixedW+nodeW+carW+resW+ansW, 60, width)
	contIndent := strings.Repeat(" ", fixedW+nodeW+carW+resW)

	writeRule(b, c, totalW)
	fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s\n",
		c.header(padRight("NODE", nodeW)),
		c.header(padRight("CARRIER", carW)),
		c.header(padRight("RESOLVER", resW)),
		c.header(padRight("RCODE", 8)),
		c.header(padLeft("TIME", 7)),
		c.header("ANSWERS"),
	)
	writeRule(b, c, totalW)

	for _, id := range rs.SortedNodeIDs() {
		car := formatCarrierCell(rs, id, carW, c)
		sm, ok := rs.Samples[id]
		if !ok {
			fmt.Fprintf(b, "%s %s  %s  %s\n",
				pendingIcon(rs, c),
				formatNodeCell(rs, id, nodeW, c),
				car,
				renderPendingCell(rs, 16, c),
			)
			continue
		}
		if sm.DNS == nil || !sm.Succeeded {
			fmt.Fprintf(b, "%s %s  %s  %s\n",
				c.wrap(ansiCoral, "✖"),
				formatNodeCell(rs, id, nodeW, c),
				car,
				c.wrap(ansiCoral, "× "+sampleErrorText(sm)),
			)
			continue
		}
		d := sm.DNS
		resCol := padRight(truncateWidth(d.ResolverUsed+" ("+strings.ToUpper(d.Transport)+")", resW), resW)
		rcStyle := ansiEmerald
		icon := c.wrap(ansiEmerald, "●")
		if d.Rcode != "NOERROR" {
			rcStyle = ansiCoral
			icon = c.wrap(ansiAmber, "▲")
		}
		qms := d.QueryMs
		var ansParts []string
		for _, a := range d.Answers {
			val := a.Value
			if _, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil {
				val = formatIPWithMeta(rs, val, ansW < 72, max(44, ansW-18))
			}
			ansParts = append(ansParts, fmt.Sprintf("%s %s (ttl=%d)", a.Type, val, a.TTL))
		}
		maxLines := 4
		if rs.Verbose {
			maxLines = 0
		}
		ansLines := wrapCommaItems(ansParts, ansW, maxLines)
		fmt.Fprintf(b, "%s %s  %s  %s  %s  %s  %s\n",
			icon,
			formatNodeCell(rs, id, nodeW, c),
			car,
			c.muted(resCol),
			c.wrap(rcStyle, padRight(d.Rcode, 8)),
			c.bold(c.rtt(&qms, padLeft(fmtMs(qms), 7))),
			ansLines[0],
		)
		for _, cont := range ansLines[1:] {
			fmt.Fprintf(b, "%s%s\n", contIndent, cont)
		}
	}
	return totalW
}

func renderMTRTables(b *strings.Builder, rs *gping.RunState, c styler, width int) int {
	const fixedW = 2 + 3 + 6 + 3 + 7 + 7 + 7 + 7 + 6 + 8*2
	hostW := max(24, width-fixedW)
	totalW := clampWidth(fixedW+hostW, 60, width)
	writeRule(b, c, totalW)

	for idx, id := range rs.SortedNodeIDs() {
		if idx > 0 {
			b.WriteByte('\n')
		}
		sm, ok := rs.Samples[id]
		header := fmt.Sprintf("%s %s  %s%s", c.wrap(ansiCyan, "▸"), c.bold(rs.NodeDisplayName(id)), c.muted(rs.CarrierLabel(id)), formatSponsorSuffix(rs, id, c))
		if !ok {
			fmt.Fprintf(b, "%s  %s\n", header, renderPendingCell(rs, 16, c))
			continue
		}
		if sm.MTR == nil || (!sm.Succeeded && len(sm.MTR.Hops) == 0) {
			fmt.Fprintf(b, "%s  %s\n", header, c.wrap(ansiCoral, "× "+sampleErrorText(sm)))
			continue
		}
		stateTag := ""
		if !sm.Terminal && !rs.Done {
			stateTag = "  " + c.wrap(ansiCyan, "tracing…")
		}
		fmt.Fprintf(b, "%s  %s%s\n", header, c.muted("→ "+formatIPWithMeta(rs, gping.DerefString(sm.MTR.ResolvedIP), false, 64)), stateTag)
		fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
			c.header(padLeft("HOP", 3)),
			c.header(padRight("HOST / GEO", hostW)),
			c.header(padLeft("LOSS", 6)),
			c.header(padLeft("SNT", 3)),
			c.header(padLeft("LAST", 7)),
			c.header(padLeft("AVG", 7)),
			c.header(padLeft("MIN", 7)),
			c.header(padLeft("MAX", 7)),
			c.header(padLeft("σ", 6)),
		)
		for _, h := range sm.MTR.Hops {
			ip := gping.DerefString(h.IP)
			host := c.muted("* * *")
			if ip != "" {
				rawHost := formatIPWithMeta(rs, ip, width < 115, hostW)
				if hn := gping.DerefString(h.Hostname); hn != "" && hn != ip {
					rawHost = hn + " [" + ip + "]"
				}
				host = padRight(truncateWidth(rawHost, hostW), hostW)
			} else {
				host = c.muted(padRight("* * *", hostW))
			}
			fmt.Fprintf(b, "  %s  %s  %s  %s  %s  %s  %s  %s  %s\n",
				c.muted(padLeft(fmt.Sprintf("%d", h.Hop), 3)),
				host,
				colorLoss(c, h.PacketLossRate, padLeft(fmt.Sprintf("%.0f%%", h.PacketLossRate*100), 6)),
				padLeft(fmt.Sprintf("%d", h.SentCount), 3),
				c.rtt(h.LastMs, padLeft(optMs(h.LastMs), 7)),
				c.bold(c.rtt(h.AvgMs, padLeft(optMs(h.AvgMs), 7))),
				c.rtt(h.MinMs, padLeft(optMs(h.MinMs), 7)),
				c.rtt(h.MaxMs, padLeft(optMs(h.MaxMs), 7)),
				c.muted(padLeft(optMsShort(h.StddevMs), 6)),
			)
		}
	}
	return totalW
}

func renderSummaryFooter(b *strings.Builder, rs *gping.RunState, sum gping.Summary, c styler, ruleW int) {
	writeRule(b, c, ruleW)
	var sumParts []string
	sumParts = append(sumParts, fmt.Sprintf("ok %d/%d", sum.Succeeded, sum.Dispatched))
	if sum.Failed > 0 {
		sumParts = append(sumParts, c.wrap(ansiCoral, fmt.Sprintf("fail %d", sum.Failed)))
	}
	if sum.TimedOut > 0 {
		sumParts = append(sumParts, c.wrap(ansiCoral, fmt.Sprintf("timeout %d", sum.TimedOut)))
	}
	if sum.Cancelled > 0 {
		sumParts = append(sumParts, c.wrap(ansiAmber, fmt.Sprintf("cancelled %d", sum.Cancelled)))
	}
	if sum.AvgMs != nil {
		sumParts = append(sumParts,
			"min "+c.rtt(sum.MinMs, fmtMs(*sum.MinMs)),
			"p50 "+c.rtt(sum.P50Ms, fmtMs(*sum.P50Ms)),
			"p75 "+c.rtt(sum.P75Ms, fmtMs(*sum.P75Ms)),
			"p95 "+c.rtt(sum.P95Ms, fmtMs(*sum.P95Ms)),
			"max "+c.rtt(sum.MaxMs, fmtMs(*sum.MaxMs)),
			"avg "+c.bold(c.rtt(sum.AvgMs, fmtMs(*sum.AvgMs))),
		)
	}
	fmt.Fprintf(b, "%s  %s\n", c.header("summary"), strings.Join(sumParts, c.muted(" · ")))

	if sum.AvgMs != nil && sum.FastestNode != "" && sum.SlowestNode != "" && sum.FastestNode != sum.SlowestNode {
		fmt.Fprintf(b, "%s  fastest %s (%s) %s slowest %s (%s)\n",
			c.header("range  "),
			sum.FastestNode, c.rtt(sum.MinMs, fmtMs(*sum.MinMs)),
			c.muted("·"),
			sum.SlowestNode, c.rtt(sum.MaxMs, fmtMs(*sum.MaxMs)),
		)
	}
	if len(sum.IPCounts) > 0 {
		type ipEntry struct {
			ip    string
			count int
		}
		list := make([]ipEntry, 0, len(sum.IPCounts))
		for ip, cnt := range sum.IPCounts {
			list = append(list, ipEntry{ip: ip, count: cnt})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].count != list[j].count {
				return list[i].count > list[j].count
			}
			return list[i].ip < list[j].ip
		})
		targetColW := max(64, (ruleW-12)/max(1, min(len(list), 2)))
		var parts []string
		for i, e := range list {
			if i >= 4 {
				parts = append(parts, fmt.Sprintf("+%d more", len(list)-i))
				break
			}
			parts = append(parts, fmt.Sprintf("%s ×%d", formatIPWithMeta(rs, e.ip, false, targetColW), e.count))
		}
		fmt.Fprintf(b, "%s  %s\n", c.header("targets"), strings.Join(parts, c.muted("  |  ")))
	}
	if sponsors := rs.UniqueSponsors(); len(sponsors) > 0 {
		fmt.Fprintf(b, "%s %s\n", c.header("sponsors"), formatSponsorList(sponsors, c))
	}
	if webURL := rs.WebURL(); webURL != "" {
		fmt.Fprintf(b, "%s  %s\n", c.header("web    "), osc8Link(c.link(webURL), gping.SanitizeSponsorURL(webURL), c.on))
		if rs.Done {
			fmt.Fprintf(b, "\n%s %s %s\n",
				c.muted(gping.InviteText),
				c.muted("·"),
				osc8Link(c.wrap(ansiCyan, gping.InviteURL), gping.InviteURL, c.on),
			)
		}
	}
}

// RenderStreamFooter formats the closing summary, sponsor attribution, canonical ping.je link,
// and invite line for --mode stream.
func RenderStreamFooter(rs *gping.RunState, color bool) string {
	c := styler{on: color}
	sum := rs.ComputeSummary()
	var b strings.Builder
	var parts []string
	parts = append(parts, fmt.Sprintf("%d/%d ok", sum.Succeeded, sum.Dispatched))
	if sum.Failed > 0 {
		parts = append(parts, c.wrap(ansiCoral, fmt.Sprintf("%d fail", sum.Failed)))
	}
	if sum.TimedOut > 0 {
		parts = append(parts, c.wrap(ansiCoral, fmt.Sprintf("%d timeout", sum.TimedOut)))
	}
	if sum.Cancelled > 0 {
		parts = append(parts, c.wrap(ansiAmber, fmt.Sprintf("%d cancelled", sum.Cancelled)))
	}
	if sum.AvgMs != nil {
		parts = append(parts, fmt.Sprintf("min=%s p50=%s p95=%s max=%s avg=%s",
			fmtMs(*sum.MinMs), fmtMs(*sum.P50Ms), fmtMs(*sum.P95Ms), fmtMs(*sum.MaxMs), fmtMs(*sum.AvgMs)))
	}
	fmt.Fprintf(&b, "--- %s: %s ---\n", rs.Target, strings.Join(parts, " · "))
	if sponsors := rs.UniqueSponsors(); len(sponsors) > 0 {
		fmt.Fprintf(&b, "sponsors: %s\n", formatSponsorList(sponsors, c))
	}
	if webURL := rs.WebURL(); webURL != "" {
		fmt.Fprintf(&b, "web: %s\n", osc8Link(c.link(webURL), gping.SanitizeSponsorURL(webURL), c.on))
		fmt.Fprintf(&b, "%s · %s\n", c.muted(gping.InviteText), osc8Link(gping.InviteURL, gping.InviteURL, c.on))
	}
	return b.String()
}

// FormatStreamLine formats a single append-only log/stream line with zero cursor rewind codes.
func FormatStreamLine(rs *gping.RunState, sm gping.NodeSample, color bool) string {
	c := styler{on: color}
	ts := sm.EmittedAt.Local().Format("15:04:05.000")
	name := padRight(truncateWidth(rs.NodeDisplayName(sm.NodeID), 22), 22)
	ipStr := formatIPWithMeta(rs, gping.SampleResolvedIP(sm), true, 40)
	if rs.NodeEffectiveFailed(sm) {
		txt := "ERR " + sampleErrorText(sm)
		if sm.Ping != nil && gping.DerefString(sm.ErrorCode) == "" && gping.DerefString(sm.ErrorMessage) == "" {
			txt = fmt.Sprintf("FAIL loss=%.0f%% (%d/%d)", sm.Ping.PacketLossRate*100, sm.Ping.ReceivedCount, sm.Ping.SentCount)
		}
		return fmt.Sprintf("%s  %s  %s  %s",
			c.muted(ts), name, c.muted(ipStr), c.wrap(ansiCoral, txt))
	}
	switch {
	case sm.Ping != nil:
		p := sm.Ping
		tag := ""
		if !sm.Terminal {
			tag = fmt.Sprintf("  [%d/%d]", p.SentCount, rs.ExpectedPingCount())
		}
		return fmt.Sprintf("%s  %s  %s  avg=%s  min=%s  max=%s  loss=%.0f%%%s",
			c.muted(ts), name, ipStr,
			c.rtt(p.AvgMs, optMs(p.AvgMs)), optMs(p.MinMs), optMs(p.MaxMs), p.PacketLossRate*100, c.muted(tag))
	case sm.ContinuousPing != nil:
		cp := sm.ContinuousPing
		if cp.Lost {
			return fmt.Sprintf("%s  %s  seq=%d  %s  %s",
				c.muted(ts), name, sm.Sequence, ipStr, c.wrap(ansiCoral, "timeout"))
		}
		return fmt.Sprintf("%s  %s  seq=%d  %s  rtt=%s",
			c.muted(ts), name, sm.Sequence, ipStr, c.rtt(cp.RttMs, optMs(cp.RttMs)))
	case sm.TCP != nil:
		t := sm.TCP
		return fmt.Sprintf("%s  %s  %s:%d  %s  connect=%s  total=%s",
			c.muted(ts), name, ipStr, t.Port, c.wrap(ansiEmerald, "OPEN"),
			c.rtt(t.ConnectMs, optMs(t.ConnectMs)), optMs(t.TotalMs))
	case sm.HTTP != nil:
		h := sm.HTTP
		return fmt.Sprintf("%s  %s  %s %s  %s  ttfb=%s  total=%s  %s",
			c.muted(ts), name, colorHTTPStatus(c, h.StatusCode), shortProto(h.Protocol),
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
			c.muted(ts), name, d.ResolverUsed, d.Rcode, c.rtt(&qms, fmtMs(qms)), strings.Join(vals, ", "))
	case sm.MTR != nil:
		hops := len(sm.MTR.Hops)
		rtt, ok := rs.PrimaryLatency(sm.NodeID, sm)
		var rp *float64
		if ok {
			rp = &rtt
		}
		return fmt.Sprintf("%s  %s  %s  hops=%d  last_avg=%s",
			c.muted(ts), name, ipStr, hops, c.rtt(rp, optMs(rp)))
	default:
		return fmt.Sprintf("%s  %s  ok", c.muted(ts), name)
	}
}

// RenderMarkdown formats the run results as a GitHub-flavored Markdown table.
func RenderMarkdown(rs *gping.RunState) string {
	var b strings.Builder
	sum := rs.ComputeSummary()
	headingTag := ""
	if rs.IsSlowHTTP() {
		headingTag = " (slow)"
	}
	fmt.Fprintf(&b, "### `ping.je` %s%s `%s`\n\n", rs.ProbeType, headingTag, rs.Target)
	switch rs.ProbeType {
	case gping.ProbeHTTP:
		b.WriteString("| Node | Carrier | Code | Proto | Resolved IP | TTFB | Total | Body |\n")
		b.WriteString("| :--- | :--- | ---: | :--- | :--- | ---: | ---: | ---: |\n")
		for _, id := range rs.SortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok {
				fmt.Fprintf(&b, "| %s | %s | — | — | — | — | — | %s |\n", mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdPendingLabel(rs))
				continue
			}
			if sm.HTTP == nil || !sm.Succeeded {
				fmt.Fprintf(&b, "| %s | %s | ERR | — | — | — | — | %s |\n", mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdEsc(sampleErrorText(sm)))
				continue
			}
			h := sm.HTTP
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s | %s | %s |\n",
				mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), h.StatusCode, shortProto(h.Protocol),
				mdEsc(formatIPWithMeta(rs, gping.DerefString(h.ResolvedIP), true, 48)), optMs(h.TtfbMs), optMs(h.TotalMs),
				formatBodySize(h.BodyBytes, h.ContentLength))
		}
	case gping.ProbeDNS:
		b.WriteString("| Node | Carrier | Resolver | Rcode | Time | Answers |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | ---: | :--- |\n")
		for _, id := range rs.SortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok {
				fmt.Fprintf(&b, "| %s | %s | — | — | — | %s |\n", mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdPendingLabel(rs))
				continue
			}
			if sm.DNS == nil || !sm.Succeeded {
				fmt.Fprintf(&b, "| %s | %s | — | ERR | — | %s |\n", mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdEsc(sampleErrorText(sm)))
				continue
			}
			d := sm.DNS
			var vals []string
			for _, a := range d.Answers {
				vals = append(vals, fmt.Sprintf("`%s %s`", a.Type, a.Value))
			}
			fmt.Fprintf(&b, "| %s | %s | %s (%s) | %s | %s | %s |\n",
				mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), d.ResolverUsed, strings.ToUpper(d.Transport),
				d.Rcode, fmtMs(d.QueryMs), strings.Join(vals, ", "))
		}
	case gping.ProbeTCP:
		b.WriteString("| Node | Carrier | Resolved IP | Port | State | Connect | Total |\n")
		b.WriteString("| :--- | :--- | :--- | ---: | :--- | ---: | ---: |\n")
		for _, id := range rs.SortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok {
				fmt.Fprintf(&b, "| %s | %s | — | — | %s | — | — |\n",
					mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), strings.ToUpper(mdPendingLabel(rs)))
				continue
			}
			if sm.TCP == nil || !sm.Succeeded || !sm.TCP.Connected {
				fmt.Fprintf(&b, "| %s | %s | %s | — | FAIL | — | %s |\n",
					mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdEsc(gping.SampleResolvedIP(sm)), mdEsc(sampleErrorText(sm)))
				continue
			}
			t := sm.TCP
			fmt.Fprintf(&b, "| %s | %s | %s | %d | OPEN | %s | %s |\n",
				mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdEsc(formatIPWithMeta(rs, gping.DerefString(t.ResolvedIP), true, 48)),
				t.Port, optMs(t.ConnectMs), optMs(t.TotalMs))
		}
	default:
		b.WriteString("| Node | Carrier | Resolved IP | Loss | Min | Avg | Max |\n")
		b.WriteString("| :--- | :--- | :--- | ---: | ---: | ---: | ---: |\n")
		for _, id := range rs.SortedNodeIDs() {
			sm, ok := rs.Samples[id]
			if !ok {
				loss := "—"
				if rs.Done && !rs.Cancelled {
					loss = "100%"
				}
				fmt.Fprintf(&b, "| %s | %s | — | %s | — | — | %s |\n",
					mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), loss, mdPendingLabel(rs))
				continue
			}
			if sm.Ping != nil {
				p := sm.Ping
				fmt.Fprintf(&b, "| %s | %s | %s | %.0f%% | %s | %s | %s |\n",
					mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdEsc(formatIPWithMeta(rs, gping.DerefString(p.ResolvedIP), true, 48)),
					p.PacketLossRate*100, optMs(p.MinMs), optMs(p.AvgMs), optMs(p.MaxMs))
				continue
			}
			rtt, has := rs.PrimaryLatency(id, sm)
			var rp *float64
			if has {
				rp = &rtt
			}
			loss, _ := rs.LossRate(id, sm)
			fmt.Fprintf(&b, "| %s | %s | %s | %.0f%% | — | %s | — |\n",
				mdEsc(rs.NodeDisplayName(id)), mdEsc(rs.CarrierLabel(id)), mdEsc(formatIPWithMeta(rs, gping.SampleResolvedIP(sm), true, 48)),
				loss*100, optMs(rp))
		}
	}
	var sumBits []string
	sumBits = append(sumBits, fmt.Sprintf("%d/%d ok", sum.Succeeded, sum.Dispatched))
	if sum.Failed > 0 {
		sumBits = append(sumBits, fmt.Sprintf("%d fail", sum.Failed))
	}
	if sum.TimedOut > 0 {
		sumBits = append(sumBits, fmt.Sprintf("%d timeout", sum.TimedOut))
	}
	if sum.Cancelled > 0 {
		sumBits = append(sumBits, fmt.Sprintf("%d cancelled", sum.Cancelled))
	}
	if sum.AvgMs != nil {
		sumBits = append(sumBits,
			fmt.Sprintf("min `%s`", fmtMs(*sum.MinMs)),
			fmt.Sprintf("P50 `%s`", fmtMs(*sum.P50Ms)),
			fmt.Sprintf("P75 `%s`", fmtMs(*sum.P75Ms)),
			fmt.Sprintf("P95 `%s`", fmtMs(*sum.P95Ms)),
			fmt.Sprintf("max `%s`", fmtMs(*sum.MaxMs)),
			fmt.Sprintf("avg `%s`", fmtMs(*sum.AvgMs)),
		)
	}
	fmt.Fprintf(&b, "\n> **Summary**: %s\n", strings.Join(sumBits, " · "))
	if sponsors := rs.UniqueSponsors(); len(sponsors) > 0 {
		var spLinks []string
		for _, sp := range sponsors {
			name, safeURL, ok := gping.CleanNodeSponsor(&sp)
			if !ok {
				continue
			}
			if safeURL != "" {
				spLinks = append(spLinks, fmt.Sprintf("[%s](%s)", mdLinkTextEsc(name), mdLinkURLEsc(safeURL)))
			} else {
				spLinks = append(spLinks, mdEsc(name))
			}
		}
		if len(spLinks) > 0 {
			fmt.Fprintf(&b, "> **Node sponsors**: %s\n", strings.Join(spLinks, " · "))
		}
	}
	if webURL := rs.WebURL(); webURL != "" {
		fmt.Fprintf(&b, "\nLive view: %s — *%s ([join here](%s))*\n", webURL, gping.InviteText, gping.InviteURL)
	}
	return b.String()
}

// RenderNodesTable formats the node directory output for `gping nodes`, expanding columns
// across the available terminal width when optional width (> 0) is supplied.
func RenderNodesTable(nodes []gping.NodeInfo, baseURL string, mode gping.CallerMode, color bool, termWidth ...int) string {
	c := styler{on: color}
	var b strings.Builder
	width := 127
	if len(termWidth) > 0 && termWidth[0] > 0 {
		width = termWidth[0]
	}
	nodeCarrierText := func(n gping.NodeInfo) string {
		if len(n.Network.Carriers) > 0 {
			cb := n.Network.Carriers[0]
			if cb.ShortName != "" {
				return cb.ShortName
			}
			if cb.DisplayName != "" {
				return cb.DisplayName
			}
			if cb.Code != "" {
				return cb.Code
			}
		}
		if pc := gping.DerefString(n.Network.PrimaryCarrierCode); pc != "" {
			return pc
		}
		if isp := gping.DerefString(n.Network.ISPName); isp != "" {
			return isp
		}
		return "—"
	}
	nodeLocText := func(n gping.NodeInfo) string {
		if rc := gping.DerefString(n.Location.RegionCode); rc != "" {
			return rc
		}
		return gping.DerefString(n.Location.CountryCode)
	}
	maxName, maxLoc, maxCar, maxSp := 24, 10, 18, 12
	for _, n := range nodes {
		if w := runewidth.StringWidth(n.Name); w > maxName {
			maxName = w
		}
		if w := runewidth.StringWidth(nodeLocText(n)); w > maxLoc {
			maxLoc = w
		}
		if w := runewidth.StringWidth(nodeCarrierText(n)); w > maxCar {
			maxCar = w
		}
		if spName, _, ok := gping.CleanNodeSponsor(n.Sponsor); ok {
			if w := runewidth.StringWidth(spName); w > maxSp {
				maxSp = w
			}
		}
	}
	const fixedW = 26 + 7 + 10 + 10 + 7*2 // ID + STACK + SCOPE + STATE + 7 gaps
	nameW, locW, carW, spW := 24, 10, 18, 16
	if width > fixedW+nameW+locW+carW+spW {
		extra := width - (fixedW + nameW + locW + carW + spW)
		growCol(&nameW, maxName, 64, &extra)
		growCol(&carW, maxCar, 48, &extra)
		growCol(&spW, maxSp, 36, &extra)
		growCol(&locW, maxLoc, 18, &extra)
	}
	totalW := clampWidth(fixedW+nameW+locW+carW+spW, 80, max(width, fixedW+nameW+locW+carW+spW))
	writeRule(&b, c, totalW)
	fmt.Fprintf(&b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
		c.header(padRight("ID", 26)),
		c.header(padRight("NAME", nameW)),
		c.header(padRight("LOC", locW)),
		c.header(padRight("CARRIER / ISP", carW)),
		c.header(padRight("SPONSOR", spW)),
		c.header(padRight("STACK", 7)),
		c.header(padRight("SCOPE", 10)),
		c.header("STATE"),
	)
	writeRule(&b, c, totalW)
	var uniqueSponsors []gping.NodeSponsor
	seenSponsor := make(map[string]int)
	for _, n := range nodes {
		if name, safeURL, ok := gping.CleanNodeSponsor(n.Sponsor); ok {
			key := strings.ToLower(name)
			if idx, exists := seenSponsor[key]; exists {
				if uniqueSponsors[idx].URL == nil && safeURL != "" {
					u := safeURL
					uniqueSponsors[idx].URL = &u
				}
			} else {
				sp := gping.NodeSponsor{Name: name}
				if safeURL != "" {
					u := safeURL
					sp.URL = &u
				}
				seenSponsor[key] = len(uniqueSponsors)
				uniqueSponsors = append(uniqueSponsors, sp)
			}
		}
		loc := nodeLocText(n)
		car := nodeCarrierText(n)
		stack := ""
		if n.Network.SupportsIPv4 {
			stack += "v4"
		}
		if n.Network.SupportsIPv6 {
			if stack != "" {
				stack += "/"
			}
			stack += "v6"
		}
		state := c.muted("○ offline")
		if n.Online && n.Schedulable {
			state = c.wrap(ansiEmerald, "● online")
		} else if n.Online {
			state = c.wrap(ansiAmber, "▲ draining")
		}
		fmt.Fprintf(&b, "%s  %s  %s  %s  %s  %s  %s  %s\n",
			c.muted(n.ID),
			padRight(truncateWidth(n.Name, nameW), nameW),
			padRight(truncateWidth(loc, locW), locW),
			c.muted(padRight(truncateWidth(car, carW), carW)),
			formatSponsorCell(n.Sponsor, spW, c),
			padRight(stack, 7),
			c.muted(padRight(n.Scope, 10)),
			state,
		)
	}
	writeRule(&b, c, totalW)
	if len(uniqueSponsors) > 0 {
		fmt.Fprintf(&b, "%s  %s\n", c.header("sponsors"), formatSponsorList(uniqueSponsors, c))
	}
	fmt.Fprintf(&b, "%s\n", c.muted(fmt.Sprintf("%d node(s) · endpoint %s (%s)", len(nodes), baseURL, mode)))
	return b.String()
}

// --- Visual building blocks (zero spinners, zero stipple blocks!) ---

func pendingIcon(rs *gping.RunState, c styler) string {
	if !rs.Done {
		return c.muted("·")
	}
	if rs.Cancelled {
		return c.wrap(ansiAmber, "○")
	}
	return c.wrap(ansiCoral, "✖")
}

func renderPendingCell(rs *gping.RunState, width int, c styler) string {
	if !rs.Done {
		return renderScanBar(width, rs.Tick, c.on)
	}
	if rs.Cancelled {
		return c.wrap(ansiAmber, "cancelled")
	}
	return c.wrap(ansiCoral, "× timeout")
}

func mdPendingLabel(rs *gping.RunState) string {
	if !rs.Done {
		return "pending"
	}
	if rs.Cancelled {
		return "cancelled"
	}
	return "timeout"
}

func formatNodeCell(rs *gping.RunState, id string, nodeW int, c styler) string {
	cc, name := rs.NodeCountryAndName(id)
	if cc == "" || nodeW <= 5 {
		return padRight(truncateWidth(rs.NodeDisplayName(id), nodeW), nodeW)
	}
	ccTxt := padRight(truncateWidth(cc, 2), 2)
	nameW := nodeW - 3
	nameTxt := padRight(truncateWidth(name, nameW), nameW)
	return c.wrap(ansiBlue, ccTxt) + " " + nameTxt
}

func formatIPWithMeta(rs *gping.RunState, ip string, compact bool, maxColW int) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "—"
	}
	meta, ok := rs.IPMeta[ip]
	if !ok {
		return ip
	}
	// Parts are shed by value so a narrow column keeps what matters most: the city goes
	// first, then the org name is shortened (the fixed-width ASN still identifies the
	// network), then the country. Compact skips the city and, when an ASN exists, the org.
	cc := gping.DerefString(meta.CountryCode)
	asn := ""
	if meta.ASN != nil && *meta.ASN > 0 {
		asn = fmt.Sprintf("AS%d", *meta.ASN)
	}
	org := gping.DerefString(meta.Org)
	if compact && asn != "" {
		org = ""
	}
	if org != "" {
		orgCap := 18
		if maxColW >= 80 {
			orgCap = maxColW - 26
		} else if maxColW >= 48 {
			orgCap = max(24, maxColW-24)
		}
		org = truncateWidth(org, orgCap)
	}
	city := ""
	if !compact {
		city = gping.DerefString(meta.City)
	}

	fits := func(s string) bool { return maxColW <= 0 || runewidth.StringWidth(s) <= maxColW }
	out := joinIPMeta(ip, cc, asn, org, city)
	if fits(out) {
		return out
	}
	if out = joinIPMeta(ip, cc, asn, org, ""); fits(out) {
		return out
	}
	if org != "" {
		// Shrink the org into whatever room is left; below a few columns it is noise.
		room := maxColW - runewidth.StringWidth(joinIPMeta(ip, cc, asn, "", ""))
		if asn != "" {
			room-- // space between ASN and org
		} else {
			room -= runewidth.StringWidth(" · ")
		}
		if room >= 6 {
			return joinIPMeta(ip, cc, asn, truncateWidth(org, room), "")
		}
		if asn != "" {
			org = ""
		}
		if out = joinIPMeta(ip, cc, asn, org, ""); fits(out) {
			return out
		}
	}
	if asn != "" {
		if out = joinIPMeta(ip, "", asn, "", ""); fits(out) {
			return out
		}
	}
	return out
}

// joinIPMeta renders "ip (cc · ASN org · city)", omitting empty parts.
func joinIPMeta(ip, cc, asn, org, city string) string {
	var parts []string
	if cc != "" {
		parts = append(parts, cc)
	}
	switch {
	case asn != "" && org != "":
		parts = append(parts, asn+" "+org)
	case asn != "":
		parts = append(parts, asn)
	case org != "":
		parts = append(parts, org)
	}
	if city != "" {
		parts = append(parts, city)
	}
	if len(parts) == 0 {
		return ip
	}
	return ip + " (" + strings.Join(parts, " · ") + ")"
}

// renderScanBar draws a sleek background-neutral horizontal hairline scan bar (─ with ━ highlight).
func renderScanBar(width, tick int, color bool) string {
	if width < 6 {
		width = 6
	}
	const beam = 3
	period := (width - beam) * 2
	if period <= 0 {
		period = 2
	}
	pos := tick % period
	if pos >= width-beam {
		pos = period - pos
	}
	var b strings.Builder
	for i := 0; i < width; i++ {
		if i >= pos && i < pos+beam {
			if color {
				b.WriteString(ansiCyan + "━" + ansiReset)
			} else {
				b.WriteRune('=')
			}
		} else {
			if color {
				b.WriteString(ansiTrack + "─" + ansiReset)
			} else {
				b.WriteRune('-')
			}
		}
	}
	return b.String()
}

// renderSegmentedBar draws a static finalized hairline progress bar split into ok (emerald),
// failed/timeout (coral), and remaining/cancelled (muted ─). Never animates, never uses ░.
func renderSegmentedBar(okCount, failCount, cancelCount, total, width int, color bool) string {
	if width < 4 {
		width = 4
	}
	if total <= 0 {
		if color {
			return ansiTrack + strings.Repeat("─", width) + ansiReset
		}
		return strings.Repeat("-", width)
	}
	okCells := int(math.Round(float64(okCount) / float64(total) * float64(width)))
	failCells := int(math.Round(float64(failCount) / float64(total) * float64(width)))
	if okCount > 0 && okCells == 0 {
		okCells = 1
	}
	if failCount > 0 && failCells == 0 {
		failCells = 1
	}
	for okCells+failCells > width {
		if okCells >= failCells && okCells > 1 {
			okCells--
		} else if failCells > 1 {
			failCells--
		} else {
			break
		}
	}
	// If no nodes were cancelled and every node is accounted for, fill the full track.
	if cancelCount == 0 && okCount+failCount >= total && okCells+failCells < width {
		if okCount >= failCount {
			okCells = width - failCells
		} else {
			failCells = width - okCells
		}
	}
	remCells := max(0, width-okCells-failCells)

	var b strings.Builder
	if okCells > 0 {
		chunk := strings.Repeat("━", okCells)
		if !color {
			chunk = strings.Repeat("#", okCells)
		} else {
			chunk = ansiEmerald + chunk + ansiReset
		}
		b.WriteString(chunk)
	}
	if failCells > 0 {
		chunk := strings.Repeat("━", failCells)
		if !color {
			chunk = strings.Repeat("x", failCells)
		} else {
			chunk = ansiCoral + chunk + ansiReset
		}
		b.WriteString(chunk)
	}
	if remCells > 0 {
		chunk := strings.Repeat("─", remCells)
		if !color {
			chunk = strings.Repeat("-", remCells)
		} else {
			chunk = ansiTrack + chunk + ansiReset
		}
		b.WriteString(chunk)
	}
	return b.String()
}

// renderProgressBar draws a sleek hairline progress bar with smooth fractional fill while live
// and an accurate static emerald/coral split once done.
func renderProgressBar(rs *gping.RunState, sum gping.Summary, width int, color bool) string {
	if sum.Dispatched <= 0 {
		if rs.Done {
			return renderSegmentedBar(0, 0, 0, 0, width, color)
		}
		return renderScanBar(width, rs.Tick, color)
	}
	if rs.Done || sum.Terminal >= sum.Dispatched {
		return renderSegmentedBar(sum.Succeeded, sum.TotalFailed(), sum.Cancelled, sum.Dispatched, width, color)
	}

	// Live state: count terminal ok + terminal fail, plus smooth in-flight progress in cyan.
	var termOK, termFail int
	for _, id := range rs.Order {
		sm, ok := rs.Samples[id]
		if !ok || !sm.Terminal {
			continue
		}
		if rs.NodeEffectiveFailed(sm) {
			termFail++
		} else {
			termOK++
		}
	}

	okCells := int(math.Floor(float64(termOK) / float64(sum.Dispatched) * float64(width)))
	failCells := int(math.Floor(float64(termFail) / float64(sum.Dispatched) * float64(width)))
	if termOK > 0 && okCells == 0 {
		okCells = 1
	}
	if termFail > 0 && failCells == 0 {
		failCells = 1
	}

	totalHalfUnits := int(math.Round(rs.ProgressRatio() * float64(width*2)))
	doneHalfUnits := (okCells + failCells) * 2
	if totalHalfUnits < doneHalfUnits {
		totalHalfUnits = doneHalfUnits
	}
	if totalHalfUnits > width*2 {
		totalHalfUnits = width * 2
	}
	activeHalf := totalHalfUnits - doneHalfUnits
	activeFull := activeHalf / 2
	hasHalfTip := activeHalf%2 == 1

	filledEnd := okCells + failCells + activeFull
	if hasHalfTip && filledEnd < width {
		filledEnd++
	}
	remain := width - filledEnd
	hl := -1
	if remain >= 2 {
		period := (remain - 1) * 2
		pos := rs.Tick % period
		if pos >= remain {
			pos = period - pos
		}
		hl = filledEnd + pos
	} else if remain == 1 {
		hl = filledEnd
	}

	var b strings.Builder
	for i := 0; i < width; i++ {
		switch {
		case i < okCells:
			if color {
				b.WriteString(ansiEmerald + "━" + ansiReset)
			} else {
				b.WriteRune('#')
			}
		case i < okCells+failCells:
			if color {
				b.WriteString(ansiCoral + "━" + ansiReset)
			} else {
				b.WriteRune('x')
			}
		case i < okCells+failCells+activeFull:
			if color {
				b.WriteString(ansiCyan + "━" + ansiReset)
			} else {
				b.WriteRune('=')
			}
		case hasHalfTip && i == okCells+failCells+activeFull:
			if color {
				b.WriteString(ansiCyan + "╸" + ansiReset)
			} else {
				b.WriteRune('-')
			}
		case i == hl:
			if color {
				b.WriteString(ansiBlue + "━" + ansiReset)
			} else {
				b.WriteRune('>')
			}
		default:
			if color {
				b.WriteString(ansiTrack + "─" + ansiReset)
			} else {
				b.WriteRune('-')
			}
		}
	}
	return b.String()
}

// renderRTTBar draws a vertically centered heavy-line horizontal latency bar (━ / ╸)
// so adjacent rows retain crisp vertical separation instead of fusing into solid blocks.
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
	halfUnits := max(1, int(math.Round(ratio*float64(width*2))))
	full := halfUnits / 2
	hasHalf := halfUnits%2 == 1

	var s strings.Builder
	for i := 0; i < full; i++ {
		if color {
			s.WriteRune('━')
		} else {
			s.WriteRune('=')
		}
	}
	if hasHalf && full < width {
		if color {
			s.WriteRune('╸')
		} else {
			s.WriteRune('-')
		}
	}
	bar := s.String()
	if color {
		return rttColor(*val) + bar + ansiReset
	}
	return bar
}

func renderHTTPWaterfall(h *gping.HTTPSample, maxTotal float64, width int, color bool) string {
	if h == nil || h.TotalMs == nil || *h.TotalMs <= 0 || width < 4 {
		return ""
	}
	if maxTotal < *h.TotalMs {
		maxTotal = *h.TotalMs
	}
	segs := []struct {
		v   *float64
		col string
	}{
		{h.DNSMs, ansiBlue},
		{h.TCPMs, ansiCyan},
		{h.TLSMs, ansiViolet},
		{h.TtfbMs, ansiEmerald},
		{h.TransferMs, ansiAmber},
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
		if color {
			b.WriteString(sg.col + strings.Repeat("━", n) + ansiReset)
		} else {
			b.WriteString(strings.Repeat("=", n))
		}
		used += n
	}
	return b.String()
}

func renderSparkline(hist []gping.ContinuousPingPoint, width int, c styler) string {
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
func (s styler) bold(text string) string   { return s.wrap(ansiBold, text) }
func (s styler) header(text string) string { return s.wrap(ansiHeader, text) }
func (s styler) muted(text string) string  { return s.wrap(ansiMuted, text) }
func (s styler) track(text string) string  { return s.wrap(ansiTrack, text) }
func (s styler) link(text string) string   { return s.wrap(ansiCyan+ansiUnderline, text) }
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

func maxObservedRTT(rs *gping.RunState) float64 {
	m := 10.0
	for id, sm := range rs.Samples {
		if rs.NodeEffectiveFailed(sm) {
			continue
		}
		if v, ok := rs.PrimaryLatency(id, sm); ok && v > m {
			m = v
		}
	}
	return m
}

func formatElapsed(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return d.Round(100 * time.Millisecond).String()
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
			return humanBytes(bodyBytes)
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

func sampleErrorText(sm gping.NodeSample) string {
	code := gping.DerefString(sm.ErrorCode)
	msg := gping.DerefString(sm.ErrorMessage)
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
	case gping.ProbeContinuousPing:
		return "PING ∞"
	default:
		return strings.ToUpper(pt)
	}
}

func mdEsc(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|")
}

func mdLinkTextEsc(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "|", "\\|")
	return r.Replace(strings.TrimSpace(s))
}

func mdLinkURLEsc(s string) string {
	r := strings.NewReplacer("(", "%28", ")", "%29", " ", "%20", "|", "%7C")
	return r.Replace(strings.TrimSpace(s))
}

// osc8Link wraps label in a safe OSC-8 clickable terminal hyperlink when enabled and safeURL is a clean http(s) URL.
func osc8Link(label, safeURL string, enabled bool) string {
	if !enabled || label == "" || safeURL == "" {
		return label
	}
	cleanURL := gping.SanitizeSponsorURL(safeURL)
	if cleanURL == "" {
		return label
	}
	return "\x1b]8;;" + cleanURL + "\x1b\\" + label + "\x1b]8;;\x1b\\"
}

func styleSponsorLabel(label, safeURL string, c styler) string {
	if safeURL != "" {
		styled := c.wrap(ansiCyan+ansiUnderline, label)
		return osc8Link(styled, safeURL, c.on)
	}
	return c.wrap(ansiBlue, label)
}

func formatSponsorCell(sp *gping.NodeSponsor, width int, c styler) string {
	name, safeURL, ok := gping.CleanNodeSponsor(sp)
	if !ok {
		return c.muted(padRight("—", width))
	}
	disp := truncateWidth(name, width)
	pad := max(0, width-runewidth.StringWidth(disp))
	return styleSponsorLabel(disp, safeURL, c) + strings.Repeat(" ", pad)
}

func formatCarrierCell(rs *gping.RunState, id string, carW int, c styler) string {
	car := rs.CarrierLabel(id)
	spName, spURL, hasSp := rs.Sponsor(id)
	if !hasSp || carW < 8 {
		return c.muted(padRight(truncateWidth(car, carW), carW))
	}
	const sep = " · "
	sepW := runewidth.StringWidth(sep)
	carVisW := runewidth.StringWidth(car)
	spVisW := runewidth.StringWidth(spName)
	if car == "" || car == "—" {
		return formatSponsorCell(rs.Nodes[id].Sponsor, carW, c)
	}
	if carVisW+sepW+spVisW <= carW {
		pad := carW - (carVisW + sepW + spVisW)
		return c.muted(car+sep) + styleSponsorLabel(spName, spURL, c) + strings.Repeat(" ", pad)
	}
	// Preserve readable clickable sponsor alongside abbreviated carrier within exact carW.
	avail := carW - sepW
	if avail < 6 {
		return c.muted(padRight(truncateWidth(car, carW), carW))
	}
	spBudget := min(spVisW, max(4, avail/2))
	carBudget := avail - spBudget
	if carBudget < 3 {
		carBudget = 3
		spBudget = avail - carBudget
	}
	carDisp := truncateWidth(car, carBudget)
	spDisp := truncateWidth(spName, spBudget)
	used := runewidth.StringWidth(carDisp) + sepW + runewidth.StringWidth(spDisp)
	pad := max(0, carW-used)
	return c.muted(carDisp+sep) + styleSponsorLabel(spDisp, spURL, c) + strings.Repeat(" ", pad)
}

func formatSponsorSuffix(rs *gping.RunState, id string, c styler) string {
	name, safeURL, ok := rs.Sponsor(id)
	if !ok {
		return ""
	}
	return c.muted(" · ") + styleSponsorLabel(name, safeURL, c)
}

func formatSponsorList(sponsors []gping.NodeSponsor, c styler) string {
	parts := make([]string, 0, len(sponsors))
	for _, sp := range sponsors {
		name, safeURL, ok := gping.CleanNodeSponsor(&sp)
		if !ok {
			continue
		}
		if safeURL != "" {
			if c.on {
				parts = append(parts, styleSponsorLabel(name, safeURL, c)+" "+c.muted("("+safeURL+")"))
			} else {
				parts = append(parts, fmt.Sprintf("%s (%s)", name, safeURL))
			}
		} else {
			parts = append(parts, styleSponsorLabel(name, "", c))
		}
	}
	return strings.Join(parts, c.muted(" · "))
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

// StripANSI removes ANSI CSI and OSC (including OSC-8 hyperlink) escape sequences
// for accurate visible-width calculations and plain-text tests.
func StripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	const (
		stateText = iota
		stateCSI
		stateOSC
		stateOSCEsc
	)
	state := stateText
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch state {
		case stateCSI:
			if ch >= 0x40 && ch <= 0x7e {
				state = stateText
			}
		case stateOSC:
			if ch == 0x07 {
				state = stateText
			} else if ch == 0x1b {
				state = stateOSCEsc
			}
		case stateOSCEsc:
			if ch == '\\' {
				state = stateText
			} else if ch != 0x1b {
				state = stateOSC
			}
		default:
			if ch == 0x1b && i+1 < len(s) {
				next := s[i+1]
				if next == '[' {
					state = stateCSI
					i++
					continue
				}
				if next == ']' {
					state = stateOSC
					i++
					continue
				}
			}
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func countPhysicalLines(lines []string, width int) int {
	if width <= 0 {
		return len(lines)
	}
	total := 0
	for _, ln := range lines {
		w := runewidth.StringWidth(StripANSI(ln))
		if w == 0 {
			total++
		} else {
			total += (w + width - 1) / width
		}
	}
	return total
}
