package gping

import (
	"context"
	"errors"
	"maps"
	"math"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// RunState tracks nodes, live samples, continuous ping history, IP metadata, and
// lifecycle completion for an in-flight or finalized probe run.
type RunState struct {
	Dispatch       *Dispatch
	ProbeType      string
	Target         string
	CallerMode     CallerMode
	ProjectID      string
	WebBaseURL     string
	RequestOptions *DispatchOptions
	AllowPrivate   bool
	StartedAt      time.Time
	FinishedAt     time.Time
	StatusText     string
	Nodes          map[string]NodeInfo
	Order          []string
	Samples        map[string]NodeSample
	History        map[string][]ContinuousPingPoint
	IPMeta         map[string]IPMetadata
	Tick           int
	Done           bool
	Cancelled      bool
	SortBy         string
	Verbose        bool
}

// NewRunState creates an initialized [RunState] prior to receiving a [Dispatch].
func NewRunState(probeType, target string, mode CallerMode, projectID, sortBy string, verbose bool) *RunState {
	return &RunState{
		ProbeType:  probeType,
		Target:     target,
		CallerMode: mode,
		ProjectID:  projectID,
		WebBaseURL: DefaultWebBase,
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

// AttachDispatch binds the opened [Dispatch] and node directory metadata to the run state.
func (rs *RunState) AttachDispatch(d *Dispatch, dir map[string]NodeInfo) {
	rs.Dispatch = d
	if d.ProbeType != "" {
		rs.ProbeType = d.ProbeType
	}
	rs.Order = append([]string(nil), d.NodeIDs...)
	for _, id := range d.NodeIDs {
		if info, ok := dir[id]; ok {
			rs.Nodes[id] = info
		} else if _, exists := rs.Nodes[id]; !exists {
			rs.Nodes[id] = NodeInfo{ID: id, Name: ShortID(id)}
		}
	}
	rs.MergeIPMeta(d.IPMetadata)
	for _, sm := range d.Samples {
		rs.ApplySample(sm)
	}
	if d.Completed != nil && *d.Completed {
		rs.Finalize(false)
	}
}

// MergeIPMeta merges enriched GeoIP / ASN records into the run state.
func (rs *RunState) MergeIPMeta(m map[string]IPMetadata) {
	for k, v := range m {
		rs.IPMeta[k] = v
	}
}

// ApplySample merges an incoming sample; returns true when it advances sequence or terminal state.
func (rs *RunState) ApplySample(sm NodeSample) bool {
	if sm.NodeID == "" {
		return false
	}
	if _, exists := rs.Nodes[sm.NodeID]; !exists {
		rs.Nodes[sm.NodeID] = NodeInfo{ID: sm.NodeID, Name: ShortID(sm.NodeID)}
		rs.Order = append(rs.Order, sm.NodeID)
	}
	prev, had := rs.Samples[sm.NodeID]
	if had {
		// Never let an older non-terminal sample overwrite a terminal sample.
		if prev.Terminal && !sm.Terminal {
			return false
		}
		if sm.Sequence > 0 && prev.Sequence > 0 && sm.Sequence < prev.Sequence && !(sm.Terminal && !prev.Terminal) {
			return false
		}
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
	if rs.ProbeType == ProbeContinuousPing && sm.ContinuousPing != nil && isNew && len(sm.Series) == 0 {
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
	if rs.ProbeType != ProbeContinuousPing && len(rs.Order) > 0 && rs.AllTerminal() {
		rs.Finalize(false)
	}
	return isNew
}

// Finalize freezes elapsed time and marks the run complete so pending nodes settle into
// either timed-out or cancelled state.
func (rs *RunState) Finalize(cancelled bool) {
	if !rs.Done {
		rs.Done = true
		rs.Cancelled = cancelled && !rs.AllTerminal()
	} else if cancelled && !rs.AllTerminal() && !rs.Cancelled {
		rs.Cancelled = true
	}
	if rs.FinishedAt.IsZero() {
		rs.FinishedAt = time.Now()
	}
}

// Elapsed returns the current (or frozen final) duration since the run started.
func (rs *RunState) Elapsed() time.Duration {
	if rs.StartedAt.IsZero() {
		return 0
	}
	if rs.Done && !rs.FinishedAt.IsZero() {
		return rs.FinishedAt.Sub(rs.StartedAt)
	}
	return time.Since(rs.StartedAt)
}

// WebURL returns the canonical shareable ping.je link for public probes, or empty string
// for private/commercial project runs.
func (rs *RunState) WebURL() string {
	if rs.AllowPrivate || rs.CallerMode == CallerCommercial {
		return ""
	}
	if rs.WebBaseURL == "" {
		return ""
	}
	target := rs.Target
	if rs.Dispatch != nil && strings.TrimSpace(rs.Dispatch.Target) != "" {
		target = rs.Dispatch.Target
	}
	return BuildWebURL(rs.WebBaseURL, rs.ProbeType, target, rs.RequestOptions)
}

// IsSlowHTTP reports whether this run uses staggered slow HTTP dispatch pacing.
func (rs *RunState) IsSlowHTTP() bool {
	return rs.ProbeType == ProbeHTTP &&
		rs.RequestOptions != nil &&
		strings.EqualFold(strings.TrimSpace(rs.RequestOptions.HTTPPacing), HTTPPacingSlow)
}

// SanitizeSponsorName removes ASCII/C1 terminal control characters and invalid UTF-8 bytes from a sponsor label.
func SanitizeSponsorName(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == utf8.RuneError && size == 1 {
			// Skip raw invalid UTF-8 bytes (including raw 0x9b 8-bit CSI).
			i++
			continue
		}
		i += size
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(strings.Join(strings.Fields(b.String()), " "))
}

// SanitizeSponsorURL validates that raw is a valid UTF-8 http:// or https:// URL containing
// no terminal control characters, returning the cleaned URL string or empty string if invalid/unsafe.
func SanitizeSponsorURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return u.String()
}

// CleanNodeSponsor returns sanitized sponsor name and optional http(s) URL for sp.
func CleanNodeSponsor(sp *NodeSponsor) (name, safeURL string, ok bool) {
	if sp == nil {
		return "", "", false
	}
	name = SanitizeSponsorName(sp.Name)
	if name == "" {
		return "", "", false
	}
	if sp.URL != nil {
		safeURL = SanitizeSponsorURL(*sp.URL)
	}
	return name, safeURL, true
}

// Sponsor returns the sanitized sponsor attribution for nodeID, if present.
func (rs *RunState) Sponsor(nodeID string) (name, safeURL string, ok bool) {
	n, exists := rs.Nodes[nodeID]
	if !exists {
		return "", "", false
	}
	return CleanNodeSponsor(n.Sponsor)
}

// UniqueSponsors returns deduplicated sanitized sponsors across dispatched nodes,
// preserving first-seen display order and preferring entries with a valid URL.
func (rs *RunState) UniqueSponsors() []NodeSponsor {
	var out []NodeSponsor
	idxByKey := make(map[string]int)
	for _, id := range rs.SortedNodeIDs() {
		name, safeURL, ok := rs.Sponsor(id)
		if !ok {
			continue
		}
		key := strings.ToLower(name)
		if idx, exists := idxByKey[key]; exists {
			if out[idx].URL == nil && safeURL != "" {
				u := safeURL
				out[idx].URL = &u
			}
			continue
		}
		sp := NodeSponsor{Name: name}
		if safeURL != "" {
			u := safeURL
			sp.URL = &u
		}
		idxByKey[key] = len(out)
		out = append(out, sp)
	}
	return out
}

// ExpectedPingCount returns the configured ICMP packet count (default 4).
func (rs *RunState) ExpectedPingCount() int {
	if rs.RequestOptions != nil && rs.RequestOptions.Count > 0 {
		return rs.RequestOptions.Count
	}
	return 4
}

// AllTerminal reports whether every dispatched node has emitted a terminal sample.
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

// ProgressRatio returns a smooth fractional completion estimate in [0, 1].
func (rs *RunState) ProgressRatio() float64 {
	if len(rs.Order) == 0 {
		return 0
	}
	if rs.Done {
		return 1
	}
	expectedPing := float64(rs.ExpectedPingCount())
	var acc float64
	for _, id := range rs.Order {
		sm, ok := rs.Samples[id]
		if !ok {
			continue
		}
		if sm.Terminal {
			acc += 1.0
			continue
		}
		if rs.ProbeType == ProbePing && sm.Ping != nil && sm.Ping.SentCount > 0 && expectedPing > 0 {
			frac := float64(sm.Ping.SentCount) / expectedPing
			if frac > 0.9 {
				frac = 0.9
			}
			acc += frac
			continue
		}
		acc += 0.4
	}
	r := acc / float64(len(rs.Order))
	if r > 1 {
		return 1
	}
	return r
}

// HasMissingIPMeta reports whether any observed public IP in collected samples lacks GeoIP/ASN metadata.
func (rs *RunState) HasMissingIPMeta() bool {
	for _, sm := range rs.Samples {
		for _, ip := range SampleAllIPs(sm) {
			addr, err := netip.ParseAddr(ip)
			if err != nil || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			if _, ok := rs.IPMeta[addr.Unmap().String()]; !ok {
				return true
			}
		}
	}
	return false
}

// NodeEffectiveFailed reports whether a node sample represents a failed probe outcome.
// For ping probes finalized without a terminal packet, zero received replies counts as failure.
func (rs *RunState) NodeEffectiveFailed(sm NodeSample) bool {
	if !sm.Succeeded {
		return true
	}
	if rs.ProbeType == ProbePing && sm.Ping != nil && sm.Ping.ReceivedCount == 0 && (sm.Terminal || rs.Done) {
		return true
	}
	if rs.ProbeType == ProbeTCP && sm.TCP != nil && !sm.TCP.Connected {
		return true
	}
	return false
}

// ComputeSummary aggregates counts, percentiles, loss rate, and resolved IP frequencies.
func (rs *RunState) ComputeSummary() Summary {
	s := Summary{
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
			if rs.Done {
				if rs.Cancelled {
					s.Cancelled++
				} else {
					s.TimedOut++
				}
			} else {
				s.Pending++
			}
			continue
		}
		if sm.Terminal {
			s.Terminal++
		} else if !rs.Done {
			s.InFlight++
		}

		failed := rs.NodeEffectiveFailed(sm)
		if failed {
			if !sm.Terminal && rs.Done && rs.Cancelled {
				s.Cancelled++
			} else if !sm.Terminal && rs.Done {
				s.TimedOut++
			} else {
				s.Failed++
			}
		} else if sm.Terminal || rs.Done || rs.ProbeType == ProbeContinuousPing {
			s.Succeeded++
		} else if rs.ProbeType == ProbePing && sm.Ping != nil && sm.Ping.ReceivedCount > 0 {
			s.Succeeded++
		} else if sm.Succeeded && rs.ProbeType != ProbePing {
			s.Succeeded++
		}

		if rtt, ok := rs.PrimaryLatency(id, sm); ok && !failed {
			pairs = append(pairs, pair{name: rs.NodeDisplayName(id), rtt: rtt})
		}
		if loss, ok := rs.LossRate(id, sm); ok {
			lossSum += loss
			lossCnt++
		}
		for _, ip := range SampleResolvedIPs(sm) {
			s.IPCounts[ip]++
		}
	}
	if rs.Done && s.Dispatched > 0 {
		s.SuccessRate = float64(s.Succeeded) / float64(s.Dispatched)
	} else if s.Reported > 0 {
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

// Result builds a detached [RunResult] snapshot of the current run state.
func (rs *RunState) Result() *RunResult {
	return &RunResult{
		Dispatch:   rs.Dispatch,
		Nodes:      maps.Clone(rs.Nodes),
		Samples:    maps.Clone(rs.Samples),
		IPMetadata: maps.Clone(rs.IPMeta),
		Summary:    rs.ComputeSummary(),
		WebURL:     rs.WebURL(),
		Elapsed:    rs.Elapsed(),
		Cancelled:  rs.Cancelled,
	}
}

// NodeDisplayName returns "CC Name" (without duplicating CC when already prefixed).
func (rs *RunState) NodeDisplayName(id string) string {
	n, ok := rs.Nodes[id]
	if !ok {
		return ShortID(id)
	}
	cc := DerefString(n.Location.CountryCode)
	name := strings.TrimSpace(n.Name)
	if name == "" {
		name = ShortID(id)
	}
	if cc != "" && !strings.HasPrefix(strings.ToUpper(name), strings.ToUpper(cc)+" ") {
		return strings.ToUpper(cc) + " " + name
	}
	return name
}

// NodeCountryAndName splits a node label into its uppercase ISO country code and bare name.
func (rs *RunState) NodeCountryAndName(id string) (cc, name string) {
	n, ok := rs.Nodes[id]
	if !ok {
		return "", ShortID(id)
	}
	cc = strings.ToUpper(DerefString(n.Location.CountryCode))
	name = strings.TrimSpace(n.Name)
	if name == "" {
		name = ShortID(id)
	}
	if cc != "" && strings.HasPrefix(strings.ToUpper(name), cc+" ") {
		name = strings.TrimSpace(name[len(cc)+1:])
	}
	return cc, name
}

// CarrierLabel returns the shortest human-readable carrier or ISP name for a node.
func (rs *RunState) CarrierLabel(id string) string {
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
	if code := DerefString(n.Network.PrimaryCarrierCode); code != "" {
		return code
	}
	if isp := DerefString(n.Network.ISPName); isp != "" {
		return isp
	}
	return "—"
}

// PrimaryLatency extracts the representative latency in milliseconds from a node sample.
func (rs *RunState) PrimaryLatency(nodeID string, sm NodeSample) (float64, bool) {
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
	case sm.MTR != nil && len(sm.MTR.Hops) > 0:
		last := sm.MTR.Hops[len(sm.MTR.Hops)-1]
		if last.AvgMs != nil {
			return *last.AvgMs, true
		}
		if last.LastMs != nil {
			return *last.LastMs, true
		}
	}
	return 0, false
}

// LossRate returns the node's packet loss rate in [0, 1].
func (rs *RunState) LossRate(nodeID string, sm NodeSample) (float64, bool) {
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
	case sm.MTR != nil && len(sm.MTR.Hops) > 0:
		return sm.MTR.Hops[len(sm.MTR.Hops)-1].PacketLossRate, true
	default:
		if !sm.Succeeded {
			return 1, true
		}
		return 0, true
	}
}

// SortedNodeIDs returns dispatched node IDs sorted by rs.SortBy ("rtt", "country", or "name").
func (rs *RunState) SortedNodeIDs() []string {
	ids := append([]string(nil), rs.Order...)
	sortBy := strings.ToLower(strings.TrimSpace(rs.SortBy))
	if sortBy == "" {
		sortBy = "rtt"
	}
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := ids[i], ids[j]
		switch sortBy {
		case "country":
			ca := DerefString(rs.Nodes[a].Location.CountryCode)
			cb := DerefString(rs.Nodes[b].Location.CountryCode)
			if ca != cb {
				return ca < cb
			}
			return rs.NodeDisplayName(a) < rs.NodeDisplayName(b)
		case "name":
			return rs.NodeDisplayName(a) < rs.NodeDisplayName(b)
		default: // rtt: succeeded by latency asc, then in-flight, then failed, then pending/timeout
			sa, ha := rs.Samples[a]
			sb, hb := rs.Samples[b]
			if ha != hb {
				return ha
			}
			if !ha {
				return rs.NodeDisplayName(a) < rs.NodeDisplayName(b)
			}
			fa := rs.NodeEffectiveFailed(sa)
			fb := rs.NodeEffectiveFailed(sb)
			if fa != fb {
				return !fa
			}
			ra, oka := rs.PrimaryLatency(a, sa)
			rb, okb := rs.PrimaryLatency(b, sb)
			if oka != okb {
				return oka
			}
			if oka && ra != rb {
				return ra < rb
			}
			return rs.NodeDisplayName(a) < rs.NodeDisplayName(b)
		}
	})
	return ids
}

// SampleResolvedIP returns the primary resolved IP string from a [NodeSample].
func SampleResolvedIP(sm NodeSample) string {
	switch {
	case sm.Ping != nil:
		return DerefString(sm.Ping.ResolvedIP)
	case sm.ContinuousPing != nil:
		return DerefString(sm.ContinuousPing.ResolvedIP)
	case sm.MTR != nil:
		return DerefString(sm.MTR.ResolvedIP)
	case sm.TCP != nil:
		return DerefString(sm.TCP.ResolvedIP)
	case sm.HTTP != nil:
		return DerefString(sm.HTTP.ResolvedIP)
	case sm.DNS != nil:
		for _, a := range sm.DNS.Answers {
			if addr, err := netip.ParseAddr(strings.TrimSpace(a.Value)); err == nil {
				return addr.Unmap().String()
			}
		}
	}
	return ""
}

// SampleResolvedIPs returns the unique target IP(s) resolved by a [NodeSample].
func SampleResolvedIPs(sm NodeSample) []string {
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
	if ip := SampleResolvedIP(sm); ip != "" {
		return []string{ip}
	}
	return nil
}

// SampleAllIPs returns all IPs referenced in a sample, including MTR intermediate hops.
func SampleAllIPs(sm NodeSample) []string {
	out := SampleResolvedIPs(sm)
	if sm.MTR == nil {
		return out
	}
	seen := make(map[string]bool, len(out)+len(sm.MTR.Hops))
	for _, ip := range out {
		seen[ip] = true
	}
	for _, h := range sm.MTR.Hops {
		if ip := DerefString(h.IP); ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out
}

// ShortID shortens a ULID/UUID for compact display.
func ShortID(id string) string {
	if len(id) <= 10 {
		return id
	}
	return id[:10]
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

// RunOption customizes high-level probe execution in [Client.Run] and its shorthand helpers.
type RunOption func(*runConfig)

type runConfig struct {
	selectorMutators []func(*DispatchSelector)
	optionsMutators  []func(*DispatchOptions)
	waitSec          *int
	maxWait          time.Duration
	fetchNodes       bool
	nodeDirectory    map[string]NodeInfo
	state            *RunState
	stateMu          *sync.Mutex
	onDispatch       func(*Dispatch, *RunState)
	onSample         func(NodeSample, *RunState)
}

func defaultRunConfig() *runConfig {
	return &runConfig{
		fetchNodes: true,
	}
}

func (rc *runConfig) applyToRequest(req *DispatchRequest) {
	if len(rc.selectorMutators) > 0 {
		if req.Selector == nil {
			req.Selector = &DispatchSelector{}
		}
		for _, fn := range rc.selectorMutators {
			fn(req.Selector)
		}
	}
	if len(rc.optionsMutators) > 0 {
		if req.Options == nil {
			req.Options = &DispatchOptions{}
		}
		for _, fn := range rc.optionsMutators {
			fn(req.Options)
		}
	}
}

// WithCountries filters dispatched nodes by ISO 3166-1 country codes (e.g. "CN", "HK", "US").
func WithCountries(codes ...string) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.Countries = cleanStrings(codes, true)
		})
	}
}

// WithExcludeCountries excludes ISO 3166-1 country codes from node selection.
func WithExcludeCountries(codes ...string) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.ExcludedCountries = cleanStrings(codes, true)
		})
	}
}

// WithRegions filters dispatched nodes by ISO 3166-2 region codes (e.g. "CN-GD", "US-CA").
func WithRegions(codes ...string) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.Regions = cleanStrings(codes, true)
		})
	}
}

// WithContinents filters dispatched nodes by continent codes (e.g. "AS", "EU", "NA").
func WithContinents(codes ...string) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.Continents = cleanStrings(codes, true)
		})
	}
}

// WithCarriers filters dispatched nodes by carrier codes (e.g. "cn.telecom", "cn.bgp").
func WithCarriers(codes ...string) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.CarrierCodes = cleanStrings(codes, false)
		})
	}
}

// WithNodeIDs selects explicit probe node ULIDs.
func WithNodeIDs(ids ...string) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.NodeIDs = cleanStrings(ids, false)
		})
	}
}

// WithMaxNodes limits the maximum number of dispatched nodes.
func WithMaxNodes(n int) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.MaxNodes = n
		})
	}
}

// WithStrategy sets the server selection strategy (e.g. "global_balanced", "per_region_carrier").
func WithStrategy(strategy string) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			s.SelectionStrategy = strings.TrimSpace(strategy)
		})
	}
}

// WithSelector sets a complete [DispatchSelector] on the request.
func WithSelector(sel DispatchSelector) RunOption {
	return func(rc *runConfig) {
		rc.selectorMutators = append(rc.selectorMutators, func(s *DispatchSelector) {
			*s = sel
		})
	}
}

// WithOptions sets probe-specific [DispatchOptions] on the request.
func WithOptions(opts DispatchOptions) RunOption {
	return func(rc *runConfig) {
		rc.optionsMutators = append(rc.optionsMutators, func(o *DispatchOptions) {
			*o = opts
		})
	}
}

// WithTimeout sets the per-probe timeout sent to agents (clamped server-side to 500..30000ms).
func WithTimeout(d time.Duration) RunOption {
	return func(rc *runConfig) {
		rc.optionsMutators = append(rc.optionsMutators, func(o *DispatchOptions) {
			o.TimeoutMs = int(d.Milliseconds())
		})
	}
}

// WithCount sets the ICMP echo count for ping probes.
func WithCount(count int) RunOption {
	return func(rc *runConfig) {
		rc.optionsMutators = append(rc.optionsMutators, func(o *DispatchOptions) {
			o.Count = count
		})
	}
}

// WithIPVersion forces "ipv4" or "ipv6" resolution.
func WithIPVersion(v string) RunOption {
	return func(rc *runConfig) {
		rc.optionsMutators = append(rc.optionsMutators, func(o *DispatchOptions) {
			o.IPVersion = strings.ToLower(strings.TrimSpace(v))
		})
	}
}

// WithSlowMode configures staggered HTTP dispatch pacing ("slow" when enabled, "fast" otherwise).
// Only supported for HTTP probes ([ProbeHTTP]).
func WithSlowMode(enabled bool) RunOption {
	return func(rc *runConfig) {
		rc.optionsMutators = append(rc.optionsMutators, func(o *DispatchOptions) {
			if enabled {
				o.HTTPPacing = HTTPPacingSlow
			} else {
				o.HTTPPacing = HTTPPacingFast
			}
		})
	}
}

// WithWait switches the dispatch to synchronous single-request mode (?wait=<seconds>, 0..30).
func WithWait(seconds int) RunOption {
	return func(rc *runConfig) {
		w := seconds
		rc.waitSec = &w
	}
}

// WithMaxWait overrides the overall client-side safety deadline for one-shot probes.
func WithMaxWait(d time.Duration) RunOption {
	return func(rc *runConfig) {
		rc.maxWait = d
	}
}

// WithFetchNodes controls whether [Client.Run] fetches node directory metadata concurrently.
func WithFetchNodes(enabled bool) RunOption {
	return func(rc *runConfig) {
		rc.fetchNodes = enabled
	}
}

// WithNodeDirectory supplies pre-fetched node metadata (skipping the directory HTTP call).
func WithNodeDirectory(dir map[string]NodeInfo) RunOption {
	return func(rc *runConfig) {
		rc.nodeDirectory = dir
		rc.fetchNodes = false
	}
}

// WithRunState attaches a caller-owned [RunState] and mutex so a live TUI can read snapshots
// safely while [Client.Run] streams samples.
func WithRunState(rs *RunState, mu *sync.Mutex) RunOption {
	return func(rc *runConfig) {
		rc.state = rs
		rc.stateMu = mu
	}
}

// WithOnDispatch registers a callback invoked once the dispatch is created and attached.
func WithOnDispatch(fn func(d *Dispatch, state *RunState)) RunOption {
	return func(rc *runConfig) {
		rc.onDispatch = fn
	}
}

// WithOnSample registers a callback invoked whenever a newer sample arrives for a node.
// When [WithRunState] is supplied, the callback runs with the state mutex held.
func WithOnSample(fn func(sample NodeSample, state *RunState)) RunOption {
	return func(rc *runConfig) {
		rc.onSample = fn
	}
}

// Ping runs a global ICMP ping probe against target.
func (c *Client) Ping(ctx context.Context, target string, opts ...RunOption) (*RunResult, error) {
	return c.Run(ctx, DispatchRequest{ProbeType: ProbePing, Target: target}, opts...)
}

// HTTP runs a global HTTP/HTTPS probe (including HTTP/2 and HTTP/3) against targetURL.
func (c *Client) HTTP(ctx context.Context, targetURL string, opts ...RunOption) (*RunResult, error) {
	return c.Run(ctx, DispatchRequest{ProbeType: ProbeHTTP, Target: targetURL}, opts...)
}

// MTR runs a global hop-by-hop MTR route trace against target.
func (c *Client) MTR(ctx context.Context, target string, opts ...RunOption) (*RunResult, error) {
	return c.Run(ctx, DispatchRequest{ProbeType: ProbeMTR, Target: target}, opts...)
}

// TCP runs a global TCP handshake check against hostPort (e.g. "1.1.1.1:443").
func (c *Client) TCP(ctx context.Context, hostPort string, opts ...RunOption) (*RunResult, error) {
	return c.Run(ctx, DispatchRequest{ProbeType: ProbeTCP, Target: hostPort}, opts...)
}

// DNS runs a global DNS lookup against domain.
func (c *Client) DNS(ctx context.Context, domain string, opts ...RunOption) (*RunResult, error) {
	return c.Run(ctx, DispatchRequest{ProbeType: ProbeDNS, Target: domain}, opts...)
}

// Run creates a dispatch, streams real-time samples (with automatic EventBus batch decoding,
// gentle backfill recovery, lease heartbeats, ticket renewal, and final IP metadata enrichment),
// closes the viewer lease cleanly on exit, and returns the finalized [RunResult].
func (c *Client) Run(ctx context.Context, req DispatchRequest, opts ...RunOption) (*RunResult, error) {
	rc := defaultRunConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(rc)
		}
	}
	rc.applyToRequest(&req)

	rs := rc.state
	if rs == nil {
		rs = NewRunState(req.ProbeType, req.Target, c.Mode, c.ProjectID, "rtt", false)
	}
	mu := rc.stateMu
	if mu == nil {
		mu = &sync.Mutex{}
	}

	mu.Lock()
	rs.WebBaseURL = c.WebBaseURL
	rs.RequestOptions = req.Options
	rs.AllowPrivate = req.AllowPrivateTargets != nil && *req.AllowPrivateTargets
	mu.Unlock()

	var scopes []string
	if req.Selector != nil {
		scopes = req.Selector.Scopes
	}

	var dirCh chan map[string]NodeInfo
	if rc.fetchNodes {
		dirCh = make(chan map[string]NodeInfo, 1)
		go func() {
			dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			list, err := c.ListNodes(dCtx, NodeFilter{Scopes: scopes, Limit: 200})
			m := make(map[string]NodeInfo, len(list))
			if err == nil {
				for _, n := range list {
					m[n.ID] = n
				}
			}
			dirCh <- m
		}()
	}

	disp, err := c.CreateDispatch(ctx, req, rc.waitSec)
	if err != nil {
		return nil, err
	}

	dir := rc.nodeDirectory
	if dirCh != nil {
		timer := time.NewTimer(1500 * time.Millisecond)
		select {
		case dir = <-dirCh:
			timer.Stop()
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
			dir = map[string]NodeInfo{}
		}
	}
	if dir == nil {
		dir = map[string]NodeInfo{}
	}

	probeType := req.ProbeType
	if disp.ProbeType != "" {
		probeType = disp.ProbeType
	}

	mu.Lock()
	rs.AttachDispatch(disp, dir)
	if rc.onDispatch != nil {
		rc.onDispatch(disp, rs)
	}
	if rc.waitSec != nil {
		rs.Finalize(false)
		res := rs.Result()
		mu.Unlock()
		return res, nil
	}
	if rc.onSample != nil {
		for _, id := range rs.Order {
			if sm, ok := rs.Samples[id]; ok {
				rc.onSample(sm, rs)
			}
		}
	}
	alreadyDone := rs.Done
	mu.Unlock()

	// Ensure clean viewer close on exit / Ctrl+C so continuous_ping cancels promptly on agents.
	defer func() {
		if disp.ID != "" && disp.ViewerID != "" && !(disp.Completed != nil && *disp.Completed) {
			cCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = c.CloseDispatch(cCtx, disp.ID, disp.ViewerID)
		}
	}()

	if alreadyDone {
		mu.Lock()
		rs.Finalize(false)
		res := rs.Result()
		mu.Unlock()
		return res, nil
	}

	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	var (
		grantMu      sync.Mutex
		currentGrant = disp.Realtime
		workers      sync.WaitGroup
		lastEventNs  atomic.Int64
		wsConnected  atomic.Bool
	)
	lastEventNs.Store(time.Now().UnixNano())

	getGrant := func() RealtimeGrant {
		grantMu.Lock()
		g := currentGrant
		grantMu.Unlock()
		return g
	}
	setGrant := func(g RealtimeGrant) {
		grantMu.Lock()
		currentGrant = g
		grantMu.Unlock()
	}

	fetchBackfill := func(parent context.Context, timeout time.Duration) {
		bCtx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		sr, bErr := c.GetDispatchSamples(bCtx, disp.ID)
		if bErr != nil || sr == nil {
			return
		}
		mu.Lock()
		rs.MergeIPMeta(sr.IPMetadata)
		for _, sm := range sr.Samples {
			if rs.ApplySample(sm) {
				lastEventNs.Store(time.Now().UnixNano())
				if rc.onSample != nil {
					rc.onSample(sm, rs)
				}
			}
		}
		if (!sr.Active || rs.AllTerminal()) && probeType != ProbeContinuousPing {
			rs.Finalize(false)
			runCancel()
		}
		mu.Unlock()
	}

	renewGrant := func(rCtx context.Context) (RealtimeGrant, bool) {
		hCtx, cancel := context.WithTimeout(rCtx, 5*time.Second)
		defer cancel()
		resp, hErr := c.HeartbeatDispatch(hCtx, disp.ID, disp.ViewerID, true)
		if hErr != nil || resp == nil {
			return getGrant(), false
		}
		if !resp.Active && probeType != ProbeContinuousPing {
			fetchBackfill(context.Background(), 3*time.Second)
			mu.Lock()
			rs.Finalize(false)
			mu.Unlock()
			runCancel()
			return getGrant(), false
		}
		if resp.Realtime != nil && resp.Realtime.Ticket != "" {
			setGrant(*resp.Realtime)
			return *resp.Realtime, true
		}
		return getGrant(), false
	}

	// Heartbeat loop: skipped while connected to the primary Go built-in WS (where RFC 6455
	// Ping/Pong renews the viewer lease automatically). Runs only during WS disconnect fallback
	// or when talking to legacy EventBus (DEPRECATED(eventbus-compat)).
	hbSec := disp.HeartbeatSeconds
	if hbSec <= 0 {
		hbSec = 15
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(time.Duration(hbSec) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				g := getGrant()
				if isNativeRealtimeGrant(g) && wsConnected.Load() {
					continue
				}
				wantRenew := !g.ExpiresAt.IsZero() && time.Until(g.ExpiresAt) < 2*time.Minute
				hCtx, cancel := context.WithTimeout(runCtx, 5*time.Second)
				resp, hErr := c.HeartbeatDispatch(hCtx, disp.ID, disp.ViewerID, wantRenew)
				cancel()
				if hErr == nil && resp != nil {
					if resp.Realtime != nil && resp.Realtime.Ticket != "" {
						setGrant(*resp.Realtime)
					}
					if !resp.Active && probeType != ProbeContinuousPing {
						fetchBackfill(context.Background(), 3*time.Second)
						mu.Lock()
						rs.Finalize(false)
						mu.Unlock()
						runCancel()
						return
					}
				}
			}
		}
	}()

	// Gentle backup backfill loop for one-shot probes in case WS disconnects or a legacy
	// EventBus frame (DEPRECATED(eventbus-compat)) omits GeoIP enrichment.
	if probeType != ProbeContinuousPing {
		workers.Add(1)
		go func() {
			defer workers.Done()
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					since := time.Since(time.Unix(0, lastEventNs.Load()))
					mu.Lock()
					needMeta := rs.HasMissingIPMeta()
					done := rs.Done
					mu.Unlock()
					if done {
						return
					}
					nativeLive := isNativeRealtimeGrant(getGrant()) && wsConnected.Load()
					idleThreshold := 1800 * time.Millisecond
					if nativeLive {
						idleThreshold = 6 * time.Second
					}
					if since >= idleThreshold || needMeta {
						fetchBackfill(runCtx, 4*time.Second)
					}
				}
			}
		}()
	}

	// Realtime WebSocket reader: primary Go built-in WS (/realtime/ws) with temporary legacy
	// EventBus batch-frame compatibility (DEPRECATED(eventbus-compat)).
	workers.Add(1)
	go func() {
		defer workers.Done()
		backoff := 500 * time.Millisecond
		maxBackoff := 4 * time.Second
		if probeType != ProbeContinuousPing {
			maxBackoff = 2 * time.Second
		}
		for runCtx.Err() == nil {
			g := getGrant()
			if !g.ExpiresAt.IsZero() && time.Until(g.ExpiresAt) < 30*time.Second {
				if ng, ok := renewGrant(runCtx); ok {
					g = ng
				}
			}
			started := time.Now()
			nativeWS := isNativeRealtimeGrant(g)
			sErr := c.StreamRealtime(runCtx, g, probeType, func() {
				wsConnected.Store(true)
				// Fresh Go WS probes start after subscribe and replay buffered samples inline,
				// so only run an immediate backfill when joining an existing dispatch or on legacy EventBus.
				if !nativeWS || disp.Joined {
					workers.Add(1)
					go func() {
						defer workers.Done()
						fetchBackfill(runCtx, 5*time.Second)
					}()
				}
			}, func(ev LiveEvent) {
				mu.Lock()
				rs.MergeIPMeta(ev.IPMetadata)
				if ev.Sample.NodeID != "" && rs.ApplySample(ev.Sample) {
					lastEventNs.Store(time.Now().UnixNano())
					if rc.onSample != nil {
						rc.onSample(ev.Sample, rs)
					}
				}
				if rs.Done {
					runCancel()
				}
				mu.Unlock()
			})
			wsConnected.Store(false)
			if runCtx.Err() != nil {
				return
			}
			if time.Since(started) >= 10*time.Second {
				backoff = time.Second
			}
			if sErr != nil && errors.Is(sErr, ErrRealtimeAuthFailed) {
				renewGrant(runCtx)
			}
			fetchBackfill(runCtx, 4*time.Second)
			if runCtx.Err() != nil {
				return
			}
			wait := backoff
			if backoff < maxBackoff {
				backoff = min(backoff*2, maxBackoff)
			}
			t := time.NewTimer(wait)
			select {
			case <-runCtx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}()

	// Safety deadline for one-shot probes so an unresponsive node never hangs callers forever.
	if probeType != ProbeContinuousPing {
		maxWait := rc.maxWait
		if maxWait <= 0 {
			maxWait = 35 * time.Second
			if probeType == ProbeMTR {
				maxWait = 60 * time.Second
			} else if probeType == ProbeHTTP && req.Options != nil && strings.EqualFold(strings.TrimSpace(req.Options.HTTPPacing), HTTPPacingSlow) {
				n := len(disp.NodeIDs)
				batches := n
				if n > 12 {
					batches = (n + 1) / 2
				}
				est := time.Duration(batches)*1500*time.Millisecond + 30*time.Second
				if est < 90*time.Second {
					est = 90 * time.Second
				}
				if est > 210*time.Second {
					est = 210 * time.Second
				}
				maxWait = est
			}
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			t := time.NewTimer(maxWait)
			defer t.Stop()
			select {
			case <-runCtx.Done():
			case <-t.C:
				fetchBackfill(context.Background(), 3*time.Second)
				mu.Lock()
				rs.Finalize(false)
				mu.Unlock()
				runCancel()
			}
		}()
	}

	<-runCtx.Done()
	runCancel()
	workers.Wait()

	// Enrich GeoIP / ASN metadata if realtime EventBus delivered all terminal samples without it.
	parentCanceled := ctx.Err() != nil
	if !parentCanceled && probeType != ProbeContinuousPing {
		mu.Lock()
		needFinal := rs.HasMissingIPMeta() || !rs.AllTerminal()
		mu.Unlock()
		if needFinal {
			fetchBackfill(context.Background(), 2*time.Second)
		}
	}

	mu.Lock()
	rs.Finalize(parentCanceled)
	res := rs.Result()
	mu.Unlock()
	return res, nil
}

func cleanStrings(in []string, upper bool) []string {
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
