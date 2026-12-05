package gping

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// BuildWebURL builds the canonical ping.je web URL for a probe target and options,
// matching the frontend URL grammar (e.g. https://ping.je/ping/1.1.1.1,
// https://ping.je/http/https://example.com, https://ping.je/chart/1.1.1.1).
//
// If webBase is empty, [DefaultWebBase] is used. Returns empty string if target is blank.
func BuildWebURL(webBase, probeType, target string, opts *DispatchOptions) string {
	cleanTarget := strings.TrimSpace(target)
	if cleanTarget == "" {
		return ""
	}
	base := strings.TrimRight(strings.TrimSpace(webBase), "/")
	if base == "" {
		base = DefaultWebBase
	}
	pt := strings.ToLower(strings.TrimSpace(probeType))
	slug := probeSlug(pt)

	// For TCP probes without an inline port, append :port when non-empty.
	if pt == ProbeTCP && opts != nil && opts.Port > 0 {
		if _, _, err := net.SplitHostPort(cleanTarget); err != nil {
			if addr, aErr := netip.ParseAddr(strings.Trim(cleanTarget, "[]")); aErr == nil && addr.Is6() {
				cleanTarget = fmt.Sprintf("[%s]:%d", addr.String(), opts.Port)
			} else {
				cleanTarget = fmt.Sprintf("%s:%d", cleanTarget, opts.Port)
			}
		}
	}

	path := "/" + slug + "/" + encodeSubjectForPath(pt, cleanTarget)
	q := url.Values{}
	if opts != nil {
		if v := strings.ToLower(strings.TrimSpace(opts.IPVersion)); v != "" && v != "auto" {
			q.Set("ip", v)
		}
		switch pt {
		case ProbePing:
			if opts.Count > 0 && opts.Count != 4 {
				q.Set("count", strconv.Itoa(opts.Count))
			}
		case ProbeDNS:
			if rt := strings.ToUpper(strings.TrimSpace(opts.DNSRecordType)); rt != "" && rt != "A" {
				q.Set("type", rt)
			}
			if tr := strings.ToLower(strings.TrimSpace(opts.DNSTransport)); tr != "" && tr != "udp" {
				q.Set("transport", tr)
			}
			if res := strings.TrimSpace(opts.DNSResolver); res != "" {
				q.Set("resolver", res)
			}
		case ProbeHTTP:
			if m := strings.ToUpper(strings.TrimSpace(opts.HTTPMethod)); m != "" && m != "GET" {
				q.Set("method", m)
			}
			if hv := strings.ToLower(strings.TrimSpace(opts.HTTPVersion)); hv != "" && hv != "auto" {
				q.Set("http_version", hv)
			}
			if strings.EqualFold(strings.TrimSpace(opts.HTTPPacing), HTTPPacingSlow) {
				q.Set("pacing", HTTPPacingSlow)
			}
		case ProbeMTR:
			if opts.MaxHops > 0 && opts.MaxHops != 30 {
				q.Set("max_hops", strconv.Itoa(opts.MaxHops))
			}
		}
	}
	if qs := q.Encode(); qs != "" {
		return base + path + "?" + qs
	}
	return base + path
}

func probeSlug(probeType string) string {
	switch probeType {
	case ProbeContinuousPing:
		return "chart"
	case ProbeHTTP:
		return "http"
	case ProbeTCP:
		return "tcp"
	case ProbeDNS:
		return "dns"
	case ProbeMTR:
		return "mtr"
	default:
		return "ping"
	}
}

// encodeSubjectForPath keeps human-readable characters (:, [, ], ., -, and // for http)
// while escaping %, ?, #, whitespace, and / (for non-HTTP targets) to match ping.je routing.
func encodeSubjectForPath(probeType, target string) string {
	var b strings.Builder
	b.Grow(len(target))
	for i := 0; i < len(target); i++ {
		ch := target[i]
		switch ch {
		case '%':
			b.WriteString("%25")
		case '?':
			b.WriteString("%3F")
		case '#':
			b.WriteString("%23")
		case '/':
			if probeType == ProbeHTTP {
				b.WriteByte('/')
			} else {
				b.WriteString("%2F")
			}
		case ' ', '\t', '\r', '\n':
			fmt.Fprintf(&b, "%%%02X", ch)
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}
