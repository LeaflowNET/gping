package gping

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultPublicAPI is the public ping.je API base URL.
	DefaultPublicAPI = "https://api.ping.je"
	// DefaultProjectAPI is the commercial Leaflow Ping project API base URL.
	DefaultProjectAPI = "https://ping.leaflow.cloud"
	// DefaultWebBase is the canonical ping.je web frontend base URL.
	DefaultWebBase = "https://ping.je"
	// InviteURL is the ping.je node contribution page URL.
	InviteURL = "https://ping.je/account"
	// InviteText is the English invitation displayed at the end of public CLI runs.
	InviteText = "ping.je invites you to join the global probe network"
	// EnvToken is the environment variable name carrying a CI IAM scoped token.
	EnvToken = "LEAFLOW_TOKEN"
)

// Supported probe type identifiers matching the ping.je OpenAPI contract.
const (
	ProbePing           = "ping"
	ProbeContinuousPing = "continuous_ping"
	ProbeHTTP           = "http"
	ProbeTCP            = "tcp"
	ProbeDNS            = "dns"
	ProbeMTR            = "mtr"
)

// Supported HTTP dispatch pacing strategies matching the ping.je OpenAPI contract.
const (
	HTTPPacingFast = "fast"
	HTTPPacingSlow = "slow"
)

var (
	// ErrNoCredentials indicates no signed-in Leaflow credentials are available.
	ErrNoCredentials = errors.New("not logged in")
	// ErrRealtimeAuthFailed indicates the realtime WebSocket rejected the ticket.
	ErrRealtimeAuthFailed = errors.New("realtime auth failed")
)

// CallerMode describes how [Client] authenticates to the Leaflow Ping network.
type CallerMode string

const (
	// CallerAnonymous invokes the public ping.je API without a Bearer token.
	CallerAnonymous CallerMode = "anonymous"
	// CallerAccount invokes the public ping.je API with a Leaflow account token.
	CallerAccount CallerMode = "account"
	// CallerCommercial invokes the commercial project API with an IAM scoped token.
	CallerCommercial CallerMode = "project"
)

// TokenSource supplies refreshable Leaflow account and project-scoped Bearer tokens.
// The optional github.com/LeaflowNET/gping/auth.Manager implements this interface.
type TokenSource interface {
	AccountToken(ctx context.Context) (string, error)
	ForceRefreshAccountToken(ctx context.Context) (string, error)
	ScopedToken(ctx context.Context, projectID string) (string, error)
	InvalidateScopedToken()
}

// ChallengeSolver fetches and solves a verification challenge for public dispatches,
// returning the Base64 value for X-Altcha-Payload (or empty string when disabled).
type ChallengeSolver func(ctx context.Context, httpClient *http.Client, apiBase, bearerToken string, allowInsecureHTTP bool) (string, error)

// APIError captures the standard Leaflow error response envelope.
type APIError struct {
	HTTPStatus int
	Code       int
	Status     string
	Reason     string
	Message    string
	RequestID  string
	RetryDelay string
}

func (e *APIError) Error() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.HTTPStatus)
	}
	if e.Reason != "" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.HTTPStatus, e.Reason, msg)
	}
	return fmt.Sprintf("HTTP %d: %s", e.HTTPStatus, msg)
}

func parseAPIError(status int, body []byte) error {
	var env struct {
		Error struct {
			Code       int    `json:"code"`
			Status     string `json:"status"`
			Reason     string `json:"reason"`
			Message    string `json:"message"`
			RequestID  string `json:"request_id"`
			RetryDelay string `json:"retry_delay"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &env) == nil && (env.Error.Message != "" || env.Error.Reason != "") {
		return &APIError{
			HTTPStatus: status,
			Code:       env.Error.Code,
			Status:     env.Error.Status,
			Reason:     env.Error.Reason,
			Message:    env.Error.Message,
			RequestID:  env.Error.RequestID,
			RetryDelay: env.Error.RetryDelay,
		}
	}
	return &APIError{
		HTTPStatus: status,
		Message:    strings.TrimSpace(string(body)),
	}
}

// NodeLocation describes the geographic placement of a probe node.
type NodeLocation struct {
	ContinentCode *string  `json:"continent_code"`
	CountryCode   *string  `json:"country_code"`
	RegionCode    *string  `json:"region_code"`
	RegionName    *string  `json:"region_name"`
	City          *string  `json:"city"`
	Latitude      *float64 `json:"latitude"`
	Longitude     *float64 `json:"longitude"`
}

// CarrierBrief describes a carrier network attached to a probe node.
type CarrierBrief struct {
	ID          string `json:"id"`
	Code        string `json:"code"`
	DisplayName string `json:"display_name"`
	ShortName   string `json:"short_name"`
	IsPrimary   bool   `json:"is_primary"`
}

// NodeNetworkSummary describes the ASN, ISP, carriers, and protocol support of a node.
type NodeNetworkSummary struct {
	ASN                *int64         `json:"asn"`
	ISPName            *string        `json:"isp_name"`
	PrimaryCarrierCode *string        `json:"primary_carrier_code"`
	Carriers           []CarrierBrief `json:"carriers"`
	NetworkType        string         `json:"network_type"`
	SupportsIPv4       bool           `json:"supports_ipv4"`
	SupportsIPv6       bool           `json:"supports_ipv6"`
	SupportsHTTP3      bool           `json:"supports_http3"`
}

// NodeSponsor describes an optional third-party sponsor attributed to a probe node.
type NodeSponsor struct {
	Name string  `json:"name"`
	URL  *string `json:"url,omitempty"`
}

// NodeInfo describes a schedulable or listed probe node.
type NodeInfo struct {
	ID                           string             `json:"id"`
	Scope                        string             `json:"scope"`
	Name                         string             `json:"name"`
	Sponsor                      *NodeSponsor       `json:"sponsor,omitempty"`
	Location                     NodeLocation       `json:"location"`
	Network                      NodeNetworkSummary `json:"network"`
	Online                       bool               `json:"online"`
	Schedulable                  bool               `json:"schedulable"`
	AllowPrivateTargetsEffective bool               `json:"allow_private_targets_effective,omitempty"`
}

// IPMetadata holds GeoIP and ASN enrichment for an observed IP address.
type IPMetadata struct {
	IP            string   `json:"ip"`
	ContinentCode *string  `json:"continent_code"`
	CountryCode   *string  `json:"country_code"`
	RegionCode    *string  `json:"region_code"`
	RegionName    *string  `json:"region_name"`
	City          *string  `json:"city"`
	Latitude      *float64 `json:"latitude"`
	Longitude     *float64 `json:"longitude"`
	ASN           *int64   `json:"asn"`
	Org           *string  `json:"org"`
}

// PingReply represents a single ICMP echo packet inside a [PingSample].
type PingReply struct {
	Sequence int32    `json:"sequence"`
	RttMs    *float64 `json:"rtt_ms"`
	TTL      *int32   `json:"ttl"`
	Lost     bool     `json:"lost"`
}

// PingSample contains aggregated ICMP ping results from one probe node.
type PingSample struct {
	ResolvedIP     *string     `json:"resolved_ip"`
	AddressFamily  *string     `json:"address_family"`
	SentCount      int32       `json:"sent_count"`
	ReceivedCount  int32       `json:"received_count"`
	LostCount      int32       `json:"lost_count"`
	PacketLossRate float64     `json:"packet_loss_rate"`
	MinMs          *float64    `json:"min_ms"`
	AvgMs          *float64    `json:"avg_ms"`
	MaxMs          *float64    `json:"max_ms"`
	StddevMs       *float64    `json:"stddev_ms"`
	TTL            *int32      `json:"ttl"`
	Replies        []PingReply `json:"replies"`
}

// ContinuousPingSample contains one real-time continuous ping echo event.
type ContinuousPingSample struct {
	ResolvedIP    *string  `json:"resolved_ip"`
	AddressFamily *string  `json:"address_family"`
	RttMs         *float64 `json:"rtt_ms"`
	TTL           *int32   `json:"ttl"`
	Lost          bool     `json:"lost"`
}

// ContinuousPingPoint is a timestamped point in a continuous ping history ring.
type ContinuousPingPoint struct {
	TimestampMs int64    `json:"timestamp_ms"`
	RttMs       *float64 `json:"rtt_ms"`
	Lost        bool     `json:"lost"`
}

// MTRHop describes one TTL hop in an [MTRSample].
type MTRHop struct {
	Hop            int32    `json:"hop"`
	IP             *string  `json:"ip"`
	Hostname       *string  `json:"hostname"`
	SentCount      int32    `json:"sent_count"`
	ReceivedCount  int32    `json:"received_count"`
	LostCount      int32    `json:"lost_count"`
	PacketLossRate float64  `json:"packet_loss_rate"`
	LastMs         *float64 `json:"last_ms"`
	AvgMs          *float64 `json:"avg_ms"`
	MinMs          *float64 `json:"min_ms"`
	MaxMs          *float64 `json:"max_ms"`
	StddevMs       *float64 `json:"stddev_ms"`
}

// MTRSample contains hop-by-hop route trace statistics from one probe node.
type MTRSample struct {
	ResolvedIP    *string  `json:"resolved_ip"`
	AddressFamily *string  `json:"address_family"`
	Hops          []MTRHop `json:"hops"`
}

// TCPSample contains TCP handshake timing results from one probe node.
type TCPSample struct {
	ResolvedIP    *string  `json:"resolved_ip"`
	AddressFamily *string  `json:"address_family"`
	Port          int32    `json:"port"`
	Connected     bool     `json:"connected"`
	DNSMs         *float64 `json:"dns_ms"`
	ConnectMs     *float64 `json:"connect_ms"`
	TotalMs       *float64 `json:"total_ms"`
}

// DNSRecord represents a single DNS resource record.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   int64  `json:"ttl"`
	Value string `json:"value"`
}

// DNSSample contains DNS lookup results from one probe node.
type DNSSample struct {
	ResolverUsed       string      `json:"resolver_used"`
	Transport          string      `json:"transport"`
	Rcode              string      `json:"rcode"`
	QueryMs            float64     `json:"query_ms"`
	Authoritative      bool        `json:"authoritative"`
	Truncated          bool        `json:"truncated"`
	RecursionAvailable bool        `json:"recursion_available"`
	AuthenticatedData  bool        `json:"authenticated_data"`
	Answers            []DNSRecord `json:"answers"`
	Authorities        []DNSRecord `json:"authorities"`
	Additionals        []DNSRecord `json:"additionals"`
}

// HTTPHeader is a single HTTP request or response header pair.
type HTTPHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HTTPTLSInfo contains negotiated TLS metadata for an [HTTPSample].
type HTTPTLSInfo struct {
	Version         string    `json:"version"`
	CipherSuite     string    `json:"cipher_suite"`
	Subject         string    `json:"subject"`
	Issuer          string    `json:"issuer"`
	SubjectAltNames []string  `json:"subject_alt_names"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
}

// HTTPSample contains HTTP request timing breakdown and TLS details.
type HTTPSample struct {
	ResolvedIP    *string      `json:"resolved_ip"`
	AddressFamily *string      `json:"address_family"`
	FinalURL      string       `json:"final_url"`
	Protocol      string       `json:"protocol"`
	StatusCode    int32        `json:"status_code"`
	StatusText    string       `json:"status_text"`
	ContentType   string       `json:"content_type"`
	ContentLength *int64       `json:"content_length"`
	BodyBytes     int64        `json:"body_bytes"`
	RedirectCount int32        `json:"redirect_count"`
	DNSMs         *float64     `json:"dns_ms"`
	TCPMs         *float64     `json:"tcp_ms"`
	TLSMs         *float64     `json:"tls_ms"`
	TtfbMs        *float64     `json:"ttfb_ms"`
	TransferMs    *float64     `json:"transfer_ms"`
	TotalMs       *float64     `json:"total_ms"`
	Headers       []HTTPHeader `json:"headers"`
	TLS           *HTTPTLSInfo `json:"tls"`
}

// NodeSample carries one probe result (intermediate or terminal) emitted by a node.
type NodeSample struct {
	NodeID         string                `json:"node_id"`
	Sequence       int32                 `json:"sequence"`
	Terminal       bool                  `json:"terminal"`
	EmittedAt      time.Time             `json:"emitted_at"`
	Succeeded      bool                  `json:"succeeded"`
	ErrorCode      *string               `json:"error_code,omitempty"`
	ErrorMessage   *string               `json:"error_message,omitempty"`
	Ping           *PingSample           `json:"ping,omitempty"`
	ContinuousPing *ContinuousPingSample `json:"continuous_ping,omitempty"`
	MTR            *MTRSample            `json:"mtr,omitempty"`
	TCP            *TCPSample            `json:"tcp,omitempty"`
	DNS            *DNSSample            `json:"dns,omitempty"`
	HTTP           *HTTPSample           `json:"http,omitempty"`
	Series         []ContinuousPingPoint `json:"series,omitempty"`
}

// RealtimeGrant carries the WebSocket endpoint, auth ticket, and topic for a dispatch.
type RealtimeGrant struct {
	URL       string    `json:"url"`
	Ticket    string    `json:"ticket"`
	Topic     string    `json:"topic"`
	ExpiresAt time.Time `json:"expires_at"`
}

// DispatchSelector constrains which probe nodes are selected for a dispatch.
type DispatchSelector struct {
	Scopes            []string `json:"scopes,omitempty"`
	NodeIDs           []string `json:"node_ids,omitempty"`
	Continents        []string `json:"continents,omitempty"`
	Countries         []string `json:"countries,omitempty"`
	ExcludedCountries []string `json:"excluded_countries,omitempty"`
	Regions           []string `json:"regions,omitempty"`
	CarrierCodes      []string `json:"carrier_codes,omitempty"`
	SelectionStrategy string   `json:"selection_strategy,omitempty"`
	MaxNodes          int      `json:"max_nodes,omitempty"`
}

// DispatchOptions configures probe-specific execution parameters.
type DispatchOptions struct {
	IPVersion     string       `json:"ip_version,omitempty"`
	Count         int          `json:"count,omitempty"`
	IntervalMs    int          `json:"interval_ms,omitempty"`
	TimeoutMs     int          `json:"timeout_ms,omitempty"`
	PayloadBytes  *int         `json:"payload_bytes,omitempty"`
	MaxHops       int          `json:"max_hops,omitempty"`
	Cycles        int          `json:"cycles,omitempty"`
	Port          int          `json:"port,omitempty"`
	DNSRecordType string       `json:"dns_record_type,omitempty"`
	DNSTransport  string       `json:"dns_transport,omitempty"`
	DNSResolver   string       `json:"dns_resolver,omitempty"`
	DNSSEC        bool         `json:"dnssec,omitempty"`
	HTTPVersion   string       `json:"http_version,omitempty"`
	HTTPMethod    string       `json:"http_method,omitempty"`
	HTTPPacing    string       `json:"http_pacing,omitempty"`
	Referer       string       `json:"referer,omitempty"`
	UserAgent     string       `json:"user_agent,omitempty"`
	Cookie        string       `json:"cookie,omitempty"`
	MaxRedirects  *int         `json:"max_redirects,omitempty"`
	Body          string       `json:"body,omitempty"`
	ContentType   string       `json:"content_type,omitempty"`
	CustomHeaders []HTTPHeader `json:"custom_headers,omitempty"`
}

// DispatchRequest is the request payload for creating a new probe dispatch.
type DispatchRequest struct {
	ProbeType           string            `json:"probe_type"`
	Target              string            `json:"target"`
	Selector            *DispatchSelector `json:"selector,omitempty"`
	Options             *DispatchOptions  `json:"options,omitempty"`
	AllowPrivateTargets *bool             `json:"allow_private_targets,omitempty"`
	Save                *bool             `json:"save,omitempty"`
	Label               string            `json:"label,omitempty"`
}

// Dispatch is the server response returned when opening a probe dispatch.
type Dispatch struct {
	ID                       string                `json:"id"`
	ViewerID                 string                `json:"viewer_id"`
	ProbeType                string                `json:"probe_type"`
	Target                   string                `json:"target"`
	CanonicalTarget          string                `json:"canonical_target"`
	EligibleNodeCount        int                   `json:"eligible_node_count"`
	DispatchedNodeCount      int                   `json:"dispatched_node_count"`
	SelectionStrategyApplied string                `json:"selection_strategy_applied"`
	NodeIDs                  []string              `json:"node_ids"`
	Joined                   bool                  `json:"joined"`
	Saved                    bool                  `json:"saved,omitempty"`
	RunID                    *string               `json:"run_id,omitempty"`
	HeartbeatSeconds         int                   `json:"heartbeat_seconds"`
	Realtime                 RealtimeGrant         `json:"realtime"`
	Completed                *bool                 `json:"completed,omitempty"`
	Samples                  map[string]NodeSample `json:"samples,omitempty"`
	IPMetadata               map[string]IPMetadata `json:"ip_metadata,omitempty"`
}

// SamplesResponse is returned by GET /dispatches/{id}/samples.
type SamplesResponse struct {
	Active          bool                  `json:"active"`
	ProbeType       string                `json:"probe_type"`
	CanonicalTarget string                `json:"canonical_target"`
	Samples         map[string]NodeSample `json:"samples"`
	IPMetadata      map[string]IPMetadata `json:"ip_metadata"`
}

// HeartbeatResponse is returned by POST /dispatches/{id}:heartbeat.
type HeartbeatResponse struct {
	Active   bool           `json:"active"`
	Realtime *RealtimeGrant `json:"realtime,omitempty"`
}

// LiveEvent represents one decoded realtime WebSocket sample event.
type LiveEvent struct {
	Sample     NodeSample
	IPMetadata map[string]IPMetadata
}

// NodeFilter filters probe nodes returned by [Client.ListNodes].
type NodeFilter struct {
	Scopes          []string
	Online          bool
	SchedulableOnly bool
	CountryCode     string
	RegionCode      string
	ContinentCode   string
	CarrierCode     string
	ProbeType       string
	Limit           int
}

// Summary aggregates node completion counts, latency percentiles, and resolved IPs.
type Summary struct {
	Dispatched  int            `json:"dispatched"`
	Reported    int            `json:"reported"`
	Terminal    int            `json:"terminal"`
	InFlight    int            `json:"in_flight"`
	Pending     int            `json:"pending"`
	Succeeded   int            `json:"succeeded"`
	Failed      int            `json:"failed"`
	TimedOut    int            `json:"timed_out"`
	Cancelled   int            `json:"cancelled"`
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

// TotalFailed returns the combined count of nodes that reported failure or timed out.
func (s Summary) TotalFailed() int {
	return s.Failed + s.TimedOut
}

// RunResult is the finalized outcome returned by [Client.Run] and probe helpers.
type RunResult struct {
	Dispatch   *Dispatch             `json:"dispatch"`
	Nodes      map[string]NodeInfo   `json:"nodes"`
	Samples    map[string]NodeSample `json:"samples"`
	IPMetadata map[string]IPMetadata `json:"ip_metadata"`
	Summary    Summary               `json:"summary"`
	WebURL     string                `json:"web_url,omitempty"`
	Elapsed    time.Duration         `json:"elapsed_ns,omitempty"`
	Cancelled  bool                  `json:"cancelled,omitempty"`
}

// AllSucceeded reports whether every dispatched node completed successfully with no packet loss.
func (r *RunResult) AllSucceeded() bool {
	if r == nil || r.Summary.Dispatched == 0 {
		return false
	}
	if r.Dispatch != nil && r.Dispatch.ProbeType == ProbeContinuousPing {
		return r.Summary.Reported > 0 && r.Summary.AvgLossRate < 1.0
	}
	return r.Summary.Succeeded == r.Summary.Dispatched &&
		r.Summary.Failed == 0 &&
		r.Summary.TimedOut == 0 &&
		r.Summary.Cancelled == 0 &&
		r.Summary.AvgLossRate < 0.0001
}

// DerefString trims and dereferences an optional string pointer.
func DerefString(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}
