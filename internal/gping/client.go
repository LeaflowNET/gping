package gping

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// CallerMode describes how gping authenticates to the Leaflow Ping network.
type CallerMode string

const (
	CallerAnonymous  CallerMode = "anonymous"
	CallerAccount    CallerMode = "account"
	CallerCommercial CallerMode = "project"
)

// APIError captures the standard Leaflow type/v1/error.yaml response envelope.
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

type NodeLocation struct {
	ContinentCode *string  `json:"continent_code"`
	CountryCode   *string  `json:"country_code"`
	RegionCode    *string  `json:"region_code"`
	RegionName    *string  `json:"region_name"`
	City          *string  `json:"city"`
	Latitude      *float64 `json:"latitude"`
	Longitude     *float64 `json:"longitude"`
}

type CarrierBrief struct {
	ID          string `json:"id"`
	Code        string `json:"code"`
	DisplayName string `json:"display_name"`
	ShortName   string `json:"short_name"`
	IsPrimary   bool   `json:"is_primary"`
}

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

type NodeInfo struct {
	ID                           string             `json:"id"`
	Scope                        string             `json:"scope"`
	Name                         string             `json:"name"`
	Location                     NodeLocation       `json:"location"`
	Network                      NodeNetworkSummary `json:"network"`
	Online                       bool               `json:"online"`
	Schedulable                  bool               `json:"schedulable"`
	AllowPrivateTargetsEffective bool               `json:"allow_private_targets_effective,omitempty"`
}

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

type PingReply struct {
	Sequence int32    `json:"sequence"`
	RttMs    *float64 `json:"rtt_ms"`
	TTL      *int32   `json:"ttl"`
	Lost     bool     `json:"lost"`
}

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

type ContinuousPingSample struct {
	ResolvedIP    *string  `json:"resolved_ip"`
	AddressFamily *string  `json:"address_family"`
	RttMs         *float64 `json:"rtt_ms"`
	TTL           *int32   `json:"ttl"`
	Lost          bool     `json:"lost"`
}

type ContinuousPingPoint struct {
	TimestampMs int64    `json:"timestamp_ms"`
	RttMs       *float64 `json:"rtt_ms"`
	Lost        bool     `json:"lost"`
}

type MtrHop struct {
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

type MtrSample struct {
	ResolvedIP    *string  `json:"resolved_ip"`
	AddressFamily *string  `json:"address_family"`
	Hops          []MtrHop `json:"hops"`
}

type TcpSample struct {
	ResolvedIP    *string  `json:"resolved_ip"`
	AddressFamily *string  `json:"address_family"`
	Port          int32    `json:"port"`
	Connected     bool     `json:"connected"`
	DNSMs         *float64 `json:"dns_ms"`
	ConnectMs     *float64 `json:"connect_ms"`
	TotalMs       *float64 `json:"total_ms"`
}

type DnsRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   int64  `json:"ttl"`
	Value string `json:"value"`
}

type DnsSample struct {
	ResolverUsed       string      `json:"resolver_used"`
	Transport          string      `json:"transport"`
	Rcode              string      `json:"rcode"`
	QueryMs            float64     `json:"query_ms"`
	Authoritative      bool        `json:"authoritative"`
	Truncated          bool        `json:"truncated"`
	RecursionAvailable bool        `json:"recursion_available"`
	AuthenticatedData  bool        `json:"authenticated_data"`
	Answers            []DnsRecord `json:"answers"`
	Authorities        []DnsRecord `json:"authorities"`
	Additionals        []DnsRecord `json:"additionals"`
}

type HttpHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type HttpTlsInfo struct {
	Version         string    `json:"version"`
	CipherSuite     string    `json:"cipher_suite"`
	Subject         string    `json:"subject"`
	Issuer          string    `json:"issuer"`
	SubjectAltNames []string  `json:"subject_alt_names"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
}

type HttpSample struct {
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
	Headers       []HttpHeader `json:"headers"`
	TLS           *HttpTlsInfo `json:"tls"`
}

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
	Mtr            *MtrSample            `json:"mtr,omitempty"`
	TCP            *TcpSample            `json:"tcp,omitempty"`
	DNS            *DnsSample            `json:"dns,omitempty"`
	HTTP           *HttpSample           `json:"http,omitempty"`
	Series         []ContinuousPingPoint `json:"series,omitempty"`
}

type RealtimeGrant struct {
	URL       string    `json:"url"`
	Ticket    string    `json:"ticket"`
	Topic     string    `json:"topic"`
	ExpiresAt time.Time `json:"expires_at"`
}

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
	Referer       string       `json:"referer,omitempty"`
	UserAgent     string       `json:"user_agent,omitempty"`
	Cookie        string       `json:"cookie,omitempty"`
	MaxRedirects  *int         `json:"max_redirects,omitempty"`
	Body          string       `json:"body,omitempty"`
	ContentType   string       `json:"content_type,omitempty"`
	CustomHeaders []HttpHeader `json:"custom_headers,omitempty"`
}

type CreateDispatchPayload struct {
	ProbeType           string            `json:"probe_type"`
	Target              string            `json:"target"`
	Selector            *DispatchSelector `json:"selector,omitempty"`
	Options             *DispatchOptions  `json:"options,omitempty"`
	AllowPrivateTargets *bool             `json:"allow_private_targets,omitempty"`
	Save                *bool             `json:"save,omitempty"`
	Label               string            `json:"label,omitempty"`
}

type DispatchResponse struct {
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

type SamplesResponse struct {
	Active          bool                  `json:"active"`
	ProbeType       string                `json:"probe_type"`
	CanonicalTarget string                `json:"canonical_target"`
	Samples         map[string]NodeSample `json:"samples"`
	IPMetadata      map[string]IPMetadata `json:"ip_metadata"`
}

type HeartbeatResponse struct {
	Active   bool           `json:"active"`
	Realtime *RealtimeGrant `json:"realtime,omitempty"`
}

type LiveEvent struct {
	Sample     NodeSample
	IPMetadata map[string]IPMetadata
}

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

// Client talks to either api.ping.je (/v1/*) or ping.leaflow.cloud (/api/v1/*).
type Client struct {
	BaseURL           string
	Mode              CallerMode
	ProjectID         string
	StaticToken       string
	AllowInsecureHTTP bool
	Auth              *AuthManager
	HTTP              *http.Client
	UserAgent         string
	OnStatus          func(string)

	anonFallback atomic.Bool
}

var errRealtimeAuthFailed = errors.New("realtime auth failed")

func (c *Client) apiPrefix() string {
	if c.Mode == CallerCommercial {
		return "/api/v1"
	}
	return "/v1"
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 45 * time.Second}
}

func (c *Client) currentBearer(ctx context.Context) (string, error) {
	if strings.TrimSpace(c.StaticToken) != "" {
		return strings.TrimSpace(c.StaticToken), nil
	}
	switch c.Mode {
	case CallerAnonymous:
		return "", nil
	case CallerAccount:
		if c.Auth == nil || c.anonFallback.Load() {
			return "", nil
		}
		tok, err := c.Auth.AccountToken(ctx)
		if errors.Is(err, ErrNoCredentials) {
			return "", nil
		}
		return tok, err
	case CallerCommercial:
		if c.Auth == nil {
			return "", ErrNoCredentials
		}
		return c.Auth.ScopedToken(ctx, c.ProjectID)
	default:
		return "", nil
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, extraHeaders map[string]string, out any) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}

	attempt := func() error {
		bearer, err := c.currentBearer(ctx)
		if err != nil {
			return err
		}
		var rdr io.Reader
		if payload != nil {
			rdr = bytes.NewReader(payload)
		}
		fullURL := strings.TrimRight(c.BaseURL, "/") + path
		if bearer != "" {
			if err := validateSafeHTTPURL(fullURL, c.AllowInsecureHTTP); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		for k, v := range extraHeaders {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		resp, err := c.httpClient().Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusNoContent {
			return nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return parseAPIError(resp.StatusCode, raw)
		}
		if out != nil && len(raw) > 0 {
			return json.Unmarshal(raw, out)
		}
		return nil
	}

	err := attempt()
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusUnauthorized && c.Auth != nil && c.StaticToken == "" && os.Getenv(EnvToken) == "" {
		switch c.Mode {
		case CallerCommercial:
			c.Auth.InvalidateScopedToken()
			return attempt()
		case CallerAccount:
			if !c.anonFallback.Load() {
				if _, rErr := c.Auth.ForceRefreshAccountToken(ctx); rErr == nil {
					if retryErr := attempt(); retryErr == nil {
						return nil
					} else if !errors.As(retryErr, &apiErr) || apiErr.HTTPStatus != http.StatusUnauthorized {
						return retryErr
					}
				}
				// Shared account token expired/revoked: gracefully fall back to anonymous public probing.
				c.anonFallback.Store(true)
				return attempt()
			}
		}
	}
	return err
}

func (c *Client) ListNodes(ctx context.Context, f NodeFilter) ([]NodeInfo, error) {
	q := url.Values{}
	if f.Limit <= 0 {
		f.Limit = 200
	}
	q.Set("limit", strconv.Itoa(f.Limit))
	if f.Online {
		q.Set("online", "true")
	}
	if f.SchedulableOnly {
		q.Set("schedulable_only", "true")
	}
	if f.CountryCode != "" {
		q.Set("country_code", strings.ToUpper(f.CountryCode))
	}
	if f.RegionCode != "" {
		q.Set("region_code", strings.ToUpper(f.RegionCode))
	}
	if f.ContinentCode != "" {
		q.Set("continent_code", strings.ToUpper(f.ContinentCode))
	}
	if f.CarrierCode != "" {
		q.Set("carrier_code", f.CarrierCode)
	}
	if f.ProbeType != "" {
		q.Set("probe_type", f.ProbeType)
	}
	if c.Mode == CallerCommercial && len(f.Scopes) > 0 {
		q.Set("scopes", strings.Join(f.Scopes, ","))
	}

	path := c.apiPrefix() + "/nodes"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var resp struct {
		Items []NodeInfo `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Items, nil
}

func (c *Client) CreateDispatch(ctx context.Context, payload CreateDispatchPayload, waitSec *int) (*DispatchResponse, error) {
	// Respect additionalProperties: false on CreatePublicDispatchRequest.
	reqBody := payload
	if c.Mode != CallerCommercial {
		reqBody.AllowPrivateTargets = nil
		reqBody.Save = nil
		reqBody.Label = ""
		if reqBody.Selector != nil {
			cp := *reqBody.Selector
			cp.Scopes = nil
			reqBody.Selector = &cp
		}
	}
	path := c.apiPrefix() + "/dispatches"
	if waitSec != nil {
		path += "?wait=" + strconv.Itoa(*waitSec)
	}

	var headers map[string]string
	solveChallenge := func() error {
		if c.Mode == CallerCommercial {
			return nil
		}
		if c.OnStatus != nil {
			c.OnStatus("Verifying session…")
		}
		bearer, err := c.currentBearer(ctx)
		if err != nil {
			return err
		}
		solved, err := fetchAndSolveAltcha(ctx, c.httpClient(), c.BaseURL, bearer, c.AllowInsecureHTTP)
		var chErr *APIError
		if errors.As(err, &chErr) && chErr.HTTPStatus == http.StatusUnauthorized && c.Mode == CallerAccount && c.Auth != nil && c.StaticToken == "" && !c.anonFallback.Load() {
			if refreshed, rErr := c.Auth.ForceRefreshAccountToken(ctx); rErr == nil && refreshed != "" {
				solved, err = fetchAndSolveAltcha(ctx, c.httpClient(), c.BaseURL, refreshed, c.AllowInsecureHTTP)
			}
			if errors.As(err, &chErr) && chErr.HTTPStatus == http.StatusUnauthorized {
				c.anonFallback.Store(true)
				solved, err = fetchAndSolveAltcha(ctx, c.httpClient(), c.BaseURL, "", c.AllowInsecureHTTP)
			}
		}
		if err != nil {
			return err
		}
		if solved != "" {
			headers = map[string]string{altchaHeaderName: solved}
		} else {
			headers = nil
		}
		return nil
	}

	if err := solveChallenge(); err != nil {
		return nil, err
	}
	if c.OnStatus != nil {
		c.OnStatus("Dispatching nodes…")
	}

	var res DispatchResponse
	err := c.doJSON(ctx, http.MethodPost, path, reqBody, headers, &res)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusForbidden && c.Mode != CallerCommercial && isRetryableAltchaReason(apiErr.Reason) {
		if sErr := solveChallenge(); sErr != nil {
			return nil, sErr
		}
		res = DispatchResponse{}
		err = c.doJSON(ctx, http.MethodPost, path, reqBody, headers, &res)
	}
	if err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) GetDispatchSamples(ctx context.Context, dispatchID string) (*SamplesResponse, error) {
	var resp SamplesResponse
	err := c.doJSON(ctx, http.MethodGet, c.apiPrefix()+"/dispatches/"+url.PathEscape(dispatchID)+"/samples", nil, nil, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) HeartbeatDispatch(ctx context.Context, dispatchID, viewerID string, renewTicket bool) (*HeartbeatResponse, error) {
	body := map[string]any{
		"viewer_id":    viewerID,
		"renew_ticket": renewTicket,
	}
	var resp HeartbeatResponse
	err := c.doJSON(ctx, http.MethodPost, c.apiPrefix()+"/dispatches/"+url.PathEscape(dispatchID)+":heartbeat", body, nil, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) CloseDispatch(ctx context.Context, dispatchID, viewerID string) error {
	body := map[string]any{"viewer_id": viewerID}
	return c.doJSON(ctx, http.MethodPost, c.apiPrefix()+"/dispatches/"+url.PathEscape(dispatchID)+":close", body, nil, nil)
}

// StreamRealtime connects to the EventBus / built-in realtime WebSocket and streams LiveEvents.
func (c *Client) StreamRealtime(ctx context.Context, grant RealtimeGrant, probeType string, onSubscribed func(), onEvent func(LiveEvent)) error {
	if strings.TrimSpace(grant.URL) == "" || strings.TrimSpace(grant.Ticket) == "" {
		return errors.New("missing realtime grant")
	}
	dialer := websocket.Dialer{HandshakeTimeout: 8 * time.Second}
	hdr := http.Header{}
	if c.UserAgent != "" {
		hdr.Set("User-Agent", c.UserAgent)
	}
	conn, _, err := dialer.DialContext(ctx, grant.URL, hdr)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetReadLimit(4 * 1024 * 1024)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(500*time.Millisecond))
			_ = conn.Close()
		case <-done:
		}
	}()

	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := conn.WriteJSON(map[string]any{"type": "authenticate", "ticket": grant.Ticket}); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	var authReply struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if err := conn.ReadJSON(&authReply); err != nil {
		return err
	}
	if authReply.Type != "authenticated" {
		return fmt.Errorf("%w: %s", errRealtimeAuthFailed, authReply.Message)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := conn.WriteJSON(map[string]any{"type": "subscribe", "topics": []string{grant.Topic}}); err != nil {
		return err
	}
	if onSubscribed != nil {
		onSubscribed()
	}

	_ = conn.SetReadDeadline(time.Time{})
	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var env struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		if json.Unmarshal(raw, &env) != nil || env.Type != "event" || len(env.Data) == 0 {
			continue
		}
		ev, ok := decodeRealtimeEvent(probeType, env.Data)
		if ok && onEvent != nil {
			onEvent(ev)
		}
	}
}

func decodeRealtimeEvent(fallbackProbeType string, raw json.RawMessage) (LiveEvent, bool) {
	var d struct {
		ProbeType    string                `json:"probe_type"`
		NodeID       string                `json:"node_id"`
		Sequence     int32                 `json:"sequence"`
		Terminal     bool                  `json:"terminal"`
		EmittedAt    string                `json:"emitted_at"`
		Succeeded    bool                  `json:"succeeded"`
		ErrorCode    *string               `json:"error_code"`
		ErrorMessage *string               `json:"error_message"`
		Result       json.RawMessage       `json:"result"`
		IPMetadata   map[string]IPMetadata `json:"ip_metadata"`
	}
	if err := json.Unmarshal(raw, &d); err != nil || d.NodeID == "" {
		return LiveEvent{}, false
	}
	emitted, _ := time.Parse(time.RFC3339Nano, d.EmittedAt)
	if emitted.IsZero() {
		emitted = time.Now().UTC()
	}
	ns := NodeSample{
		NodeID:       d.NodeID,
		Sequence:     d.Sequence,
		Terminal:     d.Terminal,
		EmittedAt:    emitted,
		Succeeded:    d.Succeeded,
		ErrorCode:    d.ErrorCode,
		ErrorMessage: d.ErrorMessage,
	}
	pt := d.ProbeType
	if pt == "" {
		pt = fallbackProbeType
	}
	if len(d.Result) > 0 && string(d.Result) != "null" {
		switch pt {
		case "ping":
			var v PingSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.Ping = &v
			}
		case "continuous_ping":
			var v ContinuousPingSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.ContinuousPing = &v
			}
		case "mtr":
			var v MtrSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.Mtr = &v
			}
		case "tcp":
			var v TcpSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.TCP = &v
			}
		case "dns":
			var v DnsSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.DNS = &v
			}
		case "http":
			var v HttpSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.HTTP = &v
			}
		}
	}
	return LiveEvent{Sample: ns, IPMetadata: d.IPMetadata}, true
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}
