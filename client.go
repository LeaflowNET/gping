package gping

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// Client talks to either https://api.ping.je (/v1/*) or https://ping.leaflow.cloud (/api/v1/*).
// Create one with [NewClient] and pass zero or more [ClientOption] values.
type Client struct {
	BaseURL           string
	WebBaseURL        string
	Mode              CallerMode
	ProjectID         string
	StaticToken       string
	AllowInsecureHTTP bool
	Auth              TokenSource
	HTTPClient        *http.Client
	UserAgent         string
	OnStatus          func(string)
	SolveChallenge    ChallengeSolver

	anonFallback atomic.Bool
}

// ClientOption configures a [Client] constructed by [NewClient].
type ClientOption func(*Client)

// NewClient constructs a [Client] defaulting to anonymous probing against [DefaultPublicAPI].
func NewClient(opts ...ClientOption) *Client {
	c := &Client{
		BaseURL:    DefaultPublicAPI,
		WebBaseURL: DefaultWebBase,
		Mode:       CallerAnonymous,
		UserAgent:  "gping-sdk",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		if c.Mode == CallerCommercial {
			c.BaseURL = DefaultProjectAPI
		} else {
			c.BaseURL = DefaultPublicAPI
		}
	}
	if strings.TrimSpace(c.ModeString()) == "" {
		c.Mode = CallerAnonymous
	}
	return c
}

func (c *Client) ModeString() string { return string(c.Mode) }

// WithBaseURL overrides the API base URL (e.g. https://api.ping.je or https://ping.leaflow.cloud).
func WithBaseURL(baseURL string) ClientOption {
	return func(c *Client) {
		if strings.TrimSpace(baseURL) != "" {
			c.BaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
		}
	}
}

// WithWebBaseURL sets the web frontend base URL used when generating shareable probe links.
func WithWebBaseURL(webBase string) ClientOption {
	return func(c *Client) {
		c.WebBaseURL = strings.TrimRight(strings.TrimSpace(webBase), "/")
	}
}

// WithMode sets the authentication caller mode.
func WithMode(mode CallerMode) ClientOption {
	return func(c *Client) {
		c.Mode = mode
	}
}

// WithToken authenticates public API requests using a static Bearer account token.
func WithToken(token string) ClientOption {
	return func(c *Client) {
		c.StaticToken = strings.TrimSpace(token)
		if c.StaticToken != "" && c.Mode == CallerAnonymous {
			c.Mode = CallerAccount
		}
	}
}

// WithProject targets the commercial project API using a project ID and optional static scoped token.
// If token is empty, configure [WithTokenSource] (or pass a token later) to exchange scoped tokens.
func WithProject(projectID, scopedToken string) ClientOption {
	return func(c *Client) {
		c.Mode = CallerCommercial
		c.ProjectID = strings.TrimSpace(projectID)
		if strings.TrimSpace(scopedToken) != "" {
			c.StaticToken = strings.TrimSpace(scopedToken)
		}
		if c.BaseURL == DefaultPublicAPI {
			c.BaseURL = DefaultProjectAPI
		}
	}
}

// WithTokenSource wires a refreshable [TokenSource] such as *auth.Manager.
func WithTokenSource(src TokenSource) ClientOption {
	return func(c *Client) {
		c.Auth = src
		if src != nil && c.Mode == CallerAnonymous {
			c.Mode = CallerAccount
		}
	}
}

// WithHTTPClient sets the underlying HTTP client used for REST and challenge requests.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		c.HTTPClient = hc
	}
}

// WithUserAgent sets the User-Agent header sent on HTTP and WebSocket requests.
func WithUserAgent(ua string) ClientOption {
	return func(c *Client) {
		c.UserAgent = ua
	}
}

// WithStatusFunc registers a callback invoked with short lifecycle status messages
// during dispatch preparation (e.g. "Verifying session…", "Dispatching nodes…").
func WithStatusFunc(fn func(string)) ClientOption {
	return func(c *Client) {
		c.OnStatus = fn
	}
}

// WithChallengeSolver overrides the default Altcha v2 challenge solver for public dispatches.
func WithChallengeSolver(fn ChallengeSolver) ClientOption {
	return func(c *Client) {
		c.SolveChallenge = fn
	}
}

// WithAllowInsecureHTTP allows sending Bearer tokens over non-loopback plaintext http:// URLs.
func WithAllowInsecureHTTP(allow bool) ClientOption {
	return func(c *Client) {
		c.AllowInsecureHTTP = allow
	}
}

func (c *Client) apiPrefix() string {
	if c.Mode == CallerCommercial {
		return "/api/v1"
	}
	return "/v1"
}

func (c *Client) baseURL() string {
	if strings.TrimSpace(c.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	}
	if c.Mode == CallerCommercial {
		return DefaultProjectAPI
	}
	return DefaultPublicAPI
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 45 * time.Second}
}

func (c *Client) challengeSolver() ChallengeSolver {
	if c.SolveChallenge != nil {
		return c.SolveChallenge
	}
	return fetchAndSolveAltcha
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
		fullURL := c.baseURL() + path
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

// ListNodes queries available probe nodes matching the optional filter.
func (c *Client) ListNodes(ctx context.Context, f NodeFilter) ([]NodeInfo, error) {
	q := url.Values{}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	if f.Online {
		q.Set("online", "true")
	}
	if f.SchedulableOnly {
		q.Set("schedulable", "true")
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

// CreateDispatch opens a new probe dispatch. When waitSec is non-nil, the server waits up to
// *waitSec seconds synchronously before responding with collected samples.
func (c *Client) CreateDispatch(ctx context.Context, payload DispatchRequest, waitSec *int) (*Dispatch, error) {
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
	solver := c.challengeSolver()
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
		solved, err := solver(ctx, c.httpClient(), c.baseURL(), bearer, c.AllowInsecureHTTP)
		var chErr *APIError
		if errors.As(err, &chErr) && chErr.HTTPStatus == http.StatusUnauthorized && c.Mode == CallerAccount && c.Auth != nil && c.StaticToken == "" && !c.anonFallback.Load() {
			if refreshed, rErr := c.Auth.ForceRefreshAccountToken(ctx); rErr == nil && refreshed != "" {
				solved, err = solver(ctx, c.httpClient(), c.baseURL(), refreshed, c.AllowInsecureHTTP)
			}
			if errors.As(err, &chErr) && chErr.HTTPStatus == http.StatusUnauthorized {
				c.anonFallback.Store(true)
				solved, err = solver(ctx, c.httpClient(), c.baseURL(), "", c.AllowInsecureHTTP)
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

	var res Dispatch
	err := c.doJSON(ctx, http.MethodPost, path, reqBody, headers, &res)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusForbidden && c.Mode != CallerCommercial && isRetryableAltchaReason(apiErr.Reason) {
		if sErr := solveChallenge(); sErr != nil {
			return nil, sErr
		}
		res = Dispatch{}
		err = c.doJSON(ctx, http.MethodPost, path, reqBody, headers, &res)
	}
	if err != nil {
		return nil, err
	}
	return &res, nil
}

// GetDispatchSamples fetches the current server-side sample snapshot and IP metadata for a dispatch.
func (c *Client) GetDispatchSamples(ctx context.Context, dispatchID string) (*SamplesResponse, error) {
	var resp SamplesResponse
	err := c.doJSON(ctx, http.MethodGet, c.apiPrefix()+"/dispatches/"+url.PathEscape(dispatchID)+"/samples", nil, nil, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

// HeartbeatDispatch keeps the viewer lease alive and optionally renews the WebSocket ticket.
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

// CloseDispatch releases the viewer lease so active probes (like continuous_ping) stop promptly.
func (c *Client) CloseDispatch(ctx context.Context, dispatchID, viewerID string) error {
	body := map[string]any{"viewer_id": viewerID}
	return c.doJSON(ctx, http.MethodPost, c.apiPrefix()+"/dispatches/"+url.PathEscape(dispatchID)+":close", body, nil, nil)
}

// isNativeRealtimeGrant reports whether grant points to the primary Go built-in WebSocket endpoint
// (/v1/realtime/ws or /api/v1/realtime/ws), where RFC 6455 Ping/Pong renews the viewer lease automatically.
// Returns false for temporary legacy EventBus grants (DEPRECATED(eventbus-compat)).
func isNativeRealtimeGrant(grant RealtimeGrant) bool {
	raw := strings.TrimSpace(grant.URL)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return strings.Contains(raw, "/realtime/ws")
	}
	return strings.HasSuffix(u.Path, "/realtime/ws")
}

// StreamRealtime connects to the primary Go built-in WebSocket (/v1/realtime/ws or /api/v1/realtime/ws)
// and streams [LiveEvent]s.
// DEPRECATED(eventbus-compat): temporarily continues decoding legacy EventBus batch frames
// ({"type":"messages","messages":[...]}); will be removed in a future release.
func (c *Client) StreamRealtime(ctx context.Context, grant RealtimeGrant, probeType string, onSubscribed func(), onEvent func(LiveEvent)) error {
	if strings.TrimSpace(grant.URL) == "" || strings.TrimSpace(grant.Ticket) == "" {
		return errors.New("missing realtime grant")
	}
	nativeWS := isNativeRealtimeGrant(grant)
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

	var writeMu sync.Mutex
	writeJSON := func(v any, timeout time.Duration) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		return conn.WriteJSON(v)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			if nativeWS {
				_ = writeJSON(map[string]any{"type": "close"}, 300*time.Millisecond)
			}
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(500*time.Millisecond))
			_ = conn.Close()
		case <-done:
		}
	}()

	if err := writeJSON(map[string]any{"type": "authenticate", "ticket": grant.Ticket}, 8*time.Second); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	authenticated := false
	for i := 0; i < 8; i++ {
		var authReply struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		}
		if err := conn.ReadJSON(&authReply); err != nil {
			return err
		}
		switch authReply.Type {
		case "authenticated":
			authenticated = true
		case "error", "auth_error", "unauthorized":
			return fmt.Errorf("%w: %s", ErrRealtimeAuthFailed, authReply.Message)
		case "ping":
			_ = writeJSON(map[string]any{"type": "pong"}, 4*time.Second)
			continue
		case "hello", "connected", "welcome":
			continue
		default:
			return fmt.Errorf("%w: unexpected handshake frame %q (%s)", ErrRealtimeAuthFailed, authReply.Type, authReply.Message)
		}
		if authenticated {
			break
		}
	}
	if !authenticated {
		return fmt.Errorf("%w: did not receive authenticated confirmation", ErrRealtimeAuthFailed)
	}

	if err := writeJSON(map[string]any{"type": "subscribe", "topics": []string{grant.Topic}}, 8*time.Second); err != nil {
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
		events, topMeta := DecodeRealtimeFrame(probeType, raw)
		if onEvent == nil {
			continue
		}
		if len(events) == 0 && len(topMeta) > 0 {
			onEvent(LiveEvent{IPMetadata: topMeta})
			continue
		}
		for i, ev := range events {
			if i == 0 && len(topMeta) > 0 {
				merged := make(map[string]IPMetadata, len(topMeta)+len(ev.IPMetadata))
				for k, v := range topMeta {
					merged[k] = v
				}
				for k, v := range ev.IPMetadata {
					merged[k] = v
				}
				ev.IPMetadata = merged
			}
			onEvent(ev)
		}
	}
}

// DecodeRealtimeFrame decodes a single raw JSON WebSocket frame from the primary Go built-in
// /v1/realtime/ws (or /api/v1/realtime/ws) endpoint ({"type":"event","data":{...}}).
// DEPRECATED(eventbus-compat): temporarily keeps decoding legacy EventBus batch frames
// ({"type":"messages","messages":[...]}); remove after EventBus retirement.
func DecodeRealtimeFrame(fallbackProbeType string, raw []byte) ([]LiveEvent, map[string]IPMetadata) {
	var env struct {
		Type       string                `json:"type"`
		IPMetadata map[string]IPMetadata `json:"ip_metadata"`
		Data       json.RawMessage       `json:"data"`
		Messages   []struct {
			Data json.RawMessage `json:"data"`
		} `json:"messages"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return nil, nil
	}
	switch env.Type {
	case "messages":
		if len(env.Messages) == 0 {
			return nil, env.IPMetadata
		}
		out := make([]LiveEvent, 0, len(env.Messages))
		for _, item := range env.Messages {
			if len(item.Data) == 0 {
				continue
			}
			if ev, ok := decodeRealtimePayload(fallbackProbeType, item.Data); ok {
				out = append(out, ev)
			}
		}
		return out, env.IPMetadata
	case "event":
		if len(env.Data) == 0 {
			return nil, env.IPMetadata
		}
		if ev, ok := decodeRealtimePayload(fallbackProbeType, env.Data); ok {
			return []LiveEvent{ev}, env.IPMetadata
		}
		return nil, env.IPMetadata
	default:
		return nil, nil
	}
}

func decodeRealtimePayload(fallbackProbeType string, raw json.RawMessage) (LiveEvent, bool) {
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
	if err := json.Unmarshal(raw, &d); err != nil {
		return LiveEvent{}, false
	}
	meta := d.IPMetadata
	if len(d.Result) > 0 && string(d.Result) != "null" {
		var nested struct {
			IPMetadata map[string]IPMetadata `json:"ip_metadata"`
		}
		if json.Unmarshal(d.Result, &nested) == nil && len(nested.IPMetadata) > 0 {
			if meta == nil {
				meta = make(map[string]IPMetadata, len(nested.IPMetadata))
			}
			for k, v := range nested.IPMetadata {
				meta[k] = v
			}
		}
	}
	if d.NodeID == "" {
		if len(meta) > 0 {
			return LiveEvent{IPMetadata: meta}, true
		}
		return LiveEvent{}, false
	}
	emitted, _ := time.Parse(time.RFC3339Nano, d.EmittedAt)
	if emitted.IsZero() {
		emitted = time.Now().UTC()
	}
	seq := d.Sequence
	if seq == 0 {
		seq = 1
	}
	ns := NodeSample{
		NodeID:       d.NodeID,
		Sequence:     seq,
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
		case ProbePing:
			var v PingSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.Ping = &v
			}
		case ProbeContinuousPing:
			var v ContinuousPingSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.ContinuousPing = &v
			}
		case ProbeMTR:
			var v MTRSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.MTR = &v
			}
		case ProbeTCP:
			var v TCPSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.TCP = &v
			}
		case ProbeDNS:
			var v DNSSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.DNS = &v
			}
		case ProbeHTTP:
			var v HTTPSample
			if json.Unmarshal(d.Result, &v) == nil {
				ns.HTTP = &v
			}
		}
	}
	return LiveEvent{Sample: ns, IPMetadata: meta}, true
}

func isSecureBearerURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == "localhost" {
			return true
		}
		if addr, aErr := netip.ParseAddr(host); aErr == nil && addr.IsLoopback() {
			return true
		}
		return false
	default:
		return false
	}
}

func validateSafeHTTPURL(raw string, allowInsecure bool) error {
	if isSecureBearerURL(raw) {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err == nil && u.Host != "" && strings.EqualFold(u.Scheme, "http") && allowInsecure {
		return nil
	}
	return fmt.Errorf("refusing to send credentials over insecure URL %q (use https://, loopback http://, or --allow-insecure-http)", raw)
}
