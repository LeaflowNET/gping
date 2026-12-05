package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/LeaflowNET/gping"
	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"
	"gopkg.in/yaml.v3"
)

const (
	// Shared 100% with github.com/LeaflowNET/leaflow CLI so logging in once
	// via either `leaflow login` or `gping login` shares credentials across
	// leaflow, gping, ghttp, gmtr, gtcp, and gdns.
	KeyringService     = "leaflow-cli"
	DefaultIssuer      = "https://auth.leaflow.net/realms/user"
	DefaultClientID    = "leaflow-cli"
	DefaultContextName = "default"
	DefaultAccountBase = "https://account.leaflow.cloud"
	DefaultPublicAPI   = gping.DefaultPublicAPI
	DefaultProjectAPI  = gping.DefaultProjectAPI
	ScopedExchangePath = "/account/v1/projects/{projectId}/scoped-tokens"
	EnvToken           = gping.EnvToken
	loginScope         = "openid profile email iam offline_access"
	tokenExpirySkew    = 30 * time.Second
)

var (
	ErrNoCredentials    = gping.ErrNoCredentials
	ErrNoKeychain       = errors.New("no usable system keychain")
	ErrNeedProject      = errors.New("no project selected; pass --project <id> or set LEAFLOW_PROJECT")
	ErrNotAMember       = errors.New("cannot obtain a scoped token for that project; you may not be a member")
	ErrAccountTokenInCI = errors.New("this operation needs an account token, which LEAFLOW_TOKEN cannot provide; run gping login")
	ErrDiscovery        = errors.New("cannot reach login service")
	ErrLoginDenied      = errors.New("login was denied")
	ErrLoginTimeout     = errors.New("login timed out; run gping login again")
	ErrStateMismatch    = errors.New("OAuth callback state did not match")
)

// StorageMode mirrors leaflow CLI's credential_store setting (auto | keychain | file).
type StorageMode string

const (
	StorageAuto     StorageMode = "auto"
	StorageKeychain StorageMode = "keychain"
	StorageFile     StorageMode = "file"
)

// LeaflowContext matches ~/.config/leaflow/config.yaml context entries.
type LeaflowContext struct {
	Domain    string            `yaml:"domain,omitempty"`
	Endpoints map[string]string `yaml:"endpoints,omitempty"`
	Issuer    string            `yaml:"issuer,omitempty"`
	ClientID  string            `yaml:"client_id,omitempty"`
	Project   string            `yaml:"project,omitempty"`
	Account   string            `yaml:"account,omitempty"`
}

// LeaflowConfig matches ~/.config/leaflow/config.yaml byte-for-byte.
type LeaflowConfig struct {
	Current         string                     `yaml:"current"`
	CredentialStore string                     `yaml:"credential_store,omitempty"`
	Contexts        map[string]*LeaflowContext `yaml:"contexts,omitempty"`
	Output          string                     `yaml:"output,omitempty"`

	path string `yaml:"-"`
}

// Credentials matches leaflow/internal/auth.Credentials JSON schema byte-for-byte.
type Credentials struct {
	AccountToken       string    `json:"account_token,omitempty"`
	AccountExpires     time.Time `json:"account_expires"`
	RefreshToken       string    `json:"refresh_token,omitempty"`
	Account            string    `json:"account,omitempty"`
	Offline            bool      `json:"offline,omitempty"`
	AccessToken        string    `json:"access_token,omitempty"`
	AccessTokenExpires time.Time `json:"access_token_expires"`
	ProjectID          string    `json:"project_id,omitempty"`
}

// ConfigDir returns the shared Leaflow CLI configuration directory.
func ConfigDir() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("LEAFLOW_CONFIG_DIR")); dir != "" {
		return dir, nil
	}
	if dir := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); dir != "" {
		return filepath.Join(dir, "leaflow"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate home directory: %w", err)
	}
	return filepath.Join(home, ".config", "leaflow"), nil
}

// LoadConfig reads ~/.config/leaflow/config.yaml (or --config / LEAFLOW_CONFIG).
func LoadConfig(explicitPath string) (*LeaflowConfig, error) {
	path := strings.TrimSpace(explicitPath)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("LEAFLOW_CONFIG"))
	}
	explicit := path != ""
	if path == "" {
		dir, err := ConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "config.yaml")
	}

	cfg := &LeaflowConfig{
		Current:  DefaultContextName,
		Contexts: map[string]*LeaflowContext{},
		Output:   "table",
		path:     path,
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read config %s: %w", path, err)
		}
		if explicit {
			return nil, fmt.Errorf("config file not found: %s", path)
		}
	} else if len(strings.TrimSpace(string(raw))) > 0 {
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("malformed config %s: %w", path, err)
		}
		if cfg.Contexts == nil {
			cfg.Contexts = map[string]*LeaflowContext{}
		}
	}
	if cfg.Current == "" {
		cfg.Current = DefaultContextName
	}
	if name := strings.TrimSpace(os.Getenv("LEAFLOW_CONTEXT")); name != "" {
		cfg.Current = name
	}
	if store := strings.TrimSpace(os.Getenv("LEAFLOW_CREDENTIAL_STORE")); store != "" {
		cfg.CredentialStore = store
	}
	cfg.path = path
	return cfg, nil
}

func (c *LeaflowConfig) CurrentName(override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return s
	}
	if strings.TrimSpace(c.Current) != "" {
		return strings.TrimSpace(c.Current)
	}
	return DefaultContextName
}

func (c *LeaflowConfig) EditContext(name string) *LeaflowContext {
	name = c.CurrentName(name)
	if c.Contexts == nil {
		c.Contexts = map[string]*LeaflowContext{}
	}
	ctx, ok := c.Contexts[name]
	if !ok || ctx == nil {
		ctx = &LeaflowContext{}
		c.Contexts[name] = ctx
	}
	return ctx
}

// EffectiveContext returns a copy with defaults and LEAFLOW_* env overrides applied.
func (c *LeaflowConfig) EffectiveContext(overrideName, projectOverride string) *LeaflowContext {
	name := c.CurrentName(overrideName)
	var base LeaflowContext
	if stored, ok := c.Contexts[name]; ok && stored != nil {
		base = *stored
		base.Endpoints = maps.Clone(stored.Endpoints)
	}
	if base.Issuer == "" {
		base.Issuer = DefaultIssuer
	}
	if base.ClientID == "" {
		base.ClientID = DefaultClientID
	}
	if v := strings.TrimSpace(os.Getenv("LEAFLOW_DOMAIN")); v != "" {
		base.Domain = v
	}
	if v := strings.TrimSpace(os.Getenv("LEAFLOW_ISSUER")); v != "" {
		base.Issuer = v
	}
	if v := strings.TrimSpace(os.Getenv("LEAFLOW_CLIENT_ID")); v != "" {
		base.ClientID = v
	}
	if v := strings.TrimSpace(os.Getenv("LEAFLOW_PROJECT")); v != "" {
		base.Project = v
	}
	if v := strings.TrimSpace(projectOverride); v != "" {
		base.Project = v
	}
	return &base
}

// Save writes config.yaml atomically with mode 0600 (matching leaflow CLI).
func (c *LeaflowConfig) Save() error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	raw, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmp, c.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

// ResolveServiceURL resolves a service base URL respecting context endpoints & domain rewrite.
func (x *LeaflowContext) ResolveServiceURL(service, defaultURL string) string {
	if x != nil && len(x.Endpoints) > 0 {
		if u := strings.TrimSpace(x.Endpoints[service]); u != "" {
			return strings.TrimRight(u, "/")
		}
	}
	if x != nil && strings.TrimSpace(x.Domain) != "" {
		if u, err := url.Parse(defaultURL); err == nil && u.Host != "" {
			host := u.Hostname()
			port := u.Port()
			if sub, _, ok := strings.Cut(host, "."); ok && strings.HasSuffix(host, ".leaflow.cloud") {
				rewritten := sub + "." + strings.TrimPrefix(strings.TrimSpace(x.Domain), ".")
				if port != "" {
					rewritten += ":" + port
				}
				u.Host = rewritten
				return strings.TrimRight(u.String(), "/")
			}
		}
	}
	return strings.TrimRight(defaultURL, "/")
}

func ParseStorageMode(value string) (StorageMode, error) {
	switch StorageMode(strings.TrimSpace(value)) {
	case "", StorageAuto:
		return StorageAuto, nil
	case StorageKeychain:
		return StorageKeychain, nil
	case StorageFile:
		return StorageFile, nil
	default:
		return "", fmt.Errorf("unknown credential_store %q (expected auto, keychain, or file)", value)
	}
}

type keyringBackend interface {
	Get(service, user string) (string, error)
	Set(service, user, password string) error
	Delete(service, user string) error
}

type osKeyring struct{}

func (osKeyring) Get(service, user string) (string, error) { return keyring.Get(service, user) }
func (osKeyring) Set(service, user, pw string) error       { return keyring.Set(service, user, pw) }
func (osKeyring) Delete(service, user string) error        { return keyring.Delete(service, user) }

// CredentialStore reads/writes the exact same keyring + 0600 file layout as leaflow CLI.
type CredentialStore struct {
	contextName string
	dir         string
	fallback    string
	mode        StorageMode
	keyring     keyringBackend
}

// ValidateContextName rejects path traversal and control characters in leaflow context names.
func ValidateContextName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid context name %q", name)
	}
	if strings.ContainsAny(name, "/\\\x00") || strings.Contains(name, "..") || strings.TrimSpace(name) != name {
		return fmt.Errorf("invalid context name %q: must not contain path separators, whitespace, or '..'", name)
	}
	return nil
}

// isSecureBearerURL allows https:// URLs and loopback http:// URLs (localhost, 127.0.0.0/8, ::1).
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

func ValidateSafeHTTPURL(raw string, allowInsecure bool) error {
	if isSecureBearerURL(raw) {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err == nil && u.Host != "" && strings.EqualFold(u.Scheme, "http") && allowInsecure {
		return nil
	}
	return fmt.Errorf("refusing to send credentials over insecure URL %q (use https://, loopback http://, or --allow-insecure-http)", raw)
}

func NewCredentialStore(contextName string, mode StorageMode) (*CredentialStore, error) {
	if err := ValidateContextName(contextName); err != nil {
		return nil, err
	}
	dir, err := ConfigDir()
	if err != nil {
		return nil, err
	}
	return newCredentialStoreAt(dir, contextName, mode, osKeyring{}), nil
}

func newCredentialStoreAt(dir, contextName string, mode StorageMode, kr keyringBackend) *CredentialStore {
	if mode == "" {
		mode = StorageAuto
	}
	if kr == nil {
		kr = osKeyring{}
	}
	return &CredentialStore{
		contextName: contextName,
		dir:         dir,
		fallback:    filepath.Join(dir, "credentials", contextName+".json"),
		mode:        mode,
		keyring:     kr,
	}
}

func (s *CredentialStore) Load() (*Credentials, error) {
	if s.mode == StorageFile {
		return s.loadFile()
	}
	if s.mode == StorageAuto {
		// Mirror leaflow CLI: a fallback file on disk wins over any stale keychain entry.
		if creds, err := s.loadFile(); err == nil {
			return creds, nil
		} else if !errors.Is(err, ErrNoCredentials) {
			return nil, err
		}
	}
	data, err := s.keyring.Get(KeyringService, s.contextName)
	if err == nil {
		return decodeCredentials([]byte(data))
	}
	if s.mode == StorageKeychain {
		if errors.Is(err, keyring.ErrNotFound) {
			return nil, ErrNoCredentials
		}
		return nil, fmt.Errorf("%w: %v", ErrNoKeychain, err)
	}
	return nil, ErrNoCredentials
}

func (s *CredentialStore) loadFile() (*Credentials, error) {
	raw, err := os.ReadFile(s.fallback)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoCredentials
		}
		return nil, fmt.Errorf("cannot read credentials: %w", err)
	}
	return decodeCredentials(raw)
}

func decodeCredentials(raw []byte) (*Credentials, error) {
	var c Credentials
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, ErrNoCredentials
	}
	return &c, nil
}

func (s *CredentialStore) Save(creds *Credentials) error {
	data, err := json.Marshal(creds)
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	if s.mode != StorageFile {
		if err := s.keyring.Set(KeyringService, s.contextName, string(data)); err == nil {
			if rmErr := os.Remove(s.fallback); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return fmt.Errorf("saved to keychain but could not remove stale %s: %w", s.fallback, rmErr)
			}
			return nil
		} else if s.mode == StorageKeychain {
			return fmt.Errorf("%w: %v", ErrNoKeychain, err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.fallback), 0o700); err != nil {
		return fmt.Errorf("create credentials dir: %w", err)
	}
	tmp := s.fallback + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write credentials file: %w", err)
	}
	if err := os.Rename(tmp, s.fallback); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename credentials file: %w", err)
	}
	// Never leave a stale keychain entry beside the fallback file.
	if err := s.keyring.Delete(KeyringService, s.contextName); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		if _, getErr := s.keyring.Get(KeyringService, s.contextName); getErr == nil {
			return fmt.Errorf("saved to %s but could not remove previous keychain entry: %w", s.fallback, err)
		}
	}
	return nil
}

func (s *CredentialStore) Clear() error {
	_ = s.keyring.Delete(KeyringService, s.contextName)
	if err := os.Remove(s.fallback); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove credentials file: %w", err)
	}
	return nil
}

func (s *CredentialStore) BackendName() string {
	if _, err := os.Stat(s.fallback); err == nil {
		return "file (" + s.fallback + ")"
	}
	if s.mode == StorageFile {
		return "file"
	}
	return "keychain (" + KeyringService + ")"
}

type oidcEndpoints struct {
	Authorize string `json:"authorization_endpoint"`
	Device    string `json:"device_authorization_endpoint"`
	Token     string `json:"token_endpoint"`
	Revoke    string `json:"revocation_endpoint"`
}

type oidcTokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int    `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// DeviceCode mirrors RFC 8628 device authorization responses.
type DeviceCode struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	CompleteURI     string `json:"verification_uri_complete"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type pkceProof struct {
	verifier  string
	challenge string
	state     string
}

func newPKCE() (*pkceProof, error) {
	verifier, err := randomURLString(32)
	if err != nil {
		return nil, err
	}
	state, err := randomURLString(16)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(verifier))
	return &pkceProof{
		verifier:  verifier,
		challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
		state:     state,
	}, nil
}

func randomURLString(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Manager handles optional account tokens, IAM project scoped tokens,
// PKCE browser login, headless Device Authorization Grant, and logout revocation.
type Manager struct {
	cfg               *LeaflowConfig
	eff               *LeaflowContext
	contextName       string
	store             *CredentialStore
	httpClient        *http.Client
	AllowInsecureHTTP bool

	mu         sync.Mutex
	discovered *oidcEndpoints
}

func NewManager(cfg *LeaflowConfig, contextOverride, projectOverride string, client *http.Client) (*Manager, error) {
	name := cfg.CurrentName(contextOverride)
	if err := ValidateContextName(name); err != nil {
		return nil, err
	}
	mode, err := ParseStorageMode(cfg.CredentialStore)
	if err != nil {
		return nil, err
	}
	store, err := NewCredentialStore(name, mode)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Manager{
		cfg:         cfg,
		eff:         cfg.EffectiveContext(contextOverride, projectOverride),
		contextName: name,
		store:       store,
		httpClient:  client,
	}, nil
}

func isTokenUsable(tok string, exp time.Time) bool {
	if strings.TrimSpace(tok) == "" {
		return false
	}
	if exp.IsZero() {
		return true
	}
	return time.Now().Add(tokenExpirySkew).Before(exp)
}

func (m *Manager) lock(ctx context.Context) func() {
	if m.store.dir == "" {
		return func() {}
	}
	_ = os.MkdirAll(m.store.dir, 0o700)
	fl := flock.New(filepath.Join(m.store.dir, "renew."+m.contextName+".lock"))
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if ok, err := fl.TryLockContext(waitCtx, 100*time.Millisecond); err != nil || !ok {
		return func() {}
	}
	return func() { _ = fl.Unlock() }
}

func (m *Manager) discover(ctx context.Context) (*oidcEndpoints, error) {
	m.mu.Lock()
	if m.discovered != nil {
		ep := m.discovered
		m.mu.Unlock()
		return ep, nil
	}
	m.mu.Unlock()

	if err := ValidateSafeHTTPURL(m.eff.Issuer, m.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	u := strings.TrimRight(m.eff.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w %s: %v", ErrDiscovery, m.eff.Issuer, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s returned HTTP %d", ErrDiscovery, m.eff.Issuer, resp.StatusCode)
	}
	var ep oidcEndpoints
	if err := json.NewDecoder(resp.Body).Decode(&ep); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	if ep.Authorize == "" && ep.Token != "" {
		ep.Authorize = strings.TrimSuffix(ep.Token, "/token") + "/auth"
	}
	for _, rawEP := range []string{ep.Authorize, ep.Token, ep.Device, ep.Revoke} {
		if strings.TrimSpace(rawEP) == "" {
			continue
		}
		if err := ValidateSafeHTTPURL(rawEP, m.AllowInsecureHTTP); err != nil {
			return nil, fmt.Errorf("%w: invalid endpoint: %v", ErrDiscovery, err)
		}
	}
	m.mu.Lock()
	m.discovered = &ep
	m.mu.Unlock()
	return &ep, nil
}

func (m *Manager) postForm(ctx context.Context, endpoint string, form url.Values) (*oidcTokenResponse, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	defer resp.Body.Close()
	var tr oidcTokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("%w: unreadable reply (HTTP %d)", ErrDiscovery, resp.StatusCode)
	}
	return &tr, resp.StatusCode, nil
}

// AccountToken returns a usable Keycloak account token, auto-refreshing under flock if expired.
func (m *Manager) AccountToken(ctx context.Context) (string, error) {
	return m.accountToken(ctx, false)
}

// ForceRefreshAccountToken forces a refresh_token exchange (e.g. after an HTTP 401 from publicapi).
func (m *Manager) ForceRefreshAccountToken(ctx context.Context) (string, error) {
	return m.accountToken(ctx, true)
}

func (m *Manager) accountToken(ctx context.Context, forceRefresh bool) (string, error) {
	if os.Getenv(EnvToken) != "" {
		return "", ErrAccountTokenInCI
	}
	creds, err := m.store.Load()
	if err != nil {
		return "", err
	}
	prevToken := creds.AccountToken
	if !forceRefresh && isTokenUsable(creds.AccountToken, creds.AccountExpires) {
		return creds.AccountToken, nil
	}
	if creds.RefreshToken == "" {
		return "", ErrNoCredentials
	}
	unlock := m.lock(ctx)
	defer unlock()
	creds, err = m.store.Load()
	if err != nil {
		return "", err
	}
	if (!forceRefresh || creds.AccountToken != prevToken) && isTokenUsable(creds.AccountToken, creds.AccountExpires) {
		return creds.AccountToken, nil
	}
	ep, err := m.discover(ctx)
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {creds.RefreshToken},
		"client_id":     {m.eff.ClientID},
	}
	res, _, err := m.postForm(ctx, ep.Token, form)
	if err != nil {
		return "", err
	}
	if res.Error != "" || res.AccessToken == "" {
		return "", ErrNoCredentials
	}
	creds.AccountToken = res.AccessToken
	if res.ExpiresIn > 0 {
		creds.AccountExpires = time.Now().Add(time.Duration(res.ExpiresIn) * time.Second)
	}
	if res.RefreshToken != "" {
		creds.RefreshToken = res.RefreshToken
		creds.Offline = isOfflineToken(res.RefreshToken)
	}
	if sub := ReadJWTSubject(res.AccessToken); sub != "" {
		creds.Account = sub
	}
	if err := m.store.Save(creds); err != nil {
		return "", err
	}
	return creds.AccountToken, nil
}

// ScopedToken returns an IAM project-scoped token (using LEAFLOW_TOKEN in CI if set).
func (m *Manager) ScopedToken(ctx context.Context, projectID string) (string, error) {
	if envTok := strings.TrimSpace(os.Getenv(EnvToken)); envTok != "" {
		return envTok, nil
	}
	pid := strings.TrimSpace(projectID)
	if pid == "" {
		pid = m.eff.Project
	}
	if pid == "" {
		return "", ErrNeedProject
	}
	creds, err := m.store.Load()
	if err != nil {
		return "", err
	}
	if creds.ProjectID == pid && isTokenUsable(creds.AccessToken, creds.AccessTokenExpires) {
		return creds.AccessToken, nil
	}
	accountTok, err := m.AccountToken(ctx)
	if err != nil {
		return "", err
	}
	// Reload after potential refresh so we don't clobber rotated refresh token.
	creds, err = m.store.Load()
	if err != nil {
		return "", err
	}
	base := m.eff.ResolveServiceURL("account", DefaultAccountBase)
	target := base + strings.ReplaceAll(ScopedExchangePath, "{projectId}", url.PathEscape(pid))
	if err := ValidateSafeHTTPURL(target, m.AllowInsecureHTTP); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+accountTok)
	req.Header.Set("Accept", "application/json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("scoped token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		switch resp.StatusCode {
		case http.StatusForbidden, http.StatusNotFound:
			return "", fmt.Errorf("%w: %s", ErrNotAMember, pid)
		case http.StatusUnauthorized:
			return "", ErrNoCredentials
		default:
			return "", fmt.Errorf("scoped token exchange failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
		ExpiresIn int64     `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("decode scoped token response: %w", err)
	}
	exp := out.ExpiresAt
	if exp.IsZero() && out.ExpiresIn > 0 {
		exp = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	creds.AccessToken = out.Token
	creds.AccessTokenExpires = exp
	creds.ProjectID = pid
	if err := m.store.Save(creds); err != nil {
		return "", err
	}
	return out.Token, nil
}

// InvalidateScopedToken clears only the cached IAM project token (never the account token).
func (m *Manager) InvalidateScopedToken() {
	creds, err := m.store.Load()
	if err != nil {
		return
	}
	creds.AccessToken = ""
	creds.ProjectID = ""
	creds.AccessTokenExpires = time.Time{}
	_ = m.store.Save(creds)
}

// LoginPKCE executes RFC 8252 loopback OAuth 2.0 Authorization Code + PKCE S256 login.
func (m *Manager) LoginPKCE(ctx context.Context, onURL func(string)) (*Credentials, error) {
	ep, err := m.discover(ctx)
	if err != nil {
		return nil, err
	}
	proof, err := newPKCE()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback callback: %w", err)
	}
	redirectURI := "http://" + ln.Addr().String() + "/callback"

	parsedAuth, err := url.Parse(ep.Authorize)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid authorization endpoint: %v", ErrDiscovery, err)
	}
	aq := parsedAuth.Query()
	aq.Set("client_id", m.eff.ClientID)
	aq.Set("response_type", "code")
	aq.Set("redirect_uri", redirectURI)
	aq.Set("scope", loginScope)
	aq.Set("state", proof.state)
	aq.Set("code_challenge", proof.challenge)
	aq.Set("code_challenge_method", "S256")
	parsedAuth.RawQuery = aq.Encode()
	authURL := parsedAuth.String()

	type cbRes struct {
		code string
		err  error
	}
	ch := make(chan cbRes, 1)
	deliver := func(r cbRes) {
		select {
		case ch <- r:
		default:
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		rq := r.URL.Query()
		if e := rq.Get("error"); e != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, resultHTML("Sign-in failed", "You can close this tab and return to the terminal."))
			deliver(cbRes{err: fmt.Errorf("%w: %s %s", ErrLoginDenied, e, rq.Get("error_description"))})
			return
		}
		if subtle.ConstantTimeCompare([]byte(rq.Get("state")), []byte(proof.state)) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, resultHTML("Sign-in failed", "Callback state mismatch."))
			deliver(cbRes{err: ErrStateMismatch})
			return
		}
		code := strings.TrimSpace(rq.Get("code"))
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, resultHTML("Sign-in failed", "Missing authorization code."))
			deliver(cbRes{err: fmt.Errorf("%w: missing authorization code", ErrLoginDenied)})
			return
		}
		_, _ = io.WriteString(w, resultHTML("Signed in to Leaflow", "Shared across leaflow, gping, ghttp, gmtr, gtcp, and gdns. You can close this tab."))
		deliver(cbRes{code: code})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			deliver(cbRes{err: sErr})
		}
	}()
	defer func() {
		sdCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sdCtx)
	}()

	if onURL != nil {
		onURL(authURL)
	}

	var got cbRes
	select {
	case got = <-ch:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if got.err != nil {
		return nil, got.err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {got.code},
		"redirect_uri":  {redirectURI},
		"client_id":     {m.eff.ClientID},
		"code_verifier": {proof.verifier},
	}
	res, _, err := m.postForm(ctx, ep.Token, form)
	if err != nil {
		return nil, err
	}
	if res.Error != "" || res.AccessToken == "" {
		return nil, fmt.Errorf("%w: %s %s", ErrLoginDenied, res.Error, res.ErrorDescription)
	}
	return m.persistLogin(res)
}

// LoginDevice executes RFC 8628 Device Authorization Grant with PKCE S256 (for SSH / headless hosts).
func (m *Manager) LoginDevice(ctx context.Context, onCode func(*DeviceCode)) (*Credentials, error) {
	ep, err := m.discover(ctx)
	if err != nil {
		return nil, err
	}
	if ep.Device == "" {
		return nil, fmt.Errorf("%w: realm does not publish device_authorization_endpoint", ErrDiscovery)
	}
	proof, err := newPKCE()
	if err != nil {
		return nil, err
	}
	startForm := url.Values{
		"client_id":             {m.eff.ClientID},
		"scope":                 {loginScope},
		"code_challenge":        {proof.challenge},
		"code_challenge_method": {"S256"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.Device, strings.NewReader(startForm.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var failed oidcTokenResponse
		_ = json.NewDecoder(resp.Body).Decode(&failed)
		return nil, fmt.Errorf("%w: device flow returned HTTP %d %s %s", ErrDiscovery, resp.StatusCode, failed.Error, failed.ErrorDescription)
	}
	var dc DeviceCode
	if err := json.NewDecoder(resp.Body).Decode(&dc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	if dc.Interval <= 0 {
		dc.Interval = 5
	}
	if dc.ExpiresIn <= 0 {
		dc.ExpiresIn = 300
	}
	if onCode != nil {
		onCode(&dc)
	}

	interval := time.Duration(dc.Interval) * time.Second
	deadline := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	pollForm := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code":   {dc.DeviceCode},
		"client_id":     {m.eff.ClientID},
		"code_verifier": {proof.verifier},
	}
	for {
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if time.Now().After(deadline) {
			return nil, ErrLoginTimeout
		}
		res, _, err := m.postForm(ctx, ep.Token, pollForm)
		if err != nil {
			return nil, err
		}
		switch res.Error {
		case "":
			return m.persistLogin(res)
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied":
			return nil, ErrLoginDenied
		case "expired_token":
			return nil, ErrLoginTimeout
		default:
			return nil, fmt.Errorf("%w: %s %s", ErrDiscovery, res.Error, res.ErrorDescription)
		}
	}
}

func (m *Manager) persistLogin(res *oidcTokenResponse) (*Credentials, error) {
	acct := ReadJWTSubject(res.AccessToken)
	creds := &Credentials{
		AccountToken:   res.AccessToken,
		AccountExpires: time.Now().Add(time.Duration(res.ExpiresIn) * time.Second),
		RefreshToken:   res.RefreshToken,
		Account:        acct,
		Offline:        isOfflineToken(res.RefreshToken),
	}
	if err := m.store.Save(creds); err != nil {
		return nil, err
	}
	if acct != "" {
		m.cfg.EditContext(m.contextName).Account = acct
		_ = m.cfg.Save()
	}
	return creds, nil
}

// Logout revokes the refresh token (RFC 7009, best-effort) and clears both keyring and file copies.
func (m *Manager) Logout(ctx context.Context) error {
	if creds, err := m.store.Load(); err == nil && creds.RefreshToken != "" {
		revCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if ep, dErr := m.discover(revCtx); dErr == nil && ep.Revoke != "" {
			form := url.Values{
				"client_id":       {m.eff.ClientID},
				"token":           {creds.RefreshToken},
				"token_type_hint": {"refresh_token"},
			}
			req, rErr := http.NewRequestWithContext(revCtx, http.MethodPost, ep.Revoke, strings.NewReader(form.Encode()))
			if rErr == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if resp, doErr := m.httpClient.Do(req); doErr == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}
	if stored, ok := m.cfg.Contexts[m.contextName]; ok && stored != nil && stored.Account != "" {
		stored.Account = ""
		_ = m.cfg.Save()
	}
	return m.store.Clear()
}

func (m *Manager) LoadSnapshot() (*Credentials, error) {
	return m.store.Load()
}

func ReadJWTSubject(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
		Subject           string `json:"sub"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	switch {
	case claims.Email != "":
		return claims.Email
	case claims.PreferredUsername != "":
		return claims.PreferredUsername
	default:
		return claims.Subject
	}
}

func isOfflineToken(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Type string `json:"typ"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return false
	}
	return strings.EqualFold(claims.Type, "Offline")
}

func IsHeadlessEnv() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" || os.Getenv("SSH_TTY") != "" {
		return true
	}
	if runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return true
	}
	return false
}

func OpenBrowser(target string) {
	if !isSecureBearerURL(target) {
		return
	}
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler"}
	default:
		cmd = "xdg-open"
	}
	_ = exec.Command(cmd, append(args, target)...).Start()
}

func resultHTML(title, detail string) string {
	escTitle := html.EscapeString(title)
	escDetail := html.EscapeString(detail)
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>` + escTitle +
		`</title><style>body{font:15px/1.6 system-ui,-apple-system,sans-serif;margin:18vh auto;max-width:28rem;text-align:center;color:#111}h1{font-size:1.25rem;font-weight:600;margin-bottom:.4rem}p{color:#555}</style></head><body><h1>` +
		escTitle + `</h1><p>` + escDetail + `</p></body></html>`
}

var _ gping.TokenSource = (*Manager)(nil)

// ContextName returns the active Leaflow configuration context name.
func (m *Manager) ContextName() string { return m.contextName }

// Effective returns the resolved context settings (issuer, client ID, project, endpoints).
func (m *Manager) Effective() *LeaflowContext { return m.eff }

// BackendName reports which credential store backend is active ("keychain" or "file").
func (m *Manager) BackendName() string { return m.store.BackendName() }

// Path returns the resolved filesystem path backing this config file.
func (c *LeaflowConfig) Path() string { return c.path }
