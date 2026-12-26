package pii

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yetone/magpie/internal/appdir"
	"github.com/yetone/magpie/internal/filememo"
	"github.com/yetone/magpie/internal/netguard"
	"github.com/yetone/magpie/internal/pii/guard"
	"github.com/yetone/magpie/internal/redact"
	"github.com/yetone/magpie/internal/settings"
)

// Remote masking delegates Settings → Privacy & Security's model inference to
// another magpie over the local network (or over HTTPS), so a low-powered host
// can use a stronger machine's GPU/NPU without downloading local weights
// (#5472, #3578).
//
// Security and failure boundaries:
//   - Plaintext HTTP is allowed only for loopback or private/LAN/Tailscale
//     addresses (never public internet IPs or Clash/TUN FakeIP 198.18.0.0/15),
//     enforced both at validation time and at dial time with pinned IPs to
//     prevent DNS-rebinding exfiltration.
//   - Non-loopback endpoints require a gateway API key (Bearer token).
//   - Redirects and outbound HTTP proxies are disabled so PII and keys never
//     follow a redirect or leave through an external proxy.
//   - When the user explicitly enables the remote model (settings.RedactModel),
//     transport/auth/server/span errors fail closed via masking's strict mode
//     rather than silently passing unmasked text.

const (
	// RemoteStatusPath is the gateway endpoint reporting remote PII server
	// readiness and hardware/model metadata.
	RemoteStatusPath = "/v1/magpie/pii/status"
	// RemoteFindPath is the gateway endpoint running PII detection on texts.
	RemoteFindPath = "/v1/magpie/pii/find"

	// RemoteHopHeader marks a remote PII call so servers never chain hops.
	RemoteHopHeader = "X-Magpie-PII-Hop"

	remoteMaxRespBytes   = 8 << 20
	remoteMaxConcurrency = 4
	remoteFailLimit      = 2
)

var (
	remoteDialTimeout  = 5 * time.Second
	remoteFindTimeout  = 12 * time.Second
	remoteProbeTimeout = 5 * time.Second
	remoteRetryAfter   = 15 * time.Second

	// remoteLookupIP resolves hostnames for http:// remote PII endpoints; a
	// var for DNS-rebinding tests.
	remoteLookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}

	// remoteSettings reads the active remote PII settings; a var for tests.
	remoteSettings = func() RemoteConfig {
		st := settings.Shared()
		return RemoteConfig{
			URL:   st.RedactModelRemoteURL,
			Key:   st.RedactModelRemoteKey,
			Model: st.RedactModelRemoteModel,
		}
	}
)

// RemoteConfig configures a remote magpie PII server.
type RemoteConfig struct {
	URL   string
	Key   string
	Model string
}

// RemoteFindRequest is the JSON request body for POST /v1/magpie/pii/find.
type RemoteFindRequest struct {
	Texts []string `json:"texts"`
	Model string   `json:"model,omitempty"`
}

// RemoteFindResponse is the JSON response body for POST /v1/magpie/pii/find.
type RemoteFindResponse struct {
	Model      string           `json:"model"`
	Name       string           `json:"name,omitempty"`
	Generation string           `json:"generation,omitempty"`
	Device     string           `json:"device,omitempty"`
	Via        string           `json:"via,omitempty"`
	GPU        bool             `json:"gpu,omitempty"`
	NPU        bool             `json:"npu,omitempty"`
	MinScore   float64          `json:"minScore,omitempty"`
	Spans      [][]redact.Found `json:"spans"`
}

// RemoteStatusResponse is the JSON response body for GET /v1/magpie/pii/status.
type RemoteStatusResponse struct {
	Model      string   `json:"model"`
	Name       string   `json:"name,omitempty"`
	Generation string   `json:"generation,omitempty"`
	Installed  bool     `json:"installed"`
	Running    bool     `json:"running,omitempty"`
	Loading    bool     `json:"loading,omitempty"`
	Device     string   `json:"device,omitempty"`
	Via        string   `json:"via,omitempty"`
	GPU        bool     `json:"gpu,omitempty"`
	NPU        bool     `json:"npu,omitempty"`
	MinScore   float64  `json:"minScore,omitempty"`
	Models     []string `json:"models,omitempty"`
	Failed     string   `json:"failed,omitempty"`
}

// ValidateRemote checks and normalizes cfg. Plaintext HTTP is restricted to
// loopback or private/LAN/Tailscale addresses, and non-loopback endpoints
// require an API key.
func ValidateRemote(cfg RemoteConfig) (RemoteConfig, error) {
	cfg.URL = strings.TrimSpace(cfg.URL)
	cfg.Key = strings.TrimSpace(cfg.Key)
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.URL == "" {
		return RemoteConfig{}, errors.New("remote masking server URL is required")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || !u.IsAbs() {
		return RemoteConfig{}, errors.New("remote masking server URL must be a valid http:// or https:// URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return RemoteConfig{}, errors.New("remote masking server URL must use http:// or https://")
	}
	if u.User != nil {
		return RemoteConfig{}, errors.New("remote masking server URL must not include a username or password")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return RemoteConfig{}, errors.New("remote masking server URL must not include a query or fragment")
	}
	host := u.Hostname()
	if host == "" {
		return RemoteConfig{}, errors.New("remote masking server URL must include a host")
	}
	u.Scheme = scheme
	p := strings.TrimRight(u.Path, "/")
	for _, suffix := range []string{RemoteFindPath, RemoteStatusPath} {
		if strings.HasSuffix(p, suffix) {
			p = strings.TrimRight(strings.TrimSuffix(p, suffix), "/")
			break
		}
	}
	u.Path = p
	u.RawPath = ""
	cfg.URL = u.String()

	if !validRemoteModelID(cfg.Model) {
		return RemoteConfig{}, fmt.Errorf("invalid remote masking model %q", cfg.Model)
	}

	loopback := isLoopbackHost(host)
	if scheme == "http" {
		if ip, err := netip.ParseAddr(host); err == nil {
			if !remoteLocalAddr(ip) {
				return RemoteConfig{}, errors.New("http:// remote masking server must be a loopback or private/LAN address; use https:// for public hosts")
			}
		}
	}
	if !loopback && cfg.Key == "" {
		return RemoteConfig{}, errors.New("an API key is required for a non-loopback remote masking server")
	}
	return cfg, nil
}

func validRemoteModelID(id string) bool {
	if id == "" || id == PrivacyFilter || id == AstrLinkGuard {
		return true
	}
	if id == Remote {
		return false
	}
	return strings.HasPrefix(id, externalPrefix)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

// remoteLocalAddr reports whether a is a loopback, RFC 1918, ULA, CGNAT/Tailscale,
// or link-local unicast address safe for plaintext LAN PII traffic — never a
// public internet IP, FakeIP (198.18.0.0/15), unspecified, or multicast IP.
func remoteLocalAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if netguard.Public(a) || netguard.FakeIP(a) {
		return false
	}
	// Restrict strictly to loopback, RFC 1918/ULA private, link-local unicast,
	// or CGNAT/Tailscale (100.64.0.0/10); exclude documentation/reserved ranges.
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || tailscaleCGNAT.Contains(a)
}

var tailscaleCGNAT = netip.MustParsePrefix("100.64.0.0/10")

// remoteLocalDialContext resolves host and dials only pinned local/LAN/Tailscale
// addresses, refusing public IPs and FakeIP answers to block DNS rebinding.
func remoteLocalDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: remoteDialTimeout, KeepAlive: 30 * time.Second}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !remoteLocalAddr(ip) {
			return nil, errors.New("refused plaintext HTTP connection to a non-local address")
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}
	ips, err := remoteLookupIP(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolving remote masking server failed")
	}
	var allowed []netip.Addr
	for _, raw := range ips {
		ip := raw.Unmap()
		if netguard.LoonPaired(ip, ips) || netguard.FakePaired(ip, ips) {
			continue
		}
		if !remoteLocalAddr(ip) {
			return nil, errors.New("refused plaintext HTTP connection: host resolved to a non-local or fake-IP address")
		}
		allowed = append(allowed, ip)
	}
	if len(allowed) == 0 {
		return nil, errors.New("refused plaintext HTTP connection: no local address resolved")
	}
	var lastErr error
	for _, ip := range allowed {
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

func newRemoteHTTPClient(scheme string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil, // never route PII or LAN keys through an outbound HTTP proxy
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   remoteDialTimeout,
		ResponseHeaderTimeout: timeout,
	}
	if scheme == "http" {
		tr.DialContext = remoteLocalDialContext
	} else {
		tr.DialContext = (&net.Dialer{Timeout: remoteDialTimeout, KeepAlive: 30 * time.Second}).DialContext
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

var (
	remoteClientMu     sync.Mutex
	remoteHTTPClient   *http.Client
	remoteHTTPSClient  *http.Client
	remoteClientWindow time.Duration
)

func remoteClient(scheme string, timeout time.Duration) *http.Client {
	// Reuse pooled clients for the standard find timeout; use a fresh client
	// if tests override remoteFindTimeout or for probes with custom timeouts.
	if timeout != remoteFindTimeout {
		return newRemoteHTTPClient(scheme, timeout)
	}
	remoteClientMu.Lock()
	defer remoteClientMu.Unlock()
	if remoteClientWindow != timeout {
		remoteHTTPClient = newRemoteHTTPClient("http", timeout)
		remoteHTTPSClient = newRemoteHTTPClient("https", timeout)
		remoteClientWindow = timeout
	}
	if scheme == "http" {
		return remoteHTTPClient
	}
	return remoteHTTPSClient
}

// remoteSrv holds observed remote server state, failure backoff, and the
// active backend (rebuilt whenever endpoint or server model generation changes).
var remoteSrv = struct {
	mu          sync.Mutex
	configKey   string // url + "\x00" + reqModel
	observed    RemoteStatusResponse
	hasObserved bool
	running     bool
	failed      string
	lastErr     error
	fails       int
	retryAt     time.Time

	cacheKey string
	bk       *backend
}{}

func remoteConfig() (RemoteConfig, error) {
	return ValidateRemote(remoteSettings())
}

func remoteHostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}

func remoteKeyFor(cfg RemoteConfig, obsModel, obsGen string) string {
	sum := sha256.Sum256([]byte(cfg.URL + "\x00" + cfg.Model + "\x00" + obsModel + "\x00" + obsGen))
	return hex.EncodeToString(sum[:8])
}

func remoteBackendFor(cfg RemoteConfig) *backend {
	cfgKey := cfg.URL + "\x00" + cfg.Model
	remoteSrv.mu.Lock()
	defer remoteSrv.mu.Unlock()
	if remoteSrv.configKey != cfgKey {
		remoteSrv.configKey = cfgKey
		remoteSrv.observed = RemoteStatusResponse{}
		remoteSrv.hasObserved = false
		remoteSrv.running = false
		remoteSrv.failed = ""
		remoteSrv.lastErr = nil
		remoteSrv.fails = 0
		remoteSrv.retryAt = time.Time{}
	}
	ck := remoteKeyFor(cfg, remoteSrv.observed.Model, remoteSrv.observed.Generation)
	if remoteSrv.bk != nil && remoteSrv.cacheKey == ck {
		return remoteSrv.bk
	}
	cacheFile := filepath.Join(appdir.Cache(), "remote-privacy", "found-"+ck+".bin")
	bk := &backend{
		turn:     make(chan struct{}, remoteMaxConcurrency),
		waiting:  new(atomic.Int32),
		cache:    newLRU(foundMax),
		disk:     new(diskState),
		path:     func() string { return cacheFile },
		heldBack: remoteHeldBack,
		chunk:    chunkSize,
	}
	remoteSrv.cacheKey = ck
	remoteSrv.bk = bk
	return bk
}

func remoteHeldBack() error {
	remoteSrv.mu.Lock()
	defer remoteSrv.mu.Unlock()
	if remoteSrv.lastErr != nil && time.Now().Before(remoteSrv.retryAt) {
		return remoteSrv.lastErr
	}
	return nil
}

func noteRemoteFailure(cfgKey string, err error) {
	remoteSrv.mu.Lock()
	defer remoteSrv.mu.Unlock()
	if remoteSrv.configKey != "" && remoteSrv.configKey != cfgKey {
		return
	}
	remoteSrv.configKey = cfgKey
	remoteSrv.running = false
	remoteSrv.failed = err.Error()
	remoteSrv.fails++
	if remoteSrv.fails >= remoteFailLimit {
		remoteSrv.lastErr = err
		remoteSrv.retryAt = time.Now().Add(remoteRetryAfter)
	}
}

func noteRemoteSuccess(cfgKey string, obs RemoteStatusResponse) {
	remoteSrv.mu.Lock()
	defer remoteSrv.mu.Unlock()
	if remoteSrv.configKey != "" && remoteSrv.configKey != cfgKey {
		return
	}
	changed := remoteSrv.hasObserved && (remoteSrv.observed.Model != obs.Model || remoteSrv.observed.Generation != obs.Generation)
	remoteSrv.configKey = cfgKey
	remoteSrv.observed = obs
	remoteSrv.hasObserved = true
	remoteSrv.running = true
	remoteSrv.failed = ""
	remoteSrv.lastErr = nil
	remoteSrv.fails = 0
	remoteSrv.retryAt = time.Time{}
	if changed {
		// Next request builds a cache isolated to the new server model/generation.
		remoteSrv.bk = nil
		remoteSrv.cacheKey = ""
	}
}

func resetRemoteState() {
	remoteSrv.mu.Lock()
	remoteSrv.configKey = ""
	remoteSrv.observed = RemoteStatusResponse{}
	remoteSrv.hasObserved = false
	remoteSrv.running = false
	remoteSrv.failed = ""
	remoteSrv.lastErr = nil
	remoteSrv.fails = 0
	remoteSrv.retryAt = time.Time{}
	remoteSrv.bk = nil
	remoteSrv.cacheKey = ""
	remoteSrv.mu.Unlock()
}

// SetRemote validates and saves the remote masking server settings, resetting
// cached status and invalidating masking's installed memo. Passing an empty
// rawURL clears the remote masking server configuration.
func SetRemote(rawURL, model string, key *string) error {
	rawURL = strings.TrimSpace(rawURL)
	model = strings.TrimSpace(model)
	if rawURL == "" {
		if err := settings.SetRedactModelRemote("", "", nil); err != nil {
			return err
		}
		resetRemoteState()
		filememo.Again()
		return nil
	}
	effKey := ""
	if key != nil {
		effKey = *key
	} else {
		cur := settings.Load()
		if strings.TrimRight(strings.TrimSpace(cur.RedactModelRemoteURL), "/") == strings.TrimRight(rawURL, "/") {
			effKey = cur.RedactModelRemoteKey
		}
	}
	cfg, err := ValidateRemote(RemoteConfig{URL: rawURL, Key: effKey, Model: model})
	if err != nil {
		return err
	}
	var saveKey *string
	if key != nil {
		k := cfg.Key
		saveKey = &k
	}
	if err := settings.SetRedactModelRemote(cfg.URL, cfg.Model, saveKey); err != nil {
		return err
	}
	resetRemoteState()
	filememo.Again()
	return nil
}

// ProbeRemote queries GET /v1/magpie/pii/status on cfg to verify connectivity,
// authentication, and model readiness.
func ProbeRemote(ctx context.Context, cfg RemoteConfig) (RemoteStatusResponse, error) {
	cfg, err := ValidateRemote(cfg)
	if err != nil {
		return RemoteStatusResponse{}, err
	}
	u, err := url.Parse(cfg.URL + RemoteStatusPath)
	if err != nil {
		return RemoteStatusResponse{}, errors.New("invalid remote masking server URL")
	}
	if cfg.Model != "" {
		q := u.Query()
		q.Set("model", cfg.Model)
		u.RawQuery = q.Encode()
	}
	pctx, cancel := context.WithTimeout(ctx, remoteProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return RemoteStatusResponse{}, errors.New("could not build remote status request")
	}
	req.Header.Set(RemoteHopHeader, "1")
	if cfg.Key != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Key)
	}
	resp, err := remoteClient(u.Scheme, remoteProbeTimeout).Do(req)
	if err != nil {
		return RemoteStatusResponse{}, remoteTransportError(u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return RemoteStatusResponse{}, remoteStatusError(u.Host, resp.StatusCode)
	}
	var out RemoteStatusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, remoteMaxRespBytes)).Decode(&out); err != nil {
		return RemoteStatusResponse{}, fmt.Errorf("remote masking server %s returned an invalid status response", u.Host)
	}
	if out.Model == "" {
		return RemoteStatusResponse{}, fmt.Errorf("remote masking server %s did not report a model", u.Host)
	}
	if !out.Installed {
		return out, fmt.Errorf("remote masking server %s does not have %s installed", u.Host, out.Model)
	}
	if cur, cerr := remoteConfig(); cerr == nil && cur.URL == cfg.URL && cur.Model == cfg.Model {
		noteRemoteSuccess(cur.URL+"\x00"+cur.Model, out)
	}
	return out, nil
}

func remoteTransportError(host string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("remote masking server %s timed out", host)
	}
	if strings.Contains(err.Error(), "non-local") || strings.Contains(err.Error(), "fake-IP") {
		return errors.New("refused plaintext HTTP connection to a non-local remote masking server")
	}
	return fmt.Errorf("could not reach remote masking server %s", host)
}

func remoteStatusError(host string, code int) error {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("remote masking server %s rejected the API key (HTTP %d)", host, code)
	case http.StatusNotFound:
		return fmt.Errorf("remote masking server %s does not support remote masking (HTTP 404)", host)
	case http.StatusBadRequest:
		return fmt.Errorf("remote masking server %s rejected the request (HTTP 400)", host)
	case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return fmt.Errorf("remote masking server %s is unavailable (HTTP %d)", host, code)
	default:
		return fmt.Errorf("remote masking server %s returned HTTP %d", host, code)
	}
}

func validateRemoteFound(texts []string, found [][]redact.Found) error {
	if len(found) != len(texts) {
		return errors.New("invalid detection count")
	}
	for i, spans := range found {
		for _, f := range spans {
			if f.Start < 0 || f.End > len(texts[i]) || f.Start >= f.End ||
				!utf8.ValidString(texts[i][f.Start:f.End]) || !(f.Score >= 0 && f.Score <= 1) ||
				strings.TrimSpace(f.Label) == "" {
				return errors.New("invalid detection span")
			}
		}
	}
	return nil
}

func remoteClassify(cfg RemoteConfig, texts []string) ([][]redact.Found, error) {
	u, err := url.Parse(cfg.URL + RemoteFindPath)
	if err != nil {
		return nil, errors.New("invalid remote masking server URL")
	}
	body, err := json.Marshal(RemoteFindRequest{Texts: texts, Model: cfg.Model})
	if err != nil {
		return nil, errors.New("could not encode remote masking request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteFindTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not build remote masking request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(RemoteHopHeader, "1")
	if cfg.Key != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Key)
	}
	cfgKey := cfg.URL + "\x00" + cfg.Model
	resp, err := remoteClient(u.Scheme, remoteFindTimeout).Do(req)
	if err != nil {
		e := remoteTransportError(u.Host, err)
		noteRemoteFailure(cfgKey, e)
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e := remoteStatusError(u.Host, resp.StatusCode)
		noteRemoteFailure(cfgKey, e)
		return nil, e
	}
	var out RemoteFindResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, remoteMaxRespBytes)).Decode(&out); err != nil {
		e := fmt.Errorf("remote masking server %s returned an invalid response", u.Host)
		noteRemoteFailure(cfgKey, e)
		return nil, e
	}
	if err := validateRemoteFound(texts, out.Spans); err != nil {
		e := fmt.Errorf("remote masking server %s returned invalid detection spans", u.Host)
		noteRemoteFailure(cfgKey, e)
		return nil, e
	}
	noteRemoteSuccess(cfgKey, RemoteStatusResponse{
		Model:      out.Model,
		Name:       out.Name,
		Generation: out.Generation,
		Installed:  true,
		Running:    true,
		Device:     out.Device,
		Via:        out.Via,
		GPU:        out.GPU,
		NPU:        out.NPU,
		MinScore:   out.MinScore,
	})
	// Cache writes are best effort, as with externalModel.
	_ = os.MkdirAll(filepath.Join(appdir.Cache(), "remote-privacy"), 0o700)
	return out.Spans, nil
}

// HandlesNames reports whether m handles Chinese/English person names itself
// (AstrLink Guard locally or on a remote magpie).
func HandlesNames(m Model) bool {
	if m == nil {
		return false
	}
	if m.ID() == AstrLinkGuard {
		return true
	}
	if m.ID() != Remote {
		return false
	}
	cfg, err := remoteConfig()
	if err != nil {
		return false
	}
	if cfg.Model == AstrLinkGuard {
		return true
	}
	remoteSrv.mu.Lock()
	defer remoteSrv.mu.Unlock()
	return remoteSrv.configKey == cfg.URL+"\x00"+cfg.Model && remoteSrv.observed.Model == AstrLinkGuard
}

// remoteModel implements Model by calling another magpie's /v1/magpie/pii/find.
type remoteModel struct{}

func (remoteModel) ID() string           { return Remote }
func (remoteModel) ManagesWeights() bool { return false }
func (remoteModel) Supported() bool      { return true }
func (remoteModel) Size() int64          { return 0 }
func (remoteModel) Cancel()              {}

func (remoteModel) Installed() bool {
	_, err := remoteConfig()
	return err == nil
}

func (remoteModel) Generation() string {
	cfg, err := remoteConfig()
	if err != nil {
		return ""
	}
	cfgKey := cfg.URL + "\x00" + cfg.Model
	remoteSrv.mu.Lock()
	var obsModel, obsGen string
	if remoteSrv.configKey == cfgKey {
		obsModel, obsGen = remoteSrv.observed.Model, remoteSrv.observed.Generation
	}
	remoteSrv.mu.Unlock()
	return "remote:" + remoteKeyFor(cfg, obsModel, obsGen)
}

func (remoteModel) MinScore() float64 {
	cfg, err := remoteConfig()
	if err != nil {
		return guard.MinScore
	}
	cfgKey := cfg.URL + "\x00" + cfg.Model
	remoteSrv.mu.Lock()
	score := 0.0
	if remoteSrv.configKey == cfgKey {
		score = remoteSrv.observed.MinScore
	}
	remoteSrv.mu.Unlock()
	if score >= Floor && score < 1 {
		return score
	}
	if cfg.Model == PrivacyFilter {
		return pfModel{}.MinScore()
	}
	return guard.MinScore
}

func (remoteModel) Find(ctx context.Context, texts []string) ([][]redact.Found, error) {
	cfg, err := remoteConfig()
	if err != nil {
		return nil, errors.New("the remote masking server is not configured: set its URL in Settings → Privacy & Security")
	}
	bk := remoteBackendFor(cfg)
	return bk.findWith(ctx, texts, func(batch []string) ([][]redact.Found, error) {
		return remoteClassify(cfg, batch)
	})
}

func (remoteModel) Now() Status {
	cfg, err := remoteConfig()
	s := Status{
		Model:          Remote,
		ManagedWeights: false,
		Supported:      true,
		Installed:      err == nil,
		Remote:         true,
	}
	if err != nil {
		s.Failed = "set a remote magpie server URL in Settings → Privacy & Security"
		return s
	}
	s.RemoteHost = remoteHostOf(cfg.URL)
	s.RemoteModel = cfg.Model
	cfgKey := cfg.URL + "\x00" + cfg.Model
	remoteSrv.mu.Lock()
	if remoteSrv.configKey == cfgKey {
		s.Running = remoteSrv.running
		s.Failed = remoteSrv.failed
		if remoteSrv.hasObserved {
			if remoteSrv.observed.Model != "" {
				s.RemoteModel = remoteSrv.observed.Model
			}
			s.Device = remoteSrv.observed.Device
			s.Via = remoteSrv.observed.Via
			s.GPU = remoteSrv.observed.GPU
			s.NPU = remoteSrv.observed.NPU
		}
		if remoteSrv.bk != nil {
			s.Waiting = int(remoteSrv.bk.waiting.Load())
		}
	}
	remoteSrv.mu.Unlock()
	return s
}

func (remoteModel) Download(func()) error {
	return errors.New("remote masking server does not download local weights; configure its URL in Settings → Privacy & Security")
}

func (remoteModel) Warm() {
	if testing.Testing() {
		return
	}
	cfg, err := remoteConfig()
	if err != nil {
		return
	}
	go func() {
		_, _ = ProbeRemote(context.Background(), cfg)
	}()
}

func (remoteModel) Stop() {
	resetRemoteState()
}

func (remoteModel) Remove() error {
	resetRemoteState()
	return nil
}
