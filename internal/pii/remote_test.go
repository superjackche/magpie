package pii

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/redact"
	"github.com/yetone/magpie/internal/settings"
)

func sandboxRemoteHome(t *testing.T) {
	t.Helper()
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("USERPROFILE", h)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(h, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(h, ".cache"))
	t.Setenv("APPDATA", filepath.Join(h, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(h, "AppData", "Local"))
	resetRemoteState()
	t.Cleanup(func() {
		resetRemoteState()
		_ = settings.SetRedactModelRemote("", "", nil)
	})
}

func TestValidateRemote(t *testing.T) {
	okCases := []struct {
		name    string
		in      RemoteConfig
		wantURL string
	}{
		{"loopback no key", RemoteConfig{URL: "http://127.0.0.1:3999/"}, "http://127.0.0.1:3999"},
		{"localhost no key", RemoteConfig{URL: "http://localhost:3999/v1/magpie/pii/find"}, "http://localhost:3999"},
		{"ipv6 loopback", RemoteConfig{URL: "http://[::1]:3999/v1/magpie/pii/status"}, "http://[::1]:3999"},
		{"rfc1918 lan with key", RemoteConfig{URL: "http://192.168.1.50:3999/", Key: "sk-lan", Model: AstrLinkGuard}, "http://192.168.1.50:3999"},
		{"tailscale cgnat with key", RemoteConfig{URL: "http://100.64.0.12:3999", Key: "sk-ts", Model: PrivacyFilter}, "http://100.64.0.12:3999"},
		{"ula ipv6 with key", RemoteConfig{URL: "http://[fd7a:115c:a1e0::1]:3999", Key: "sk-ula"}, "http://[fd7a:115c:a1e0::1]:3999"},
		{"https public host with key", RemoteConfig{URL: "https://pii.example.com/magpie/", Key: "sk-https"}, "https://pii.example.com/magpie"},
		{"external model id allowed", RemoteConfig{URL: "http://127.0.0.1:3999", Model: "external/plugin/demo/m"}, "http://127.0.0.1:3999"},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateRemote(tc.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.URL != tc.wantURL {
				t.Fatalf("URL = %q, want %q", got.URL, tc.wantURL)
			}
		})
	}

	badCases := []struct {
		name string
		in   RemoteConfig
	}{
		{"empty url", RemoteConfig{}},
		{"bad scheme", RemoteConfig{URL: "ftp://127.0.0.1:3999"}},
		{"userinfo in url", RemoteConfig{URL: "http://user:pass@127.0.0.1:3999"}},
		{"query in url", RemoteConfig{URL: "http://127.0.0.1:3999?x=1"}},
		{"fragment in url", RemoteConfig{URL: "http://127.0.0.1:3999#frag"}},
		{"public ip over http", RemoteConfig{URL: "http://8.8.8.8:3999", Key: "sk-x"}},
		{"fakeip over http", RemoteConfig{URL: "http://198.18.0.5:3999", Key: "sk-x"}},
		{"unspecified over http", RemoteConfig{URL: "http://0.0.0.0:3999", Key: "sk-x"}},
		{"lan without key", RemoteConfig{URL: "http://192.168.1.50:3999"}},
		{"https non-loopback without key", RemoteConfig{URL: "https://pii.example.com"}},
		{"loop remote model", RemoteConfig{URL: "http://127.0.0.1:3999", Model: Remote}},
		{"unknown model", RemoteConfig{URL: "http://127.0.0.1:3999", Model: "not-a-model"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateRemote(tc.in); err == nil {
				t.Fatalf("expected error for %+v", tc.in)
			}
		})
	}
}

func TestRemoteLocalDialBlocksPublicAndFakeIP(t *testing.T) {
	orig := remoteLookupIP
	t.Cleanup(func() { remoteLookupIP = orig })

	for _, tc := range []struct {
		name string
		ips  []netip.Addr
	}{
		{"public ip", []netip.Addr{netip.MustParseAddr("93.184.216.34")}},
		{"fake ip", []netip.Addr{netip.MustParseAddr("198.18.0.1")}},
		{"mixed local and public", []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("8.8.8.8")}},
		{"documentation range", []netip.Addr{netip.MustParseAddr("203.0.113.10")}},
		{"empty", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remoteLookupIP = func(context.Context, string) ([]netip.Addr, error) { return tc.ips, nil }
			if _, err := remoteLocalDialContext(context.Background(), "tcp", "rebind.lan:3999"); err == nil {
				t.Fatalf("expected dial refusal for %v", tc.ips)
			}
		})
	}
}

func TestRemoteModelFindCacheGenerationAndErrors(t *testing.T) {
	sandboxRemoteHome(t)
	const secretKey = "sk-remote-secret-key-999"
	const secretText = "Contact Alice Zhang at secret-token-xyz"

	var hits atomic.Int32
	var mode atomic.Int32 // 0=ok(astrlink), 1=ok(pf), 2=bad-spans, 3=503, 4=redirect
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(RemoteHopHeader) != "1" {
			t.Errorf("missing %s header", RemoteHopHeader)
		}
		if r.Header.Get("Authorization") != "Bearer "+secretKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case RemoteStatusPath:
			_ = json.NewEncoder(w).Encode(RemoteStatusResponse{
				Model:     AstrLinkGuard,
				Installed: true,
				Running:   true,
				Via:       "CoreML",
				Device:    "Neural Engine",
				MinScore:  0.8,
				Models:    []string{AstrLinkGuard, PrivacyFilter},
			})
		case RemoteFindPath:
			hits.Add(1)
			var req RemoteFindRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			switch mode.Load() {
			case 0:
				spans := make([][]redact.Found, len(req.Texts))
				for i, txt := range req.Texts {
					if idx := strings.Index(txt, "Alice Zhang"); idx >= 0 {
						spans[i] = []redact.Found{{Start: idx, End: idx + len("Alice Zhang"), Label: "private_person", Score: 0.92}}
					}
				}
				_ = json.NewEncoder(w).Encode(RemoteFindResponse{
					Model:    AstrLinkGuard,
					Via:      "CoreML",
					Device:   "Neural Engine",
					MinScore: 0.8,
					Spans:    spans,
				})
			case 1:
				spans := make([][]redact.Found, len(req.Texts))
				_ = json.NewEncoder(w).Encode(RemoteFindResponse{
					Model:    PrivacyFilter,
					GPU:      true,
					Device:   "MTL0",
					MinScore: 0.5,
					Spans:    spans,
				})
			case 2:
				// Out-of-bounds span must be rejected.
				_ = json.NewEncoder(w).Encode(RemoteFindResponse{
					Model: AstrLinkGuard,
					Spans: [][]redact.Found{{{Start: 0, End: 99999, Label: "private_person", Score: 0.9}}},
				})
			case 3:
				http.Error(w, "upstream exploded with "+secretText+" and "+secretKey, http.StatusServiceUnavailable)
			case 4:
				http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	k := secretKey
	if err := SetRemote(srv.URL, "", &k); err != nil {
		t.Fatal(err)
	}
	m := Of(Remote)
	if !m.Installed() || m.ManagesWeights() || !m.Supported() || m.Size() != 0 {
		t.Fatalf("unexpected model flags: installed=%v manages=%v supported=%v size=%d", m.Installed(), m.ManagesWeights(), m.Supported(), m.Size())
	}

	// Probe populates status and verifies connectivity.
	stResp, err := ProbeRemote(context.Background(), RemoteConfig{URL: srv.URL, Key: secretKey})
	if err != nil {
		t.Fatalf("ProbeRemote: %v", err)
	}
	if stResp.Model != AstrLinkGuard || !stResp.Installed || !HandlesNames(m) {
		t.Fatalf("unexpected probe status: %+v handlesNames=%v", stResp, HandlesNames(m))
	}
	gen1 := m.Generation()

	// First Find hits remote; second Find with identical text hits cache.
	got, err := m.Find(context.Background(), []string{secretText})
	if err != nil {
		t.Fatalf("Find 1: %v", err)
	}
	if len(got) != 1 || len(got[0]) != 1 || got[0][0].Label != "private_person" {
		t.Fatalf("unexpected spans: %+v", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 remote call, got %d", hits.Load())
	}
	got2, err := m.Find(context.Background(), []string{secretText})
	if err != nil || len(got2) != 1 || len(got2[0]) != 1 {
		t.Fatalf("Find 2 (cached): %v %+v", err, got2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit with 1 total remote call, got %d", hits.Load())
	}

	// Switching server model updates Generation() and HandlesNames().
	mode.Store(1)
	if _, err := m.Find(context.Background(), []string{"fresh text for pf"}); err != nil {
		t.Fatalf("Find pf: %v", err)
	}
	gen2 := m.Generation()
	if gen2 == gen1 {
		t.Fatalf("expected Generation to change when server switched model (%q)", gen1)
	}
	if HandlesNames(m) {
		t.Fatal("expected HandlesNames=false after server switched to PrivacyFilter")
	}
	now := m.Now()
	if !now.Remote || !now.Running || !now.GPU || now.Device != "MTL0" || now.RemoteModel != PrivacyFilter {
		t.Fatalf("unexpected Now(): %+v", now)
	}

	// Invalid spans fail closed.
	mode.Store(2)
	if _, err := m.Find(context.Background(), []string{"bad span check"}); err == nil {
		t.Fatal("expected error on out-of-bounds span")
	}

	// 503 error fails closed and never leaks secret text or key.
	resetRemoteState()
	mode.Store(3)
	_, err = m.Find(context.Background(), []string{secretText})
	if err == nil {
		t.Fatal("expected error on HTTP 503")
	}
	if strings.Contains(err.Error(), secretText) || strings.Contains(err.Error(), secretKey) {
		t.Fatalf("error leaked sensitive content: %v", err)
	}

	// Redirects are refused.
	resetRemoteState()
	mode.Store(4)
	if _, err := m.Find(context.Background(), []string{"redirect test"}); err == nil {
		t.Fatal("expected redirect refusal error")
	}

	// Clearing remote settings marks model uninstalled.
	if err := SetRemote("", "", nil); err != nil {
		t.Fatal(err)
	}
	if m.Installed() {
		t.Fatal("expected Installed()==false after clearing remote URL")
	}
}

func TestRemoteBackoffAfterConsecutiveFailures(t *testing.T) {
	sandboxRemoteHome(t)
	origRetry := remoteRetryAfter
	remoteRetryAfter = 2 * time.Second
	t.Cleanup(func() { remoteRetryAfter = origRetry })

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	if err := SetRemote(srv.URL, "", nil); err != nil {
		t.Fatal(err)
	}
	m := Of(Remote)
	for i := 0; i < 3; i++ {
		if _, err := m.Find(context.Background(), []string{"text " + string(rune('a'+i))}); err == nil {
			t.Fatalf("call %d unexpectedly succeeded", i)
		}
	}
	// remoteFailLimit=2 means the 3rd call is held back locally without hitting server.
	if calls.Load() != remoteFailLimit {
		t.Fatalf("expected %d remote calls before backoff, got %d", remoteFailLimit, calls.Load())
	}
}
