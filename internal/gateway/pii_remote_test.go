package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/masking"
	"github.com/yetone/magpie/internal/pii"
	"github.com/yetone/magpie/internal/redact"
	"github.com/yetone/magpie/internal/settings"
)

type stubLocalPII struct {
	id        string
	installed atomic.Bool
	fail      atomic.Bool
	partial   atomic.Bool
	gpu       bool
	device    string
}

func (m *stubLocalPII) ID() string           { return m.id }
func (m *stubLocalPII) Supported() bool      { return true }
func (m *stubLocalPII) Installed() bool      { return m.installed.Load() }
func (m *stubLocalPII) ManagesWeights() bool { return true }
func (m *stubLocalPII) Generation() string   { return "stub-v1" }
func (m *stubLocalPII) Size() int64          { return 1024 }
func (m *stubLocalPII) MinScore() float64    { return 0.8 }
func (m *stubLocalPII) Download(func()) error {
	return nil
}
func (m *stubLocalPII) Cancel()       {}
func (m *stubLocalPII) Warm()         {}
func (m *stubLocalPII) Stop()         {}
func (m *stubLocalPII) Remove() error { return nil }
func (m *stubLocalPII) Now() pii.Status {
	return pii.Status{
		Model:          m.id,
		ManagedWeights: true,
		Supported:      true,
		Installed:      m.installed.Load(),
		Running:        m.installed.Load(),
		GPU:            m.gpu,
		Device:         m.device,
	}
}
func (m *stubLocalPII) Find(_ context.Context, texts []string) ([][]redact.Found, error) {
	if m.fail.Load() {
		return nil, errors.New("stub GPU exploded")
	}
	if m.partial.Load() {
		return make([][]redact.Found, len(texts)), &pii.Partial{Missing: len(texts), Of: len(texts), Err: context.DeadlineExceeded}
	}
	out := make([][]redact.Found, len(texts))
	for i, txt := range texts {
		if idx := strings.Index(txt, "Alice Zhang"); idx >= 0 {
			out[i] = []redact.Found{{Start: idx, End: idx + len("Alice Zhang"), Label: "private_person", Score: 0.95}}
		}
	}
	return out, nil
}

func TestGatewayRemotePIIAuthLoopAndFailClosed(t *testing.T) {
	fresh(t)
	stub := &stubLocalPII{id: pii.AstrLinkGuard, gpu: true, device: "MTL0"}
	stub.installed.Store(true)

	origOf, origModels := piiModelOf, piiModels
	piiModelOf = func(id string) pii.Model {
		if id == stub.id {
			return stub
		}
		return origOf(id)
	}
	piiModels = func() []pii.Model { return []pii.Model{stub, origOf(pii.Remote)} }
	t.Cleanup(func() {
		piiModelOf, piiModels = origOf, origModels
		_ = pii.SetRemote("", "", nil)
	})

	keys, secrets := newCaller(t, "lan client", "held", "read only")
	if _, err := access.Update("access-key", access.Change{Key: keys[2].ID, ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	s := New()
	h := lanGuard(s.Handler())

	// Non-loopback without key is rejected.
	req := httptest.NewRequest(http.MethodPost, pii.RemoteFindPath, strings.NewReader(`{"texts":["Alice Zhang"]}`))
	req.RemoteAddr = "192.168.1.99:54321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("remote without key: got %d %s", rec.Code, rec.Body)
	}

	// Read-only key is refused even when LAN is shared.
	req = httptest.NewRequest(http.MethodPost, pii.RemoteFindPath, strings.NewReader(`{"texts":["Alice Zhang"]}`))
	req.RemoteAddr = "192.168.1.99:54321"
	req.Header.Set("Authorization", "Bearer "+secrets[2])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read-only key: got %d %s, want 403", rec.Code, rec.Body)
	}

	// Standard shared key succeeds on status and find.
	req = httptest.NewRequest(http.MethodGet, pii.RemoteStatusPath, nil)
	req.RemoteAddr = "192.168.1.99:54321"
	req.Header.Set("Authorization", "Bearer "+secrets[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status with shared key: %d %s", rec.Code, rec.Body)
	}
	var stResp pii.RemoteStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &stResp); err != nil || stResp.Model != pii.AstrLinkGuard || !stResp.GPU || stResp.Device != "MTL0" {
		t.Fatalf("unexpected status response: %v %+v", err, stResp)
	}

	// Chaining remote-to-remote is rejected with 400.
	req = httptest.NewRequest(http.MethodPost, pii.RemoteFindPath, strings.NewReader(`{"texts":["hi"],"model":"remote"}`))
	req.RemoteAddr = "192.168.1.99:54321"
	req.Header.Set("Authorization", "Bearer "+secrets[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("remote chain request: got %d %s, want 400", rec.Code, rec.Body)
	}

	// Server configured as remote itself rejects default (empty) model with 400.
	if err := settings.SetRedactModelName(pii.Remote); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, pii.RemoteFindPath, strings.NewReader(`{"texts":["hi"]}`))
	req.RemoteAddr = "192.168.1.99:54321"
	req.Header.Set("Authorization", "Bearer "+secrets[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("server configured as remote: got %d %s, want 400", rec.Code, rec.Body)
	}
	if err := settings.SetRedactModelName(pii.AstrLinkGuard); err != nil {
		t.Fatal(err)
	}

	// Uninstalled model returns 503.
	stub.installed.Store(false)
	req = httptest.NewRequest(http.MethodPost, pii.RemoteFindPath, strings.NewReader(`{"texts":["Alice Zhang"]}`))
	req.RemoteAddr = "192.168.1.99:54321"
	req.Header.Set("Authorization", "Bearer "+secrets[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("uninstalled model: got %d %s, want 503", rec.Code, rec.Body)
	}
	stub.installed.Store(true)

	// Partial answer returns 504/503 (fail-closed, never 200).
	stub.partial.Store(true)
	req = httptest.NewRequest(http.MethodPost, pii.RemoteFindPath, strings.NewReader(`{"texts":["Alice Zhang"]}`))
	req.RemoteAddr = "192.168.1.99:54321"
	req.Header.Set("Authorization", "Bearer "+secrets[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusGatewayTimeout && rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("partial result: got %d %s, want 503/504", rec.Code, rec.Body)
	}
	stub.partial.Store(false)

	// Model failure returns 503 and does not leak input text.
	stub.fail.Store(true)
	req = httptest.NewRequest(http.MethodPost, pii.RemoteFindPath, strings.NewReader(`{"texts":["Alice Zhang secret-123"]}`))
	req.RemoteAddr = "192.168.1.99:54321"
	req.Header.Set("Authorization", "Bearer "+secrets[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("model failure: got %d %s, want 503", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "secret-123") {
		t.Fatalf("error body leaked input text: %s", rec.Body.String())
	}
	stub.fail.Store(false)
}

func TestRemotePIIClientToGatewayEndToEndAndMaskingFailClosed(t *testing.T) {
	fresh(t)
	stub := &stubLocalPII{id: pii.AstrLinkGuard, gpu: true, device: "MTL0"}
	stub.installed.Store(true)

	origOf, origModels := piiModelOf, piiModels
	piiModelOf = func(id string) pii.Model {
		if id == stub.id {
			return stub
		}
		return origOf(id)
	}
	piiModels = func() []pii.Model { return []pii.Model{stub, origOf(pii.Remote)} }
	t.Cleanup(func() {
		piiModelOf, piiModels = origOf, origModels
		_ = pii.SetRemote("", "", nil)
		_ = settings.SetRedactModel(false)
	})

	_, secrets := newCaller(t, "lan client", "held", "read only")
	s := New()
	srv := httptest.NewServer(lanGuard(s.Handler()))
	t.Cleanup(srv.Close)

	key := secrets[0]
	if err := pii.SetRemote(srv.URL, pii.AstrLinkGuard, &key); err != nil {
		t.Fatal(err)
	}
	if err := settings.Save(settings.Settings{
		Redact:                 true,
		RedactPersonal:         true,
		RedactModel:            true,
		RedactModelName:        pii.Remote,
		RedactModelRemoteURL:   srv.URL,
		RedactModelRemoteKey:   key,
		RedactModelRemoteModel: pii.AstrLinkGuard,
	}); err != nil {
		t.Fatal(err)
	}

	// Masking via remote model replaces detected PII and unmasks cleanly.
	var masker masking.Masker
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"Please email Alice Zhang today"}]}`)
	masked, hits := masker.JSONHitsContext(context.Background(), body)
	if len(hits) == 0 || bytes.Contains(masked, []byte("Alice Zhang")) {
		t.Fatalf("remote masking did not redact Alice Zhang: hits=%d body=%s", len(hits), masked)
	}
	restored := masker.Restore(string(masked), false)
	if !strings.Contains(restored, "Alice Zhang") {
		t.Fatalf("Restore did not restore Alice Zhang: %s", restored)
	}

	// Fail-closed: when the remote server fails while RedactModel is explicitly on,
	// JSONHitsContext panics (caught by gwmw.Safely to hold the request back).
	stub.fail.Store(true)
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = masker.JSONHitsContext(context.Background(), []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"Fresh text with Alice Zhang"}]}`))
	}()
	if !panicked {
		t.Fatal("expected fail-closed panic when remote masking server returned 503 with RedactModel=true")
	}
}
