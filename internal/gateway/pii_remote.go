package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/masking"
	"github.com/yetone/magpie/internal/pii"
	"github.com/yetone/magpie/internal/provider"
	"github.com/yetone/magpie/internal/redact"
	"github.com/yetone/magpie/internal/settings"
)

// Remote masking model endpoints (GET /v1/magpie/pii/status and
// POST /v1/magpie/pii/find): another magpie on the local network (or over
// HTTPS) can delegate Settings → Privacy & Security's model inference to this
// machine's local model (#5472, #3578).
//
// Access follows the gateway's LAN sharing boundary (local or sharedWith) and
// refuses read-only and browser-scoped keys. Chaining remote-to-remote is
// rejected, and any partial or failed detection returns 503/504 (fail-closed)
// rather than returning 200 with missing spans.

const (
	piiRemoteMaxBody  = 4 << 20 // 4 MiB
	piiRemoteMaxTexts = 2048
)

// piiModelOf and piiModels are pii's; vars for tests.
var (
	piiModelOf = pii.Of
	piiModels  = pii.Models
)

func allowRemotePII(w http.ResponseWriter, r *http.Request) bool {
	if !local(r) && !sharedWith(r) {
		writeError(w, provider.Chat, http.StatusForbidden, "magpie's masking model is shared with another machine only when magpie is shared on the local network (Settings → Network and sharing → Share on local network) and the request carries its API key (Authorization: Bearer <key> or x-api-key: <key>)")
		return false
	}
	if who := access.Caller(r.Context()); who.ReadOnly || who.Browser {
		writeError(w, provider.Chat, http.StatusForbidden, "this gateway key can't use the remote masking model: use a standard gateway key")
		return false
	}
	return true
}

func resolveRemotePIIModel(reqModel string) (pii.Model, error) {
	reqModel = strings.TrimSpace(reqModel)
	if reqModel == pii.Remote {
		return nil, errors.New("cannot chain remote masking servers")
	}
	if reqModel != "" {
		if !slices.ContainsFunc(piiModels(), func(m pii.Model) bool { return m.ID() == reqModel && m.ID() != pii.Remote }) {
			return nil, fmt.Errorf("unknown local masking model %q", reqModel)
		}
		return piiModelOf(reqModel), nil
	}
	st := settings.Shared()
	id := pii.Choose(st.RedactModelName, masking.ModelWanted(st))
	if id == pii.Remote {
		return nil, errors.New("this magpie is configured to use a remote masking server itself; pick a local model here or specify a local model id")
	}
	return piiModelOf(id), nil
}

func installedLocalPIIModels() []string {
	var out []string
	for _, m := range piiModels() {
		if m.ID() == pii.Remote {
			continue
		}
		if m.Installed() {
			out = append(out, m.ID())
		}
	}
	return out
}

func (s *Server) piiRemoteStatus(w http.ResponseWriter, r *http.Request) {
	if !allowRemotePII(w, r) {
		return
	}
	m, err := resolveRemotePIIModel(r.URL.Query().Get("model"))
	if err != nil {
		writeError(w, provider.Chat, http.StatusBadRequest, err.Error())
		return
	}
	st := m.Now()
	resp := pii.RemoteStatusResponse{
		Model:      m.ID(),
		Name:       st.Name,
		Generation: m.Generation(),
		Installed:  st.Installed,
		Running:    st.Running,
		Loading:    st.Loading,
		Device:     st.Device,
		Via:        st.Via,
		GPU:        st.GPU,
		NPU:        st.NPU,
		MinScore:   m.MinScore(),
		Models:     installedLocalPIIModels(),
		Failed:     st.Failed,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) piiRemoteFind(w http.ResponseWriter, r *http.Request) {
	if !allowRemotePII(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, piiRemoteMaxBody)
	var req pii.RemoteFindRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, provider.Chat, http.StatusRequestEntityTooLarge, "remote masking request body is too large")
			return
		}
		writeError(w, provider.Chat, http.StatusBadRequest, "invalid JSON in remote masking request")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, provider.Chat, http.StatusBadRequest, "unexpected trailing data in remote masking request")
		return
	}
	if len(req.Texts) > piiRemoteMaxTexts {
		writeError(w, provider.Chat, http.StatusBadRequest, fmt.Sprintf("too many texts in remote masking request (max %d)", piiRemoteMaxTexts))
		return
	}
	m, err := resolveRemotePIIModel(req.Model)
	if err != nil {
		writeError(w, provider.Chat, http.StatusBadRequest, err.Error())
		return
	}
	if !m.Installed() {
		writeError(w, provider.Chat, http.StatusServiceUnavailable, fmt.Sprintf("local masking model %q is not installed on this magpie", m.ID()))
		return
	}
	var spans [][]redact.Found
	if len(req.Texts) == 0 {
		spans = [][]redact.Found{}
	} else {
		spans, err = m.Find(pii.Full(r.Context()), req.Texts)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				writeError(w, provider.Chat, http.StatusGatewayTimeout, "local masking model timed out")
				return
			}
			writeError(w, provider.Chat, http.StatusServiceUnavailable, "local masking model failed to inspect all texts")
			return
		}
		if len(spans) != len(req.Texts) {
			writeError(w, provider.Chat, http.StatusServiceUnavailable, "local masking model returned an incomplete result")
			return
		}
	}
	st := m.Now()
	resp := pii.RemoteFindResponse{
		Model:      m.ID(),
		Name:       st.Name,
		Generation: m.Generation(),
		Device:     st.Device,
		Via:        st.Via,
		GPU:        st.GPU,
		NPU:        st.NPU,
		MinScore:   m.MinScore(),
		Spans:      spans,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
