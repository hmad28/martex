package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/martex/connect"
	"github.com/Autumn-27/artex/server/perm"
)

// MARTEX Connect API: view and edit provider connection preferences (BYOS). It
// reads and writes only non-secret policy — mechanism, eligibility, status, a
// non-secret account reference, allowed workloads and budget. No handler here
// accepts or returns a password, cookie, OAuth token or session credential
// (blueprint 8.2); real API keys are managed by the LLM-profile endpoints.
func (s *Server) registerConnect(mux *apiMux) {
	s.handle(mux, "GET /api/connect/providers", perm.Authenticated, s.listProviderConnections)
	s.handle(mux, "PUT /api/connect/providers/{provider}", perm.Authenticated, s.updateProviderConnection)
	s.handle(mux, "GET /api/connect/cli", perm.Authenticated, s.detectConnectCLIs)
}

// providerSeed is one provider's fixed official-integration policy, seeded so
// the Connect UI lists every evaluable provider. Eligibility is conservative:
// only local Ollama is clearly permitted; cloud mechanisms are "unknown" until
// a provider-specific entitlement check confirms them (blueprint 8.1).
type providerSeed struct{ provider, mechanism, eligibility, notes string }

var providerSeeds = []providerSeed{
	{"chatgpt", "Official Sign in with ChatGPT / native Codex", "unknown", "Entitlements, shared plan usage and product eligibility apply."},
	{"claude", "Native Claude Code / official API", "unknown", "No routing subscription OAuth credentials through arbitrary apps."},
	{"antigravity", "Official ACP / native client", "unknown", "Verify the integration and workload are explicitly permitted."},
	{"openrouter", "Official API integration", "unknown", "Usage-based billing and provider terms apply."},
	{"ollama", "Local inference on owned machine", "supported", "No remote provider fee; hardware and model quality limit output."},
}

// seedProviderConnections registers each provider's static policy once,
// idempotently, performing no network and storing no secret.
func (s *Server) seedProviderConnections() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	cs := s.m.pg.Connect()
	for _, p := range providerSeeds {
		if _, err := cs.SeedProvider(p.provider, p.mechanism, p.eligibility, p.notes); err != nil {
			log.Printf("[connect] seed %s: %v", p.provider, err)
		}
	}
}

// detectConnectCLIs reports which official provider CLIs are installed locally
// and signed in. It runs each tool's own cheap status command (no inference,
// no quota) and reads only the exit code — never the command output, which can
// carry account identifiers. This backs the Connect UI's native-client status.
func (s *Server) detectConnectCLIs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"clis": connect.DetectAndProbePATH(r.Context())})
}

func (s *Server) listProviderConnections(w http.ResponseWriter, r *http.Request) {
	conns, err := s.m.pg.Connect().ListConnections()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if conns == nil {
		conns = []db.ProviderConnection{}
	}
	writeJSON(w, 200, map[string]any{"providers": conns})
}

var validConnStatus = map[string]bool{"disconnected": true, "connected": true, "error": true, "unknown": true}

// updateProviderConnection sets a provider's user-controlled preferences. The
// body carries only non-secret fields; a nil budget_limit_cents clears the
// limit. 404 on an unknown provider (fail closed).
func (s *Server) updateProviderConnection(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	var body struct {
		Status           string   `json:"status"`
		Reference        string   `json:"reference"`
		AllowedWorkloads []string `json:"allowed_workloads"`
		BudgetLimitCents *int64   `json:"budget_limit_cents"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if !validConnStatus[body.Status] {
		writeErr(w, 400, "invalid status")
		return
	}
	if body.BudgetLimitCents != nil && *body.BudgetLimitCents < 0 {
		writeErr(w, 400, "budget must not be negative")
		return
	}
	err := s.m.pg.Connect().UpdateConnection(provider, body.Status, body.Reference, body.AllowedWorkloads, body.BudgetLimitCents)
	if err != nil {
		if errors.Is(err, db.ErrProviderConnectionNotFound) {
			writeErr(w, 404, "provider not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	conn, err := s.m.pg.Connect().GetConnection(provider)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, conn)
}
