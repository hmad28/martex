package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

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
	s.handle(mux, "POST /api/connect/cli/{provider}/run", perm.Authenticated, s.runConnectCLI)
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

// seedCLIProfiles creates one subscription-CLI LLM profile per installed,
// runnable CLI (claude, codex), so it shows up in the chat model picker as a
// "Subs AI" backend the user can switch to. Idempotent by name; PoolExclude so
// it never joins automatic failover — a subscription backend must stay
// user-chosen, never a silent fallback (blueprint 8.1). A deleted one is
// re-seeded on next start.
func (s *Server) seedCLIProfiles() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	existing, err := s.m.pg.ListProfiles()
	if err != nil {
		log.Printf("[connect] seed CLI profiles: %v", err)
		return
	}
	have := make(map[string]bool, len(existing))
	for _, p := range existing {
		have[p.Name] = true
	}
	for _, st := range connect.Detect(exec.LookPath) {
		if !st.Found || !st.Runnable {
			continue
		}
		name := st.Label + " (subscription)"
		if have[name] {
			continue
		}
		if _, err := s.m.pg.SaveProfile(&db.LLMProfile{
			Name: name, Format: "cli", Model: st.Binary, PoolExclude: true, Streaming: false,
		}); err != nil {
			log.Printf("[connect] seed CLI profile %q: %v", name, err)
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

// connectRunTimeout bounds a single headless CLI run.
const connectRunTimeout = 3 * time.Minute

// runConnectCLI delegates one prompt to a signed-in provider CLI in headless
// mode (the OpenBot-style wrapper): it spawns the official client, which reuses
// its own local session and runs in a throwaway scratch dir. The prompt is the
// authenticated user's own input, passed as an argument (no shell); it must not
// carry untrusted feed content, which could prompt-inject the CLI. Spending the
// user's subscription quota is the point and is user-triggered.
func (s *Server) runConnectCLI(w http.ResponseWriter, r *http.Request) {
	tool, ok := connect.ToolByProvider(r.PathValue("provider"))
	if !ok || len(tool.RunPrefix) == 0 {
		writeErr(w, 400, "provider has no local CLI runner")
		return
	}
	path, err := exec.LookPath(tool.Binary)
	if err != nil {
		writeErr(w, 409, "CLI not installed")
		return
	}
	var body struct {
		Prompt string `json:"prompt"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if strings.TrimSpace(body.Prompt) == "" {
		writeErr(w, 400, "prompt is required")
		return
	}
	dir, err := os.MkdirTemp("", "martex-cli-run-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(r.Context(), connectRunTimeout)
	defer cancel()
	text, err := connect.Run(ctx, tool, path, dir, body.Prompt)
	if err != nil {
		writeJSON(w, 502, map[string]any{"output": text, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"output": text})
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
