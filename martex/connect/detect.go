// Package connect detects the official provider CLIs installed locally and
// whether they are signed in, so MARTEX Connect can show which native clients
// are usable (BYOS, blueprint 8.1). Detection only checks PATH. The auth probe
// runs the CLI's own cheap status command and reads ONLY its exit code — the
// command's output is discarded, because it can contain account identifiers
// (e.g. an email). MARTEX never reads the CLI's stored credentials.
package connect

import (
	"context"
	"os/exec"
	"sync"
	"time"
)

// Tool maps an installed official CLI to the provider connection it backs, with
// the cheap, non-inference status command used to probe sign-in.
type Tool struct {
	Provider   string
	Binary     string
	Label      string
	StatusArgs []string // exits 0 iff signed in; no inference, no quota cost
	// RunPrefix is the non-interactive invocation; the prompt is appended as the
	// final argument. Nil means no headless one-shot mode yet (agy speaks ACP).
	RunPrefix []string
}

// Tools is the fixed set of local CLIs MARTEX can detect (blueprint 8.1
// native-client path): claude → Claude Code, codex → ChatGPT/Codex, agy →
// Google Antigravity.
var Tools = []Tool{
	{Provider: "claude", Binary: "claude", Label: "Claude Code", StatusArgs: []string{"auth", "status"}, RunPrefix: []string{"-p"}},
	{Provider: "chatgpt", Binary: "codex", Label: "Codex", StatusArgs: []string{"login", "status"}, RunPrefix: []string{"exec"}},
	{Provider: "antigravity", Binary: "agy", Label: "Antigravity", StatusArgs: []string{"login", "--status"}},
}

// Status is a detection result for one tool. Path is the resolved binary
// location (non-secret). Authenticated is true only when the tool is Found and
// its status command exited 0.
type Status struct {
	Provider      string `json:"provider"`
	Binary        string `json:"binary"`
	Label         string `json:"label"`
	Found         bool   `json:"found"`
	Authenticated bool   `json:"authenticated"`
	Runnable      bool   `json:"runnable"` // has a headless one-shot run mode
	Path          string `json:"path,omitempty"`
}

// Detect reports which tools are present, resolving each binary with look
// (exec.LookPath in production). It runs no CLI and reads no credential.
func Detect(look func(string) (string, error)) []Status {
	out := make([]Status, 0, len(Tools))
	for _, t := range Tools {
		s := Status{Provider: t.Provider, Binary: t.Binary, Label: t.Label, Runnable: len(t.RunPrefix) > 0}
		if p, err := look(t.Binary); err == nil && p != "" {
			s.Found = true
			s.Path = p
		}
		out = append(out, s)
	}
	return out
}

// Prober reports whether a tool at path is signed in by running args. The
// production prober execs with a timeout and uses ONLY the exit code; a test can
// substitute a fake.
type Prober func(ctx context.Context, path string, args []string) bool

// DetectAndProbe detects presence (via look) and, for each found tool, probes
// sign-in (via probe) concurrently. A nil probe skips auth checks. Each found
// tool's probe writes its own slice element, so the concurrent writes don't race.
func DetectAndProbe(ctx context.Context, look func(string) (string, error), probe Prober) []Status {
	out := Detect(look)
	if probe == nil {
		return out
	}
	var wg sync.WaitGroup
	for i := range out {
		if !out[i].Found {
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out[i].Authenticated = probe(ctx, out[i].Path, Tools[i].StatusArgs)
		}(i)
	}
	wg.Wait()
	return out
}

// execProbe returns the production Prober: it execs the status command with a
// timeout and returns true iff it exits 0. stdin/stdout/stderr default to the
// null device, so the command's output (which may carry identifiers) is never
// captured, and no interactive prompt can block it.
func execProbe(timeout time.Duration) Prober {
	return func(ctx context.Context, path string, args []string) bool {
		pctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return exec.CommandContext(pctx, path, args...).Run() == nil
	}
}

// DetectAndProbePATH detects and probes against the real environment, bounding
// each probe to 20s.
func DetectAndProbePATH(ctx context.Context) []Status {
	return DetectAndProbe(ctx, exec.LookPath, execProbe(20*time.Second))
}

// ToolByProvider returns the tool backing a provider connection, or false.
func ToolByProvider(provider string) (Tool, bool) {
	for _, t := range Tools {
		if t.Provider == provider {
			return t, true
		}
	}
	return Tool{}, false
}

// ToolByBinary returns the tool whose CLI binary matches, or false.
func ToolByBinary(binary string) (Tool, bool) {
	for _, t := range Tools {
		if t.Binary == binary {
			return t, true
		}
	}
	return Tool{}, false
}
