// Package connect detects the official provider CLIs installed locally, so
// MARTEX Connect can show which native clients are available (BYOS, blueprint
// 8.1). It only checks whether a binary is on PATH — it runs nothing, reads no
// credentials, and never touches the CLI's stored session.
package connect

import "os/exec"

// Tool maps an installed official CLI to the provider connection it backs.
type Tool struct {
	Provider string
	Binary   string
	Label    string
}

// Tools is the fixed set of local CLIs MARTEX can detect. Each is the provider's
// own official client (the blueprint 8.1 native-client path): claude → Claude
// Code, codex → ChatGPT/Codex, agy → Google Antigravity.
var Tools = []Tool{
	{Provider: "claude", Binary: "claude", Label: "Claude Code"},
	{Provider: "chatgpt", Binary: "codex", Label: "Codex"},
	{Provider: "antigravity", Binary: "agy", Label: "Antigravity"},
}

// Status is a detection result for one tool. Path is the resolved binary
// location (non-secret); Found is false when the binary is not on PATH.
type Status struct {
	Provider string `json:"provider"`
	Binary   string `json:"binary"`
	Label    string `json:"label"`
	Found    bool   `json:"found"`
	Path     string `json:"path,omitempty"`
}

// Detect reports which tools are present, resolving each binary with look
// (exec.LookPath in production). It runs no CLI and reads no credential:
// presence on PATH is the whole check.
func Detect(look func(string) (string, error)) []Status {
	out := make([]Status, 0, len(Tools))
	for _, t := range Tools {
		s := Status{Provider: t.Provider, Binary: t.Binary, Label: t.Label}
		if p, err := look(t.Binary); err == nil && p != "" {
			s.Found = true
			s.Path = p
		}
		out = append(out, s)
	}
	return out
}

// DetectPATH detects against the real PATH.
func DetectPATH() []Status { return Detect(exec.LookPath) }
