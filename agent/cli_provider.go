package agent

import (
	"context"
	"fmt"
	"iter"
	"os"
	"os/exec"
	"strings"

	"github.com/Autumn-27/artex/martex/connect"
	"github.com/Autumn-27/norma/llm"
)

// FormatCLI marks a profile backed by a local subscription CLI (Claude Code,
// Codex) run headless, reusing the CLI's own session. It needs no API key and
// speaks no wire protocol — cliProvider execs the CLI and returns its text.
//
// The CLI runs its OWN agent loop over the flattened prompt, with its own tools;
// MARTEX-side tools in the request are not offered. So a cli profile is usable
// for conversation (the model answers in text) but cannot drive MARTEX tool
// calls. It is kept out of the failover pool (seeded PoolExclude) so it never
// silently backs an automated, tool-using run.
const FormatCLI llm.Format = "cli"

type cliProvider struct {
	tool connect.Tool
	path string
}

func newCLIProvider(c Config) (llm.Provider, error) {
	tool, ok := connect.ToolByBinary(c.Model)
	if !ok || len(tool.RunPrefix) == 0 {
		return nil, fmt.Errorf("agent: %q is not a runnable subscription CLI", c.Model)
	}
	path, err := exec.LookPath(tool.Binary)
	if err != nil {
		return nil, fmt.Errorf("agent: CLI %q not installed", tool.Binary)
	}
	return &cliProvider{tool: tool, path: path}, nil
}

// flattenPrompt turns the request's system segments and message history into a
// single prompt, since the CLI has no structured message API.
func flattenPrompt(req llm.CompletionRequest) string {
	var b strings.Builder
	for _, s := range req.System {
		b.WriteString(s)
		b.WriteString("\n\n")
	}
	for _, m := range req.Messages {
		for _, blk := range m.Content {
			if blk.Type == llm.BlockText && blk.Text != "" {
				b.WriteString(string(m.Role))
				b.WriteString(": ")
				b.WriteString(blk.Text)
				b.WriteString("\n\n")
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func (p *cliProvider) run(ctx context.Context, req llm.CompletionRequest) (string, error) {
	dir, err := os.MkdirTemp("", "martex-cli-chat-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	return connect.Run(ctx, p.tool, p.path, dir, flattenPrompt(req))
}

func (p *cliProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	out, err := p.run(ctx, req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(out)}}, "end_turn", llm.Usage{}, nil
}

// Stream runs the CLI once and emits its whole output as a single text delta.
// shortcut: not token-streamed; add live streaming when a CLI exposes a usable
// incremental output format.
func (p *cliProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		out, err := p.run(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: out}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}
