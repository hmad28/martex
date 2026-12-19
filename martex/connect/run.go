package connect

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// maxRunOutputBytes caps a one-shot run's captured output in memory.
const maxRunOutputBytes = 1 << 20 // 1 MiB

// capBuf collects up to max bytes and silently discards the rest, so a runaway
// CLI cannot exhaust memory. It never errors, letting the process finish.
type capBuf struct {
	b   bytes.Buffer
	max int
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room > 0 {
		if room > len(p) {
			room = len(p)
		}
		c.b.Write(p[:room])
	}
	return len(p), nil
}

// Run executes a one-shot prompt against the tool's official CLI in headless
// mode, reusing the CLI's own local session — MARTEX reads no credential. It
// runs in dir (a scratch directory that contains any file the CLI writes) with
// stdin closed, and captures stdout up to maxRunOutputBytes.
//
// No --dangerously-skip-permissions (Claude) is passed, so the CLI stays in its
// fail-safe mode: tool actions needing approval are refused rather than run,
// keeping a one-shot prompt a read/answer action. The caller bounds runtime
// with ctx and must pass a user-supplied prompt (never untrusted feed content,
// which could prompt-inject the CLI).
//
// shortcut: claude + codex only, non-streaming. Add agy (ACP) and token
// streaming when the UI needs live output.
func Run(ctx context.Context, tool Tool, path, dir, prompt string) (string, error) {
	if len(tool.RunPrefix) == 0 {
		return "", fmt.Errorf("connect: %s has no headless run mode", tool.Binary)
	}
	args := append(append([]string{}, tool.RunPrefix...), prompt)
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	out := &capBuf{max: maxRunOutputBytes}
	errb := &capBuf{max: 8 << 10}
	cmd.Stdout = out
	cmd.Stderr = errb
	if err := cmd.Run(); err != nil {
		msg := errb.b.String()
		if msg == "" {
			msg = err.Error()
		}
		return out.b.String(), fmt.Errorf("connect: %s run failed: %s", tool.Binary, msg)
	}
	return out.b.String(), nil
}
