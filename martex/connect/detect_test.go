package connect

import (
	"context"
	"errors"
	"testing"
)

func TestDetect(t *testing.T) {
	// Fake PATH lookup: only claude is installed.
	look := func(bin string) (string, error) {
		if bin == "claude" {
			return "/usr/bin/claude", nil
		}
		return "", errors.New("not found")
	}
	got := Detect(look)
	if len(got) != len(Tools) {
		t.Fatalf("Detect returned %d statuses, want %d", len(got), len(Tools))
	}

	by := map[string]Status{}
	for _, s := range got {
		by[s.Provider] = s
	}
	if c := by["claude"]; !c.Found || c.Path != "/usr/bin/claude" || c.Binary != "claude" {
		t.Errorf("claude status wrong: %+v", c)
	}
	if by["chatgpt"].Found || by["antigravity"].Found {
		t.Errorf("absent tools reported found: %+v", got)
	}
	// A nonexistent-but-no-error lookup (empty path) must not count as found.
	empty := Detect(func(string) (string, error) { return "", nil })
	for _, s := range empty {
		if s.Found {
			t.Errorf("empty path counted as found: %+v", s)
		}
	}
}

func TestDetectAndProbe(t *testing.T) {
	look := func(bin string) (string, error) {
		if bin == "claude" || bin == "codex" {
			return "/bin/" + bin, nil
		}
		return "", errors.New("not found")
	}
	// Fake prober: claude signed in, codex not. Must only be called for found tools.
	probe := func(_ context.Context, path string, _ []string) bool {
		if path == "/bin/agy" {
			t.Error("probed an absent tool")
		}
		return path == "/bin/claude"
	}
	by := map[string]Status{}
	for _, s := range DetectAndProbe(context.Background(), look, probe) {
		by[s.Provider] = s
	}
	if !by["claude"].Authenticated {
		t.Error("claude should be authenticated")
	}
	if by["chatgpt"].Authenticated {
		t.Error("codex is found but not signed in; must not be authenticated")
	}
	if by["antigravity"].Authenticated || by["antigravity"].Found {
		t.Error("agy absent; must be neither found nor authenticated")
	}
}
