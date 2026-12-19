package connect

import (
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
