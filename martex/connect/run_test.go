package connect

import (
	"context"
	"strings"
	"testing"
)

func TestRunNoHeadlessMode(t *testing.T) {
	agy, ok := ToolByProvider("antigravity")
	if !ok {
		t.Fatal("antigravity tool missing")
	}
	if _, err := Run(context.Background(), agy, "/bin/agy", t.TempDir(), "hi"); err == nil {
		t.Error("expected error for a tool without a headless run mode")
	}
}

func TestCapBuf(t *testing.T) {
	c := &capBuf{max: 4}
	n, _ := c.Write([]byte("abcdefg"))
	if n != 7 {
		t.Errorf("Write reported %d, want 7 (overflow is consumed, not errored)", n)
	}
	if got := c.b.String(); got != "abcd" {
		t.Errorf("capped to %q, want %q", got, "abcd")
	}
}

func TestToolByProvider(t *testing.T) {
	if _, ok := ToolByProvider("nope"); ok {
		t.Error("unknown provider should not resolve")
	}
	claude, ok := ToolByProvider("claude")
	if !ok || strings.Join(claude.RunPrefix, " ") != "-p" {
		t.Errorf("claude run prefix = %v", claude.RunPrefix)
	}
}
