package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestFlattenPrompt(t *testing.T) {
	req := llm.CompletionRequest{
		System:   []string{"you are helpful"},
		Messages: []llm.Message{llm.UserText("hello"), {Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("hi")}}},
	}
	got := flattenPrompt(req)
	for _, want := range []string{"you are helpful", "user: hello", "assistant: hi"} {
		if !strings.Contains(got, want) {
			t.Errorf("flattenPrompt missing %q in:\n%s", want, got)
		}
	}
}

func TestConfigFromCLI(t *testing.T) {
	c := ConfigFrom("cli", "claude", "", "", "")
	if c.Format != FormatCLI {
		t.Errorf("format = %q, want %q", c.Format, FormatCLI)
	}
	if c.NeedsAPIKey() {
		t.Error("a cli profile must not require an API key")
	}
}
