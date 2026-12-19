-- The idempotent schema supplies the DDL; this migration records the feature version.
-- Allow the 'cli' LLM profile format (local subscription CLI backend: claude/codex run headless).
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','cli'));
