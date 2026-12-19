-- MARTEX Connect (BYOS): the user's PREFERENCE and policy for each AI provider
-- connection. It stores NO secrets — no passwords, cookies, OAuth tokens or
-- session credentials (blueprint 8.2). Where a provider uses the official API
-- path, the actual API key stays in llm_profiles; this table holds only a
-- non-secret reference (an account label the official flow surfaced), the chosen
-- official mechanism, eligibility/status, allowed workloads and an explicit
-- budget policy, so Connect can fail closed and never do silent paid fallback.
--
-- Budgets are whole cents (BIGINT), not NUMERIC, so they scan cleanly across
-- drivers. NULL budget_limit_cents = no explicit limit configured.
CREATE TABLE IF NOT EXISTS provider_connections (
    id                 BIGSERIAL PRIMARY KEY,
    provider           TEXT NOT NULL UNIQUE CHECK (provider IN ('chatgpt','claude','antigravity','openrouter','ollama')),
    mechanism          TEXT NOT NULL DEFAULT '',
    status             TEXT NOT NULL DEFAULT 'disconnected' CHECK (status IN ('disconnected','connected','error','unknown')),
    eligibility        TEXT NOT NULL DEFAULT 'unknown' CHECK (eligibility IN ('supported','unsupported','unknown')),
    reference          TEXT NOT NULL DEFAULT '',   -- non-secret account label only
    allowed_workloads  JSONB NOT NULL DEFAULT '[]',
    budget_limit_cents BIGINT,                     -- NULL = no explicit limit
    budget_spent_cents BIGINT NOT NULL DEFAULT 0,
    last_verified_at   TIMESTAMPTZ,
    notes              TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_provider_connections_upd ON provider_connections;
CREATE TRIGGER trg_provider_connections_upd BEFORE UPDATE ON provider_connections
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
