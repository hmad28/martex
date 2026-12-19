# MARTEX — Reconciliation Plan (blueprint ↔ ARTEX codebase)

**Status:** planning · pre-implementation · no feature code written yet
**Baseline:** `BaaRai/ARTEX` fork, branch `main`, commit `e9d4217e` (verified locally)
**Source brief:** `MARTEX_Final_Product_Blueprint.md` v1.0 (proposed architecture, written without
verifying the real repo — it says so repeatedly). This document grounds that brief against the
actual code.

> **Core finding:** ~70% of the blueprint already exists in ARTEX under different names. Following
> the brief literally would rebuild shipped infrastructure. The only genuinely large net-new piece
> is **live advisory ingestion (MARTEX Intel)**. Everything else is *extend/reuse/wire*, not *build*.

```mermaid
flowchart LR
    subgraph BP["Blueprint modules"]
        W["Workspace / Program / Scope"]
        CX["Cortex nightly research"]
        MEM["Memory / lessons"]
        MK["MCP knowledge tools"]
        EV["Evidence / Findings / Reports"]
        DG["Morning digest"]
        CN["Connect / BYOS"]
        IN["Intel feeds: CVE/NVD/OSV/GHSA/KEV"]
    end
    subgraph EX["Already in ARTEX — reuse / extend"]
        A1["companies + company_scope + task_scope"]
        A2["Dreamer: task_dreamer_*"]
        A3["rsi_lessons"]
        A4["cmd/artex-mcp-server"]
        A5["findings + evidence/ + report/"]
        A6["notify"]
        A7["llm_profiles + llmpool"]
    end
    NEW[["NET-NEW: live advisory ingestion"]]
    W --> A1
    CX --> A2
    MEM --> A3
    MK --> A4
    EV --> A5
    DG --> A6
    CN --> A7
    IN --> NEW
```

---

## 1. Blueprint module ↔ existing ARTEX reality

| Blueprint module | Exists today? | Reality in the codebase |
| --- | --- | --- |
| Workspace / Program / Scope (new tables `workspaces`, `program_records`, `scope_revisions`) | ✅ different name | `companies` + `company_scope` + `task_scope` — already versioned, deny-by-default, with approval + audit (`docs/managed-execution-scope-and-audit.md`). A parallel table set would duplicate the source of truth. |
| Cortex — nightly bounded research, redacted, display-only, no execution path | ✅ almost exact: **Dreamer** | `docs/dreamer-background.md`, `docs/dreamer-proposal.md`; tables `task_dreamer_batches`, `task_dreamer_state`, `task_dreamer_activity`. Dreamer is already tool-free, redacts excerpts, obeys cadence/budget, and **never feeds planner/execution**. That is Cortex's safety model, already built. |
| Memory / lessons learned | ✅ exists | `rsi_lessons` (+ `rsi_lesson_evidence`, `rsi_lesson_usage`), company-scoped, status workflow. |
| MCP knowledge service (read-only) | ✅ container exists | `cmd/artex-mcp-server`, `cmd/artex-mcp-bridge`. Add read-only tools; do not build a new service. ARTEX also already *connects* to external MCP (System → MCP). |
| Connect / BYOS multi-provider | ⚠️ partial | `llm_profiles` + `llmpool`/`llmrec` already do multi-provider with health/rotation/usage capture. Net-new & highest-risk: OAuth "Sign in with ChatGPT" / native Claude Code — a legal/policy gate, not just code. |
| Evidence / Findings / Reports | ✅ exists | `findings`, `finding_retests`, `finding_traffic_bindings`, `evidence/`, `traffic_evidence_snapshots`, `report/` (MD/CSV/JSON). Brief itself says "extend existing". |
| Morning digest delivery | ✅ exists | `notify` package (email/webhook/Telegram/Slack/Teams/…). |
| Scheduler safe on a sleeping laptop (FR-06) | ✅ foundation | `scheduler_state` (generic key/value). Needs added catch-up behavior + fake-clock test on top. |
| **MARTEX Intel — live CVE / NVD / OSV / GHSA / KEV feeds** | ❌ **net-new** | `knowledge/` is a static taxonomy pack (ATT&CK/WSTG/CWE, embedded, generated offline). **VEDAS** (`docs/vedas-catalog.md`) is a Nuclei/Suricata *signature* catalog, not an advisory feed. No `advisory/cve/intelligence/osv/ghsa` table exists (verified). Live advisory ingestion — incremental sync, revisions, withdrawals, provenance — is the real work. |

---

## 2. Design decisions (confirmed direction)

1. **Reuse, don't duplicate.** Treat workspace/program/scope as the existing
   `companies`/`company_scope`/`task_scope`; add thin columns via new migrations (`0041+`) instead
   of parallel tables.
2. **Cortex = a Dreamer mode, not a second research engine.** Point Dreamer at an Intel snapshot
   (not the task graph) so there is one background path and one security review, not two.
3. **Keep upstream Go package names.** Brief §10.2 agrees. Rebrand lives only in user-facing strings
   plus the new `martex/` folder. Never rename `agent/ server/ db/ traffic/ …`.
4. **Migrations are fix-forward and checksum-locked.** `db.Open` runs idempotent `schema.sql` then
   applies `migrations/NNNN_*.sql` once (SHA-256 recorded). Never edit a published migration. New
   DDL starts at `0041`.
5. **BYOS OAuth is last and gated.** Provider entitlements can change and must not be assumed; it
   cannot block earlier phases.
6. **Do not weaken any native control.** Sandbox, guard, target gate, egress governor, approvals,
   untrusted-output boundary stay intact. No MARTEX path reaches active network execution.

---

## 3. Revised phases (reality-based, replaces the brief's 8 phases)

- **P0 — Baseline (light, no feature code):** pin commit `e9d4217e`, create branch `martex`, record
  AGPL-3.0 obligations, build synthetic fixtures, run baseline tests green.
- **P1 — Intel ingestion (the net-new backbone):** start with ONE clean-API source (OSV or GHSA) →
  `intelligence_sources` / `intelligence_records` / `intelligence_revisions` (migrations `0041+`),
  deterministic parse, dedup + alias (CVE/GHSA/OSV), provenance, withdrawal/supersede handling,
  partial-fetch-never-corrupts guarantee, source-health UI.
- **P2 — Catalog, search, MCP read tools:** PostgreSQL full-text + exact-identifier search over Intel
  data; expose read-only tools through the existing `cmd/artex-mcp-server`.
- **P3 — Cortex (extend Dreamer):** Dreamer reads an Intel snapshot, emits knowledge-card drafts →
  review → publish; digest via `notify`; 03:00 WIB scheduling with bounded catch-up on `scheduler_state`.
- **P4 — Workspace / Reports UI:** reuse `companies`/`findings`/`report`; add MARTEX screens + audit view.
- **P5 — Connect / BYOS:** last, behind an entitlement gate; no silent paid fallback.

```mermaid
flowchart TD
    P0["P0 — Baseline: pin commit, branch, fixtures"] --> P1["P1 — Intel ingestion (net-new backbone)"]
    P1 --> P2["P2 — Catalog + search + MCP read tools"]
    P2 --> P3["P3 — Cortex = extend Dreamer"]
    P3 --> P4["P4 — Workspace + Reports UI"]
    P4 --> P5["P5 — Connect / BYOS (gated, last)"]
```

---

## 4. Net-new vs extend (effort shape)

| Genuinely new | Extend / reuse / wire only |
| --- | --- |
| Intel live ingestion (P1) — the one large build | Workspace ← `companies`/`company_scope` |
| Knowledge-card schema + review lifecycle (P3) | Cortex ← Dreamer |
| BYOS OAuth connectors (P5) — legal-gated | Memory ← `rsi_lessons` |
| MARTEX-specific UI screens + audit view (P4) | MCP read tools ← `cmd/artex-mcp-server` |
| Scheduler catch-up + fake-clock test (P3) | Reports/Evidence ← `report/`, `evidence/`, findings |
|  | Digest ← `notify`; multi-provider ← `llm_profiles`/`llmpool` |

---

## 5. Open risks / items to decide before building

- **AGPL-3.0.** This is a derivative work. Preserve copyright/license notices; evaluate
  corresponding-source obligations before distributing or offering over a network.
- **BYOS entitlements.** "Has a subscription" ≠ "allowed in an unattended scheduler." Treat the
  provider-permission check as a release gate (FR-17/FR-18).
- **`scheduler_state` is only key/value.** FR-06 catch-up needs its own last-run/lease tracking built
  on that generic store; verify behavior with a fake clock (sleeping Windows laptop case).
- **Workspace mapping depth.** Decide how much of "program/scope_revisions" maps onto existing
  `company_scope` vs. needs thin additive columns — settle before writing migration `0041`.
- **Semantic search** stays optional (post-V1) per brief §7.1 / §10.1; start with PostgreSQL FTS.

---

## 6. Upstream sync strategy (community ARTEX keeps updating)

**Chosen setup (2026-12-20):** push everything to the owner's repo. `origin` →
`https://github.com/hmad28/martex.git` (hmad28); the community repo is kept as `upstream` (fetch-only)
so updates can still be pulled in. MARTEX work lives on `main` in the owner's repo, and the community
ARTEX history is **preserved** (AGPL attribution), not re-initialised.

```mermaid
flowchart LR
    UP[("upstream: BaaRai/ARTEX (community)")] -->|"fetch + review"| MAIN["main: ARTEX history + MARTEX work"]
    MAIN -->|"push"| ORG[("origin: hmad28/martex")]
```

| Remote | Repo | Role |
| --- | --- | --- |
| `origin` | `hmad28/martex` | MARTEX work lives and pushes here. |
| `upstream` | `BaaRai/ARTEX` (community) | fetch-only; source of updates, merged under review. |

**Sync loop (brief §12.4 — never auto-merge security-sensitive changes):**
1. `git fetch upstream` → inspect `upstream/main` vs the pinned baseline.
2. Review the diff, flagging changes to native controls: `agent/ intercept/ guard/ egress/ sandbox/
   landlock/ server/auth*`. These get read before merge, not after.
3. Merge the reviewed `upstream/main` into `main`; bump the pinned-baseline commit in this doc.
4. Run baseline tests + migration apply/rollback on synthetic fixtures + a backup/restore drill.
5. Resolve conflicts — migration numbering is the likely hotspot (upstream may also add `0041+`).
6. Only then push.
