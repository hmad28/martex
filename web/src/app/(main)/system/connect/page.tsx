"use client";

import Link from "next/link";
import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { apiFetch } from "@/lib/api-fetch";

type ProviderConnection = {
  provider: string;
  mechanism: string;
  status: string;
  eligibility: string;
  reference: string;
  allowed_workloads: string[] | null;
  budget_limit_cents?: number | null;
  last_verified_at?: string | null;
  notes: string;
};

type Draft = { status: string; reference: string; workloads: string; budget: string };

type CLIStatus = {
  provider: string;
  binary: string;
  label: string;
  found: boolean;
  authenticated: boolean;
  runnable: boolean;
  path?: string;
};

function cliBadge(c: CLIStatus) {
  if (!c.found) return <Badge variant="outline">{t("not installed")}</Badge>;
  if (c.authenticated) return <Badge variant="secondary">{t("signed in")}</Badge>;
  return <Badge variant="outline">{t("installed, not signed in")}</Badge>;
}

type ActiveProfile = { id: string; name: string; format: string; model: string; is_default: boolean };

// A profile's format tells whether the live backend is an API key or a local
// subscription CLI. "cli" is the local-subscription backend (slice P5d+).
function backendKind(format: string) {
  return format === "cli" ? t("AI subscription") : t("API key / provider");
}

const STATUSES = ["disconnected", "connected", "error", "unknown"];

function eligibilityVariant(e: string): "secondary" | "destructive" | "outline" {
  if (e === "supported") return "secondary";
  if (e === "unsupported") return "destructive";
  return "outline";
}

export default function ConnectPage() {
  const [providers, setProviders] = React.useState<ProviderConnection[] | null>(null);
  const [clis, setClis] = React.useState<CLIStatus[]>([]);
  const [activeProfile, setActiveProfile] = React.useState<ActiveProfile | null>(null);
  const [runPrompt, setRunPrompt] = React.useState<Record<string, string>>({});
  const [runOutput, setRunOutput] = React.useState<Record<string, string>>({});
  const [runningProvider, setRunningProvider] = React.useState("");
  const [drafts, setDrafts] = React.useState<Record<string, Draft>>({});
  const [error, setError] = React.useState("");
  const [savingProvider, setSavingProvider] = React.useState("");
  const [msg, setMsg] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const r = await apiFetch("/connect/providers");
      if (!r.ok) throw new Error(`${r.status}`);
      const data = (await r.json()) as { providers: ProviderConnection[] };
      const list = data.providers ?? [];
      setProviders(list);
      const d: Record<string, Draft> = {};
      for (const p of list) {
        d[p.provider] = {
          status: p.status,
          reference: p.reference,
          workloads: (p.allowed_workloads ?? []).join(", "),
          budget: p.budget_limit_cents == null ? "" : (p.budget_limit_cents / 100).toString(),
        };
      }
      setDrafts(d);
      setError("");

      const cr = await apiFetch("/connect/cli");
      if (cr.ok) {
        const cd = (await cr.json()) as { clis: CLIStatus[] };
        setClis(cd.clis ?? []);
      }

      const pr = await apiFetch("/llm/profiles");
      if (pr.ok) {
        const pd = (await pr.json()) as { profiles: ActiveProfile[] };
        setActiveProfile((pd.profiles ?? []).find((p) => p.is_default) ?? null);
      }
    } catch (e) {
      setError((e as Error).message || t("Failed to load"));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  function setDraft(provider: string, patch: Partial<Draft>) {
    setDrafts((d) => ({ ...d, [provider]: { ...d[provider], ...patch } }));
  }

  async function runCli(provider: string) {
    const prompt = (runPrompt[provider] ?? "").trim();
    if (!prompt) return;
    setRunningProvider(provider);
    setRunOutput((o) => ({ ...o, [provider]: "" }));
    try {
      const r = await apiFetch(`/connect/cli/${provider}/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt }),
      });
      const data = (await r.json()) as { output?: string; error?: string };
      const text = data.error ? `${data.error}\n\n${data.output ?? ""}`.trim() : (data.output ?? "");
      setRunOutput((o) => ({ ...o, [provider]: text || t("(no output)") }));
    } catch (e) {
      setRunOutput((o) => ({ ...o, [provider]: (e as Error).message }));
    } finally {
      setRunningProvider("");
    }
  }

  async function save(provider: string) {
    const draft = drafts[provider];
    if (!draft) return;
    let budget: number | null = null;
    if (draft.budget.trim()) {
      const dollars = Number.parseFloat(draft.budget);
      if (Number.isNaN(dollars) || dollars < 0) {
        setMsg(t("Budget must be a non-negative number."));
        return;
      }
      budget = Math.round(dollars * 100);
    }
    setSavingProvider(provider);
    setMsg("");
    try {
      const r = await apiFetch(`/connect/providers/${provider}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status: draft.status,
          reference: draft.reference,
          allowed_workloads: draft.workloads
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          budget_limit_cents: budget,
        }),
      });
      if (!r.ok) throw new Error(`${r.status}`);
      setMsg(`${t("Saved")}: ${provider}`);
      await load();
    } catch (e) {
      setMsg((e as Error).message || t("Save failed"));
    } finally {
      setSavingProvider("");
    }
  }

  let body: React.ReactNode;
  if (error) {
    body = <p className="text-sm text-destructive">{error}</p>;
  } else if (providers === null) {
    body = <p className="text-sm text-muted-foreground">{t("Loading…")}</p>;
  } else {
    body = (
      <div className="flex flex-col gap-4">
        {providers.map((p) => (
          <Card key={p.provider}>
            <CardHeader>
              <div className="flex items-center gap-2">
                <CardTitle className="capitalize">{p.provider}</CardTitle>
                <Badge variant={eligibilityVariant(p.eligibility)}>{p.eligibility}</Badge>
              </div>
              <CardDescription>{p.mechanism}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <p className="text-sm text-muted-foreground">{p.notes}</p>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor={`${p.provider}-status`}>{t("Status")}</Label>
                  <select
                    id={`${p.provider}-status`}
                    value={drafts[p.provider]?.status ?? p.status}
                    onChange={(e) => setDraft(p.provider, { status: e.target.value })}
                    className="h-9 rounded-md border border-input bg-transparent px-3 text-sm"
                  >
                    {STATUSES.map((st) => (
                      <option key={st} value={st}>
                        {st}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor={`${p.provider}-ref`}>{t("Account reference (non-secret)")}</Label>
                  <Input
                    id={`${p.provider}-ref`}
                    value={drafts[p.provider]?.reference ?? ""}
                    onChange={(e) => setDraft(p.provider, { reference: e.target.value })}
                    placeholder={t("e.g. workspace or account label")}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor={`${p.provider}-wl`}>{t("Allowed workloads (comma-separated)")}</Label>
                  <Input
                    id={`${p.provider}-wl`}
                    value={drafts[p.provider]?.workloads ?? ""}
                    onChange={(e) => setDraft(p.provider, { workloads: e.target.value })}
                    placeholder="research, dev"
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor={`${p.provider}-budget`}>{t("Budget limit (USD, blank = none)")}</Label>
                  <Input
                    id={`${p.provider}-budget`}
                    value={drafts[p.provider]?.budget ?? ""}
                    onChange={(e) => setDraft(p.provider, { budget: e.target.value })}
                    placeholder="25.00"
                    inputMode="decimal"
                  />
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Button size="sm" disabled={savingProvider !== ""} onClick={() => void save(p.provider)}>
                  {savingProvider === p.provider ? t("Saving…") : t("Save")}
                </Button>
                <span className="text-muted-foreground text-xs">
                  {p.last_verified_at
                    ? `${t("Last verified")}: ${new Date(p.last_verified_at).toLocaleString()}`
                    : t("Never verified")}
                </span>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
      <div>
        <h1 className="text-lg font-semibold">{t("Connect Providers")}</h1>
        <p className="text-sm text-muted-foreground">
          {t(
            "Bring your own subscription: record official provider connections, allowed workloads and budget. No passwords, cookies or tokens are stored here.",
          )}
        </p>
        {msg && <p className="mt-1 text-sm text-muted-foreground">{msg}</p>}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Active inference backend")}</CardTitle>
          <CardDescription>
            {t("What MARTEX actually uses to run models right now. Change it or add a backup under System → LLM.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2 text-sm">
          {activeProfile ? (
            <>
              <Badge>{backendKind(activeProfile.format)}</Badge>
              <span className="font-medium">{activeProfile.name}</span>
              <code className="text-muted-foreground text-xs">
                {activeProfile.format} · {activeProfile.model}
              </code>
            </>
          ) : (
            <span className="text-muted-foreground">{t("No active backend set — set one under System → LLM.")}</span>
          )}
          <Button asChild variant="outline" size="sm" className="ml-auto">
            <Link href="/system/llm">{t("Change / set up")}</Link>
          </Button>
        </CardContent>
      </Card>

      {clis.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>{t("Local provider CLIs")}</CardTitle>
            <CardDescription>
              {t(
                "Official native clients on this machine. MARTEX spawns each one reusing its own local session and never reads its stored login. Run a one-shot prompt on your own subscription below. This is not the agents' automatic backend — those still use the active API profile above.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {clis.map((c) => (
              <div key={c.binary} className="flex flex-col gap-2">
                <div className="flex items-center gap-2 text-sm">
                  {cliBadge(c)}
                  <span className="font-medium">{c.label}</span>
                  <code className="text-muted-foreground text-xs">{c.binary}</code>
                  {c.path && <span className="truncate text-muted-foreground text-xs">{c.path}</span>}
                </div>
                {c.found && !c.authenticated && (
                  <p className="text-muted-foreground text-xs">
                    {t("Run")} <code className="text-xs">{c.binary} login</code> {t("in a terminal to connect.")}
                  </p>
                )}
                {c.found && c.authenticated && c.runnable && (
                  <div className="flex flex-col gap-1.5">
                    <Textarea
                      value={runPrompt[c.provider] ?? ""}
                      onChange={(e) => setRunPrompt((p) => ({ ...p, [c.provider]: e.target.value }))}
                      placeholder={t("Ask your {label} subscription…", { label: c.label })}
                      rows={2}
                    />
                    <div className="flex items-center gap-2">
                      <Button size="sm" disabled={runningProvider !== ""} onClick={() => void runCli(c.provider)}>
                        {runningProvider === c.provider ? t("Running…") : t("Run on my subscription")}
                      </Button>
                      <span className="text-muted-foreground text-xs">
                        {t("Uses your own quota. One-shot, contained to a temp folder.")}
                      </span>
                    </div>
                    {runOutput[c.provider] && (
                      <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">
                        {runOutput[c.provider]}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {body}
    </div>
  );
}
