"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { apiFetch } from "@/lib/api-fetch";

type IntelSource = {
  id: number;
  kind: string;
  name: string;
  url: string;
  trust: string;
  enabled: boolean;
  sync_cursor: string;
  last_sync_at?: string | null;
  last_status: string;
};

type SyncResult = {
  fetched: number;
  created: number;
  unchanged: number;
  failed: number;
  cursor: string;
};

type WriteupResult = {
  record_id: number;
  created: boolean;
  title: string;
  vuln_class: string;
};

type IntelRecord = {
  id: number;
  stable_id: string;
  category: string;
  aliases: string[] | null;
  status: string;
  updated_at: string;
  source_kind: string;
  source_url: string;
  reviewed_at?: string | null;
  metadata?: { title?: string; summary?: string; vuln_class?: string } | null;
};

const RECORD_PAGE_SIZE = 50;
const CATEGORIES = ["", "advisory", "writeup", "exploited", "weakness", "concept"];

function statusVariant(status: string): "secondary" | "destructive" | "outline" {
  if (status === "ok") return "secondary";
  if (status === "failed") return "destructive";
  return "outline"; // "partial" or never synced
}

// recordTitle picks the best human label from a record's untrusted metadata,
// whose shape varies by source (OSV advisory vs write-up), falling back to id.
function recordTitle(rec: IntelRecord): string {
  return rec.metadata?.title ?? rec.metadata?.summary ?? rec.stable_id;
}

export default function IntelPage() {
  const [sources, setSources] = React.useState<IntelSource[] | null>(null);
  const [error, setError] = React.useState("");
  const [syncingId, setSyncingId] = React.useState<number | null>(null);
  const [syncMsg, setSyncMsg] = React.useState("");
  const [wuText, setWuText] = React.useState("");
  const [wuURL, setWuURL] = React.useState("");
  const [wuSubmitting, setWuSubmitting] = React.useState(false);
  const [wuMsg, setWuMsg] = React.useState("");
  const [records, setRecords] = React.useState<IntelRecord[]>([]);
  const [queryInput, setQueryInput] = React.useState("");
  const [query, setQuery] = React.useState(""); // applied on submit, not per keystroke
  const [category, setCategory] = React.useState("");
  const [pendingOnly, setPendingOnly] = React.useState(false);
  const [offset, setOffset] = React.useState(0);
  const [recErr, setRecErr] = React.useState("");

  const loadRecords = React.useCallback(async () => {
    const params = new URLSearchParams({ limit: String(RECORD_PAGE_SIZE), offset: String(offset) });
    if (category) params.set("category", category);
    if (query.trim()) params.set("q", query.trim());
    if (pendingOnly) params.set("review", "pending");
    try {
      const r = await apiFetch(`/intel/records?${params.toString()}`);
      if (!r.ok) throw new Error(`${r.status}`);
      const data = (await r.json()) as { records: IntelRecord[] };
      setRecords(data.records ?? []);
      setRecErr("");
    } catch (e) {
      setRecErr((e as Error).message || t("Failed to load"));
    }
  }, [category, offset, pendingOnly, query]);

  React.useEffect(() => {
    void loadRecords();
  }, [loadRecords]);

  const load = React.useCallback(async () => {
    try {
      const r = await apiFetch("/intel/sources");
      if (!r.ok) throw new Error(`${r.status}`);
      const data = (await r.json()) as { sources: IntelSource[] };
      setSources(data.sources ?? []);
      setError("");
    } catch (e) {
      setError((e as Error).message || t("Failed to load"));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function sync(id: number) {
    setSyncingId(id);
    setSyncMsg("");
    try {
      const r = await apiFetch(`/intel/sources/${id}/sync`, { method: "POST" });
      if (!r.ok) throw new Error(`${r.status}`);
      const res = (await r.json()) as SyncResult;
      setSyncMsg(
        `${t("Synced")}: +${res.created} ${t("new")} / =${res.unchanged} ${t("unchanged")} / ✗${res.failed} ${t("failed")}`,
      );
      await load();
    } catch (e) {
      setSyncMsg((e as Error).message || t("Sync failed"));
    } finally {
      setSyncingId(null);
    }
  }

  async function submitWriteup() {
    if (!wuText.trim()) return;
    setWuSubmitting(true);
    setWuMsg("");
    try {
      const r = await apiFetch("/intel/writeups", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: wuText, source_url: wuURL }),
      });
      if (!r.ok) throw new Error(`${r.status}`);
      const res = (await r.json()) as WriteupResult;
      const verb = res.created ? t("Added") : t("Updated");
      setWuMsg(`${verb}: ${res.vuln_class} — ${res.title}`);
      setWuText("");
      setWuURL("");
      await load();
    } catch (e) {
      setWuMsg((e as Error).message || t("Extraction failed"));
    } finally {
      setWuSubmitting(false);
    }
  }

  let body: React.ReactNode;
  if (error) {
    body = <p className="text-sm text-destructive">{error}</p>;
  } else if (sources === null) {
    body = <p className="text-sm text-muted-foreground">{t("Loading…")}</p>;
  } else if (sources.length === 0) {
    body = <p className="text-sm text-muted-foreground">{t("No feeds configured yet.")}</p>;
  } else {
    body = (
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t("Source")}</TableHead>
            <TableHead>{t("Kind")}</TableHead>
            <TableHead>{t("Trust")}</TableHead>
            <TableHead>{t("Status")}</TableHead>
            <TableHead>{t("Last sync")}</TableHead>
            <TableHead className="text-right">{t("Actions")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {sources.map((src) => (
            <TableRow key={src.id}>
              <TableCell className="font-medium">
                {src.name}
                {!src.enabled && (
                  <Badge variant="outline" className="ml-2">
                    {t("disabled")}
                  </Badge>
                )}
              </TableCell>
              <TableCell className="uppercase text-muted-foreground">{src.kind}</TableCell>
              <TableCell>{src.trust}</TableCell>
              <TableCell>
                <Badge variant={statusVariant(src.last_status)}>{src.last_status || t("never synced")}</Badge>
              </TableCell>
              <TableCell className="text-muted-foreground">
                {src.last_sync_at ? new Date(src.last_sync_at).toLocaleString() : t("—")}
              </TableCell>
              <TableCell className="text-right">
                <Button size="sm" variant="outline" disabled={syncingId !== null} onClick={() => void sync(src.id)}>
                  {syncingId === src.id ? t("Syncing…") : t("Sync now")}
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  function applySearch() {
    setOffset(0);
    setQuery(queryInput);
  }

  async function review(id: number) {
    try {
      const r = await apiFetch(`/intel/records/${id}/review`, { method: "POST" });
      if (!r.ok) throw new Error(`${r.status}`);
      await loadRecords();
    } catch (e) {
      setRecErr((e as Error).message || t("Review failed"));
    }
  }

  // Review only applies to quarantined write-ups; feed records show nothing.
  function reviewCell(rec: IntelRecord): React.ReactNode {
    if (rec.category !== "writeup") return <span className="text-muted-foreground">{t("—")}</span>;
    if (rec.reviewed_at) return <Badge variant="secondary">{t("reviewed")}</Badge>;
    return (
      <Button size="sm" variant="outline" onClick={() => void review(rec.id)}>
        {t("Mark reviewed")}
      </Button>
    );
  }

  let recordsBody: React.ReactNode;
  if (recErr) {
    recordsBody = <p className="text-sm text-destructive">{recErr}</p>;
  } else if (records.length === 0) {
    recordsBody = (
      <p className="text-sm text-muted-foreground">{t("No records yet. Sync a feed or add a write-up.")}</p>
    );
  } else {
    recordsBody = (
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t("Record")}</TableHead>
            <TableHead>{t("Category")}</TableHead>
            <TableHead>{t("Source")}</TableHead>
            <TableHead>{t("Aliases")}</TableHead>
            <TableHead>{t("Status")}</TableHead>
            <TableHead>{t("Updated")}</TableHead>
            <TableHead>{t("Review")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {records.map((rec) => (
            <TableRow key={rec.id}>
              <TableCell className="font-medium">
                <span className="block">{recordTitle(rec)}</span>
                <span className="text-muted-foreground text-xs">{rec.stable_id}</span>
              </TableCell>
              <TableCell>
                <Badge variant="outline">{rec.category}</Badge>
              </TableCell>
              <TableCell className="text-muted-foreground uppercase">{rec.source_kind}</TableCell>
              <TableCell className="text-muted-foreground">{(rec.aliases ?? []).slice(0, 3).join(", ")}</TableCell>
              <TableCell>{rec.status}</TableCell>
              <TableCell className="text-muted-foreground">{new Date(rec.updated_at).toLocaleDateString()}</TableCell>
              <TableCell>{reviewCell(rec)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
      <div>
        <h1 className="text-lg font-semibold">{t("Intel Feeds")}</h1>
        <p className="text-sm text-muted-foreground">{t("Security-intelligence sources and their last sync.")}</p>
        {syncMsg && <p className="mt-1 text-sm text-muted-foreground">{syncMsg}</p>}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Add a write-up")}</CardTitle>
          <CardDescription>
            {t(
              "Paste a security write-up (works for login-gated sources). An LLM extracts the vuln class, technique and payloads into the quarantined research catalog for review.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <Textarea
            value={wuText}
            onChange={(e) => setWuText(e.target.value)}
            placeholder={t("Paste the write-up text here…")}
            rows={8}
            disabled={wuSubmitting}
          />
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="wu-url">{t("Source URL (optional, not fetched)")}</Label>
            <Input
              id="wu-url"
              value={wuURL}
              onChange={(e) => setWuURL(e.target.value)}
              placeholder="https://…"
              disabled={wuSubmitting}
            />
          </div>
          <div className="flex items-center gap-3">
            <Button onClick={() => void submitWriteup()} disabled={wuSubmitting || !wuText.trim()}>
              {wuSubmitting ? t("Extracting…") : t("Extract & save")}
            </Button>
            {wuMsg && <span className="text-sm text-muted-foreground">{wuMsg}</span>}
          </div>
        </CardContent>
      </Card>

      {body}

      <Card>
        <CardHeader>
          <CardTitle>{t("Catalog")}</CardTitle>
          <CardDescription>{t("Browse and search ingested intelligence records.")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") applySearch();
              }}
              placeholder={t("Search id or alias (e.g. CVE-2021-44228)…")}
              className="max-w-xs"
            />
            <Button variant="outline" onClick={() => applySearch()}>
              {t("Search")}
            </Button>
            <select
              value={category}
              onChange={(e) => {
                setOffset(0);
                setCategory(e.target.value);
              }}
              className="h-9 rounded-md border border-input bg-transparent px-3 text-sm"
            >
              {CATEGORIES.map((c) => (
                <option key={c || "all"} value={c}>
                  {c === "" ? t("All categories") : c}
                </option>
              ))}
            </select>
            <label className="flex items-center gap-1.5 text-sm text-muted-foreground">
              <input
                type="checkbox"
                checked={pendingOnly}
                onChange={(e) => {
                  setOffset(0);
                  setPendingOnly(e.target.checked);
                }}
              />
              {t("Pending review only")}
            </label>
          </div>

          {recordsBody}

          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - RECORD_PAGE_SIZE))}
            >
              {t("Previous")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={records.length < RECORD_PAGE_SIZE}
              onClick={() => setOffset(offset + RECORD_PAGE_SIZE)}
            >
              {t("Next")}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
