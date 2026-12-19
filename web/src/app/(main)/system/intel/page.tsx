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

function statusVariant(status: string): "secondary" | "destructive" | "outline" {
  if (status === "ok") return "secondary";
  if (status === "failed") return "destructive";
  return "outline"; // "partial" or never synced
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
    </div>
  );
}
