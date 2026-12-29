"use client";
import * as React from "react";

import { CheckIcon, CircleAlertIcon, RefreshCwIcon, RotateCcwIcon, ShieldCheckIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { AssuranceCriterion, AssuranceJob, TaskAssuranceResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

const TERMINAL = new Set(["confirmed", "negative", "na"]);

const statusClass = (status: string): string => {
  switch (status) {
    case "confirmed":
      return "border-emerald-500/50 text-emerald-700 dark:text-emerald-300";
    case "negative":
      return "border-sky-500/50 text-sky-700 dark:text-sky-300";
    case "na":
      return "border-slate-400/60 text-slate-600 dark:text-slate-300";
    case "invalidated":
    case "blocked":
      return "border-destructive/50 text-destructive";
    case "needs_human":
      return "border-amber-500/60 text-amber-700 dark:text-amber-300";
    case "testing":
      return "border-violet-500/50 text-violet-700 dark:text-violet-300";
    default:
      return "border-border text-muted-foreground";
  }
};

function refsText(refs: { kind: string; id: string; role?: string; note?: string }[] | undefined): string {
  if (!refs || refs.length === 0) return "—";
  return refs.map((r) => `${r.kind}:${r.id}${r.role ? `(${r.role})` : ""}${r.note ? ` ${r.note}` : ""}`).join("；");
}

export function AssuranceTab({ taskId, active }: { taskId: string; active: boolean }) {
  const { ui } = useUITranslation();
  const [data, setData] = React.useState<TaskAssuranceResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [busyId, setBusyId] = React.useState("");
  const [rechecking, setRechecking] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const next = await api.taskAssurance(taskId);
      setData(next);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(timer);
  }, [active, load]);

  const manualLabel = (status: string): string => {
    if (status === "open") return ui("assurance.reopen");
    if (status === "confirmed") return ui("assurance.humanConfirm");
    if (status === "negative") return ui("assurance.humanNegative");
    return ui("assurance.humanNA");
  };

  const resolve = async (c: AssuranceCriterion, status: string) => {
    const reason = window.prompt(ui("assurance.humanPrompt"), manualLabel(status));
    if (!reason?.trim()) return;
    setBusyId(c.id);
    try {
      await api.resolveAssuranceCriterion(taskId, c.id, { status, reason: reason.trim() });
      toast.success(ui("assurance.updated"));
      await load();
    } catch (e) {
      toast.error(ui("assurance.failed", { message: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusyId("");
    }
  };

  const recheck = async () => {
    setRechecking(true);
    try {
      const result = await api.recheckTaskAssurance(taskId);
      toast.info(ui("assurance.recheckResult", { summary: result.summary }));
      await load();
    } catch (e) {
      toast.error(ui("assurance.failed", { message: e instanceof Error ? e.message : String(e) }));
    } finally {
      setRechecking(false);
    }
  };

  const state = data?.assurance;
  const summary = data?.summary;
  const criteria = data?.criteria ?? [];
  const jobs = data?.jobs ?? [];

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold">{ui("assurance.title")}</h2>
          <p className="text-sm text-muted-foreground">{ui("assurance.subtitle")}</p>
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
            {loading ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
            {ui("assurance.refresh")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void recheck()} disabled={rechecking}>
            {rechecking ? <Spinner data-icon="inline-start" /> : <ShieldCheckIcon data-icon="inline-start" />}
            {ui("assurance.recheck")}
          </Button>
        </div>
      </div>

      {error && (
        <Card className="border-destructive/50">
          <CardContent className="flex items-center gap-2 py-3 text-sm text-destructive">
            <CircleAlertIcon className="size-4" />
            {ui("assurance.loadFailed", { message: error })}
          </CardContent>
        </Card>
      )}

      {state && summary && (
        <div className="grid gap-3 md:grid-cols-3">
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>{ui("assurance.status")}</CardDescription>
              <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                <Badge variant="outline">{state.status}</Badge>
                <span className="text-xs font-normal text-muted-foreground">
                  {ui("assurance.generation", { n: state.generation })}
                </span>
              </CardTitle>
            </CardHeader>
            <CardContent className="text-sm text-muted-foreground">
              {ui("assurance.required", { resolved: summary.resolved, required: summary.required })} ·{" "}
              {ui("assurance.total", { total: summary.total })}
            </CardContent>
          </Card>
          <Card className="md:col-span-2">
            <CardHeader className="pb-2">
              <CardDescription>{ui("assurance.gapSummary")}</CardDescription>
            </CardHeader>
            <CardContent className="text-sm whitespace-pre-wrap">
              {state.gap_summary?.trim() || ui("assurance.noGap")}
            </CardContent>
          </Card>
        </div>
      )}

      {!loading && criteria.length === 0 && (
        <Card>
          <CardContent className="py-8 text-center text-sm text-muted-foreground">{ui("assurance.empty")}</CardContent>
        </Card>
      )}

      {criteria.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{ui("assurance.criteria")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {criteria.map((c) => {
              const terminal = TERMINAL.has(c.status);
              return (
                <div key={c.id} className="rounded-md border p-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs text-muted-foreground">#{c.id}</span>
                        <Badge variant="outline" className={cn(statusClass(c.status))}>
                          {c.status}
                        </Badge>
                        <Badge variant="outline">
                          {c.required ? ui("assurance.requiredBadge") : ui("assurance.optionalBadge")}
                        </Badge>
                        <Badge variant="outline">{c.source}</Badge>
                        {c.vuln_class && <Badge variant="outline">{c.vuln_class}</Badge>}
                        <span className="text-xs text-muted-foreground">
                          {ui("assurance.attempts", { count: c.attempt_count })}
                        </span>
                      </div>
                      <div className="text-sm font-medium">{c.statement}</div>
                      {c.surface && <div className="text-xs text-muted-foreground">{c.surface}</div>}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {!terminal && (
                        <>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyId === c.id}
                            onClick={() => void resolve(c, "confirmed")}
                          >
                            <CheckIcon data-icon="inline-start" />
                            {ui("assurance.humanConfirm")}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyId === c.id}
                            onClick={() => void resolve(c, "negative")}
                          >
                            <XIcon data-icon="inline-start" />
                            {ui("assurance.humanNegative")}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyId === c.id}
                            onClick={() => void resolve(c, "na")}
                          >
                            {ui("assurance.humanNA")}
                          </Button>
                        </>
                      )}
                      {terminal && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busyId === c.id}
                          onClick={() => void resolve(c, "open")}
                        >
                          <RotateCcwIcon data-icon="inline-start" />
                          {ui("assurance.reopen")}
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="mt-2 space-y-1 text-xs text-muted-foreground">
                    {c.test_guidance && (
                      <div>
                        <span className="font-medium text-foreground">{ui("assurance.guidance")}：</span>
                        {c.test_guidance}
                      </div>
                    )}
                    {(c.reason || c.verifier_reason) && (
                      <div>
                        <span className="font-medium text-foreground">{ui("assurance.reason")}：</span>
                        {c.reason}
                        {c.verifier_reason ? ` ${ui("assurance.verifier")}：${c.verifier_reason}` : ""}
                      </div>
                    )}
                    {c.proposal?.status && (
                      <div>
                        <span className="font-medium text-foreground">{ui("assurance.proposal")}：</span>
                        {c.proposal.status}
                        {c.proposal.reason ? ` — ${c.proposal.reason}` : ""}
                      </div>
                    )}
                    {(c.tested_surfaces?.length ?? 0) > 0 && (
                      <div>
                        <span className="font-medium text-foreground">{ui("assurance.testedSurfaces")}：</span>
                        {c.tested_surfaces?.join("；")}
                      </div>
                    )}
                    {c.untested_boundary && (
                      <div>
                        <span className="font-medium text-foreground">{ui("assurance.untestedBoundary")}：</span>
                        {c.untested_boundary}
                      </div>
                    )}
                    <div>
                      <span className="font-medium text-foreground">{ui("assurance.evidence")}：</span>
                      {refsText(c.evidence_refs)}
                    </div>
                  </div>
                </div>
              );
            })}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{ui("assurance.jobs")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {jobs.length === 0 ? (
            <div className="text-sm text-muted-foreground">{ui("assurance.noJobs")}</div>
          ) : (
            jobs.map((j: AssuranceJob) => (
              <div
                key={j.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-muted-foreground">#{j.id}</span>
                  <Badge variant="outline">{ui(`assurance.job.${j.kind}`)}</Badge>
                  <Badge variant="outline" className={cn(j.status === "failed" ? "text-destructive" : "")}>
                    {j.status}
                  </Badge>
                  <span className="text-muted-foreground">
                    {j.attempts}/{j.max_attempts}
                  </span>
                  <span className="text-muted-foreground">
                    {ui("assurance.dedupe")}：{j.dedupe_key}
                  </span>
                </div>
                {j.last_error && (
                  <div className="w-full truncate text-destructive" title={j.last_error}>
                    {ui("assurance.lastError")}：{j.last_error}
                  </div>
                )}
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
