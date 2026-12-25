"use client";

import * as React from "react";

import { RefreshCwIcon, RotateCcwIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import type { SectsyncProcessResult, SectsyncProcessSuborder, SectsyncRetestLinkItem } from "@/lib/api";
import { api } from "@/lib/api";
import type { SectsyncRetestContext } from "@/lib/types";

const BATCH_CONCURRENCY = 3;
const POLL_MS = 4000;

type SuborderState = "pending" | "passed" | "failed" | "unknown";

function textOrDash(value?: string): string {
  return value && value.trim() ? value : "-";
}

type GateEntry = {
  sub: SectsyncProcessSuborder;
  wb: SectsyncRetestLinkItem;
  result: 1 | 2;
  findingName: string;
  conclusion: string;
};

// 汇总闸口使用的本系统内部语义：1=通过，2=未通过。
function linkResult(wb: SectsyncRetestLinkItem): 1 | 2 | null {
  if (wb.override_result === 1) return 1;
  if (wb.validate_result === 1) return 1;
  if (wb.validate_result === 2) return 2;
  if (wb.verdict === "fixed" || wb.verdict === "inconclusive") return 1;
  if (wb.verdict === "reproduced") return 2;
  return null;
}

// 流程验证接口的状态映射（与手动工单模块的子单状态枚举不是一套）：
// status=2 待验证；validateResult=true 或 status=4 通过；false 或 status=1 未通过。
function suborderState(sub: SectsyncProcessSuborder): SuborderState {
  if (sub.status === "2") return "pending";
  if (sub.validate_result === true || sub.status === "4") return "passed";
  if (sub.validate_result === false || sub.status === "1") return "failed";
  return "unknown";
}

function verdictText(ui: UITranslate, verdict?: string): string {
  switch (verdict) {
    case "fixed":
      return ui("sectsyncRetest.verdictFixed");
    case "reproduced":
      return ui("sectsyncRetest.verdictReproduced");
    case "inconclusive":
      return ui("sectsyncRetest.verdictInconclusive");
    default:
      return verdict ?? "";
  }
}

function SuborderStatusBadge({ sub }: { sub: SectsyncProcessSuborder }) {
  const { ui, liveUI } = useUITranslation();
  switch (suborderState(sub)) {
    case "pending":
      return <Badge className="bg-amber-600 hover:bg-amber-600">{ui("sectsyncRetest.pending")}</Badge>;
    case "passed":
      return <Badge className="bg-emerald-600 hover:bg-emerald-600">{ui("sectsyncRetest.passed")}</Badge>;
    case "failed":
      return <Badge variant="destructive">{ui("sectsyncRetest.failed")}</Badge>;
    default:
      return (
        <Badge variant="secondary">{liveUI("sectsyncRetest.statusUnknown", { status: textOrDash(sub.status) })}</Badge>
      );
  }
}

function WritebackStatus({
  wb,
  retrying,
  onRetry,
}: {
  wb: SectsyncRetestLinkItem;
  retrying: boolean;
  onRetry: (linkId: number) => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const verdict = verdictText(ui, wb.verdict);
  const retestLive = wb.retest_status === "pending" || wb.retest_status === "running";

  if (retestLive) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
        <Spinner className="size-3" aria-hidden="true" />
        {ui("sectsyncRetest.retestRunning")}
      </div>
    );
  }
  if (wb.status === "written") {
    const resultLabel =
      wb.validate_result === 1
        ? wb.override_result === 1
          ? ui("sectsyncRetest.passedManual")
          : ui("sectsyncRetest.passed")
        : ui("sectsyncRetest.failed");
    return (
      <div className="flex flex-wrap items-center gap-2 text-xs">
        {verdict ? <span className="text-muted-foreground">{verdict}</span> : null}
        <span className="text-emerald-600">{liveUI("sectsyncRetest.writebackDone", { result: resultLabel })}</span>
      </div>
    );
  }
  if (wb.status === "failed") {
    const retestFailed = wb.retest_status === "failed" || wb.retest_status === "stopped";
    if (retestFailed) {
      const msg =
        textOrDash(wb.retest_error) !== "-"
          ? wb.retest_error
          : wb.retest_status === "stopped"
            ? ui("sectsyncRetest.retestStopped")
            : "-";
      return <div className="text-destructive text-xs">{liveUI("sectsyncRetest.retestFailed", { message: msg })}</div>;
    }
    const canRetry = wb.retest_status === "completed" && !!wb.verdict;
    return (
      <div className="flex flex-wrap items-center gap-2 text-xs">
        {verdict ? <span className="text-muted-foreground">{verdict}</span> : null}
        <span className="text-destructive">
          {liveUI("sectsyncRetest.writebackFailed", { message: textOrDash(wb.error) })}
        </span>
        {canRetry ? (
          <Button type="button" variant="outline" size="sm" disabled={retrying} onClick={() => onRetry(wb.id)}>
            {retrying ? ui("sectsyncRetest.retryingWriteback") : ui("sectsyncRetest.retryWriteback")}
          </Button>
        ) : null}
      </div>
    );
  }
  if (wb.retest_status === "completed" && wb.verdict) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
        {verdict ? <span>{verdict}</span> : null}
        {wb.override_result === 1 ? (
          <span className="text-emerald-600">{ui("sectsyncRetest.overrideBadge")}</span>
        ) : null}
        <span>{ui("sectsyncRetest.writebackPending")}</span>
      </div>
    );
  }
  if (wb.retest_status === "failed" || wb.retest_status === "stopped") {
    const msg =
      textOrDash(wb.retest_error) !== "-"
        ? wb.retest_error
        : wb.retest_status === "stopped"
          ? ui("sectsyncRetest.retestStopped")
          : "-";
    return <div className="text-destructive text-xs">{liveUI("sectsyncRetest.retestFailed", { message: msg })}</div>;
  }
  return <div className="text-muted-foreground text-xs">{ui("sectsyncRetest.waiting")}</div>;
}

export function SectsyncRetestPanel({
  recordId,
  initialProcessId = "",
  onContextsChange,
  onStarted,
}: {
  recordId: number;
  initialProcessId?: string;
  onContextsChange?: (contexts: Map<string, SectsyncRetestContext>) => void;
  onStarted?: () => void;
}) {
  const { ui, liveUI } = useUITranslation();

  const [processId, setProcessId] = React.useState(initialProcessId);
  const [result, setResult] = React.useState<SectsyncProcessResult | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const [notes, setNotes] = React.useState("");
  const [batchRun, setBatchRun] = React.useState<{
    done: number;
    total: number;
    started: number;
    skipped: number;
    failed: number;
  } | null>(null);
  const [retryingId, setRetryingId] = React.useState<number | null>(null);
  const [gateSending, setGateSending] = React.useState<"pass" | "fail" | "fail-merged" | null>(null);
  const [passSelected, setPassSelected] = React.useState<Set<number>>(new Set());
  const seenPassReady = React.useRef<Set<number>>(new Set());
  const [overrideEntries, setOverrideEntries] = React.useState<GateEntry[] | null>(null);
  const [overrideReason, setOverrideReason] = React.useState("");
  const [overriding, setOverriding] = React.useState(false);

  const emitContexts = React.useCallback(
    (suborders: SectsyncProcessSuborder[], pid: string) => {
      if (!onContextsChange) return;
      const next = new Map<string, SectsyncRetestContext>();
      for (const sub of suborders) {
        if (!sub.finding || sub.ambiguous) continue;
        const key = String(sub.finding.id);
        if (next.has(key)) continue;
        next.set(key, {
          process_id: pid,
          suborder_id: sub.suborder_id,
          record_id: recordId,
          suborder_name: sub.name,
        });
      }
      onContextsChange(next);
    },
    [onContextsChange, recordId],
  );

  const loadByPid = React.useCallback(
    async (pid: string) => {
      if (!pid) {
        toast.error(ui("sectsyncRetest.processRequired"));
        return;
      }
      if (!/^\d+$/.test(pid)) {
        toast.error(ui("sectsync.processIdInvalid"));
        return;
      }
      setLoading(true);
      setError("");
      try {
        const r = await api.sectsyncProcessSuborders({ process_id: pid, record_id: recordId });
        setResult(r);
        setSelected(
          new Set(
            r.suborders.filter((sub) => sub.pending && !!sub.finding && !sub.ambiguous).map((sub) => sub.suborder_id),
          ),
        );
        emitContexts(r.suborders, pid);
      } catch (e) {
        const message = (e as Error).message;
        setError(message);
        toast.error(liveUI("sectsyncRetest.loadFailed", { message }));
      } finally {
        setLoading(false);
      }
    },
    [emitContexts, liveUI, recordId, ui],
  );

  // 从「去复测」进入时带 process_id：自动查询一次；没有上下文时清空面板状态。
  React.useEffect(() => {
    if (recordId <= 0) return;
    const pid = initialProcessId.trim();
    if (!pid) {
      setResult(null);
      setSelected(new Set());
      onContextsChange?.(new Map());
      return;
    }
    setProcessId(pid);
    void loadByPid(pid);
  }, [recordId, initialProcessId, loadByPid, onContextsChange]);

  const refreshLinks = React.useCallback(async (pid: string) => {
    try {
      const r = await api.sectsyncProcessLinks(pid);
      const bySub = new Map(r.links.map((link) => [link.suborder_id, link]));
      setResult((prev) => {
        if (!prev || prev.process_id !== pid) return prev;
        return {
          ...prev,
          suborders: prev.suborders.map((sub) => ({
            ...sub,
            writeback: bySub.get(sub.suborder_id) ?? null,
          })),
        };
      });
    } catch {
      // 轮询本地回填状态失败不打扰用户，下一轮自动重试。
    }
  }, []);

  // 面板存在结果时低频轮询本地回填状态（不请求 SECTS），展示复测/回填进度。
  const activePid = result?.process_id ?? "";
  React.useEffect(() => {
    if (!activePid) return;
    const timer = setInterval(() => void refreshLinks(activePid), POLL_MS);
    return () => clearInterval(timer);
  }, [activePid, refreshLinks]);

  const selectable = result?.suborders.filter((sub) => !!sub.finding && !sub.ambiguous) ?? [];
  const selectedTargets = selectable.filter((sub) => selected.has(sub.suborder_id));
  const selectedCount = selectedTargets.length;

  // 汇总闸口：复测已完成但尚未回填的条目，按通过/未通过拆分。
  const gateEntries: GateEntry[] = [];
  for (const sub of result?.suborders ?? []) {
    const wb = sub.writeback;
    if (!wb || wb.status === "written" || wb.status === "skipped") continue;
    if (wb.retest_status !== "completed" || !wb.verdict) continue;
    const linkRes = linkResult(wb);
    if (!linkRes) continue;
    const findingName = sub.finding?.name || sub.finding?.vulnclass || sub.name;
    const rawConclusion = wb.summary || wb.evidence || "复测确认漏洞仍可复现";
    const conclusion = rawConclusion.trim() || "复测确认漏洞仍可复现";
    gateEntries.push({ sub, wb, result: linkRes, findingName, conclusion });
  }
  const passReady = gateEntries.filter((entry) => entry.result === 1);
  const passReadyKey = passReady.map((entry) => entry.wb.id).join(",");
  const failGroupMap = new Map<string, GateEntry[]>();
  for (const entry of gateEntries) {
    if (entry.result !== 2) continue;
    const key = `${entry.findingName}\u0000${entry.conclusion}`;
    const group = failGroupMap.get(key);
    if (group) group.push(entry);
    else failGroupMap.set(key, [entry]);
  }
  const failGroups = Array.from(failGroupMap.entries()).map(([key, entries]) => ({
    key,
    name: entries[0].findingName,
    conclusion: entries[0].conclusion,
    entries,
  }));
  const failLinkCount = failGroups.reduce((sum, group) => sum + group.entries.length, 0);
  const passSelectedEntries = passReady.filter((entry) => passSelected.has(entry.wb.id));

  // 新完成的通过项默认勾选；用户手动取消的不被轮询重置。
  React.useEffect(() => {
    const ids = passReadyKey ? passReadyKey.split(",").map(Number) : [];
    const current = new Set(ids);
    setPassSelected((prev) => {
      const next = new Set<number>();
      for (const id of prev) {
        if (current.has(id)) next.add(id);
      }
      for (const id of ids) {
        if (!seenPassReady.current.has(id)) next.add(id);
      }
      return next;
    });
    for (const id of ids) seenPassReady.current.add(id);
    for (const id of Array.from(seenPassReady.current)) {
      if (!current.has(id)) seenPassReady.current.delete(id);
    }
  }, [passReadyKey]);

  const togglePass = (linkId: number, checked: boolean) => {
    setPassSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(linkId);
      else next.delete(linkId);
      return next;
    });
  };

  const sendPassSummary = async () => {
    if (!result || passSelectedEntries.length === 0) return;
    setGateSending("pass");
    try {
      const r = await api.sectsyncSendSummary({
        process_id: result.process_id,
        pass_link_ids: passSelectedEntries.map((entry) => entry.wb.id),
        fail_link_ids: [],
      });
      if (r.pass.error) {
        toast.error(liveUI("sectsyncRetest.gatePassError", { sent: r.pass.sent, error: r.pass.error }));
      } else {
        toast.success(liveUI("sectsyncRetest.gatePassSuccess", { sent: r.pass.sent, groups: r.pass.groups }));
      }
      await loadByPid(result.process_id);
    } catch (e) {
      toast.error(liveUI("sectsyncRetest.gateSendFailed", { message: (e as Error).message }));
    } finally {
      setGateSending(null);
    }
  };

  const sendFailSummary = async (mode: "grouped" | "merged" = "grouped") => {
    if (!result || failGroups.length === 0) return;
    setGateSending(mode === "merged" ? "fail-merged" : "fail");
    try {
      const failLinkIds = failGroups.flatMap((group) => group.entries.map((entry) => entry.wb.id));
      const r = await api.sectsyncSendSummary({
        process_id: result.process_id,
        pass_link_ids: [],
        fail_link_ids: failLinkIds,
        fail_mode: mode,
      });
      if (r.fail.error) {
        toast.error(
          liveUI("sectsyncRetest.gateFailError", { sent: r.fail.sent, groups: r.fail.groups, error: r.fail.error }),
        );
      } else if (mode === "merged") {
        toast.success(liveUI("sectsyncRetest.gateFailMergedSuccess", { sent: r.fail.sent }));
      } else {
        toast.success(liveUI("sectsyncRetest.gateFailSuccess", { sent: r.fail.sent, groups: r.fail.groups }));
      }
      await loadByPid(result.process_id);
    } catch (e) {
      toast.error(liveUI("sectsyncRetest.gateSendFailed", { message: (e as Error).message }));
    } finally {
      setGateSending(null);
    }
  };

  const openOverride = (entries: GateEntry[], reason = "") => {
    setOverrideReason(reason);
    setOverrideEntries(entries);
  };

  const applyOverride = async (entries: GateEntry[], targetResult: 0 | 1, reason: string) => {
    if (!result || entries.length === 0) return;
    const pid = result.process_id;
    setOverriding(true);
    try {
      for (const entry of entries) {
        await api.sectsyncOverrideRetestLink(entry.wb.id, { result: targetResult, reason });
      }
      toast.success(
        targetResult === 1 ? ui("sectsyncRetest.overrideSuccess") : ui("sectsyncRetest.overrideCancelSuccess"),
      );
      setOverrideEntries(null);
    } catch (e) {
      toast.error(liveUI("sectsyncRetest.overrideFailed", { message: (e as Error).message }));
    } finally {
      setOverriding(false);
      await refreshLinks(pid);
    }
  };

  const toggle = (id: string, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const openBatch = () => {
    if (selectedCount === 0) {
      toast.info(ui("sectsyncRetest.batchNothing"));
      return;
    }
    setNotes("");
    setConfirmOpen(true);
  };

  const runBatch = async (targets: SectsyncProcessSuborder[], pid: string, notesValue: string) => {
    const state = { done: 0, total: targets.length, started: 0, skipped: 0, failed: 0 };
    setBatchRun({ ...state });
    let cursor = 0;
    const worker = async () => {
      while (cursor < targets.length) {
        const sub = targets[cursor];
        cursor += 1;
        const finding = sub.finding;
        if (!finding) {
          state.failed += 1;
        } else {
          try {
            const r = await api.startFindingRetest(String(finding.id), notesValue, {
              process_id: pid,
              suborder_id: sub.suborder_id,
              record_id: recordId,
            });
            if (r.created) state.started += 1;
            else state.skipped += 1;
          } catch {
            state.failed += 1;
          }
        }
        state.done += 1;
        setBatchRun({ ...state });
      }
    };
    await Promise.all(Array.from({ length: Math.min(BATCH_CONCURRENCY, targets.length) }, () => worker()));
    setBatchRun(null);
    onStarted?.();
    await refreshLinks(pid);
    if (state.failed > 0 && state.started === 0) {
      toast.error(liveUI("sectsyncRetest.batchFailed", { count: state.failed }));
    } else {
      toast.success(
        liveUI("sectsyncRetest.batchStarted", {
          started: state.started,
          skipped: state.skipped,
          failed: state.failed,
        }),
      );
    }
  };

  const retryWriteback = async (linkId: number) => {
    if (!result) return;
    setRetryingId(linkId);
    try {
      await api.sectsyncRetryWriteback(linkId);
      toast.success(ui("sectsyncRetest.retrySuccess"));
    } catch (e) {
      toast.error(liveUI("sectsyncRetest.retryFailed", { message: (e as Error).message }));
    } finally {
      setRetryingId(null);
      await refreshLinks(result.process_id);
    }
  };

  let batchLabel = ui("sectsyncRetest.batchButton", { count: selectedCount });
  if (batchRun) {
    batchLabel = ui("sectsyncRetest.batchProgress", { done: batchRun.done, total: batchRun.total });
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{ui("sectsyncRetest.title")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            void loadByPid(processId.trim());
          }}
        >
          <div className="min-w-56 flex-1 space-y-1.5">
            <Label htmlFor="sectsync-process-id">{ui("sectsyncRetest.processIdLabel")}</Label>
            <Input
              id="sectsync-process-id"
              value={processId}
              inputMode="numeric"
              onChange={(event) => setProcessId(event.target.value)}
              placeholder="43184"
              disabled={loading || !!batchRun}
            />
          </div>
          <Button type="submit" disabled={loading || !!batchRun}>
            {loading ? <Spinner data-icon="inline-start" aria-hidden="true" /> : null}
            {loading ? ui("sectsyncRetest.querying") : ui("sectsyncRetest.query")}
          </Button>
          {result ? (
            <Button
              type="button"
              variant="outline"
              disabled={loading || !!batchRun}
              onClick={() => void loadByPid(result.process_id)}
            >
              <RefreshCwIcon data-icon="inline-start" aria-hidden="true" />
              {ui("sectsyncRetest.refresh")}
            </Button>
          ) : null}
        </form>

        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        {loading && !result ? <Skeleton className="h-24 w-full" /> : null}

        {result ? (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-muted-foreground text-sm">
                {result.order
                  ? ui("sectsyncRetest.orderLine", {
                      name: result.order.name || result.order.order_id,
                      orderId: result.order.order_id,
                    })
                  : null}
              </div>
              <div className="text-muted-foreground text-xs">
                {ui("sectsyncRetest.summary", { total: result.suborders.length, selected: selectedCount })}
              </div>
            </div>
            {result.suborders.length === 0 ? (
              <div className="rounded-md border py-6 text-center text-muted-foreground text-sm">
                {ui("sectsyncRetest.empty")}
              </div>
            ) : (
              <div className="space-y-2">
                {result.suborders.map((sub) => {
                  const checkboxId = `sectsync-suborder-${sub.suborder_id}`;
                  const canSelect = !!sub.finding && !sub.ambiguous;
                  const finding = sub.finding;
                  return (
                    <div key={sub.suborder_id} className="flex items-start gap-3 rounded-md border p-3">
                      <Checkbox
                        id={checkboxId}
                        className="mt-0.5"
                        checked={selected.has(sub.suborder_id)}
                        disabled={!canSelect || !!batchRun}
                        onCheckedChange={(checked) => toggle(sub.suborder_id, checked === true)}
                        aria-label={ui("sectsyncRetest.selectSuborder", { name: sub.name })}
                      />
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <Label htmlFor={checkboxId} className="break-words font-medium">
                            {sub.name}
                          </Label>
                          <SuborderStatusBadge sub={sub} />
                          <span className="text-muted-foreground text-xs tabular-nums">#{sub.suborder_id}</span>
                        </div>
                        {finding ? (
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <span className="text-muted-foreground">
                              {ui("sectsyncRetest.matchedFinding", {
                                id: finding.id,
                                name: finding.name || finding.vulnclass || "-",
                              })}
                            </span>
                            <StatusBadge domain="severity" value={finding.severity} dot />
                            <StatusBadge domain="finding" value={finding.status} dot />
                            {sub.match_source === "name" ? (
                              <span className="text-muted-foreground">{ui("sectsyncRetest.matchedByName")}</span>
                            ) : null}
                          </div>
                        ) : (
                          <div className="text-muted-foreground text-xs">
                            {sub.ambiguous ? ui("sectsyncRetest.ambiguous") : ui("sectsyncRetest.unmatched")}
                          </div>
                        )}
                        {sub.writeback ? (
                          <WritebackStatus
                            wb={sub.writeback}
                            retrying={retryingId === sub.writeback.id}
                            onRetry={(linkId) => void retryWriteback(linkId)}
                          />
                        ) : null}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
            {passReady.length > 0 || failGroups.length > 0 ? (
              <div className="space-y-3 rounded-md border p-3">
                <div className="font-medium text-sm">{ui("sectsyncRetest.gateTitle")}</div>
                {passReady.length > 0 ? (
                  <div className="space-y-2 rounded-md border bg-muted/30 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-medium text-sm">
                        {ui("sectsyncRetest.gatePassTitle", { count: passReady.length })}
                      </div>
                      <Button
                        type="button"
                        size="sm"
                        disabled={!!gateSending || !!batchRun || passSelectedEntries.length === 0}
                        onClick={() => void sendPassSummary()}
                      >
                        {gateSending === "pass" ? <Spinner data-icon="inline-start" aria-hidden="true" /> : null}
                        {gateSending === "pass"
                          ? ui("sectsyncRetest.gateSending")
                          : ui("sectsyncRetest.gateSendPass", { count: passSelectedEntries.length })}
                      </Button>
                    </div>
                    <div className="space-y-1.5">
                      {passReady.map((entry) => {
                        const checkboxId = `sectsync-gate-pass-${entry.wb.id}`;
                        const overridden = entry.wb.override_result === 1;
                        return (
                          <div key={entry.wb.id} className="flex items-start gap-2">
                            <Checkbox
                              id={checkboxId}
                              className="mt-0.5"
                              checked={passSelected.has(entry.wb.id)}
                              disabled={!!gateSending || !!batchRun || overriding}
                              onCheckedChange={(checked) => togglePass(entry.wb.id, checked === true)}
                              aria-label={entry.findingName}
                            />
                            <div className="min-w-0 flex-1">
                              <Label htmlFor={checkboxId} className="font-normal leading-5">
                                <span className="break-words">{entry.findingName}</span>
                                <span className="ml-2 text-muted-foreground text-xs">
                                  #{entry.sub.suborder_id} · {verdictText(ui, entry.wb.verdict)}
                                </span>
                                {overridden ? (
                                  <span className="ml-2 text-emerald-600 text-xs">
                                    {ui("sectsyncRetest.overrideBadge")}
                                  </span>
                                ) : null}
                              </Label>
                              {overridden ? (
                                <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs">
                                  <span className="text-muted-foreground">
                                    {liveUI("sectsyncRetest.overrideReasonLine", {
                                      reason: textOrDash(entry.wb.override_reason),
                                    })}
                                  </span>
                                  <Button
                                    type="button"
                                    variant="link"
                                    size="sm"
                                    className="h-auto p-0 text-xs"
                                    disabled={!!gateSending || !!batchRun || overriding}
                                    onClick={() => void applyOverride([entry], 0, "")}
                                  >
                                    {ui("sectsyncRetest.overrideCancel")}
                                  </Button>
                                </div>
                              ) : null}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ) : null}
                {failGroups.length > 0 ? (
                  <div className="space-y-2 rounded-md border bg-muted/30 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-medium text-sm">
                        {ui("sectsyncRetest.gateFailTitle", { count: failGroups.length })}
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!!gateSending || !!batchRun || overriding}
                          onClick={() => void sendFailSummary("grouped")}
                        >
                          {gateSending === "fail" ? <Spinner data-icon="inline-start" aria-hidden="true" /> : null}
                          {gateSending === "fail"
                            ? ui("sectsyncRetest.gateSending")
                            : ui("sectsyncRetest.gateSendFail", { count: failGroups.length })}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          disabled={!!gateSending || !!batchRun || overriding}
                          onClick={() => void sendFailSummary("merged")}
                        >
                          {gateSending === "fail-merged" ? (
                            <Spinner data-icon="inline-start" aria-hidden="true" />
                          ) : null}
                          {gateSending === "fail-merged"
                            ? ui("sectsyncRetest.gateSending")
                            : ui("sectsyncRetest.gateSendFailMerged", { count: failLinkCount })}
                        </Button>
                      </div>
                    </div>
                    <div className="space-y-2">
                      {failGroups.map((group) => (
                        <div key={group.key} className="rounded-md border bg-background p-2 text-sm">
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0 flex-1">
                              <div className="break-words font-medium">
                                {ui("sectsyncRetest.gateFailVulnName", { name: group.name })}
                              </div>
                              <div className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                                {ui("sectsyncRetest.gateFailConclusion", { conclusion: group.conclusion })}
                              </div>
                            </div>
                            {group.entries.length > 1 ? (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={!!gateSending || !!batchRun || overriding}
                                onClick={() => openOverride(group.entries)}
                              >
                                {ui("sectsyncRetest.overrideGroupPass")}
                              </Button>
                            ) : null}
                          </div>
                          <div className="mt-1.5 space-y-1">
                            {group.entries.map((entry) => (
                              <div
                                key={entry.wb.id}
                                className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground text-xs"
                              >
                                <span className="tabular-nums">#{entry.sub.suborder_id}</span>
                                <Button
                                  type="button"
                                  variant="link"
                                  size="sm"
                                  className="h-auto p-0 text-xs"
                                  disabled={!!gateSending || !!batchRun || overriding}
                                  onClick={() => openOverride([entry])}
                                >
                                  {ui("sectsyncRetest.overridePass")}
                                </Button>
                              </div>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                disabled={loading || !!batchRun || selectedCount === 0}
                onClick={openBatch}
              >
                {batchRun ? (
                  <Spinner data-icon="inline-start" aria-hidden="true" />
                ) : (
                  <RotateCcwIcon data-icon="inline-start" aria-hidden="true" />
                )}
                {batchLabel}
              </Button>
            </div>
          </div>
        ) : null}
      </CardContent>
      <AlertDialog open={confirmOpen} onOpenChange={(open) => !batchRun && setConfirmOpen(open)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("sectsyncRetest.batchDialogTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {ui("sectsyncRetest.batchDialogDescription", { count: selectedCount })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="sectsync-retest-notes">{ui("sectsyncRetest.batchNotes")}</Label>
            <Textarea
              id="sectsync-retest-notes"
              value={notes}
              maxLength={4000}
              rows={4}
              onChange={(event) => setNotes(event.target.value)}
            />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={!!batchRun}>{ui("sectsync.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={!!batchRun}
              onClick={(event) => {
                event.preventDefault();
                if (!result) return;
                const targets = selectedTargets;
                const pid = result.process_id;
                const notesValue = notes.trim();
                setConfirmOpen(false);
                void runBatch(targets, pid, notesValue);
              }}
            >
              {batchRun ? ui("sectsyncRetest.retryingWriteback") : ui("sectsyncRetest.batchConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog
        open={overrideEntries !== null}
        onOpenChange={(open) => {
          if (!open && !overriding) setOverrideEntries(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("sectsyncRetest.overrideDialogTitle")}</AlertDialogTitle>
          </AlertDialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="sectsync-override-reason">{ui("sectsyncRetest.overrideReasonLabel")}</Label>
            <Textarea
              id="sectsync-override-reason"
              value={overrideReason}
              maxLength={1000}
              rows={4}
              disabled={overriding}
              onChange={(event) => setOverrideReason(event.target.value)}
            />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={overriding}>{ui("sectsync.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={overriding}
              onClick={(event) => {
                event.preventDefault();
                const reason = overrideReason.trim();
                if (!reason) {
                  toast.error(ui("sectsyncRetest.overrideReasonRequired"));
                  return;
                }
                void applyOverride(overrideEntries ?? [], 1, reason);
              }}
            >
              {overriding ? ui("sectsyncRetest.overrideSubmitting") : ui("sectsyncRetest.overrideConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
