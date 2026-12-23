"use client";
import * as React from "react";

import { RefreshCwIcon, SendIcon, TicketIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { SectsyncOrderItem as SectsyncOrder } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding } from "@/lib/types";

// 与后端 sectsyncExcludedStatuses 保持一致：分流结论已定性的漏洞不推送。
const EXCLUDED_STATUSES = new Set(["false_positive", "duplicate", "ignored", "risk_accepted"]);

const STATUS_BADGE_CLASS: Record<string, string> = {
  creating: "bg-sky-600 hover:bg-sky-600",
  synced: "bg-emerald-600 hover:bg-emerald-600",
  verify_failed: "bg-amber-600 hover:bg-amber-600",
  failed: "bg-destructive hover:bg-destructive",
  expired: "bg-zinc-600 hover:bg-zinc-600",
};

export function SectsyncTab({ taskId }: { taskId: string }) {
  const { ui, liveUI } = useUITranslation();

  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [loadingFindings, setLoadingFindings] = React.useState(true);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [orders, setOrders] = React.useState<SectsyncOrder[]>([]);
  const [configReady, setConfigReady] = React.useState<boolean | null>(null);
  const [pushing, setPushing] = React.useState(false);
  const [verifyingId, setVerifyingId] = React.useState<number | null>(null);
  const [notes, setNotes] = React.useState("");
  const [dialogOpen, setDialogOpen] = React.useState(false);
  // 任务级负责人工号（SECTS principalId）；空=未设置，推送会被后端拒绝。
  const [userId, setUserId] = React.useState("");
  const [userIdDirty, setUserIdDirty] = React.useState(false);
  const [savingUserId, setSavingUserId] = React.useState(false);
  const [testingConn, setTestingConn] = React.useState(false);

  const pushable = React.useMemo(() => findings.filter((f) => !EXCLUDED_STATUSES.has(f.status)), [findings]);

  const loadFindings = React.useCallback(() => {
    setLoadingFindings(true);
    api
      .findingsPage({ task: taskId, page: 1, pageSize: 500, sort: "severity" })
      .then((r) => setFindings(r.items ?? []))
      .catch((e) => toast.error(liveUI("sectsync.loadFindingsFailed", { message: e.message })))
      .finally(() => setLoadingFindings(false));
  }, [taskId, liveUI]);

  const loadOrders = React.useCallback(() => {
    api
      .sectsyncOrders(taskId)
      .then((r) => setOrders(r.orders ?? []))
      .catch((e) => toast.error(liveUI("sectsync.loadOrdersFailed", { message: e.message })));
  }, [taskId, liveUI]);

  React.useEffect(() => {
    loadFindings();
    loadOrders();
    // 配置缺失时推送按钮旁给提示；配置接口失败不阻塞页面其余部分。
    api
      .sectsyncConfig()
      .then((c) => setConfigReady(!!c.enabled && !!c.token_set))
      .catch(() => setConfigReady(false));
    // 回显任务已存的负责人工号；用户编辑后不再被覆盖。
    api
      .task(taskId)
      .then((t) => {
        if (!userIdDirty) setUserId(t.sectsync_user_id ?? "");
      })
      .catch(() => undefined); // 任务接口失败不阻塞：工号区留空由用户自行填写。
  }, [taskId, loadFindings, loadOrders, userIdDirty]);

  const saveUserId = async (): Promise<boolean> => {
    const uid = userId.trim();
    if (uid && !/^[0-9]+$/.test(uid)) {
      toast.error(ui("sectsync.userIdInvalid"));
      return false;
    }
    setSavingUserId(true);
    try {
      await api.updateTask(taskId, { sectsync_user_id: uid });
      setUserIdDirty(false);
      if (uid) toast.success(ui("sectsync.userIdSaved"));
      return true;
    } catch (e) {
      toast.error(liveUI("sectsync.userIdSaveFailed", { message: (e as Error).message }));
      return false;
    } finally {
      setSavingUserId(false);
    }
  };

  const testConn = async () => {
    const uid = userId.trim();
    if (!uid) {
      toast.error(ui("sectsync.userIdRequired"));
      return;
    }
    setTestingConn(true);
    try {
      const r = await api.sectsyncTest(uid);
      toast.success(liveUI("sectsync.testOk", { name: r.user_name || "-" }));
    } catch (e) {
      toast.error(liveUI("sectsync.testFailed", { message: (e as Error).message }));
    } finally {
      setTestingConn(false);
    }
  };

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const push = async () => {
    // 工号未保存时先落库再推：后端以任务表里的工号建单，避免推给错人。
    if (userIdDirty) {
      const ok = await saveUserId();
      if (!ok) return;
    }
    if (!userId.trim()) {
      toast.error(ui("sectsync.userIdRequired"));
      return;
    }
    setPushing(true);
    try {
      const ids = selected.size > 0 ? Array.from(selected, Number) : undefined;
      const r = await api.sectsyncPush({ task_id: Number(taskId), finding_ids: ids, notes: notes.trim() });
      toast.success(liveUI("sectsync.pushSuccess", { orderId: r.order_id, count: r.suborder_count ?? 0 }));
      setDialogOpen(false);
      setNotes("");
      setSelected(new Set());
      loadOrders();
      loadFindings();
    } catch (e) {
      toast.error(liveUI("sectsync.pushFailed", { message: (e as Error).message }));
    } finally {
      setPushing(false);
    }
  };

  const verify = async (order: SectsyncOrder) => {
    setVerifyingId(order.id);
    try {
      const r = await api.sectsyncVerifyOrder(order.id);
      toast.success(liveUI("sectsync.verifySuccess", { matched: r.matched, total: r.total }));
      loadOrders();
    } catch (e) {
      toast.error(liveUI("sectsync.verifyFailed", { message: (e as Error).message }));
    } finally {
      setVerifyingId(null);
    }
  };

  // 有未完成的推送（failed/expired 且平台侧已建单）时提示将续推。
  const resumableOrder = orders.find((o) => (o.status === "failed" || o.status === "expired") && o.order_id);

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-base">
            <SendIcon className="size-4" /> {ui("sectsync.tabTitle")}
          </CardTitle>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => { loadFindings(); loadOrders(); }}>
              <RefreshCwIcon className="size-3.5" /> {ui("sectsync.refresh")}
            </Button>
            <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
              <DialogTrigger asChild>
                <Button size="sm" disabled={configReady === false || pushable.length === 0}>
                  <SendIcon className="size-3.5" /> {ui("sectsync.pushFindings")}
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>{ui("sectsync.pushDialogTitle")}</DialogTitle>
                  <DialogDescription>{ui("sectsync.tabDescription")}</DialogDescription>
                </DialogHeader>
                {resumableOrder && (
                  <p className="text-muted-foreground text-xs">
                    {liveUI("sectsync.resumeHint", { count: resumableOrder.suborder_count ?? 0, orderId: resumableOrder.order_id })}
                  </p>
                )}
                <Textarea
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={ui("sectsync.notesPlaceholder")}
                  rows={3}
                />
                <DialogFooter>
                  <Button variant="outline" onClick={() => setDialogOpen(false)}>
                    {ui("sectsync.cancel")}
                  </Button>
                  <Button onClick={push} disabled={pushing}>
                    {pushing ? ui("sectsync.pushing") : ui("sectsync.confirmPush")}
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {/* 任务级负责人工号：工单处理对象，推送前必须设置。 */}
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-56 space-y-1.5">
              <Label htmlFor="sectsync-task-userid">{ui("sectsync.userId")}</Label>
              <Input
                id="sectsync-task-userid"
                placeholder="23001056"
                value={userId}
                onChange={(e) => {
                  setUserId(e.target.value);
                  setUserIdDirty(true);
                }}
              />
            </div>
            <Button
              variant="outline"
              size="sm"
              disabled={!userIdDirty || savingUserId}
              onClick={saveUserId}
            >
              {savingUserId ? ui("sectsync.saving") : ui("sectsync.saveUserId")}
            </Button>
            <Button variant="outline" size="sm" disabled={testingConn || !userId.trim()} onClick={testConn}>
              {testingConn ? ui("sectsync.testing") : ui("sectsync.test")}
            </Button>
          </div>
          {configReady === false && (
            <p className="text-xs text-muted-foreground">{ui("sectsync.configMissing")}</p>
          )}
          {loadingFindings && <p className="text-muted-foreground text-sm">{ui("sectsync.loadingOrders")}</p>}
          {!loadingFindings && pushable.length === 0 && (
            <p className="text-muted-foreground text-sm">{ui("sectsync.noFindings")}</p>
          )}
          {!loadingFindings && pushable.length > 0 && (
            <>
              <div className="mb-2 flex items-center gap-3 text-xs">
                <span className="text-muted-foreground">
                  {selected.size > 0
                    ? liveUI("sectsync.selectedCount", { count: selected.size })
                    : liveUI("sectsync.allFindings", { count: pushable.length })}
                </span>
                {selected.size > 0 && (
                  <Button variant="link" size="sm" className="h-auto p-0 text-xs" onClick={() => setSelected(new Set())}>
                    {ui("sectsync.clearSelection")}
                  </Button>
                )}
              </div>
              <div className="max-h-80 space-y-1 overflow-y-auto">
                {pushable.map((f) => {
                  const meta = statusMeta("finding", f.status, (k) => ui(k));
                  const label = f.name?.trim() || f.vulnclass.trim() || `#${f.id}`;
                  return (
                    <div
                      key={f.id}
                      className="flex items-center gap-2 rounded px-2 py-1.5 text-sm"
                    >
                      <Checkbox checked={selected.has(f.id)} onCheckedChange={() => toggle(f.id)} />
                      <Badge variant="outline" className="shrink-0 text-[10px] uppercase">
                        {f.severity}
                      </Badge>
                      <span className="min-w-0 flex-1 truncate" title={label}>
                        {label}
                      </span>
                      <Badge variant="secondary" className="shrink-0 text-[10px]">
                        {meta.label}
                      </Badge>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <TicketIcon className="size-4" /> {ui("sectsync.ordersTitle")}
          </CardTitle>
        </CardHeader>
        <CardContent>
          {orders.length === 0 ? (
            <p className="text-muted-foreground text-sm">{ui("sectsync.emptyOrders")}</p>
          ) : (
            <ul className="space-y-2">
              {orders.map((o) => (
                <li key={o.id} className="flex items-center gap-2 rounded border p-2 text-sm">
                  <Badge className={STATUS_BADGE_CLASS[o.status] ?? ""}>
                    {ui(`sectsync.status.${o.status}`)}
                  </Badge>
                  <span className="min-w-0 flex-1 truncate" title={o.name}>
                    {o.name || o.order_id || `#${o.id}`}
                  </span>
                  {o.order_id && (
                    <span className="text-muted-foreground shrink-0 text-xs">
                      {o.suborder_count ?? 0} {ui("sectsync.colSuborders")}
                    </span>
                  )}
                  {o.error && (
                    <span className="text-destructive max-w-40 truncate text-xs" title={o.error}>
                      {liveUI("sectsync.orderError", { message: o.error })}
                    </span>
                  )}
                  {o.order_id && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-6 px-2 text-xs"
                      disabled={verifyingId === o.id}
                      onClick={() => verify(o)}
                    >
                      {verifyingId === o.id ? "…" : ui("sectsync.verify")}
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}