"use client";
import * as React from "react";

import { RefreshCwIcon, SearchIcon, SendIcon, TicketIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { useUITranslation } from "@/i18n/use-ui-translation";
import type { SectsyncOrderItem as SectsyncOrder } from "@/lib/api";
import { api } from "@/lib/api";
import { SEVERITY_FILTER_OPTIONS, statusMeta } from "@/lib/status";
import type { Finding, Severity } from "@/lib/types";

// 与后端 sectsyncExcludedStatuses 保持一致：已修复/忽略/误报/重复/风险接受的漏洞不推送。
const EXCLUDED_STATUSES = new Set(["fixed", "false_positive", "duplicate", "ignored", "risk_accepted"]);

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
  const [mode, setMode] = React.useState<"page" | "api" | null>(null);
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
  const [search, setSearch] = React.useState("");
  // 危害等级多选：空数组 = 全部（不筛选）。
  const [severities, setSeverities] = React.useState<Severity[]>([]);

  const pushable = React.useMemo(() => findings.filter((f) => !EXCLUDED_STATUSES.has(f.status)), [findings]);

  // 筛选条件可叠加：关键词（标题/漏洞类型）+ 危害等级（可多选）。
  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return pushable.filter((f) => {
      if (severities.length > 0 && !severities.includes(f.severity)) return false;
      if (q) {
        const hay = `${f.name ?? ""} ${f.vulnclass ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [pushable, severities, search]);

  // 多选 ToggleGroup 的「全部」项只在未选任何等级时高亮；点它清空等级筛选。
  const severityToggleValue = severities.length === 0 ? ["all"] : severities;
  const onSeverityToggle = (next: string[]) => {
    if (next.includes("all") && !severityToggleValue.includes("all")) {
      setSeverities([]);
      return;
    }
    setSeverities(next.filter((v) => v !== "all") as Severity[]);
  };

  // 漏洞列表刷新后剔除已不可推送的勾选，避免推送已修复/忽略的旧选择。
  React.useEffect(() => {
    setSelected((prev) => {
      if (prev.size === 0) return prev;
      const valid = new Set(pushable.map((f) => f.id));
      let changed = false;
      const next = new Set<string>();
      prev.forEach((id) => {
        if (valid.has(id)) next.add(id);
        else changed = true;
      });
      return changed ? next : prev;
    });
  }, [pushable]);

  const selectedFilteredCount = React.useMemo(
    () => filtered.reduce((n, f) => n + (selected.has(f.id) ? 1 : 0), 0),
    [filtered, selected],
  );
  const allFilteredSelected = filtered.length > 0 && selectedFilteredCount === filtered.length;
  const someFilteredSelected = selectedFilteredCount > 0 && !allFilteredSelected;
  let headerChecked: boolean | "indeterminate" = false;
  if (allFilteredSelected) headerChecked = true;
  else if (someFilteredSelected) headerChecked = "indeterminate";

  const toggleSelectAll = (checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const f of filtered) {
        if (checked) next.add(f.id);
        else next.delete(f.id);
      }
      return next;
    });
  };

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
      .then((c) => {
        setMode(c.mode === "api" ? "api" : "page");
        const ready =
          c.mode === "api"
            ? !!c.enabled && !!c.api_env_ready && !!c.creator_id
            : !!c.enabled && !!c.token_set;
        setConfigReady(ready);
      })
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
    if (!/^[0-9]+$/.test(uid)) {
      toast.error(ui("sectsync.userIdInvalid"));
      return;
    }
    setTestingConn(true);
    try {
      const r = await api.sectsyncTest(uid);
      if (mode === "api") {
        toast.success(
          liveUI("sectsync.apiTaskConfigValid", {
            creator: r.creator_name || r.creator_id || r.user_name || r.user_id || "-",
            principal: r.principal_id || uid,
          }),
        );
      } else {
        toast.success(liveUI("sectsync.testOk", { name: r.user_name || "-" }));
      }
    } catch (e) {
      if (mode === "api") {
        toast.error(liveUI("sectsync.apiTaskCheckFailed", { message: (e as Error).message }));
      } else {
        toast.error(liveUI("sectsync.testFailed", { message: (e as Error).message }));
      }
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
            {mode && (
              <Badge variant="secondary" className="font-normal text-xs">
                {mode === "api" ? ui("sectsync.modeApi") : ui("sectsync.modeJwt")}
              </Badge>
            )}
          </CardTitle>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                loadFindings();
                loadOrders();
              }}
            >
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
                    {liveUI("sectsync.resumeHint", {
                      count: resumableOrder.suborder_count ?? 0,
                      orderId: resumableOrder.order_id,
                    })}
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
          {/* 任务级负责人工号：JWT 模式下作为 principalId；API 模式下同时作为 principalId 和 systemPrincipalId。 */}
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-end gap-2">
              <div className="w-56 space-y-1.5">
                <Label htmlFor="sectsync-task-userid">
                  {mode === "api" ? ui("sectsync.userIdLabelApi") : ui("sectsync.userIdLabelJwt")}
                </Label>
                <Input
                  id="sectsync-task-userid"
                  placeholder="10001001"
                  value={userId}
                  onChange={(e) => {
                    setUserId(e.target.value);
                    setUserIdDirty(true);
                  }}
                />
              </div>
              <Button variant="outline" size="sm" disabled={!userIdDirty || savingUserId} onClick={saveUserId}>
                {savingUserId ? ui("sectsync.saving") : ui("sectsync.saveUserId")}
              </Button>
              <Button variant="outline" size="sm" disabled={testingConn || !userId.trim()} onClick={testConn}>
                {testingConn
                  ? mode === "api"
                    ? ui("sectsync.checkingToken")
                    : ui("sectsync.testing")
                  : mode === "api"
                    ? ui("sectsync.checkApiConfig")
                    : ui("sectsync.test")}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {mode === "api" ? ui("sectsync.userIdHintApi") : ui("sectsync.userIdHintJwt")}
            </p>
          </div>
          {configReady === false && <p className="text-xs text-muted-foreground">{ui("sectsync.configMissing")}</p>}
          {loadingFindings && <p className="text-muted-foreground text-sm">{ui("sectsync.loadingOrders")}</p>}
          {!loadingFindings && pushable.length === 0 && (
            <p className="text-muted-foreground text-sm">{ui("sectsync.noFindings")}</p>
          )}
          {!loadingFindings && pushable.length > 0 && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <InputGroup className="w-full sm:w-64">
                  <InputGroupInput
                    type="search"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder={ui("sectsync.filterSearchPlaceholder")}
                    aria-label={ui("sectsync.filterSearchPlaceholder")}
                  />
                  <InputGroupAddon>
                    <SearchIcon aria-hidden="true" />
                  </InputGroupAddon>
                </InputGroup>
                <ToggleGroup
                  type="multiple"
                  value={severityToggleValue}
                  onValueChange={onSeverityToggle}
                  variant="outline"
                  size="sm"
                  spacing={0}
                >
                  {SEVERITY_FILTER_OPTIONS.map(([val]) => (
                    <ToggleGroupItem
                      key={val}
                      value={val}
                      aria-label={ui(val === "all" ? "common.all" : `status.severity.${val}`)}
                    >
                      {ui(val === "all" ? "common.all" : `status.severity.${val}`)}
                    </ToggleGroupItem>
                  ))}
                </ToggleGroup>
              </div>
              {filtered.length === 0 ? (
                <p className="text-muted-foreground text-sm">{ui("sectsync.noFilteredFindings")}</p>
              ) : (
                <>
                  <div className="mb-2 flex items-center gap-3 text-xs">
                    <div className="flex items-center gap-1.5">
                      <Checkbox
                        id="sectsync-select-all"
                        checked={headerChecked}
                        onCheckedChange={(checked) => toggleSelectAll(checked === true)}
                        aria-label={ui("sectsync.selectAll")}
                      />
                      <Label htmlFor="sectsync-select-all" className="cursor-pointer text-xs">
                        {ui("sectsync.selectAll")}
                      </Label>
                    </div>
                    <span className="text-muted-foreground">
                      {selected.size > 0
                        ? liveUI("sectsync.selectedCount", { count: selected.size })
                        : liveUI("sectsync.filteredCount", { count: filtered.length, total: pushable.length })}
                    </span>
                    {selected.size > 0 && (
                      <Button
                        variant="link"
                        size="sm"
                        className="h-auto p-0 text-xs"
                        onClick={() => setSelected(new Set())}
                      >
                        {ui("sectsync.clearSelection")}
                      </Button>
                    )}
                  </div>
                  <div className="max-h-80 space-y-1 overflow-y-auto">
                    {filtered.map((f) => {
                      const meta = statusMeta("finding", f.status, (k) => ui(k));
                      const label = f.name?.trim() || f.vulnclass.trim() || `#${f.id}`;
                      return (
                        <div key={f.id} className="flex items-center gap-2 rounded px-2 py-1.5 text-sm">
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
                  <Badge className={STATUS_BADGE_CLASS[o.status] ?? ""}>{ui(`sectsync.status.${o.status}`)}</Badge>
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
