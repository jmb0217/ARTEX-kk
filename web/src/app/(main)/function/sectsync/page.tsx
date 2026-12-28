"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { RefreshCwIcon, RotateCcwIcon, TicketIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import type { SectsyncOrderItem as SectsyncOrder } from "@/lib/api";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

// /api/sectsync/* 的响应契约。token 只回传脱敏掩码，明文永远不离开后端。
// 工号是任务级的（见任务详情「漏洞推送」标签页），全局配置里没有。
type SectsyncConfig = {
  enabled: boolean;
  base_url: string;
  mode: string;
  token_set: boolean;
  token_mask: string;
  has_api_key: boolean;
  api_base_url: string;
  api_app_id: string;
  api_app_secret_set: boolean;
  api_app_secret_mask: string;
  creator_name: string;
  creator_id: string;
};

type SectsyncOrderStatus = string;

// 与发现列表同一口径：只显示到分钟，避免原始 RFC3339 撑爆时间列。
function fmtOrderTime(ts: string | undefined, ui: UITranslate): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString(ui("screen.91610255157661"), {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

const STATUS_BADGE_CLASS: Record<string, string> = {
  creating: "bg-sky-600 hover:bg-sky-600",
  synced: "bg-emerald-600 hover:bg-emerald-600",
  verify_failed: "bg-amber-600 hover:bg-amber-600",
  failed: "bg-destructive hover:bg-destructive",
  expired: "bg-zinc-600 hover:bg-zinc-600",
};

export default function SectsyncPage() {
  const { ui } = useUITranslation();

  return (
    <div className="p-4 md:p-6">
      <div className="mb-4">
        <h1 className="font-semibold text-xl">{ui("sectsync.title")}</h1>
        <p className="text-muted-foreground text-sm">{ui("sectsync.description")}</p>
      </div>
      <div className="space-y-4">
        <SettingsCard />
        <OrdersCard />
      </div>
    </div>
  );
}

// ── 集成设置卡片 ─────────────────────────────────────────────────────────────

function SettingsCard() {
  const { ui, liveUI } = useUITranslation();

  const [config, setConfig] = React.useState<SectsyncConfig | null>(null);
  const [baseUrl, setBaseUrl] = React.useState("");
  const [token, setToken] = React.useState("");
  const [enabled, setEnabled] = React.useState(false);
  // 模式取值必须与后端一致（page=页面 JWT，api=HMAC 聚合接口）。
  const [mode, setMode] = React.useState("page");
  const [apiBaseUrl, setApiBaseUrl] = React.useState("");
  const [apiAppId, setApiAppId] = React.useState("");
  const [apiAppSecret, setApiAppSecret] = React.useState("");
  const [creatorId, setCreatorId] = React.useState("");
  const [creatorName, setCreatorName] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [checking, setChecking] = React.useState(false);

  React.useEffect(() => {
    api
      .sectsyncConfig()
      .then((c) => {
        setConfig(c);
        setBaseUrl(c.base_url ?? "");
        setEnabled(!!c.enabled);
        setMode(c.mode === "api" ? "api" : "page");
        setApiBaseUrl(c.api_base_url ?? "");
        setApiAppId(c.api_app_id ?? "");
        setCreatorId(c.creator_id ?? "");
        setCreatorName(c.creator_name ?? "");
      })
      .catch((e) => toast.error(liveUI("sectsync.loadConfigFailed", { message: e.message })));
  }, [liveUI]);

  const save = async () => {
    if (mode === "page") {
      if (!baseUrl.trim()) return toast.error(ui("sectsync.baseUrlRequired"));
    } else {
      if (!apiBaseUrl.trim()) return toast.error(ui("sectsync.apiBaseUrlRequired"));
      if (!apiAppId.trim()) return toast.error(ui("sectsync.apiAppIdRequired"));
      if (!apiAppSecret.trim() && !config?.api_app_secret_set) return toast.error(ui("sectsync.apiAppSecretRequired"));
      if (!creatorId.trim()) return toast.error(ui("sectsync.apiCreatorIdRequired"));
    }
    setSaving(true);
    try {
      await api.sectsyncSaveConfig({
        enabled,
        base_url: baseUrl.trim(),
        mode,
        token: token.trim(),
        api_base_url: apiBaseUrl.trim(),
        api_app_id: apiAppId.trim(),
        api_app_secret: apiAppSecret.trim(),
        creator_id: creatorId.trim(),
        creator_name: creatorName.trim(),
      });
      toast.success(ui("sectsync.saved"));
      setToken("");
      setApiAppSecret("");
      const c = await api.sectsyncConfig();
      setConfig(c);
      setApiBaseUrl(c.api_base_url ?? "");
      setApiAppId(c.api_app_id ?? "");
      setCreatorId(c.creator_id ?? "");
      setCreatorName(c.creator_name ?? "");
    } catch (e) {
      toast.error(liveUI("sectsync.saveFailed", { message: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  // 页面 Token 模式只校验 Token；API 模式没有无副作用的远端探测接口，这里校验 API 配置完整性。
  const checkToken = async () => {
    if (mode === "api") {
      if (
        !apiBaseUrl.trim() ||
        !apiAppId.trim() ||
        (!apiAppSecret.trim() && !config?.api_app_secret_set)
      ) {
        toast.error(ui("sectsync.apiConfigIncomplete"));
        return;
      }
      if (!creatorId.trim()) {
        toast.error(ui("sectsync.apiCreatorIdRequired"));
        return;
      }
    } else if (!token.trim() && !config?.token_set) {
      toast.error(ui("sectsync.tokenRequired"));
      return;
    }
    setChecking(true);
    try {
      const r = await api.sectsyncTest(undefined, {
        token: mode === "page" ? token.trim() : "",
        base_url: mode === "page" ? baseUrl.trim() : "",
        mode,
        api_base_url: apiBaseUrl.trim(),
        api_app_id: apiAppId.trim(),
        api_app_secret: apiAppSecret.trim(),
        creator_id: creatorId.trim(),
      });
      if (mode === "api") {
        toast.success(liveUI("sectsync.apiConfigValid", { name: r.user_name || r.user_id || "-" }));
      } else {
        toast.success(liveUI("sectsync.tokenValid", { name: r.user_name || r.user_id || "-" }));
      }
    } catch (e) {
      toast.error(liveUI("sectsync.tokenInvalid", { message: (e as Error).message }));
    } finally {
      setChecking(false);
    }
  };

  const activeModeLabel = mode === "api" ? ui("sectsync.modeApi") : ui("sectsync.modeJwt");

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1.5">
            <CardTitle className="text-base">{ui("sectsync.configTitle")}</CardTitle>
            <CardDescription>{ui("sectsync.configDescription")}</CardDescription>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Button onClick={save} disabled={saving}>
              {saving ? ui("sectsync.saving") : ui("sectsync.save")}
            </Button>
            <Button variant="outline" onClick={checkToken} disabled={checking}>
              {checking
                ? ui("sectsync.checkingToken")
                : mode === "api"
                  ? ui("sectsync.checkApiConfig")
                  : ui("sectsync.checkToken")}
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-3 rounded-md border bg-muted/30 p-4">
          <div className="grid gap-4 md:grid-cols-2 md:items-center">
            <div className="flex items-center gap-3">
              <Switch id="sectsync-enabled" checked={enabled} onCheckedChange={setEnabled} />
              <Label htmlFor="sectsync-enabled">{ui("sectsync.enabled")}</Label>
            </div>
            <div className="space-y-1.5">
              <Label>{ui("sectsync.mode")}</Label>
              <RadioGroup
                className="flex flex-wrap items-center gap-4"
                value={mode}
                onValueChange={(v) => {
                  if (v === "page" || v === "api") setMode(v);
                }}
              >
                <label className="flex items-center gap-1.5 text-sm" htmlFor="sectsync-mode-page">
                  <RadioGroupItem value="page" id="sectsync-mode-page" />
                  {ui("sectsync.modeJwt")}
                </label>
                <label className="flex items-center gap-1.5 text-sm" htmlFor="sectsync-mode-api">
                  <RadioGroupItem value="api" id="sectsync-mode-api" />
                  {ui("sectsync.modeApi")}
                </label>
              </RadioGroup>
            </div>
          </div>
          <p className="text-muted-foreground text-xs">
            {liveUI("sectsync.activeModeHint", { mode: activeModeLabel })}
          </p>
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <section
            className={cn(
              "space-y-3 rounded-md border p-4 transition-colors",
              mode === "page" ? "border-primary bg-primary/5" : "bg-muted/10",
            )}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-1">
                <h3 className="font-medium text-sm">{ui("sectsync.jwtSectionTitle")}</h3>
                <p className="text-muted-foreground text-xs">{ui("sectsync.jwtSectionDescription")}</p>
              </div>
              <Badge
                className={
                  mode === "page"
                    ? "bg-emerald-600 hover:bg-emerald-600"
                    : "bg-muted text-muted-foreground hover:bg-muted"
                }
              >
                {mode === "page" ? ui("sectsync.modeActive") : ui("sectsync.modeStandby")}
              </Badge>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="sectsync-base-url">{ui("sectsync.baseUrl")}</Label>
              <Input
                id="sectsync-base-url"
                placeholder="https://sectcs.example.com"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="sectsync-token">{ui("sectsync.token")}</Label>
              <Input
                id="sectsync-token"
                type="password"
                // 占位符提示后端已有的掩码；输入框永远不回显明文 token。
                placeholder={
                  config?.token_set ? config.token_mask || ui("sectsync.tokenMasked") : ui("sectsync.tokenPlaceholder")
                }
                value={token}
                onChange={(e) => setToken(e.target.value)}
                autoComplete="new-password"
              />
            </div>
          </section>

          <section
            className={cn(
              "space-y-3 rounded-md border p-4 transition-colors",
              mode === "api" ? "border-primary bg-primary/5" : "bg-muted/10",
            )}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-1">
                <h3 className="font-medium text-sm">{ui("sectsync.apiSectionTitle")}</h3>
                <p className="text-muted-foreground text-xs">{ui("sectsync.apiSectionDescription")}</p>
              </div>
              <Badge
                className={
                  mode === "api"
                    ? "bg-emerald-600 hover:bg-emerald-600"
                    : "bg-muted text-muted-foreground hover:bg-muted"
                }
              >
                {mode === "api" ? ui("sectsync.modeActive") : ui("sectsync.modeStandby")}
              </Badge>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="sectsync-api-base-url">{ui("sectsync.apiBaseUrl")}</Label>
              <Input
                id="sectsync-api-base-url"
                placeholder="http://sec-tickets-api.example.com"
                value={apiBaseUrl}
                onChange={(e) => setApiBaseUrl(e.target.value)}
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="sectsync-api-app-id">{ui("sectsync.apiAppId")}</Label>
                <Input
                  id="sectsync-api-app-id"
                  value={apiAppId}
                  onChange={(e) => setApiAppId(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="sectsync-api-app-secret">{ui("sectsync.apiAppSecret")}</Label>
                <Input
                  id="sectsync-api-app-secret"
                  type="password"
                  placeholder={
                    config?.api_app_secret_set
                      ? config.api_app_secret_mask || ui("sectsync.apiAppSecretMasked")
                      : ui("sectsync.apiAppSecretPlaceholder")
                  }
                  value={apiAppSecret}
                  onChange={(e) => setApiAppSecret(e.target.value)}
                  autoComplete="new-password"
                />
              </div>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="sectsync-creator-id">{ui("sectsync.apiCreatorId")}</Label>
                <Input
                  id="sectsync-creator-id"
                  placeholder={ui("sectsync.apiCreatorIdPlaceholder")}
                  value={creatorId}
                  onChange={(e) => setCreatorId(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="sectsync-creator-name">{ui("sectsync.apiCreatorName")}</Label>
                <Input
                  id="sectsync-creator-name"
                  placeholder={ui("sectsync.apiCreatorNamePlaceholder")}
                  value={creatorName}
                  onChange={(e) => setCreatorName(e.target.value)}
                />
              </div>
            </div>
          </section>
        </div>
      </CardContent>
    </Card>
  );
}

// ── 推送记录卡片（全局总览 + 统计）───────────────────────────────────────────

function OrdersCard() {
  const { ui, liveUI } = useUITranslation();
  const router = useRouter();

  const [orders, setOrders] = React.useState<SectsyncOrder[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [verifyingId, setVerifyingId] = React.useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<SectsyncOrder | null>(null);
  const [deletingId, setDeletingId] = React.useState<number | null>(null);
  const [retestTarget, setRetestTarget] = React.useState<SectsyncOrder | null>(null);
  const [retestProcessId, setRetestProcessId] = React.useState("");
  const [retestChecking, setRetestChecking] = React.useState(false);
  const [retestError, setRetestError] = React.useState("");

  // 总览页一次拉最近 200 条，不按任务过滤（推送动作在任务详情页的「漏洞推送」）。
  const loadOrders = React.useCallback(() => {
    setLoading(true);
    setError("");
    api
      .sectsyncOrders("", 200)
      .then((r) => setOrders(r.orders ?? []))
      .catch((e) => {
        setError(e.message);
        toast.error(liveUI("sectsync.loadOrdersFailed", { message: e.message }));
      })
      .finally(() => setLoading(false));
  }, [liveUI]);

  React.useEffect(() => {
    loadOrders();
  }, [loadOrders]);

  const removeOrder = async (order: SectsyncOrder) => {
    setDeletingId(order.id);
    try {
      await api.sectsyncDeleteOrder(order.id);
      toast.success(ui("sectsync.deleteSuccess"));
      setDeleteTarget(null);
      loadOrders();
    } catch (e) {
      toast.error(liveUI("sectsync.deleteFailed", { message: (e as Error).message }));
    } finally {
      setDeletingId(null);
    }
  };

  const openRetest = (order: SectsyncOrder) => {
    if (!order.task_id) {
      toast.error(ui("sectsync.noTask"));
      return;
    }
    setRetestProcessId("");
    setRetestError("");
    setRetestChecking(false);
    setRetestTarget(order);
  };

  const confirmRetest = async () => {
    if (!retestTarget?.task_id || retestChecking) return;
    const pid = retestProcessId.trim();
    if (!/^\d+$/.test(pid)) {
      toast.error(ui("sectsync.processIdInvalid"));
      return;
    }
    setRetestChecking(true);
    setRetestError("");
    try {
      // 先查询该 vul-valid 的子单并校验归属，避免进入其他工单任务的复测页串台。
      await api.sectsyncProcessSuborders({ process_id: pid, record_id: retestTarget.id });
    } catch (e) {
      const message = (e as Error).message;
      setRetestError(message);
      toast.error(message);
      return;
    } finally {
      setRetestChecking(false);
    }
    const params = new URLSearchParams({
      id: String(retestTarget.task_id),
      tab: "retests",
      sectsync_order: String(retestTarget.id),
      process_id: pid,
    });
    setRetestTarget(null);
    router.push(`/function/tasks/detail?${params.toString()}`);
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

  const stats = React.useMemo(() => {
    let synced = 0;
    let abnormal = 0;
    let suborders = 0;
    for (const order of orders) {
      if (order.status === "synced") synced += 1;
      if (order.status === "failed" || order.status === "expired" || order.status === "verify_failed") abnormal += 1;
      suborders += order.suborder_count ?? 0;
    }
    return { total: orders.length, synced, abnormal, suborders };
  }, [orders]);

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-base">
          <TicketIcon className="size-4" /> {ui("sectsync.ordersTitle")}
        </CardTitle>
        <Button
          variant="outline"
          size="sm"
          onClick={loadOrders}
          disabled={loading}
          aria-label={ui("sectsync.refresh")}
          title={ui("sectsync.refresh")}
        >
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
        </Button>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <StatTile label={ui("sectsync.statOrders")} value={stats.total} />
          <StatTile label={ui("sectsync.statSynced")} value={stats.synced} />
          <StatTile label={ui("sectsync.statAbnormal")} value={stats.abnormal} />
          <StatTile label={ui("sectsync.statSuborders")} value={stats.suborders} />
        </div>
        <div className="rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{ui("sectsync.colTitle")}</TableHead>
                <TableHead>{ui("sectsync.colDomain")}</TableHead>
                <TableHead>{ui("sectsync.colPrincipal")}</TableHead>
                <TableHead>{ui("sectsync.colPrincipalId")}</TableHead>
                <TableHead>{ui("sectsync.colStatus")}</TableHead>
                <TableHead className="text-right">{ui("sectsync.colSuborders")}</TableHead>
                <TableHead>{ui("sectsync.colTime")}</TableHead>
                <TableHead className="text-right">{ui("sectsync.colActions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={8} className="py-8 text-center text-muted-foreground text-sm">
                    {ui("sectsync.loadingOrders")}
                  </TableCell>
                </TableRow>
              )}
              {!loading && error && (
                <TableRow>
                  <TableCell colSpan={8} className="py-8 text-center text-destructive text-sm">
                    {liveUI("sectsync.loadOrdersFailed", { message: error })}
                  </TableCell>
                </TableRow>
              )}
              {!loading && !error && orders.length === 0 && (
                <TableRow>
                  <TableCell colSpan={8} className="py-8 text-center text-muted-foreground text-sm">
                    {ui("sectsync.emptyOrders")}
                  </TableCell>
                </TableRow>
              )}
              {orders.map((order) => (
                <TableRow key={order.id}>
                  <TableCell className="max-w-72 font-medium">
                    <div className="truncate" title={order.name || order.order_id}>
                      {order.name || order.order_id}
                    </div>
                    {order.order_id && order.name && (
                      <div className="text-muted-foreground text-xs">{order.order_id}</div>
                    )}
                  </TableCell>
                  <TableCell className="whitespace-nowrap">{order.domain || "—"}</TableCell>
                  <TableCell className="whitespace-nowrap">{order.principal_name || order.principal_id || "—"}</TableCell>
                  <TableCell className="whitespace-nowrap tabular-nums">{order.principal_id || "—"}</TableCell>
                  <TableCell>
                    <StatusBadge status={order.status} error={order.error} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{order.suborder_count ?? 0}</TableCell>
                  <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                    {fmtOrderTime(order.created_at, ui)}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex flex-wrap items-center justify-end gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={!order.task_id}
                        title={!order.task_id ? ui("sectsync.noTask") : undefined}
                        onClick={() => openRetest(order)}
                      >
                        <RotateCcwIcon className="size-3.5" />
                        {ui("sectsync.goRetest")}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={verifyingId === order.id || !order.order_id}
                        onClick={() => verify(order)}
                      >
                        {verifyingId === order.id ? ui("sectsync.testing") : ui("sectsync.verify")}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        disabled={deletingId === order.id}
                        onClick={() => setDeleteTarget(order)}
                        aria-label={ui("sectsync.delete")}
                        title={ui("sectsync.delete")}
                      >
                        <Trash2Icon className="size-3.5" />
                        {deletingId === order.id ? ui("sectsync.deleting") : ui("sectsync.delete")}
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
        <Dialog
          open={retestTarget !== null}
          onOpenChange={(open) => {
            if (!open) setRetestTarget(null);
          }}
        >
          <DialogContent>
            <DialogHeader>
              <DialogTitle>{ui("sectsync.goRetestTitle")}</DialogTitle>
            </DialogHeader>
            <div className="space-y-1.5">
              <Label htmlFor="sectsync-retest-process-id">{ui("sectsync.processId")}</Label>
              <Input
                id="sectsync-retest-process-id"
                value={retestProcessId}
                inputMode="numeric"
                placeholder="43184"
                disabled={retestChecking}
                onChange={(event) => {
                  setRetestProcessId(event.target.value);
                  if (retestError) setRetestError("");
                }}
                onKeyDown={(event) => {
                  if (event.key === "Enter") void confirmRetest();
                }}
              />
              {retestError ? <p className="text-destructive text-sm">{retestError}</p> : null}
            </div>
            <DialogFooter>
              <Button variant="outline" disabled={retestChecking} onClick={() => setRetestTarget(null)}>
                {ui("sectsync.cancel")}
              </Button>
              <Button onClick={() => void confirmRetest()} disabled={retestChecking || !retestProcessId.trim()}>
                <RotateCcwIcon data-icon="inline-start" />
                {retestChecking ? ui("sectsync.processChecking") : ui("sectsync.goRetestConfirm")}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
        <AlertDialog
          open={deleteTarget !== null}
          onOpenChange={(open) => {
            if (!open && deletingId === null) setDeleteTarget(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{ui("sectsync.deleteConfirmTitle")}</AlertDialogTitle>
              <AlertDialogDescription>
                {liveUI("sectsync.deleteConfirmDescription", {
                  name: deleteTarget?.name || deleteTarget?.order_id || "-",
                })}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={deletingId !== null}>{ui("sectsync.cancel")}</AlertDialogCancel>
              <AlertDialogAction
                disabled={deletingId !== null}
                onClick={(e) => {
                  // 保持对话框打开直到请求结束，避免未确认完成就关闭。
                  e.preventDefault();
                  if (deleteTarget) void removeOrder(deleteTarget);
                }}
              >
                {deletingId !== null ? ui("sectsync.deleting") : ui("sectsync.delete")}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </CardContent>
    </Card>
  );
}

function StatTile({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-md border px-3 py-2">
      <div className="text-muted-foreground text-xs">{label}</div>
      <div className="font-semibold text-lg tabular-nums">{value}</div>
    </div>
  );
}

function StatusBadge({ status, error }: { status: SectsyncOrderStatus; error?: string }) {
  const { ui, liveUI } = useUITranslation();

  const badge = (
    <Badge className={STATUS_BADGE_CLASS[status] ?? "bg-muted-foreground hover:bg-muted-foreground"}>
      {ui(`sectsync.status.${status}`)}
    </Badge>
  );
  if (status === "expired") {
    return (
      <div className="flex flex-col gap-1">
        {badge}
        {/* expired 的处置动作是重新配置 token，放在徽标旁直接给出指引。 */}
        <span className="text-muted-foreground text-xs">{ui("sectsync.tokenMasked")}</span>
      </div>
    );
  }
  if (error) {
    return (
      <div className="flex flex-col gap-1">
        {badge}
        <span className="max-w-64 truncate text-muted-foreground text-xs" title={error}>
          {liveUI("sectsync.orderError", { message: error })}
        </span>
      </div>
    );
  }
  return badge;
}
