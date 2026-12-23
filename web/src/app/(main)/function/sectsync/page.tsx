"use client";

import * as React from "react";

import { RefreshCwIcon, TicketIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { SectsyncOrderItem as SectsyncOrder } from "@/lib/api";

// /api/sectsync/* 的响应契约。token 只回传脱敏掩码，明文永远不离开后端。
// 工号是任务级的（见任务详情「漏洞推送」标签页），全局配置里没有。
type SectsyncConfig = {
  enabled: boolean;
  base_url: string;
  mode: string;
  token_set: boolean;
  token_mask: string;
  has_api_key: boolean;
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
  // 模式取值必须与后端一致（仅接受 page/api），界面文案称「页面 Token」。
  const [mode, setMode] = React.useState("page");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    api
      .sectsyncConfig()
      .then((c) => {
        setConfig(c);
        setBaseUrl(c.base_url ?? "");
        setEnabled(!!c.enabled);
        // 模式选项里的后端 API 是预留闸口（待 SECTS 提供接口文档），界面只允许 JWT。
        setMode(c.mode === "api" ? "api" : "page");
      })
      .catch((e) => toast.error(liveUI("sectsync.loadConfigFailed", { message: e.message })));
  }, [liveUI]);

  const save = async () => {
    if (!baseUrl.trim()) return toast.error(ui("sectsync.baseUrl"));
    setSaving(true);
    try {
      await api.sectsyncSaveConfig({
        enabled,
        base_url: baseUrl.trim(),
        mode,
        token: token.trim(),
      });
      toast.success(ui("sectsync.saved"));
      setToken("");
      const c = await api.sectsyncConfig();
      setConfig(c);
    } catch (e) {
      toast.error(liveUI("sectsync.saveFailed", { message: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{ui("sectsync.configTitle")}</CardTitle>
        <CardDescription>{ui("sectsync.configDescription")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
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
        <div className="grid gap-3 md:grid-cols-2">
          <div className="flex items-center gap-2">
            <Switch id="sectsync-enabled" checked={enabled} onCheckedChange={setEnabled} />
            <Label htmlFor="sectsync-enabled">{ui("sectsync.enabled")}</Label>
          </div>
          <div className="space-y-1.5">
            <Label>{ui("sectsync.mode")}</Label>
            <RadioGroup
              className="flex items-center gap-4"
              value={mode}
              onValueChange={(v) => {
                if (v === "page") setMode(v);
              }}
            >
              <label className="flex items-center gap-1.5 text-sm" htmlFor="sectsync-mode-page">
                <RadioGroupItem value="page" id="sectsync-mode-page" />
                {ui("sectsync.modeJwt")}
              </label>
              {/* 后端 API 模式是预留闸口：SECTS 未提供接口文档前禁用，避免存下不可用的配置。 */}
              <label className="flex items-center gap-1.5 text-muted-foreground text-sm" htmlFor="sectsync-mode-api">
                <RadioGroupItem value="api" id="sectsync-mode-api" disabled />
                {ui("sectsync.modeApi")}（{ui("sectsync.modeApiPending")}）
              </label>
            </RadioGroup>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button onClick={save} disabled={saving}>
            {saving ? ui("sectsync.saving") : ui("sectsync.save")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

// ── 推送记录卡片（全局总览 + 统计）───────────────────────────────────────────

function OrdersCard() {
  const { ui, liveUI } = useUITranslation();

  const [orders, setOrders] = React.useState<SectsyncOrder[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [verifyingId, setVerifyingId] = React.useState<number | null>(null);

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
                  <TableCell className="whitespace-nowrap">{order.principal_name || "—"}</TableCell>
                  <TableCell className="whitespace-nowrap tabular-nums">{order.principal_id || "—"}</TableCell>
                  <TableCell>
                    <StatusBadge status={order.status} error={order.error} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{order.suborder_count ?? 0}</TableCell>
                  <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                    {fmtOrderTime(order.created_at, ui)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={verifyingId === order.id || !order.order_id}
                      onClick={() => verify(order)}
                    >
                      {verifyingId === order.id ? ui("sectsync.testing") : ui("sectsync.verify")}
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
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
