"use client";

import * as React from "react";

import { RefreshCwIcon, SendIcon, TicketIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "@/components/ui/combobox";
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
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { SectsyncOrderItem as SectsyncOrder } from "@/lib/api";
import type { Task } from "@/lib/types";

// /api/sectsync/* 的响应契约。token 只回传脱敏掩码，明文永远不离开后端。
type SectsyncConfig = {
  enabled: boolean;
  base_url: string;
  user_id: string;
  mode: string;
  token_set: boolean;
  token_mask: string;
  has_api_key: boolean;
};

type SectsyncOrderStatus = string;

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
  const [userId, setUserId] = React.useState("");
  const [token, setToken] = React.useState("");
  const [enabled, setEnabled] = React.useState(false);
  // 模式取值必须与后端一致（仅接受 page/api），界面文案称「页面 Token」。
  const [mode, setMode] = React.useState("page");
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);

  React.useEffect(() => {
    api
      .sectsyncConfig()
      .then((c) => {
        setConfig(c);
        setBaseUrl(c.base_url ?? "");
        setUserId(c.user_id ?? "");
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
        user_id: userId.trim(),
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

  const test = async () => {
    setTesting(true);
    try {
      const r = await api.sectsyncTest();
      toast.success(liveUI("sectsync.testOk", { name: r.user_name || "-" }));
    } catch (e) {
      toast.error(liveUI("sectsync.testFailed", { message: (e as Error).message }));
    } finally {
      setTesting(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{ui("sectsync.configTitle")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-3 md:grid-cols-2">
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
            <Label htmlFor="sectsync-user-id">{ui("sectsync.userId")}</Label>
            <Input id="sectsync-user-id" value={userId} onChange={(e) => setUserId(e.target.value)} />
          </div>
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
          <Button variant="outline" onClick={test} disabled={testing}>
            {testing ? ui("sectsync.testing") : ui("sectsync.test")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

// ── 工单列表卡片 ─────────────────────────────────────────────────────────────

function OrdersCard() {
  const { ui, liveUI } = useUITranslation();

  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [orders, setOrders] = React.useState<SectsyncOrder[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [pushing, setPushing] = React.useState(false);
  const [verifyingId, setVerifyingId] = React.useState<number | null>(null);
  const [notes, setNotes] = React.useState("");
  const [dialogOpen, setDialogOpen] = React.useState(false);

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        // 默认选中列表里最近活跃的任务，让「推送当前任务漏洞」开箱即用。
        setTaskId((prev) => prev || r.active || r.tasks[0]?.id || "");
      })
      .catch((e) => toast.error(liveUI("sectsync.loadConfigFailed", { message: e.message })));
  }, [liveUI]);

  const loadOrders = React.useCallback(
    (task: string) => {
      setLoading(true);
      api
        .sectsyncOrders(task)
        .then((r) => setOrders(r.orders ?? []))
        .catch((e) => toast.error(liveUI("sectsync.loadOrdersFailed", { message: e.message })))
        .finally(() => setLoading(false));
    },
    [liveUI],
  );

  React.useEffect(() => {
    if (taskId) loadOrders(taskId);
    else setOrders([]);
  }, [taskId, loadOrders]);

  const push = async () => {
    if (!taskId) return;
    setPushing(true);
    try {
      const r = await api.sectsyncPush({ task_id: Number(taskId), notes: notes.trim() });
      toast.success(liveUI("sectsync.pushSuccess", { orderId: r.order_id, count: r.suborder_count ?? 0 }));
      setDialogOpen(false);
      setNotes("");
      loadOrders(taskId);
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
      if (taskId) loadOrders(taskId);
    } catch (e) {
      toast.error(liveUI("sectsync.verifyFailed", { message: (e as Error).message }));
    } finally {
      setVerifyingId(null);
    }
  };

  const taskOptions = React.useMemo(
    () =>
      tasks.map((task) => ({
        value: task.id,
        label: task.name?.length ? task.name : task.description || task.id,
        search: `${task.name ?? ""} ${task.description} ${task.id}`,
      })),
    [tasks],
  );
  const selectedLabel = taskOptions.find((option) => option.value === taskId)?.label ?? "";
  const [inputValue, setInputValue] = React.useState(selectedLabel);
  React.useEffect(() => {
    setInputValue(selectedLabel);
  }, [selectedLabel]);

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-base">
          <TicketIcon className="size-4" /> {ui("sectsync.ordersTitle")}
        </CardTitle>
        <div className="flex items-center gap-2">
          {/* 任务下拉可搜：沿用发现页的模糊匹配（子串优先、退化为顺序子序列）。 */}
          <Combobox
            items={taskOptions}
            itemToStringLabel={(option) => option.label}
            itemToStringValue={(option) => option.value}
            filter={(option, query) => fuzzyMatch(query, option.search)}
            inputValue={inputValue}
            onInputValueChange={setInputValue}
            value={taskOptions.find((option) => option.value === taskId) ?? null}
            onValueChange={(option) => {
              if (!option) return;
              setInputValue(option.label);
              setTaskId(option.value);
            }}
            onOpenChange={(open) => {
              if (!open) setInputValue(selectedLabel);
            }}
          >
            <ComboboxInput
              className="h-8 w-56"
              placeholder={ui("sectsync.selectTask")}
              aria-label={ui("sectsync.selectTask")}
            />
            <ComboboxContent align="start" sideOffset={4}>
              <ComboboxEmpty>{ui("common.search")}</ComboboxEmpty>
              <ComboboxList>
                {(option) => (
                  <ComboboxItem key={option.value} value={option}>
                    <span className="min-w-0 flex-1 truncate" title={option.label}>
                      {option.label}
                    </span>
                  </ComboboxItem>
                )}
              </ComboboxList>
            </ComboboxContent>
          </Combobox>
          <Button
            variant="outline"
            size="sm"
            onClick={() => taskId && loadOrders(taskId)}
            disabled={loading || !taskId}
          >
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
            <DialogTrigger asChild>
              <Button size="sm" disabled={!taskId} title={ui("sectsync.pushFindings")}>
                <SendIcon className="size-4" /> {ui("sectsync.pushFindings")}
              </Button>
            </DialogTrigger>
            <DialogContent className="sm:max-w-md">
              <DialogHeader>
                <DialogTitle>{ui("sectsync.pushDialogTitle")}</DialogTitle>
                <DialogDescription>{ui("sectsync.pushDialogDesc")}</DialogDescription>
              </DialogHeader>
              <div className="space-y-1.5">
                <Label htmlFor="sectsync-notes">{ui("sectsync.notes")}</Label>
                <Textarea
                  id="sectsync-notes"
                  placeholder={ui("sectsync.notesPlaceholder")}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  rows={3}
                />
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setDialogOpen(false)} disabled={pushing}>
                  {ui("common.cancel")}
                </Button>
                <Button onClick={push} disabled={pushing}>
                  {pushing ? ui("sectsync.pushing") : ui("sectsync.confirmPush")}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      </CardHeader>
      <CardContent>
        <div className="rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{ui("sectsync.colTitle")}</TableHead>
                <TableHead>{ui("sectsync.colStatus")}</TableHead>
                <TableHead className="text-right">{ui("sectsync.colSuborders")}</TableHead>
                <TableHead>{ui("sectsync.colTime")}</TableHead>
                <TableHead className="text-right">{ui("sectsync.colActions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                    {ui("sectsync.loadingOrders")}
                  </TableCell>
                </TableRow>
              )}
              {!loading && orders.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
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
                  <TableCell>
                    <StatusBadge status={order.status} error={order.error} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{order.suborder_count ?? 0}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{order.created_at || "—"}</TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={verifyingId === order.id}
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

// 与发现页任务下拉相同的模糊匹配：子串优先，退化到顺序子序列（"web扫" 命中 "Web 登录扫描"）。
function fuzzyMatch(needle: string, haystack: string): boolean {
  const query = needle.trim().toLowerCase();
  if (!query) return true;
  const text = haystack.toLowerCase();
  if (text.includes(query)) return true;
  let cursor = 0;
  for (const ch of text) {
    if (ch === query[cursor]) cursor += 1;
    if (cursor >= query.length) return true;
  }
  return false;
}
