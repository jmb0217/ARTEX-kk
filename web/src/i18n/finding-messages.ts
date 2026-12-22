export const findingMessages = {
  "findingTaskFilter.searchPlaceholder": ["搜索任务…", "Search tasks…"],
  "findingTaskFilter.noMatches": ["无匹配任务", "No matching tasks"],
  "retestBatch.button": ["一键复测", "Retest all"],
  "retestBatch.counting": ["正在统计…", "Counting…"],
  "retestBatch.dialogTitle": ["一键复测", "Batch retest"],
  "retestBatch.dialogDescription": [
    "将为当前筛选下的 {{count}} 个漏洞启动复测，可在本页实时查看进度。",
    "Will start retests for {{count}} findings under the current filters. Track progress in this tab.",
  ],
  "retestBatch.dialogSkipped": [
    "另有 {{count}} 个漏洞已在复测中，将自动跳过。",
    "{{count}} findings are already retesting and will be skipped.",
  ],
  "retestBatch.pendingOnly": [
    "仅会为处理状态为「待处理」的漏洞发起复测。",
    "Only findings with status pending will be retested.",
  ],
  "retestBatch.confirm": ["开始复测", "Start retests"],
  "retestBatch.progress": ["复测中 {{done}}/{{total}}", "Retesting {{done}}/{{total}}"],
  "retestBatch.completed": [
    "一键复测完成：启动 {{started}}，跳过 {{skipped}}，失败 {{failed}}",
    "Batch retest finished: {{started}} started, {{skipped}} skipped, {{failed}} failed",
  ],
  "retestBatch.failed": ["一键复测失败：{{v0}} 个漏洞未能启动", "Batch retest failed: could not start {{v0}} retests"],
  "retestBatch.nothingEligible": ["当前筛选下没有可复测的漏洞", "No eligible findings under the current filters"],
  "retestBatch.prepareFailed": ["准备一键复测失败：{{v0}}", "Could not prepare batch retest: {{v0}}"],
  "findingDetail.remark": ["备注", "Notes"],
  "findingDetail.addRemark": ["添加备注", "Add notes"],
  "findingDetail.editRemark": ["编辑备注", "Edit notes"],
  "findingDetail.remarkEmpty": [
    "暂无备注，点击添加排查记录或复核备忘",
    "No notes yet. Click to add review notes or reminders.",
  ],
  "findingDetail.remarkEmptyReadOnly": ["暂无备注", "No notes"],
  "findingDetail.remarkPlaceholder": [
    "记录排查结论、利用条件或复核备忘…",
    "Record triage notes, exploit conditions, or follow-up reminders…",
  ],
  "findingDetail.remarkHint": [
    "Ctrl/⌘ + Enter 保存，Esc 取消；留空保存可清除备注",
    "Ctrl/⌘ + Enter to save, Esc to cancel; save empty to clear",
  ],
  "findingDetail.remarkTooLong": ["备注最多 {{max}} 个字符", "Notes must be {{max}} characters or fewer"],
  "findingDetail.remarkSaved": ["备注已保存", "Notes saved"],
  "findingDetail.remarkCleared": ["备注已清除", "Notes cleared"],
  "findingDetail.editButton": ["编辑", "Edit"],
  "findingDetail.editTitle": ["编辑漏洞", "Edit finding"],
  "findingDetail.editDescription": [
    "手工修改当前漏洞的标题、分类、严重等级、状态、内容与备注。",
    "Manually update the finding title, category, severity, status, details, and notes.",
  ],
  "findingDetail.nameLabel": ["漏洞标题", "Title"],
  "findingDetail.summaryPlaceholder": [
    "简要描述漏洞位置、成因与影响…",
    "Summarize the affected component, root cause, and impact…",
  ],
  "findingDetail.evidencePlaceholder": [
    "粘贴关键请求、响应片段或复现 PoC…",
    "Paste key requests, response snippets, or PoC…",
  ],
  "findingDetail.reportPlaceholder": ["支持 Markdown 格式的详细漏洞报告…", "Detailed Markdown vulnerability report…"],
  "findingDetail.findingSaved": ["漏洞信息已更新", "Finding updated"],
} as const;
