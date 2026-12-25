package server

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sectsync"
)

// 本系统内部使用的验证结果语义（sectsync_retest_links.validate_result 同此）：
// 1=通过，2=未通过。注意 SECTS auditProcessOrder 入参取值与直觉相反，提交前
// 需要经过 sectsyncAuditProcessResult 转换。
const (
	sectsyncValidatePass = 1 // 通过
	sectsyncValidateFail = 2 // 未通过
)

// sectsyncAuditProcessResult 把本地语义的验证结果转换为 SECTS auditProcessOrder
// 的 validateResult 入参。平台该字段实际是布尔值：传数字 1 或 2 都会被当成
// true（通过），所以必须显式传 true/false；文档里的 1/2 写法已验证会导致所有
// 结果都显示「通过」。
func sectsyncAuditProcessResult(result int) (bool, error) {
	switch result {
	case sectsyncValidatePass:
		return true, nil
	case sectsyncValidateFail:
		return false, nil
	default:
		return false, fmt.Errorf("无效的验证结果：%d", result)
	}
}

// sectsyncRetestConclusion 取出复测结论文本（优先 summary，其次 evidence）。
func sectsyncRetestConclusion(summary, evidence string) string {
	text := strings.TrimSpace(summary)
	if text == "" {
		text = strings.TrimSpace(evidence)
	}
	if text == "" {
		text = "复测确认漏洞仍可复现"
	}
	return text
}

// sectsyncHTMLInline 把纯文本结论转成可嵌入同一段落的 HTML：按空行分段、
// 段内换行转 <br/>，并对全部内容做 HTML 转义，避免结论里的尖括号破坏页面。
func sectsyncHTMLInline(text string) string {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if text == "" {
		return ""
	}
	var blocks []string
	for _, block := range strings.Split(text, "\n\n") {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		lines := strings.Split(block, "\n")
		for i := range lines {
			lines[i] = html.EscapeString(lines[i])
		}
		blocks = append(blocks, strings.Join(lines, "<br/>"))
	}
	return strings.Join(blocks, "<br/><br/>")
}

// sectsyncFailedRemark 生成未通过项的 validateRemark：按「漏洞名称 + 修复结论」
// 为一组填写，便于工单上直接看到是哪个漏洞以及复测结论。
func sectsyncFailedRemark(findingName, conclusion string) string {
	name := strings.TrimSpace(findingName)
	if name == "" {
		name = "未知漏洞"
	}
	inline := sectsyncHTMLInline(conclusion)
	if inline == "" {
		inline = "复测确认漏洞仍可复现"
	}
	return "<p>漏洞名称：" + html.EscapeString(name) + "<br/>修复结论：" + inline + "</p>"
}

// sectsyncMergedFailedRemark 生成合并发送模式下的 validateRemark：把所有未通过
// 子单的「漏洞名称 + 修复结论」汇总到一个 HTML 段落中（相同内容去重）。
func sectsyncMergedFailedRemark(entries []*sectsyncSummaryEntry) string {
	seen := map[string]bool{}
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		remark := strings.TrimSpace(e.remark)
		if remark == "" {
			remark = sectsyncFailedRemark(e.findingName, e.conclusion)
		}
		if seen[remark] {
			continue
		}
		seen[remark] = true
		inner := strings.TrimPrefix(remark, "<p>")
		inner = strings.TrimSuffix(inner, "</p>")
		parts = append(parts, inner)
	}
	if len(parts) == 0 {
		return "<p>未通过</p>"
	}
	return "<p>" + strings.Join(parts, "<br/><br/>") + "</p>"
}

// sectsyncOverridePassRemark 生成人工改判通过的 validateRemark：保留「仍可复现」
// 的复测事实，同时说明是经评估后人工判定通过，避免在工单上写成「已修复」。
func sectsyncOverridePassRemark(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "<p>复测仍可复现，经评估风险可接受，判定通过</p>"
	}
	return "<p>复测仍可复现，经评估风险可接受，判定通过。原因：" + sectsyncHTMLInline(reason) + "</p>"
}

// sectsyncLinkEffectiveResult 返回一条回填记录的**有效**验证结果与说明：
// 人工改判通过优先（仅对仍可复现的复测生效），否则走默认 verdict 映射。
func sectsyncLinkEffectiveResult(pg *db.DB, link *db.SectsyncRetestLink) (int, string, bool) {
	if link == nil {
		return 0, "", false
	}
	if link.OverrideResult == sectsyncValidatePass && link.Verdict == "reproduced" {
		return sectsyncValidatePass, sectsyncOverridePassRemark(link.OverrideReason), true
	}
	return sectsyncLinkResult(pg, link.FindingID, link.Verdict, link.Summary, link.Evidence)
}

// sectsyncFindingName 读取漏洞名称（name 为空时回退 vulnclass / 编号），用于
// 未通过项的 validateRemark。
func sectsyncFindingName(pg *db.DB, findingID int64) string {
	if pg != nil {
		if f, err := pg.GetFinding(findingID); err == nil && f != nil {
			if name := strings.TrimSpace(f.Name); name != "" {
				return name
			}
			if vc := strings.TrimSpace(f.VulnClass); vc != "" {
				return vc
			}
		}
	}
	return fmt.Sprintf("漏洞 #%d", findingID)
}

// sectsyncValidateMapping 把 ARTEX 复测结论映射成本系统的验证结果（内部语义）：
//   - fixed / inconclusive → 通过(1)，validateRemark="<p>已修复</p>"
//   - reproduced → 未通过(2)，validateRemark 包含漏洞名称 + 复测结论
//
// 提交 SECTS 前由 sectsyncAuditProcessResult 再转换为平台的布尔入参。
// 说明：按当前约定 inconclusive 也按通过回填；如后续需要人工复核可在此调整。
func sectsyncValidateMapping(findingName, verdict, summary, evidence string) (result int, remark string, ok bool) {
	switch verdict {
	case "fixed", "inconclusive":
		return sectsyncValidatePass, "<p>已修复</p>", true
	case "reproduced":
		return sectsyncValidateFail, sectsyncFailedRemark(findingName, sectsyncRetestConclusion(summary, evidence)), true
	default:
		return 0, "", false
	}
}

func sectsyncLinkResult(pg *db.DB, findingID int64, verdict, summary, evidence string) (int, string, bool) {
	return sectsyncValidateMapping(sectsyncFindingName(pg, findingID), verdict, summary, evidence)
}

func sectsyncAuditorID(cfg sectsync.Config) (string, error) {
	auditor := sectsync.TokenSubject(cfg.Token)
	if auditor == "" {
		return "", errors.New("无法从 Token 解析验证人工号，请确认配置的是 SECTS 页面 JWT")
	}
	return auditor, nil
}

// sectsyncProcessMismatchError 表示输入的 vul-valid（processId）不属于当前
// 推送记录对应的工单，需要提示用户回到正确的推送记录点击「去复测」。
type sectsyncProcessMismatchError struct{ msg string }

func (e *sectsyncProcessMismatchError) Error() string { return e.msg }

func (s *Server) sectsyncProcessOwnerMessage(pg *db.DB, row *db.SectsyncOrder, owner *db.SectsyncSuborderOwner) string {
	target := strings.TrimSpace(owner.OrderID)
	if target == "" {
		target = fmt.Sprintf("#%d", owner.SectsyncOrderID)
	}
	if name := strings.TrimSpace(owner.OrderName); name != "" {
		target += "（" + name + "）"
	}
	if owner.TaskID != nil && *owner.TaskID > 0 {
		taskLabel := fmt.Sprintf("#%d", *owner.TaskID)
		if t, err := pg.GetTask(*owner.TaskID); err == nil && t != nil {
			if name := strings.TrimSpace(t.Name); name != "" {
				taskLabel = fmt.Sprintf("「%s」(#%d)", name, *owner.TaskID)
			}
		}
		target += "，任务 " + taskLabel
	}
	current := strings.TrimSpace(row.OrderID)
	if current == "" {
		current = fmt.Sprintf("#%d", row.ID)
	}
	return fmt.Sprintf("该 vul-valid 对应的子单属于工单 %s，与当前推送记录（工单 %s）不一致，请点击对应推送记录的「去复测」按钮进行复测", target, current)
}

// sectsyncValidateProcessOwnership 校验输入的 vul-valid 是否属于当前推送记录：
//   - 先用平台子单 id 反查本地 sectsync_suborders，得到所属推送记录/工单/任务；
//     属于其他工单时直接返回带实际工单信息的错误。
//   - 老记录没有子单映射时，再拉取当前工单在 SECTS 上的子单列表做交集校验，
//     防止 processId 串台。
func (s *Server) sectsyncValidateProcessOwnership(ctx context.Context, pg *db.DB, client *sectsync.Client, row *db.SectsyncOrder, remote []sectsync.ProcessSuborder) error {
	ids := make([]string, 0, len(remote))
	for _, sub := range remote {
		if id := strings.TrimSpace(sub.ID); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	owners, err := pg.ListSectsyncSubordersBySuborderIDs(ctx, ids)
	if err != nil {
		return fmt.Errorf("校验 vul-valid 归属失败：%w", err)
	}
	if len(owners) > 0 {
		for _, owner := range owners {
			if owner.SectsyncOrderID != row.ID {
				return &sectsyncProcessMismatchError{msg: s.sectsyncProcessOwnerMessage(pg, row, owner)}
			}
		}
		return nil
	}
	orderSubs, err := client.ListSuborders(ctx, row.OrderID)
	if err != nil {
		return fmt.Errorf("校验 vul-valid 归属失败：%w", err)
	}
	orderSet := map[string]bool{}
	for _, sub := range orderSubs {
		if id := strings.TrimSpace(sub.ID); id != "" {
			orderSet[id] = true
		}
	}
	for _, id := range ids {
		if !orderSet[id] {
			return &sectsyncProcessMismatchError{msg: fmt.Sprintf(
				"该 vul-valid 对应的子单不属于当前推送记录（工单 %s），请点击对应推送记录的「去复测」按钮进行复测", row.OrderID)}
		}
	}
	return nil
}

// sectsyncProcessSuborders 请求体。
type sectsyncProcessSubordersReq struct {
	ProcessID string `json:"process_id"`
	RecordID  int64  `json:"record_id"`
}

// sectsyncProcessFinding 是流程子单匹配到的本工单 ARTEX 漏洞摘要。
type sectsyncProcessFinding struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	VulnClass string `json:"vulnclass"`
	TaskID    *int64 `json:"task_id"`
}

type sectsyncProcessSuborderRow struct {
	SuborderID     string                  `json:"suborder_id"`
	SubID          string                  `json:"sub_id"`
	Name           string                  `json:"name"`
	Level          string                  `json:"level"`
	IP             string                  `json:"ip"`
	AssetName      string                  `json:"asset_name"`
	VulClassify    string                  `json:"vul_classify"`
	VerifyMode     string                  `json:"verify_mode"`
	Status         string                  `json:"status"`
	ValidateResult *bool                   `json:"validate_result"`
	Pending        bool                    `json:"pending"`
	Finding        *sectsyncProcessFinding `json:"finding"`
	MatchSource    string                  `json:"match_source"`
	Ambiguous      bool                    `json:"ambiguous"`
	Writeback      *db.SectsyncRetestLink  `json:"writeback"`
}

func sectsyncTrimLevelPrefix(name string) string {
	name = strings.TrimSpace(name)
	if !strings.HasPrefix(name, "[") {
		return name
	}
	if i := strings.Index(name, "]"); i > 0 {
		return strings.TrimSpace(name[i+1:])
	}
	return name
}

func sectsyncSuborderPending(status string, validate *bool) bool {
	if status == "2" {
		return true
	}
	if validate != nil {
		return false
	}
	return status != "1" && status != "4"
}

// sectsyncProcessSubordersHandler 处理 POST /api/sectsync/process/suborders。
func (s *Server) sectsyncProcessSuborders(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req sectsyncProcessSubordersReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	processID := strings.TrimSpace(req.ProcessID)
	if processID == "" {
		writeErr(w, 400, "请填写 SECTS 验证流程 vul-valid")
		return
	}
	if _, err := strconv.ParseInt(processID, 10, 64); err != nil {
		writeErr(w, 400, "vul-valid 必须为数字（SECTS 待验证页面 URL 里的 id）")
		return
	}
	if req.RecordID <= 0 {
		writeErr(w, 400, "缺少推送记录 id，请从推送记录点击「去复测」进入")
		return
	}
	row, err := pg.GetSectsyncOrder(r.Context(), req.RecordID)
	if err != nil {
		if errors.Is(err, db.ErrSectsyncOrderNotFound) {
			writeErr(w, 404, err.Error())
			return
		}
		writeErr(w, 500, "读取同步记录失败: "+err.Error())
		return
	}
	if row.OrderID == "" {
		writeErr(w, 400, "该推送记录尚未在 SECTS 平台创建工单，无法查询验证流程")
		return
	}
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	if cfg.Token == "" || cfg.BaseURL == "" {
		writeErr(w, 400, "尚未配置 SECTS 平台地址或 Token")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	client := sectsync.NewClient(cfg)
	remote, err := client.ListProcessSuborders(ctx, processID)
	if err != nil {
		var expired *sectsync.TokenExpiredError
		if errors.As(err, &expired) {
			writeErr(w, 400, "SECTS token 过期或未登录，请更新 Token 后重试")
			return
		}
		writeErr(w, 502, "查询 SECTS 验证流程失败："+err.Error())
		return
	}
	if err := s.sectsyncValidateProcessOwnership(ctx, pg, client, row, remote); err != nil {
		var mismatch *sectsyncProcessMismatchError
		if errors.As(err, &mismatch) {
			writeErr(w, http.StatusConflict, mismatch.Error())
			return
		}
		var expired *sectsync.TokenExpiredError
		if errors.As(err, &expired) {
			writeErr(w, 400, "SECTS token 过期或未登录，请更新 Token 后重试")
			return
		}
		writeErr(w, 502, err.Error())
		return
	}

	// 本推送记录里的漏洞候选：新记录有平台子单 id 映射，老记录按子单名回退。
	findings := make([]*db.DBFinding, 0, len(row.FindingIDs))
	byID := map[int64]*db.DBFinding{}
	for _, id := range row.FindingIDs {
		f, err := pg.GetFinding(id)
		if err != nil {
			continue
		}
		if f == nil {
			continue
		}
		findings = append(findings, f)
		byID[f.ID] = f
	}
	subMappings, err := pg.ListSectsyncSubordersByOrder(ctx, row.ID)
	if err != nil {
		writeErr(w, 500, "读取子单映射失败: "+err.Error())
		return
	}
	mappingBySuborder := map[string]*db.SectsyncSuborder{}
	for _, m := range subMappings {
		if m.SuborderID != "" {
			mappingBySuborder[m.SuborderID] = m
		}
	}
	byFullName := map[string][]*db.DBFinding{}
	byPlainName := map[string][]*db.DBFinding{}
	for _, f := range findings {
		full := sectsync.NormName(sectsync.BuildSuborderName(f.Severity, f.Name, f.VulnClass))
		byFullName[full] = append(byFullName[full], f)
		plain := sectsync.NormName(f.Name)
		byPlainName[plain] = append(byPlainName[plain], f)
	}
	links, _ := pg.ListSectsyncRetestLinksByProcess(ctx, processID)
	latestLinks := map[string]*db.SectsyncRetestLink{}
	for _, l := range links {
		if _, ok := latestLinks[l.SuborderID]; !ok {
			latestLinks[l.SuborderID] = l
		}
	}

	entries := make([]sectsyncProcessSuborderRow, 0, len(remote))
	for _, sub := range remote {
		entry := sectsyncProcessSuborderRow{
			SuborderID:     sub.ID,
			SubID:          sub.SubID,
			Name:           sub.Name,
			Level:          sub.Level,
			IP:             sub.IP,
			AssetName:      sub.AssetName,
			VulClassify:    sub.VulClassify,
			VerifyMode:     sub.VerifyMode,
			Status:         sub.Status,
			ValidateResult: sub.ValidateResult,
			Pending:        sectsyncSuborderPending(sub.Status, sub.ValidateResult),
			Writeback:      latestLinks[sub.ID],
		}
		var matched *db.DBFinding
		if m, ok := mappingBySuborder[sub.ID]; ok {
			if f, ok := byID[m.FindingID]; ok {
				matched = f
				entry.MatchSource = "mapping"
			}
		}
		if matched == nil {
			candidates := byFullName[sectsync.NormName(sub.Name)]
			if len(candidates) == 0 {
				plain := sectsyncTrimLevelPrefix(sub.Name)
				candidates = byPlainName[sectsync.NormName(plain)]
			}
			switch len(candidates) {
			case 1:
				matched = candidates[0]
				entry.MatchSource = "name"
			case 0:
			default:
				entry.Ambiguous = true
			}
		}
		if matched != nil {
			name := strings.TrimSpace(matched.Name)
			if name == "" {
				name = matched.VulnClass
			}
			entry.Finding = &sectsyncProcessFinding{
				ID:        matched.ID,
				Name:      name,
				Severity:  matched.Severity,
				Status:    matched.Status,
				VulnClass: matched.VulnClass,
				TaskID:    matched.TaskID,
			}
		}
		entries = append(entries, entry)
	}

	writeJSON(w, 200, map[string]any{
		"process_id": processID,
		"order": map[string]any{
			"record_id": row.ID,
			"order_id":  row.OrderID,
			"name":      row.Name,
			"domain":    row.Domain,
			"task_id":   row.TaskID,
		},
		"total":     len(entries),
		"suborders": entries,
	})
}

// GET /api/sectsync/process/links?process_id= — 本地回填状态（不请求 SECTS）。
func (s *Server) sectsyncProcessLinks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	processID := strings.TrimSpace(r.URL.Query().Get("process_id"))
	if processID == "" {
		writeErr(w, 400, "缺少 process_id")
		return
	}
	links, err := pg.ListSectsyncRetestLinksByProcess(r.Context(), processID)
	if err != nil {
		writeErr(w, 500, "读取回填记录失败: "+err.Error())
		return
	}
	seen := map[string]bool{}
	out := make([]*db.SectsyncRetestLink, 0)
	for _, l := range links {
		if seen[l.SuborderID] {
			continue
		}
		seen[l.SuborderID] = true
		out = append(out, l)
	}
	writeJSON(w, 200, map[string]any{"process_id": processID, "links": out})
}

// POST /api/sectsync/process/send-summary — 汇总闸口批量发送验证结果。
// 选中的通过项合并为一次 auditProcessOrder（平台只产生一条推送通知）；未通过
// 项按「漏洞名称 + 复测结论」分组，每组一次 auditProcessOrder，并把该组的
// 漏洞名称与修复结论写入未通过（platform validateResult=false）的 validateRemark。
type sectsyncSummarySendReq struct {
	ProcessID   string  `json:"process_id"`
	PassLinkIDs []int64 `json:"pass_link_ids"`
	FailLinkIDs []int64 `json:"fail_link_ids"`
	FailMode    string  `json:"fail_mode"` // grouped（默认，按漏洞+结论分组） / merged（全部合并一次提交）
}

type sectsyncSummarySendPart struct {
	Sent   int    `json:"sent"`
	Groups int    `json:"groups"`
	Error  string `json:"error,omitempty"`
}

type sectsyncSummarySendResp struct {
	ProcessID string                  `json:"process_id"`
	Pass      sectsyncSummarySendPart `json:"pass"`
	Fail      sectsyncSummarySendPart `json:"fail"`
}

type sectsyncSummaryEntry struct {
	link        *db.SectsyncRetestLink
	findingName string
	conclusion  string
	result      int
	remark      string
}

type sectsyncSummaryFailGroup struct {
	representative *sectsyncSummaryEntry
	entries        []*sectsyncSummaryEntry
}

func sectsyncUniqueLinkIDs(ids []int64) ([]int64, error) {
	out := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("回填记录 id 非法：%d", id)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func sectsyncAppendError(dst *string, msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" || strings.Contains(*dst, msg) {
		return
	}
	if *dst == "" {
		*dst = msg
		return
	}
	*dst += "；" + msg
}

func sectsyncAuditErrorText(err error) string {
	var expired *sectsync.TokenExpiredError
	if errors.As(err, &expired) {
		return "SECTS token 已过期或未登录，请更新 Token 后重试回填"
	}
	return err.Error()
}

func sectsyncMarkLinkWritten(ctx context.Context, pg *db.DB, link *db.SectsyncRetestLink, result int, remark, auditor string) error {
	now := time.Now()
	link.Status = "written"
	link.ValidateResult = result
	link.ValidateRemark = remark
	link.AuditorID = auditor
	link.Error = ""
	link.WrittenAt = &now
	return pg.UpdateSectsyncRetestLink(ctx, link)
}

func sectsyncMarkLinkFailed(ctx context.Context, pg *db.DB, link *db.SectsyncRetestLink, result int, remark, msg string) {
	link.Status = "failed"
	link.ValidateResult = result
	link.ValidateRemark = remark
	link.Error = msg
	link.WrittenAt = nil
	if err := pg.UpdateSectsyncRetestLink(ctx, link); err != nil {
		log.Printf("[sectsync] 保存回填失败状态失败（link %d）：%v", link.ID, err)
	}
}

func (s *Server) sectsyncSendSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req sectsyncSummarySendReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	processID := strings.TrimSpace(req.ProcessID)
	if processID == "" {
		writeErr(w, 400, "缺少验证流程 process_id")
		return
	}
	if _, err := strconv.ParseInt(processID, 10, 64); err != nil {
		writeErr(w, 400, "process_id 必须为数字")
		return
	}
	passIDs, err := sectsyncUniqueLinkIDs(req.PassLinkIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	failIDs, err := sectsyncUniqueLinkIDs(req.FailLinkIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(passIDs) == 0 && len(failIDs) == 0 {
		writeErr(w, 400, "请至少选中一条待发送的回填记录")
		return
	}
	failMode := strings.ToLower(strings.TrimSpace(req.FailMode))
	if failMode == "" {
		failMode = "grouped"
	}
	if failMode != "grouped" && failMode != "merged" {
		writeErr(w, 400, "无效的未通过发送模式："+req.FailMode)
		return
	}
	passSet := map[int64]bool{}
	for _, id := range passIDs {
		passSet[id] = true
	}
	for _, id := range failIDs {
		if passSet[id] {
			writeErr(w, 400, fmt.Sprintf("回填记录 %d 不能同时出现在通过和未通过列表中", id))
			return
		}
	}
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	if cfg.Token == "" || cfg.BaseURL == "" {
		writeErr(w, 400, "尚未配置 SECTS 平台地址或 Token")
		return
	}
	auditor, err := sectsyncAuditorID(cfg)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	loadEntries := func(ids []int64, want int) ([]*sectsyncSummaryEntry, error) {
		out := make([]*sectsyncSummaryEntry, 0, len(ids))
		for _, id := range ids {
			link, err := pg.GetSectsyncRetestLink(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("读取回填记录 %d 失败：%w", id, err)
			}
			if link == nil {
				return nil, fmt.Errorf("回填记录 %d 不存在", id)
			}
			if link.ProcessID != processID {
				return nil, fmt.Errorf("回填记录 %d 不属于验证流程 %s", id, processID)
			}
			if link.Status == "written" {
				return nil, fmt.Errorf("回填记录 %d 已回填成功，无需重复发送", id)
			}
			if link.Status == "skipped" {
				return nil, fmt.Errorf("回填记录 %d 已跳过，无法发送", id)
			}
			if link.RetestStatus != "completed" || link.Verdict == "" {
				return nil, fmt.Errorf("子单 %s 的复测尚未完成或没有结论", link.SuborderID)
			}
			name := sectsyncFindingName(pg, link.FindingID)
			result, remark, ok := sectsyncLinkEffectiveResult(pg, link)
			if !ok {
				return nil, fmt.Errorf("子单 %s 的复测结论无法回填", link.SuborderID)
			}
			if result != want {
				if want == sectsyncValidatePass && link.Verdict == "reproduced" && link.OverrideResult != sectsyncValidatePass {
					return nil, fmt.Errorf("子单 %s 的复测结论为仍可复现，如需按通过发送请先人工改判通过", link.SuborderID)
				}
				return nil, fmt.Errorf("子单 %s 的复测结论与所选分组不一致", link.SuborderID)
			}
			out = append(out, &sectsyncSummaryEntry{
				link:        link,
				findingName: name,
				conclusion:  sectsyncRetestConclusion(link.Summary, link.Evidence),
				result:      result,
				remark:      remark,
			})
		}
		return out, nil
	}
	passEntries, err := loadEntries(passIDs, sectsyncValidatePass)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	failEntries, err := loadEntries(failIDs, sectsyncValidateFail)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	client := sectsync.NewClient(cfg)
	resp := sectsyncSummarySendResp{ProcessID: processID}

	// 通过项：同一 validateRemark 合并为一次 auditProcessOrder（普通通过项仍只产生
	// 一条通知）；人工改判项因 remark 带改判原因，按 remark 分成独立批次。
	if len(passEntries) > 0 {
		groups := make([][]*sectsyncSummaryEntry, 0)
		groupIndex := map[string]int{}
		for _, e := range passEntries {
			if idx, ok := groupIndex[e.remark]; ok {
				groups[idx] = append(groups[idx], e)
				continue
			}
			groupIndex[e.remark] = len(groups)
			groups = append(groups, []*sectsyncSummaryEntry{e})
		}
		resp.Pass.Groups = len(groups)
		platformResult, _ := sectsyncAuditProcessResult(sectsyncValidatePass)
		tokenExpired := false
		for _, g := range groups {
			if tokenExpired {
				msg := "SECTS token 已过期或未登录，请更新 Token 后重试回填"
				sectsyncAppendError(&resp.Pass.Error, msg)
				for _, e := range g {
					sectsyncMarkLinkFailed(ctx, pg, e.link, e.result, e.remark, msg)
				}
				continue
			}
			suborderIDs := make([]string, 0, len(g))
			for _, e := range g {
				suborderIDs = append(suborderIDs, e.link.SuborderID)
			}
			err := client.AuditProcessOrders(ctx, processID, suborderIDs, auditor, platformResult, g[0].remark)
			if err != nil {
				msg := sectsyncAuditErrorText(err)
				sectsyncAppendError(&resp.Pass.Error, msg)
				var expired *sectsync.TokenExpiredError
				if errors.As(err, &expired) {
					tokenExpired = true
				}
				for _, e := range g {
					sectsyncMarkLinkFailed(ctx, pg, e.link, e.result, e.remark, msg)
				}
				continue
			}
			for _, e := range g {
				if err := sectsyncMarkLinkWritten(ctx, pg, e.link, e.result, e.remark, auditor); err != nil {
					log.Printf("[sectsync] 汇总发送通过项后保存状态失败（link %d）：%v", e.link.ID, err)
					sectsyncAppendError(&resp.Pass.Error, "平台已受理但保存本地状态失败："+err.Error())
					continue
				}
				resp.Pass.Sent++
			}
		}
	}

	// 未通过项：两种模式都保留。
	//   - grouped（默认）：按「漏洞名称 + 复测结论」分组，每组一次提交；
	//   - merged：全部未通过子单合并为一次提交，validateRemark 汇总所有结论。
	if len(failEntries) > 0 {
		platformResult, _ := sectsyncAuditProcessResult(sectsyncValidateFail)
		if failMode == "merged" {
			resp.Fail.Groups = 1
			suborderIDs := make([]string, 0, len(failEntries))
			for _, e := range failEntries {
				suborderIDs = append(suborderIDs, e.link.SuborderID)
			}
			mergedRemark := sectsyncMergedFailedRemark(failEntries)
			if err := client.AuditProcessOrders(ctx, processID, suborderIDs, auditor, platformResult, mergedRemark); err != nil {
				msg := sectsyncAuditErrorText(err)
				resp.Fail.Error = msg
				for _, e := range failEntries {
					sectsyncMarkLinkFailed(ctx, pg, e.link, e.result, e.remark, msg)
				}
			} else {
				for _, e := range failEntries {
					if err := sectsyncMarkLinkWritten(ctx, pg, e.link, e.result, e.remark, auditor); err != nil {
						log.Printf("[sectsync] 合并发送未通过项后保存状态失败（link %d）：%v", e.link.ID, err)
						sectsyncAppendError(&resp.Fail.Error, "平台已受理但保存本地状态失败："+err.Error())
						continue
					}
					resp.Fail.Sent++
				}
			}
		} else {
			groups := make([]*sectsyncSummaryFailGroup, 0)
			groupIndex := map[string]int{}
			for _, e := range failEntries {
				key := e.findingName + "\x00" + e.conclusion
				if idx, ok := groupIndex[key]; ok {
					groups[idx].entries = append(groups[idx].entries, e)
					continue
				}
				groupIndex[key] = len(groups)
				groups = append(groups, &sectsyncSummaryFailGroup{
					representative: e,
					entries:        []*sectsyncSummaryEntry{e},
				})
			}
			resp.Fail.Groups = len(groups)
			tokenExpired := false
			for _, g := range groups {
				if tokenExpired {
					msg := "SECTS token 已过期或未登录，请更新 Token 后重试回填"
					sectsyncAppendError(&resp.Fail.Error, msg)
					for _, e := range g.entries {
						sectsyncMarkLinkFailed(ctx, pg, e.link, e.result, e.remark, msg)
					}
					continue
				}
				suborderIDs := make([]string, 0, len(g.entries))
				for _, e := range g.entries {
					suborderIDs = append(suborderIDs, e.link.SuborderID)
				}
				err := client.AuditProcessOrders(ctx, processID, suborderIDs, auditor, platformResult, g.representative.remark)
				if err != nil {
					msg := sectsyncAuditErrorText(err)
					sectsyncAppendError(&resp.Fail.Error, msg)
					var expired *sectsync.TokenExpiredError
					if errors.As(err, &expired) {
						tokenExpired = true
					}
					for _, e := range g.entries {
						sectsyncMarkLinkFailed(ctx, pg, e.link, e.result, e.remark, msg)
					}
					continue
				}
				for _, e := range g.entries {
					if err := sectsyncMarkLinkWritten(ctx, pg, e.link, e.result, e.remark, auditor); err != nil {
						log.Printf("[sectsync] 汇总发送未通过项后保存状态失败（link %d）：%v", e.link.ID, err)
						sectsyncAppendError(&resp.Fail.Error, "平台已受理但保存本地状态失败："+err.Error())
						continue
					}
					resp.Fail.Sent++
				}
			}
		}
	}

	writeJSON(w, 200, resp)
}

// POST /api/sectsync/retest-links/{id}/override — 人工改判一条回填记录。
// 目前只支持把「仍可复现」改判为通过（result=1），或清除改判（result=0）。
// 复测原始 verdict 不改，只改变有效回填结论与 validateRemark，便于审计。
type sectsyncOverrideReq struct {
	Result int    `json:"result"`
	Reason string `json:"reason"`
}

func (s *Server) sectsyncOverrideRetestLink(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "回填记录 id 非法")
		return
	}
	var req sectsyncOverrideReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	link, err := pg.GetSectsyncRetestLink(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "读取回填记录失败: "+err.Error())
		return
	}
	if link == nil {
		writeErr(w, 404, "回填记录不存在")
		return
	}
	if link.Status == "written" {
		writeErr(w, 400, "该子单已回填成功，无法改判")
		return
	}
	if link.Status == "skipped" {
		writeErr(w, 400, "该子单已跳过，无法改判")
		return
	}
	if link.RetestStatus != "completed" || link.Verdict == "" {
		writeErr(w, 400, "复测尚未完成或没有结论，无法改判")
		return
	}
	switch req.Result {
	case sectsyncValidatePass:
		if link.Verdict != "reproduced" {
			writeErr(w, 400, "只有复测结论为「仍可复现」的子单可以人工改判通过")
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			writeErr(w, 400, "请填写改判原因")
			return
		}
		if len([]rune(reason)) > 1000 {
			writeErr(w, 400, "改判原因过长（最多 1000 字）")
			return
		}
		now := time.Now()
		link.OverrideResult = sectsyncValidatePass
		link.OverrideReason = reason
		link.OverrideAt = &now
		if cfg, _, err := s.sectsyncLoadConfig(pg); err == nil {
			link.OverrideBy = sectsync.TokenSubject(cfg.Token)
		}
		link.ValidateResult = sectsyncValidatePass
		link.ValidateRemark = sectsyncOverridePassRemark(reason)
		if link.Status == "failed" {
			link.Status = "pending"
			link.Error = ""
			link.WrittenAt = nil
		}
	case 0:
		link.OverrideResult = 0
		link.OverrideReason = ""
		link.OverrideAt = nil
		link.OverrideBy = ""
		result, remark, ok := sectsyncLinkResult(pg, link.FindingID, link.Verdict, link.Summary, link.Evidence)
		if !ok {
			writeErr(w, 400, "复测没有可回填的结论，无法撤销改判")
			return
		}
		link.ValidateResult = result
		link.ValidateRemark = remark
	default:
		writeErr(w, 400, "无效的改判结果")
		return
	}
	if err := pg.UpdateSectsyncRetestLink(r.Context(), link); err != nil {
		writeErr(w, 500, "保存改判结果失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"link": link})
}

// POST /api/sectsync/retest-links/{id}/retry — 手动重试一次回填。
func (s *Server) sectsyncRetryWriteback(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "回填记录 id 非法")
		return
	}
	link, err := pg.GetSectsyncRetestLink(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "读取回填记录失败: "+err.Error())
		return
	}
	if link == nil {
		writeErr(w, 404, "回填记录不存在")
		return
	}
	if link.Status == "written" {
		writeErr(w, 400, "该子单已回填成功，无需重试")
		return
	}
	if link.RetestStatus != "completed" || link.Verdict == "" {
		writeErr(w, 400, "复测尚未完成或没有结论，无法回填")
		return
	}
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	if cfg.Token == "" || cfg.BaseURL == "" {
		writeErr(w, 400, "尚未配置 SECTS 平台地址或 Token")
		return
	}
	retest, err := pg.GetFindingRetest(r.Context(), link.RetestID)
	if err != nil || retest == nil {
		writeErr(w, 404, "关联的复测记录不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	updated, err := s.sectsyncAttemptWriteback(ctx, pg, cfg, link, retest)
	if err != nil {
		var expired *sectsync.TokenExpiredError
		if errors.As(err, &expired) {
			writeErr(w, 400, "回填失败：SECTS token 已过期或未登录，请更新 Token 后重试")
			return
		}
		writeErr(w, 502, "回填失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"link": updated})
}

// sectsyncAttemptWriteback 计算并提交单个关联的回填结果，同时把尝试结果
// 写回 sectsync_retest_links。失败时也会落库（status=failed + error），
// 便于界面展示原因并手动重试。
func (s *Server) sectsyncAttemptWriteback(ctx context.Context, pg *db.DB, cfg sectsync.Config, link *db.SectsyncRetestLink, retest *db.FindingRetest) (*db.SectsyncRetestLink, error) {
	if retest == nil {
		return link, errors.New("复测记录不存在")
	}
	if retest.Status != "completed" {
		link.Status = "failed"
		link.Error = "复测尚未完成（" + retest.Status + "），无法回填"
		_ = pg.UpdateSectsyncRetestLink(ctx, link)
		return link, errors.New(link.Error)
	}
	result, remark, ok := sectsyncLinkEffectiveResult(pg, link)
	if !ok {
		link.Status = "failed"
		link.Error = "复测没有可回填的结论（verdict 为空或无法识别）"
		_ = pg.UpdateSectsyncRetestLink(ctx, link)
		return link, errors.New(link.Error)
	}
	link.ValidateResult = result
	link.ValidateRemark = remark
	auditor, err := sectsyncAuditorID(cfg)
	if err != nil {
		link.Status = "failed"
		link.Error = err.Error()
		_ = pg.UpdateSectsyncRetestLink(ctx, link)
		return link, err
	}
	platformResult, err := sectsyncAuditProcessResult(result)
	if err != nil {
		link.Status = "failed"
		link.Error = err.Error()
		_ = pg.UpdateSectsyncRetestLink(ctx, link)
		return link, err
	}
	link.AuditorID = auditor
	if err := sectsync.NewClient(cfg).AuditProcessOrder(ctx, link.ProcessID, link.SuborderID, auditor, platformResult, remark); err != nil {
		sectsyncMarkLinkFailed(ctx, pg, link, result, remark, sectsyncAuditErrorText(err))
		return link, err
	}
	now := time.Now()
	link.Status = "written"
	link.Error = ""
	link.WrittenAt = &now
	if err := pg.UpdateSectsyncRetestLink(ctx, link); err != nil {
		return link, fmt.Errorf("回填成功但保存本地状态失败：%w", err)
	}
	return link, nil
}

// sectsyncAfterRetest 是复测会话结束后的汇总闸口钩子：只准备本地回填结果
// （validate_result / validate_remark），不自动提交 SECTS，等待用户在汇总
// 闸口确认后批量发送，避免每条漏洞触发一条平台通知。
func (s *Server) sectsyncAfterRetest(retestID int64) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	links, err := pg.ListSectsyncRetestLinksByRetest(ctx, retestID)
	if err != nil {
		log.Printf("[sectsync] 读取复测关联失败（retest %d）：%v", retestID, err)
		return
	}
	if len(links) == 0 {
		return
	}
	retest, err := pg.GetFindingRetest(ctx, retestID)
	if err != nil || retest == nil {
		log.Printf("[sectsync] 读取复测记录失败（retest %d）：%v", retestID, err)
		return
	}
	for _, link := range links {
		if link.Status == "written" {
			continue
		}
		if retest.Status != "completed" {
			link.Status = "failed"
			link.Error = "复测未完成（" + retest.Status + "）"
			if strings.TrimSpace(retest.Error) != "" {
				link.Error += "：" + retest.Error
			}
			_ = pg.UpdateSectsyncRetestLink(ctx, link)
			continue
		}
		if retest.Verdict == "" {
			link.Status = "failed"
			link.Error = "复测未保存结论，无法回填"
			_ = pg.UpdateSectsyncRetestLink(ctx, link)
			continue
		}
		result, remark, ok := sectsyncLinkResult(pg, link.FindingID, retest.Verdict, retest.Summary, retest.Evidence)
		if !ok {
			link.Status = "failed"
			link.Error = "复测没有可回填的结论（verdict 为空或无法识别）"
			_ = pg.UpdateSectsyncRetestLink(ctx, link)
			continue
		}
		link.Status = "pending"
		link.ValidateResult = result
		link.ValidateRemark = remark
		link.OverrideResult = 0
		link.OverrideReason = ""
		link.OverrideBy = ""
		link.OverrideAt = nil
		link.Error = ""
		link.WrittenAt = nil
		if err := pg.UpdateSectsyncRetestLink(ctx, link); err != nil {
			log.Printf("[sectsync] 准备复测 #%d 回填结果失败（link %d）：%v", retestID, link.ID, err)
		}
	}
}
