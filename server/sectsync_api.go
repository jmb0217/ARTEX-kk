package server

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sectsync"
)

const (
	sectsyncModeAPI         = "api"
	sectsyncEnvAPIBaseURL   = "SECTSYNC_API_BASE_URL"
	sectsyncEnvAPIAppID     = "SECTSYNC_API_APP_ID"
	sectsyncEnvAPIAppSecret = "SECTSYNC_API_APP_SECRET"
)

type sectsyncAPIConfig struct {
	BaseURL   string
	AppID     string
	AppSecret string
}

func sectsyncAPIConfigFromEnv() sectsyncAPIConfig {
	return sectsyncAPIConfig{
		BaseURL:   strings.TrimSpace(os.Getenv(sectsyncEnvAPIBaseURL)),
		AppID:     strings.TrimSpace(os.Getenv(sectsyncEnvAPIAppID)),
		AppSecret: strings.TrimSpace(os.Getenv(sectsyncEnvAPIAppSecret)),
	}
}

func (c sectsyncAPIConfig) ready() bool {
	return c.BaseURL != "" && c.AppID != "" && c.AppSecret != ""
}

func (c sectsyncAPIConfig) validBaseURL() bool {
	u, err := url.Parse(c.BaseURL)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// sectsyncPushDispatch routes API mode to the independent aggregated API
// implementation. The page-JWT handler is kept untouched as the fallback path.
func (s *Server) sectsyncPushDispatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cfg, ok, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	if ok && cfg.Mode == sectsyncModeAPI {
		s.sectsyncPushAPI(w, r, pg, cfg)
		return
	}
	s.sectsyncPush(w, r)
}

// sectsyncPushAPI creates the whole manual order through the aggregated HMAC
// endpoint in one request. It does not share the page-JWT create/resume flow.
func (s *Server) sectsyncPushAPI(w http.ResponseWriter, r *http.Request, pg *db.DB, cfg sectsync.Config) {
	var req struct {
		TaskID     int64   `json:"task_id"`
		FindingIDs []int64 `json:"finding_ids"`
		Notes      string  `json:"notes"`
		Priority   string  `json:"priority"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.TaskID <= 0 {
		writeErr(w, 400, "task_id 不能为空")
		return
	}
	if !cfg.Enabled {
		writeErr(w, 400, "SECTS 同步未启用，请先在设置中开启")
		return
	}
	apiCfg := sectsyncAPIConfigFromEnv()
	if !apiCfg.ready() {
		writeErr(w, 400, "API 模式后端环境变量配置不完整：SECTSYNC_API_BASE_URL、SECTSYNC_API_APP_ID、SECTSYNC_API_APP_SECRET 均不能为空")
		return
	}
	if !apiCfg.validBaseURL() {
		writeErr(w, 400, "后端环境变量 SECTSYNC_API_BASE_URL 必须以 http:// 或 https:// 开头")
		return
	}
	creatorID := strings.TrimSpace(cfg.CreatorID)
	if creatorID == "" {
		writeErr(w, 400, "API 模式请填写工单下发者/验收者工号")
		return
	}
	task, err := pg.GetTask(req.TaskID)
	if err != nil {
		writeErr(w, 500, "读取任务失败: "+err.Error())
		return
	}
	if task == nil {
		writeErr(w, 404, "任务不存在或已删除")
		return
	}
	if strings.TrimSpace(task.SectsyncUserID) == "" {
		writeErr(w, 400, "尚未设置本任务的负责人工号，请先在「漏洞推送」页填写")
		return
	}
	cfg.UserID = strings.TrimSpace(task.SectsyncUserID)

	findings, err := s.sectsyncCollectFindings(r.Context(), pg, req.TaskID, req.FindingIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(findings) == 0 {
		writeErr(w, 400, "没有可推送的漏洞：所选发现均已推送过，或处于已修复/忽略/误报/重复/风险接受状态")
		return
	}

	domain := s.sectsyncOrderDomain(pg, req.TaskID, findings)
	assets := make(map[int64]string, len(findings))
	for _, f := range findings {
		asset := s.sectsyncFindingAsset(pg, f, domain)
		if asset == "" {
			writeErr(w, 400, "漏洞 #"+strconv.FormatInt(f.ID, 10)+" 缺少可用的资产域名，无法推送")
			return
		}
		assets[f.ID] = asset
	}
	orderName := sectsyncOrderName(domain)
	priority := sectsyncAPIPriority(req.Priority, findings)

	ids := make([]int64, 0, len(findings))
	subOrders := make([]sectsync.APISubOrder, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.ID)
		subOrders = append(subOrders, sectsyncAPISubOrder(f, assets[f.ID], req.Notes))
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	row, err := pg.InsertSectsyncOrder(ctx, &db.SectsyncOrder{
		Name:          orderName,
		Domain:        domain,
		PrincipalID:   cfg.UserID,
		PrincipalName: "",
		Status:        "creating",
		TaskID:        &req.TaskID,
		FindingIDs:    ids,
	})
	if err != nil {
		writeErr(w, 500, "写入同步记录失败: "+err.Error())
		return
	}

	payload := sectsync.APIOrderPayload{
		Category:            2,
		OrderName:           orderName,
		Source:              2,
		PrincipalID:         cfg.UserID,
		Priority:            priority,
		SystemName:          "",
		SystemPrincipalID:   cfg.UserID,
		SystemPrincipalName: "",
		Remark:              "",
		AttachmentName:      "",
		FileID:              "",
		CreatorID:           creatorID,
		CreatorName:         strings.TrimSpace(cfg.CreatorName),
		SubOrders:           subOrders,
	}
	client := sectsync.NewAPIClient(apiCfg.BaseURL, apiCfg.AppID, apiCfg.AppSecret)
	result, err := client.CreateVulOrder(ctx, payload)
	if err != nil {
		s.sectsyncFinishFailure(pg, row, err)
		writeErr(w, 502, "推送 SECTS API 失败："+err.Error()+"；若为超时或连接中断，请先到 SECTS 平台确认是否已建单，避免重复推送")
		return
	}

	row.OrderID = result.OrderID
	row.SuborderCount = result.SubOrderCount
	if row.SuborderCount <= 0 {
		row.SuborderCount = len(findings)
	}
	row.Status = "synced"
	row.Error = ""
	if err := pg.UpdateSectsyncOrder(r.Context(), row); err != nil {
		writeErr(w, 500, "更新同步记录失败: "+err.Error())
		return
	}
	s.sectsyncSaveAPISuborderMappings(ctx, pg, row, findings, subOrders, result)

	writeJSON(w, 200, map[string]any{
		"order_id":       row.OrderID,
		"suborder_count": row.SuborderCount,
		"synced":         true,
		"order":          row,
	})
}

func sectsyncAPIPriority(raw string, findings []*db.DBFinding) int {
	raw = strings.TrimSpace(raw)
	if _, ok := sectsyncPriorityLabels[raw]; !ok {
		raw = sectsyncDerivePriority(findings)
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 4 {
		return 3
	}
	return n
}

func sectsyncAPISubOrder(f *db.DBFinding, asset, notes string) sectsync.APISubOrder {
	level := 3
	if v, ok := sectsync.Level[f.Severity]; ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 5 {
			level = n
		}
	}
	sub := sectsync.APISubOrder{
		Name:         sectsync.BuildSuborderName(f.Severity, f.Name, f.VulnClass),
		VulClassify:  "WEB漏洞",
		Level:        level,
		IP:           asset,
		AssetName:    asset,
		VulType:      "",
		ScannerTypes: "自测发现",
	}
	baseRemark := strings.TrimSpace(notes)
	if r := []rune(baseRemark); len(r) > sectsync.MaxRemark {
		baseRemark = string(r[:sectsync.MaxRemark])
	}
	var pocRemark string
	if strings.TrimSpace(f.Report) != "" {
		overview, root, fix, repro, extra := sectsync.ReportSections(f.Report)
		sub.IssueDescription = sectsync.Condense(overview, sectsync.MaxDescription)
		sub.IssueSolution = sectsync.BuildSolution(root, fix, extra, sectsync.MaxSolution)
		budget := sectsync.MaxRemark
		if baseRemark != "" {
			budget = sectsync.MaxRemark - len([]rune(baseRemark)) - 2
		}
		if budget >= 30 {
			pocRemark = sectsync.BuildRemarkLimit(repro, budget)
		}
	} else {
		sub.IssueDescription = sectsync.Condense(strings.TrimSpace(f.Summary+"\n\n"+f.Evidence), sectsync.MaxDescription)
		sub.IssueSolution = sectsync.Condense(f.Summary, sectsync.MaxSolution)
	}
	if strings.TrimSpace(sub.IssueDescription) == "" {
		sub.IssueDescription = sectsync.Condense(f.Summary, sectsync.MaxDescription)
	}
	if strings.TrimSpace(sub.IssueDescription) == "" {
		sub.IssueDescription = sectsync.Condense(f.Name, sectsync.MaxDescription)
	}
	switch {
	case baseRemark == "":
		sub.Remark = pocRemark
	case strings.TrimSpace(pocRemark) == "":
		sub.Remark = baseRemark
	default:
		sub.Remark = baseRemark + "\n\n" + strings.TrimSpace(pocRemark)
	}
	return sub
}

// sectsyncSaveAPISuborderMappings records finding ↔ suborder IDs when the
// aggregate response supplies them. Mapping failure never fails the push;
// verification still has name fallback.
func (s *Server) sectsyncSaveAPISuborderMappings(
	ctx context.Context,
	pg *db.DB,
	row *db.SectsyncOrder,
	findings []*db.DBFinding,
	requestSubOrders []sectsync.APISubOrder,
	result *sectsync.APIOrderResult,
) {
	remote := result.SubOrders
	if len(remote) == 0 {
		return
	}
	mappings := make([]sectsync.APISubOrderResult, len(findings))
	used := make([]bool, len(remote))
	for i, reqSub := range requestSubOrders {
		want := sectsync.NormName(reqSub.Name)
		for j, item := range remote {
			if used[j] || item.Name == "" {
				continue
			}
			if sectsync.NormName(item.Name) == want {
				mappings[i] = item
				used[j] = true
				break
			}
		}
	}
	if len(remote) == len(findings) {
		for i := range mappings {
			if mappings[i].ID != "" || mappings[i].SubID != "" {
				continue
			}
			for j := range remote {
				if !used[j] {
					mappings[i] = remote[j]
					used[j] = true
					break
				}
			}
		}
	}
	for i, f := range findings {
		m := mappings[i]
		if m.ID == "" && m.SubID == "" {
			continue
		}
		if i >= len(requestSubOrders) {
			break
		}
		if err := pg.UpsertSectsyncSuborder(ctx, &db.SectsyncSuborder{
			SectsyncOrderID: row.ID,
			OrderID:         row.OrderID,
			FindingID:       f.ID,
			SuborderID:      m.ID,
			SubID:           m.SubID,
			Name:            requestSubOrders[i].Name,
		}); err != nil {
			log.Printf("[sectsync] 保存 API 模式子单映射失败（记录 %d，漏洞 %d）：%v", row.ID, f.ID, err)
		}
	}
}
