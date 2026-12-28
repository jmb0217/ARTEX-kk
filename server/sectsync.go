package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sectsync"
)

// 本文件实现「SECTS 漏洞工单集成」Phase 1（页面 JWT 模式）的 HTTP 接口。
// 一条 SECTS 工单承载一个任务/批次的多条漏洞子单；推送同步执行（量小，
// 不值得上后台队列），进度与失败原因全部落在 sectsync_orders 表里。

// sectsyncFindingsPageLimit 是「推送任务全部漏洞」时单页取数上限。一个任务
// 的漏洞数量有限，一页取不满即说明没有更多。
const sectsyncFindingsPageLimit = 2000

// sectsyncModePage 是 Phase 1 唯一放行的模式；"api"（后端 API 直连）预留。
const sectsyncModePage = "page"

// sectsyncExcludedStatuses 是默认推送口径要跳过的分流状态：它们代表
// 「不需要上平台」的人工结论（含已修复/忽略），推送前必须在 ARTEX 侧过滤。
var sectsyncExcludedStatuses = map[string]bool{
	db.FindingFixed:         true,
	db.FindingFalsePositive: true,
	db.FindingDuplicate:     true,
	db.FindingIgnored:       true,
	db.FindingRiskAccepted:  true,
}

// sectsyncLoadConfig 读取已存配置。ok=false 或 JSON 损坏都按「未配置」返回：
// GET 界面需要这种宽容（保存一次即可修复损坏值）。
func (s *Server) sectsyncLoadConfig(pg *db.DB) (sectsync.Config, bool, error) {
	raw, ok, err := pg.GetSetting(db.SettingSectsyncConfig)
	if err != nil {
		return sectsync.Config{}, false, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return sectsync.Config{}, false, nil
	}
	var cfg sectsync.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return sectsync.Config{}, false, nil
	}
	return cfg, true, nil
}

// sectsyncSaveConfig 序列化并落库。
func sectsyncSaveConfig(pg *db.DB, ctx context.Context, cfg sectsync.Config) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return pg.SetSettingContext(ctx, db.SettingSectsyncConfig, string(data))
}

// sectsyncTokenMask 生成展示用掩码：足够长（>=20 字符）的 token 取「前 6 + … + 后 4」；
// 不够长则整体打码——11~19 字符时前后缀占比过半，保留等于泄漏大半原文。
func sectsyncTokenMask(token string) string {
	r := []rune(token)
	if len(r) == 0 {
		return ""
	}
	if len(r) < 20 {
		return strings.Repeat("•", len(r))
	}
	return string(r[:6]) + "…" + string(r[len(r)-4:])
}

// GET /api/sectsync/config — 读取配置。token/api_key 永不明文回传，
// 只给 token_set/token_mask/has_api_key。
func (s *Server) sectsyncGetConfig(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{
		"enabled":             cfg.Enabled,
		"base_url":            cfg.BaseURL,
		"mode":                cfg.Mode,
		"token_set":           cfg.Token != "",
		"token_mask":          sectsyncTokenMask(cfg.Token),
		"has_api_key":         cfg.APIKey != "",
		"api_base_url":        cfg.APIBaseURL,
		"api_app_id":          cfg.APIAppID,
		"api_app_secret_set":  cfg.APIAppSecret != "",
		"api_app_secret_mask": sectsyncTokenMask(cfg.APIAppSecret),
		"creator_id":          cfg.CreatorID,
		"creator_name":        cfg.CreatorName,
	})
}

// PUT /api/sectsync/config — 保存配置。token/api_key 为空字符串或缺省时
// 保留旧值（前端不回填明文，空串只代表「没改」）；非空才覆盖。
// 读旧值出错必须 500 而不是当未配置处理，否则一次瞬时读故障会把用户
// 已存的 token 静默覆盖掉。
func (s *Server) sectsyncPutConfig(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled      *bool   `json:"enabled"`
		BaseURL      *string `json:"base_url"`
		Mode         *string `json:"mode"`
		Token        *string `json:"token"`
		APIKey       *string `json:"api_key"`
		APIBaseURL   *string `json:"api_base_url"`
		APIAppID     *string `json:"api_app_id"`
		APIAppSecret *string `json:"api_app_secret"`
		CreatorID    *string `json:"creator_id"`
		CreatorName  *string `json:"creator_name"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取旧配置失败: "+err.Error())
		return
	}
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.BaseURL != nil {
		cfg.BaseURL = strings.TrimSpace(*req.BaseURL)
	}
	if req.Mode != nil {
		mode := strings.TrimSpace(*req.Mode)
		if mode == "" {
			mode = sectsyncModePage
		}
		if mode != sectsyncModePage && mode != "api" {
			writeErr(w, 400, "mode 仅支持 page 或 api")
			return
		}
		cfg.Mode = mode
	}
	if req.Token != nil && strings.TrimSpace(*req.Token) != "" {
		cfg.Token = strings.TrimSpace(*req.Token)
	}
	if req.APIKey != nil && strings.TrimSpace(*req.APIKey) != "" {
		cfg.APIKey = strings.TrimSpace(*req.APIKey)
	}
	if req.APIBaseURL != nil {
		cfg.APIBaseURL = strings.TrimSpace(*req.APIBaseURL)
	}
	if req.APIAppID != nil {
		cfg.APIAppID = strings.TrimSpace(*req.APIAppID)
	}
	if req.APIAppSecret != nil && strings.TrimSpace(*req.APIAppSecret) != "" {
		cfg.APIAppSecret = strings.TrimSpace(*req.APIAppSecret)
	}
	if req.CreatorID != nil {
		cfg.CreatorID = strings.TrimSpace(*req.CreatorID)
	}
	if req.CreatorName != nil {
		cfg.CreatorName = strings.TrimSpace(*req.CreatorName)
	}
	if cfg.BaseURL != "" {
		u, err := url.Parse(cfg.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeErr(w, 400, "base_url 必须以 http:// 或 https:// 开头")
			return
		}
	}
	if cfg.APIBaseURL != "" {
		u, err := url.Parse(cfg.APIBaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeErr(w, 400, "api_base_url 必须以 http:// 或 https:// 开头")
			return
		}
	}
	if cfg.Mode == "" {
		cfg.Mode = sectsyncModePage
	}
	if err := sectsyncSaveConfig(pg, r.Context(), cfg); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	s.sectsyncGetConfig(w, r)
}

// POST /api/sectsync/test — 连通性测试。请求体可临时覆盖 token/base_url/
// user_id，便于在正式保存前先试一次；缺省取已存配置。工号是任务级的，
// 测试时必须显式传（全局不再存工号）。
func (s *Server) sectsyncTest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	var req struct {
		Token        *string `json:"token"`
		BaseURL      *string `json:"base_url"`
		UserID       *string `json:"user_id"`
		Mode         *string `json:"mode"`
		APIBaseURL   *string `json:"api_base_url"`
		APIAppID     *string `json:"api_app_id"`
		APIAppSecret *string `json:"api_app_secret"`
		CreatorID    *string `json:"creator_id"`
		CreatorName  *string `json:"creator_name"`
	}
	// 空体是合法请求：直接用已存配置测。
	if r.ContentLength != 0 {
		if err := decode(r, &req); err != nil {
			writeErr(w, 400, "请求格式错误")
			return
		}
	}
	if req.Token != nil && strings.TrimSpace(*req.Token) != "" {
		cfg.Token = strings.TrimSpace(*req.Token)
	}
	if req.BaseURL != nil && strings.TrimSpace(*req.BaseURL) != "" {
		cfg.BaseURL = strings.TrimSpace(*req.BaseURL)
	}
	if req.Mode != nil {
		m := strings.TrimSpace(*req.Mode)
		if m == sectsyncModePage || m == sectsyncModeAPI {
			cfg.Mode = m
		}
	}
	if req.APIBaseURL != nil && strings.TrimSpace(*req.APIBaseURL) != "" {
		cfg.APIBaseURL = strings.TrimSpace(*req.APIBaseURL)
	}
	if req.APIAppID != nil && strings.TrimSpace(*req.APIAppID) != "" {
		cfg.APIAppID = strings.TrimSpace(*req.APIAppID)
	}
	if req.APIAppSecret != nil && strings.TrimSpace(*req.APIAppSecret) != "" {
		cfg.APIAppSecret = strings.TrimSpace(*req.APIAppSecret)
	}
	if req.CreatorID != nil && strings.TrimSpace(*req.CreatorID) != "" {
		cfg.CreatorID = strings.TrimSpace(*req.CreatorID)
	}
	if req.CreatorName != nil {
		cfg.CreatorName = strings.TrimSpace(*req.CreatorName)
	}
	if cfg.Mode == sectsyncModeAPI {
		creatorID := strings.TrimSpace(cfg.CreatorID)
		if creatorID == "" {
			writeErr(w, 400, "API 模式请填写 creatorId（工单下发者/漏洞验收者工号）")
			return
		}
		if cfg.APIBaseURL == "" || cfg.APIAppID == "" || cfg.APIAppSecret == "" {
			writeErr(w, 400, "API 模式配置不完整：api_base_url、api_app_id、api_app_secret 均不能为空")
			return
		}
		displayName := strings.TrimSpace(cfg.CreatorName)
		if displayName == "" {
			displayName = creatorID
		}
		writeJSON(w, 200, map[string]any{"ok": true, "user_id": creatorID, "user_name": displayName, "api_mode": true})
		return
	}
	if cfg.Token == "" {
		writeErr(w, 400, "尚未配置 SECTS token")
		return
	}
	if cfg.BaseURL == "" {
		writeErr(w, 400, "尚未配置 SECTS 平台地址")
		return
	}
	userID := ""
	if req.UserID != nil {
		userID = strings.TrimSpace(*req.UserID)
	}
	// 未指定工号时（如全局设置页只校验 token 是否有效），从页面 JWT 的
	// sub 声明解析工号；老配置里存的 user_id 作为兜底。
	if userID == "" {
		userID = sectsync.TokenSubject(cfg.Token)
	}
	if userID == "" {
		userID = strings.TrimSpace(cfg.UserID)
	}
	if userID == "" {
		writeErr(w, 400, "无法从 Token 解析工号，请确认粘贴的是 SECTS 页面 JWT（或在任务页填写工号后测试）")
		return
	}
	cfg.UserID = userID
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	name, err := sectsync.NewClient(cfg).PrincipalName(ctx, cfg.UserID)
	if err != nil {
		var expired *sectsync.TokenExpiredError
		if errors.As(err, &expired) {
			writeErr(w, 400, "token 已过期或未登录，请重新获取后再试")
			return
		}
		writeErr(w, 400, "连通性测试失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "user_name": name, "user_id": userID})
}

// POST /api/sectsync/push — 核心推送。同步执行：先落 creating 记录，再
// CreateOrder + 逐条 AddSuborder，最终写 synced / failed / expired。
func (s *Server) sectsyncPush(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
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
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	if !cfg.Enabled {
		writeErr(w, 400, "SECTS 同步未启用，请先在设置中开启并填写 token")
		return
	}
	if cfg.Token == "" {
		writeErr(w, 400, "尚未配置 SECTS token")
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
	// 工号是任务级的：工单处理对象 = 该任务域名的负责人，不同任务不同。
	// 未设置时直接拒绝，而不是静默用某个默认值——推给错人比不推更糟。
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

	// 域名/负责人随记录留档：推送记录总览要显示每条工单的域名与负责人。
	domain := s.sectsyncOrderDomain(pg, req.TaskID, findings)
	// 资产口径与 skill 一致：每条漏洞的资产取资产域名（domain → root_domain →
	// ip → URL host），取不到再退回工单域名。SECTS 子单的 ip/assetName 必填，
	// 建单前先算好并校验，避免平台上留下建到一半的工单。
	assets := make(map[int64]string, len(findings))
	for _, f := range findings {
		asset := s.sectsyncFindingAsset(pg, f, domain)
		if asset == "" {
			writeErr(w, 400, fmt.Sprintf("漏洞 #%d 缺少可用的资产域名，无法推送", f.ID))
			return
		}
		assets[f.ID] = asset
	}
	// 工单名称按 skill 的 orderName 规则：`<资产>系统存在安全漏洞`。
	orderName := sectsyncOrderName(domain)
	// 优先级未显式指定时按 skill 的 derive_priority 自动判定：
	// CRITICAL>=1 或 HIGH>=3 → 2（高危），否则 3（中危）。
	priority := strings.TrimSpace(req.Priority)
	if _, ok := sectsyncPriorityLabels[priority]; !ok {
		priority = sectsyncDerivePriority(findings)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	// 平台侧工单只增不删：无论后面成败，先落一条 creating 留档——进程中断
	// 也能查到「推过但没推完」，避免下次推送在平台重复建单。
	ids := make([]int64, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	client := sectsync.NewClient(cfg)

	// 用户名拿不到就降级用工号：这只是展示字段，不值得让整次推送失败。
	username := cfg.UserID
	if name, err := client.PrincipalName(ctx, cfg.UserID); err == nil && name != "" {
		username = name
	}
	// 半途失败续推：同一任务存在 failed/expired 且平台侧工单已建出来的记录时，
	// 不新建工单，直接往那张单里补推。SECTS 对同名单据无冲突约束，且子单
	// 幂等由「已推过滤」保证——续推只会带上上次没推成功的部分。
	// 只续推「同一工单名」的记录：旧版本建出来的失败记录（旧命名、旧字段映射）
	// 若被复用，平台侧会保留旧工单名与旧映射的子单，因此跳过它新建干净工单。
	row, resumable := s.sectsyncFindResumable(ctx, pg, req.TaskID, orderName)
	if resumable {
		row.FindingIDs = ids
		row.Status = "creating"
		row.Error = ""
		// 续推复用平台侧已建的工单，负责人以首次建单时为准；仅补空字段
		// （兼容升级前创建、还没留档域名/负责人的老记录）。
		if row.Domain == "" {
			row.Domain = domain
		}
		if row.PrincipalID == "" {
			row.PrincipalID = cfg.UserID
		}
		if row.PrincipalName == "" {
			row.PrincipalName = username
		}
		if err := pg.UpdateSectsyncOrder(ctx, row); err != nil {
			writeErr(w, 500, "更新同步记录失败: "+err.Error())
			return
		}
	} else {
		var err error
		row, err = pg.InsertSectsyncOrder(ctx, &db.SectsyncOrder{
			Name:          orderName,
			Domain:        domain,
			PrincipalID:   cfg.UserID,
			PrincipalName: username,
			Status:        "creating",
			TaskID:        &req.TaskID,
			FindingIDs:    ids,
		})
		if err != nil {
			writeErr(w, 500, "写入同步记录失败: "+err.Error())
			return
		}
	}

	// 续推复用已有工单；只有新建路径才调 CreateOrder。
	if row.OrderID == "" {
		platformOrderID, err := client.CreateOrder(ctx, cfg.UserID, username, row.Name, priority)
		if err != nil {
			s.sectsyncFinishFailure(pg, row, err)
			s.sectsyncWritePushError(w, err)
			return
		}
		row.OrderID = platformOrderID
	}

	// 上次中断前已写进平台的子单数：续推时跳过这段，避免平台重复子单。
	skip := 0
	if resumable {
		skip = row.SuborderCount
	}
	synced := skip
	var pushErr error
	for i, f := range findings {
		if ctx.Err() != nil {
			pushErr = ctx.Err()
			break
		}
		if i < skip {
			continue
		}
		suborderName := sectsync.BuildSuborderName(f.Severity, f.Name, f.VulnClass)
		created, err := s.sectsyncAddFindingSuborder(ctx, client, row, f, assets[f.ID], req.Notes)
		if err != nil {
			pushErr = err
			break
		}
		// 记录 finding ↔ 子单映射：后续验证流程用 suborder_id 精确匹配回本漏洞。
		// 映射写入失败不阻断推送（旧版无映射时仍可按子单名回退匹配）。
		if err := pg.UpsertSectsyncSuborder(ctx, &db.SectsyncSuborder{
			SectsyncOrderID: row.ID,
			OrderID:         row.OrderID,
			FindingID:       f.ID,
			SuborderID:      created.ID,
			SubID:           created.SubID,
			Name:            suborderName,
		}); err != nil {
			log.Printf("[sectsync] 保存子单映射失败（记录 %d，漏洞 %d）：%v", row.ID, f.ID, err)
		}
		synced++
		row.SuborderCount = synced
		// 每条成功后立刻回写进度：中途失败时留下「推到第几条」的断点，
		// 下次推送据此续推而不是重新建单。
		if err := pg.UpdateSectsyncOrder(ctx, row); err != nil {
			writeErr(w, 500, "更新同步记录失败: "+err.Error())
			return
		}
	}

	if pushErr != nil {
		s.sectsyncFinishFailure(pg, row, pushErr)
		s.sectsyncWritePushError(w, pushErr)
		return
	}
	row.Status = "synced"
	if err := pg.UpdateSectsyncOrder(r.Context(), row); err != nil {
		writeErr(w, 500, "更新同步记录失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"order_id":       row.OrderID,
		"suborder_count": synced,
		"synced":         true,
		"order":          row,
	})
}

// sectsyncPriorityLabels 对应 skill 的 PRIORITY_MAP：1=严重 2=高危 3=中危 4=低危。
var sectsyncPriorityLabels = map[string]string{
	"1": "严重", "2": "高危", "3": "中危", "4": "低危",
}

// sectsyncDerivePriority 按 skill 的 derive_priority 自动判定工单危害程度：
// CRITICAL>=1 或 HIGH>=3 → 2（高危），否则 3（中危）。
func sectsyncDerivePriority(findings []*db.DBFinding) string {
	crit, high := 0, 0
	for _, f := range findings {
		switch f.Severity {
		case db.SeverityCritical:
			crit++
		case db.SeverityHigh:
			high++
		}
	}
	if crit >= 1 || high >= 3 {
		return "2"
	}
	return "3"
}

// sectsyncPrimaryDomain 从「域名」展示值（可能是 ", " 连接的多域名）取第一个。
func sectsyncPrimaryDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	if i := strings.IndexByte(domain, ','); i >= 0 {
		domain = strings.TrimSpace(domain[:i])
	}
	return sectsyncCleanDomain(domain)
}

// sectsyncOrderName 按 skill 的 orderName 规则生成工单名称：
// `<资产>系统存在安全漏洞`；资产为空时退化为 `系统存在安全漏洞`。
func sectsyncOrderName(domain string) string {
	if d := sectsyncPrimaryDomain(domain); d != "" {
		return d + "系统存在安全漏洞"
	}
	return "系统存在安全漏洞"
}

// sectsyncCleanDomain 把资产字段清洗成纯域名/IP：去掉 LLM 或外部导入数据
// 附带的括号说明、中文注释、端口、路径、CIDR 掩码等多余字符并转小写。
// 例如 "qysoss.haier.net（契约锁）" → "qysoss.haier.net"。
func sectsyncCleanDomain(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		return sectsyncCleanDomain(sectsyncURLHost(raw))
	}
	// 先处理方括号包裹的 IPv6。
	if strings.HasPrefix(raw, "[") {
		if i := strings.IndexByte(raw, ']'); i > 2 {
			raw = raw[1:i]
		}
	}
	// 在空白、括号、路径/查询/片段等分隔符处截断。
	if i := strings.IndexAny(raw, " \t\r\n,，;；/\\?#（）()【】[]{}<>\"'"); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimSpace(raw)
	// 只保留主机名/IP 允许的 ASCII 字符，遇到中文注释等直接截断。
	if i := strings.IndexFunc(raw, func(r rune) bool { return !sectsyncIsHostRune(r) }); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" {
		return ""
	}
	// 去掉 host:port（IPv6 有多个冒号，不在此处理）。
	if strings.Count(raw, ":") == 1 {
		if i := strings.LastIndexByte(raw, ':'); i > 0 && strings.Trim(raw[i+1:], "0123456789") == "" {
			raw = raw[:i]
		}
	}
	raw = strings.Trim(raw, ".-")
	return strings.ToLower(raw)
}

func sectsyncIsHostRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == ':'
}

// sectsyncCleanDomainList 清洗域名列表并去重：原先保存的
// "a.com, a.com（说明）" 只保留一个 "a.com"；真正不同的域名仍用 ", " 连接。
func sectsyncCleanDomainList(raw string) string {
	seen := map[string]bool{}
	out := make([]string, 0, 1)
	for _, part := range strings.Split(raw, ",") {
		d := sectsyncCleanDomain(part)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return strings.Join(out, ", ")
}

// sectsyncAssetDomain 从资产行里取一个可作 SECTS 资产的标识：域名优先，
// 其次根域名、IP，最后从 URL 解析主机名；统一清洗为纯主机名/IP。
func sectsyncAssetDomain(a *db.Asset) string {
	for _, candidate := range []string{a.Domain, a.RootDomain, a.IP} {
		if v := sectsyncCleanDomain(candidate); v != "" {
			return v
		}
	}
	return sectsyncCleanDomain(sectsyncURLHost(a.URL))
}

// sectsyncURLHost 从 URL 里解析主机名（去掉端口）；解析失败返回空串。
func sectsyncURLHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(u.Hostname())
}

// sectsyncFindingAsset 取单条漏洞的资产（SECTS 子单的 ip / assetName）；
// 资产优先按 domain → root_domain → ip → URL host → app_name 取单个值，
// 取不到再退回本次工单的域名。保证 skill 要求的「资产不能为空」。
func (s *Server) sectsyncFindingAsset(pg *db.DB, f *db.DBFinding, fallbackDomain string) string {
	if len(f.AssetIDs) > 0 {
		assets := s.resolveFindingAssets([]*db.DBFinding{f})
		fieldGetters := []func(*db.Asset) string{
			func(a *db.Asset) string { return sectsyncCleanDomain(a.Domain) },
			func(a *db.Asset) string { return sectsyncCleanDomain(a.RootDomain) },
			func(a *db.Asset) string { return sectsyncCleanDomain(a.IP) },
			func(a *db.Asset) string { return sectsyncCleanDomain(sectsyncURLHost(a.URL)) },
			func(a *db.Asset) string { return strings.TrimSpace(a.AppName) },
		}
		for _, get := range fieldGetters {
			for _, id := range f.AssetIDs {
				if a, ok := assets[id]; ok {
					if v := get(a); v != "" {
						return v
					}
				}
			}
		}
	}
	return sectsyncCleanDomain(sectsyncPrimaryDomain(fallbackDomain))
}

// sectsyncOrderDomain 取本次推送漏洞关联资产的域名作为推送记录的「域名」：
// 资产 domain 优先，其次 root_domain，再看 ip/URL host；多个不同值用 ", " 连接。
// 漏洞没有关联资产（或资产已删）时退回任务的测试范围：域名优先，再看 IP 网段。
// 查询失败返回空串，不阻塞推送。
func (s *Server) sectsyncOrderDomain(pg *db.DB, taskID int64, findings []*db.DBFinding) string {
	ids := make([]int64, 0)
	seenID := map[int64]bool{}
	for _, f := range findings {
		for _, id := range f.AssetIDs {
			if id > 0 && !seenID[id] {
				seenID[id] = true
				ids = append(ids, id)
			}
		}
	}
	if len(ids) > 0 {
		if assets, err := pg.Assets().GetByIDs(ids); err == nil {
			domains := make([]string, 0, 1)
			seen := map[string]bool{}
			for _, a := range assets {
				d := sectsyncAssetDomain(a)
				if d != "" && !seen[d] {
					seen[d] = true
					domains = append(domains, d)
				}
			}
			if len(domains) > 0 {
				return strings.Join(domains, ", ")
			}
		}
	}
	return s.sectsyncTaskScopeDomain(pg, taskID)
}

// sectsyncTaskScopeDomain 从任务测试范围里取一个域名/IP 作为兜底：域名类范围
// 优先，其次 IP/CIDR（去掉掩码）。taskID<=0（任务已删）返回空串。
func (s *Server) sectsyncTaskScopeDomain(pg *db.DB, taskID int64) string {
	if taskID <= 0 {
		return ""
	}
	scopes, err := pg.Assets().ListTaskScope(taskID)
	if err != nil {
		return ""
	}
	for _, sc := range scopes {
		if sc.Kind != "root_domain" && sc.Kind != "subdomain" {
			continue
		}
		if d := sectsyncCleanDomain(sc.Domain); d != "" {
			return d
		}
	}
	for _, sc := range scopes {
		if sc.Kind != "ip" && sc.Kind != "cidr" {
			continue
		}
		if d := sectsyncCleanDomain(sectsyncStripCIDRMask(strings.TrimSpace(sc.Net))); d != "" {
			return d
		}
	}
	return ""
}

// sectsyncOrderDomainByFindingIDs 与 sectsyncOrderDomain 口径一致，但按
// finding id 单条查询资产域名，不加载完整漏洞记录（列表补算用）。
func (s *Server) sectsyncOrderDomainByFindingIDs(pg *db.DB, taskID int64, findingIDs []int64) string {
	if len(findingIDs) > 0 {
		if domains, err := pg.FindingAssetDomains(findingIDs); err == nil {
			seen := map[string]bool{}
			out := make([]string, 0, len(domains))
			for _, raw := range domains {
				d := sectsyncCleanDomain(raw)
				if d == "" || seen[d] {
					continue
				}
				seen[d] = true
				out = append(out, d)
			}
			if len(out) > 0 {
				return strings.Join(out, ", ")
			}
		}
	}
	return s.sectsyncTaskScopeDomain(pg, taskID)
}

// sectsyncStripCIDRMask 把 "1.2.3.4/32" 这类网段写法还原成主机地址用于展示。
func sectsyncStripCIDRMask(net string) string {
	if host, _, ok := strings.Cut(net, "/"); ok && host != "" {
		return host
	}
	return net
}

// sectsyncEnrichOrders 给升级前的老记录补算域名与负责人工号并落库（新记录在
// 推送时已留档，不会走这里）。姓名无历史可查，保持为空由界面显示占位。
// 任务已删（task_id 为空）时仍可从遗留漏洞的资产补算域名。
func (s *Server) sectsyncEnrichOrders(ctx context.Context, pg *db.DB, orders []*db.SectsyncOrder) {
	for _, o := range orders {
		// 历史记录可能保存了带说明/重复的域名（如 "a.com, a.com（说明）"），
		// 列表展示前统一清洗并落库，避免每次打开都看到多余字符。
		if cleaned := sectsyncCleanDomainList(o.Domain); cleaned != o.Domain {
			o.Domain = cleaned
			_ = pg.SetSectsyncOrderDomain(ctx, o.ID, cleaned)
		}
		if o.PrincipalID != "" && o.Domain != "" {
			continue
		}
		taskID := int64(0)
		if o.TaskID != nil {
			taskID = *o.TaskID
		}
		changed := false
		if o.PrincipalID == "" && taskID > 0 {
			// 只读工号一列，不要走 GetTask 加载整份任务上下文。
			if uid, err := pg.GetTaskSectsyncUserID(taskID); err == nil && strings.TrimSpace(uid) != "" {
				o.PrincipalID = strings.TrimSpace(uid)
				changed = true
			}
		}
		if o.Domain == "" {
			if d := s.sectsyncOrderDomainByFindingIDs(pg, taskID, o.FindingIDs); d != "" {
				o.Domain = d
				changed = true
			}
		}
		if changed {
			// 补算结果落库，下次列表直接读；已有值不覆盖。失败只影响性能，不影响返回。
			_ = pg.BackfillSectsyncOrderMeta(ctx, o.ID, o.Domain, o.PrincipalID, o.PrincipalName)
		}
	}
}

// sectsyncCollectFindings 确定本次要推送的漏洞：显式给了 finding_ids 就按 id
// 取，但同样要过一遍分流状态校验（已修复/忽略/误报/重复/风险接受一律不推）；
// 否则取任务全部漏洞，排除分流结论与已推送过的。
func (s *Server) sectsyncCollectFindings(ctx context.Context, pg *db.DB, taskID int64, wanted []int64) ([]*db.DBFinding, error) {
	if len(wanted) > 0 {
		seen := map[int64]bool{}
		out := make([]*db.DBFinding, 0, len(wanted))
		for _, id := range wanted {
			if id <= 0 || seen[id] {
				continue
			}
			seen[id] = true
			f, err := pg.GetFinding(id)
			if err != nil {
				return nil, fmt.Errorf("读取发现 #%d 失败：%v", id, err)
			}
			if f == nil || sectsyncExcludedStatuses[f.Status] {
				continue
			}
			out = append(out, f)
		}
		return out, nil
	}

	// 「推过」只算平台上真实存在的记录（synced / verify_failed）；
	// creating/failed/expired 是半途而废，不算推过。
	rows, err := pg.ListSectsyncOrders(ctx, taskID, 0)
	if err != nil {
		return nil, fmt.Errorf("查询历史同步记录失败：%v", err)
	}
	pushed := map[int64]bool{}
	for _, o := range rows {
		if o.Status != "synced" && o.Status != "verify_failed" {
			continue
		}
		for _, id := range o.FindingIDs {
			pushed[id] = true
		}
	}

	fs, _, err := pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, 1, sectsyncFindingsPageLimit)
	if err != nil {
		return nil, fmt.Errorf("查询任务漏洞失败：%v", err)
	}
	// 列表查询不带 report 列，逐条 GetFinding 补齐（报告分节需要）。
	out := make([]*db.DBFinding, 0, len(fs))
	for _, f := range fs {
		if sectsyncExcludedStatuses[f.Status] || pushed[f.ID] {
			continue
		}
		full, err := pg.GetFinding(f.ID)
		if err != nil {
			return nil, fmt.Errorf("读取发现 #%d 失败：%v", f.ID, err)
		}
		if full == nil {
			continue
		}
		out = append(out, full)
	}
	return out, nil
}

// sectsyncFindResumable 找同一任务最早一条「半途而废但平台侧工单已存在」且
// 工单名与本次一致的记录（failed/expired、order_id 非空、name == orderName），
// 供 push 续推复用。找不到返回 resumable=false；此时调用方应新建记录。取最早
// 一条是因为它是断点最靠前的记录——从它续推能覆盖该任务全部未推漏洞，更新的
// failed 记录若是重复推送产生的会因「已推过滤」自然收敛。工单名不一致的旧记录
// （升级前旧命名/旧字段映射）不参与续推，避免沿用平台侧旧工单名与旧子单内容。
func (s *Server) sectsyncFindResumable(ctx context.Context, pg *db.DB, taskID int64, orderName string) (*db.SectsyncOrder, bool) {
	rows, err := pg.ListSectsyncOrders(ctx, taskID, 0)
	if err != nil {
		return nil, false
	}
	for i := len(rows) - 1; i >= 0; i-- {
		o := rows[i]
		if o.OrderID != "" && (o.Status == "failed" || o.Status == "expired") && strings.TrimSpace(o.Name) == orderName {
			return o, true
		}
	}
	return nil, false
}

// sectsyncFinishFailure 把失败落库：token 过期单独成 expired 状态且绝不
// 重试（重复推送会在平台造成重复工单），错误信息明确提示换 token。
func (s *Server) sectsyncFinishFailure(pg *db.DB, row *db.SectsyncOrder, err error) {
	var expired *sectsync.TokenExpiredError
	if errors.As(err, &expired) {
		row.Status = "expired"
		row.Error = "SECTS token 过期或未登录，已停止推送且不会自动重试；请在设置中更新 token 后手动重推"
	} else {
		row.Status = "failed"
		row.Error = err.Error()
	}
	_ = pg.UpdateSectsyncOrder(context.Background(), row)
}

// sectsyncWritePushError 给 push 的失败响应：token 过期时给出与落库口径
// 一致的中文提示，其余错误透出为 502（平台侧问题，非请求格式错误）。
func (s *Server) sectsyncWritePushError(w http.ResponseWriter, err error) {
	var expired *sectsync.TokenExpiredError
	if errors.As(err, &expired) {
		writeErr(w, 400, "SECTS token 过期或未登录，本次推送已中止且不会自动重试，请更新 token 后手动重推")
		return
	}
	writeErr(w, 502, "推送 SECTS 失败："+err.Error())
}

// sectsyncAddFindingSuborder 把一条漏洞映射成 SECTS 子单并写入。字段映射
// 严格对齐 create-vuln-order skill 脚本：
//   - issueDescription ← 概述章节 condense 到 1000；
//   - issueSolution ← 根因分析 + 修复建议（保留标题结构）压缩到 1000；
//   - remark ← 仅 PoC 章节（代码块原样、围栏转 --------、叙述行压缩）≤5000，
//     推送对话框填写的说明放在最前面；
//   - ip / assetName ← 资产域名（asset 参数）。
func (s *Server) sectsyncAddFindingSuborder(ctx context.Context, client *sectsync.Client, row *db.SectsyncOrder, f *db.DBFinding, asset, notes string) (sectsync.SuborderCreated, error) {
	level, ok := sectsync.Level[f.Severity]
	if !ok {
		level = "3"
	}
	payload := sectsync.SuborderPayload{
		Name:  sectsync.BuildSuborderName(f.Severity, f.Name, f.VulnClass),
		Level: level,
		Asset: asset,
	}
	baseRemark := strings.TrimSpace(notes)
	if r := []rune(baseRemark); len(r) > sectsync.MaxRemark {
		baseRemark = string(r[:sectsync.MaxRemark])
	}
	var pocRemark string
	if strings.TrimSpace(f.Report) != "" {
		overview, root, fix, repro, extra := sectsync.ReportSections(f.Report)
		payload.Description = sectsync.Condense(overview, sectsync.MaxDescription)
		payload.Solution = sectsync.BuildSolution(root, fix, extra, sectsync.MaxSolution)
		budget := sectsync.MaxRemark
		if baseRemark != "" {
			budget = sectsync.MaxRemark - len([]rune(baseRemark)) - 2
		}
		if budget >= 30 {
			pocRemark = sectsync.BuildRemarkLimit(repro, budget)
		}
	} else {
		// 没有正式报告：用 summary/evidence 拼降级版本，压缩后填入。
		payload.Description = sectsync.Condense(strings.TrimSpace(f.Summary+"\n\n"+f.Evidence), sectsync.MaxDescription)
		payload.Solution = sectsync.Condense(f.Summary, sectsync.MaxSolution)
	}
	if strings.TrimSpace(payload.Description) == "" {
		payload.Description = sectsync.Condense(f.Summary, sectsync.MaxDescription)
	}
	// issueDescription 在平台侧是必填项：报告/摘要都为空时用漏洞标题兜底，
	// 避免整单推送卡在「详细描述不能为空！」。
	if strings.TrimSpace(payload.Description) == "" {
		payload.Description = sectsync.Condense(f.Name, sectsync.MaxDescription)
	}
	switch {
	case baseRemark == "":
		payload.Remark = pocRemark
	case strings.TrimSpace(pocRemark) == "":
		payload.Remark = baseRemark
	default:
		payload.Remark = baseRemark + "\n\n" + strings.TrimSpace(pocRemark)
	}
	return client.AddSuborder(ctx, row.OrderID, payload)
}

// POST /api/sectsync/orders/{id}/verify — 拉平台侧子单与当时推送的漏洞名
// 做去空白比对，结果写回记录（全命中→verified_at；否则保持状态并留错误说明）。
func (s *Server) sectsyncVerify(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "记录 id 非法")
		return
	}
	row, err := pg.GetSectsyncOrder(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrSectsyncOrderNotFound) {
			writeErr(w, 404, err.Error())
			return
		}
		writeErr(w, 500, "读取同步记录失败: "+err.Error())
		return
	}
	if row.OrderID == "" {
		writeErr(w, 400, "该记录尚未在 SECTS 平台创建工单，无法核验")
		return
	}
	cfg, _, err := s.sectsyncLoadConfig(pg)
	if err != nil {
		writeErr(w, 500, "读取 SECTS 配置失败: "+err.Error())
		return
	}
	if cfg.Token == "" {
		writeErr(w, 400, "尚未配置 SECTS token，无法核验")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	remote, err := sectsync.NewClient(cfg).ListSuborders(ctx, row.OrderID)
	if err != nil {
		s.sectsyncWritePushError(w, err)
		return
	}
	// 同名子单可能有多条：按去空白名计数做多重集合比对，命中即扣减，
	// 避免 3 条同名漏洞只核销 1 条。
	remoteNames := make(map[string]int, len(remote))
	for _, sub := range remote {
		remoteNames[sectsync.NormName(sub.Name)]++
	}
	matched := 0
	for _, name := range s.sectsyncPushedFindingNames(pg, row.FindingIDs) {
		if remoteNames[sectsync.NormName(name)] > 0 {
			remoteNames[sectsync.NormName(name)]--
			matched++
		}
	}
	total := len(row.FindingIDs)
	// 结果写回：全命中盖上 verified_at 并保持 synced；未全命中置 verify_failed
	// 留说明——collect 过滤把 verify_failed 视为已推，手动重推不会重复建单，
	// 该状态就是给「去平台核查/补推」留的可见信号。
	if matched == total && total > 0 {
		now := time.Now()
		row.VerifiedAt = &now
		row.Error = ""
		row.Status = "synced"
	} else {
		row.Status = "verify_failed"
		row.Error = fmt.Sprintf("核验未全命中：平台侧匹配 %d/%d", matched, total)
	}
	if err := pg.SetSectsyncOrderVerifyResult(ctx, row.ID, row.Status, row.Error, row.VerifiedAt); err != nil {
		writeErr(w, 500, "更新核验结果失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"matched": matched, "total": total, "order": row})
}

// sectsyncPushedFindingNames 还原告知 SECTS 的子单标题：漏洞可能已被删除，
// 已取不到的按当时记录的名字规则用 id 占位（名称比对不上但计数仍准确）。
func (s *Server) sectsyncPushedFindingNames(pg *db.DB, ids []int64) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		f, err := pg.GetFinding(id)
		if err != nil || f == nil {
			out = append(out, fmt.Sprintf("发现 #%d", id))
			continue
		}
		out = append(out, sectsync.BuildSuborderName(f.Severity, f.Name, f.VulnClass))
	}
	return out
}

// DELETE /api/sectsync/orders/{id} — 删除本地推送记录。只删本地留档，
// 不调用 SECTS 删除接口，平台侧工单保持不动。
func (s *Server) sectsyncDeleteOrder(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "记录 id 非法")
		return
	}
	if err := pg.DeleteSectsyncOrder(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrSectsyncOrderNotFound) {
			writeErr(w, 404, err.Error())
			return
		}
		writeErr(w, 500, "删除同步记录失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

// GET /api/sectsync/orders?task_id=&limit= — 同步记录列表。
func (s *Server) sectsyncListOrders(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var taskID int64
	if v := strings.TrimSpace(r.URL.Query().Get("task_id")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeErr(w, 400, "task_id 参数非法")
			return
		}
		taskID = n
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	orders, err := pg.ListSectsyncOrders(r.Context(), taskID, limit)
	if err != nil {
		writeErr(w, 500, "查询同步记录失败: "+err.Error())
		return
	}
	s.sectsyncEnrichOrders(r.Context(), pg, orders)
	// 前端按 {orders:[...]} 解析（与其它列表接口一致）；裸数组会让列表永远为空。
	writeJSON(w, 200, map[string]any{"orders": orders})
}
