package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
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
// 「不需要上平台」的人工结论，推送前必须在 ARTEX 侧过滤。
var sectsyncExcludedStatuses = map[string]bool{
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
		"enabled":     cfg.Enabled,
		"base_url":    cfg.BaseURL,
		"mode":        cfg.Mode,
		"token_set":   cfg.Token != "",
		"token_mask":  sectsyncTokenMask(cfg.Token),
		"has_api_key": cfg.APIKey != "",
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
		Enabled *bool   `json:"enabled"`
		BaseURL *string `json:"base_url"`
		Mode    *string `json:"mode"`
		Token   *string `json:"token"`
		APIKey  *string `json:"api_key"`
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
	if cfg.BaseURL != "" {
		u, err := url.Parse(cfg.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeErr(w, 400, "base_url 必须以 http:// 或 https:// 开头")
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
		Token   *string `json:"token"`
		BaseURL *string `json:"base_url"`
		UserID  *string `json:"user_id"`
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
	userID := ""
	if req.UserID != nil {
		userID = strings.TrimSpace(*req.UserID)
	}
	if userID == "" {
		writeErr(w, 400, "请提供工号（user_id）")
		return
	}
	cfg.UserID = userID
	if cfg.Token == "" {
		writeErr(w, 400, "尚未配置 SECTS token")
		return
	}
	if cfg.BaseURL == "" {
		writeErr(w, 400, "尚未配置 SECTS 平台地址")
		return
	}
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
	writeJSON(w, 200, map[string]any{"ok": true, "user_name": name})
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
	if req.Priority == "" {
		req.Priority = "2"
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
		writeErr(w, 400, "没有可推送的漏洞：所选发现均已推送过，或处于误报/重复/忽略/风险接受状态")
		return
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
	// 域名/负责人随记录留档：推送记录总览要显示每条工单的域名与负责人。
	domain := s.sectsyncOrderDomain(pg, req.TaskID, findings)
	// 半途失败续推：同一任务存在 failed/expired 且平台侧工单已建出来的记录时，
	// 不新建工单，直接往那张单里补推。SECTS 对同名单据无冲突约束，且子单
	// 幂等由「已推过滤」保证——续推只会带上上次没推成功的部分。
	row, resumable := s.sectsyncFindResumable(ctx, pg, req.TaskID)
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
			Name:          fmt.Sprintf("%s 漏洞工单 %s", sectsyncTaskDisplayName(task), time.Now().Format("0102")),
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
		platformOrderID, err := client.CreateOrder(ctx, cfg.UserID, username, row.Name, req.Priority)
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
		if err := s.sectsyncAddFindingSuborder(ctx, client, pg, row, f, req.Notes); err != nil {
			pushErr = err
			break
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

// sectsyncTaskDisplayName 与任务列表的空名回退口径保持一致。
func sectsyncTaskDisplayName(t *db.Task) string {
	if v := strings.TrimSpace(t.Name); v != "" {
		return v
	}
	if v := strings.TrimSpace(t.Description); v != "" {
		return v
	}
	return "未命名任务"
}

// sectsyncOrderDomain 取本次推送漏洞关联资产的域名作为推送记录的「域名」：
// 资产 domain 优先，其次 root_domain，最后 ip；多个不同值用 ", " 连接。
// 漏洞没有关联资产（或资产已删）时退回任务的测试范围：域名优先，再看 IP 网段。
// 只用于记录展示，查询失败返回空串，不阻塞推送。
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
				d := ""
				for _, candidate := range []string{a.Domain, a.RootDomain, a.IP} {
					if v := strings.TrimSpace(candidate); v != "" {
						d = v
						break
					}
				}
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
		if d := strings.TrimSpace(sc.Domain); d != "" {
			return d
		}
	}
	for _, sc := range scopes {
		if sc.Kind != "ip" && sc.Kind != "cidr" {
			continue
		}
		if d := sectsyncStripCIDRMask(strings.TrimSpace(sc.Net)); d != "" {
			return d
		}
	}
	return ""
}

// sectsyncOrderDomainByFindingIDs 与 sectsyncOrderDomain 口径一致，但按
// finding id 单条查询资产域名，不加载完整漏洞记录（列表补算用）。
func (s *Server) sectsyncOrderDomainByFindingIDs(pg *db.DB, taskID int64, findingIDs []int64) string {
	if len(findingIDs) > 0 {
		if domains, err := pg.FindingAssetDomains(findingIDs); err == nil && len(domains) > 0 {
			return strings.Join(domains, ", ")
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
// 取（勾选即意图，不替用户过滤分流状态）；否则取任务全部漏洞，排除分流
// 结论与已推送过的。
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
			if f == nil {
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

// sectsyncFindResumable 找同一任务最早一条「半途而废但平台侧工单已存在」的
// 记录（failed/expired 且 order_id 非空），供 push 续推复用。找不到返回
// resumable=false；此时调用方应新建记录。取最早一条是因为它是断点最靠前的
// 记录——从它续推能覆盖该任务所有未推漏洞，更新的 failed 记录若是重复推送
// 产生的会因「已推过滤」自然收敛。
func (s *Server) sectsyncFindResumable(ctx context.Context, pg *db.DB, taskID int64) (*db.SectsyncOrder, bool) {
	rows, err := pg.ListSectsyncOrders(ctx, taskID, 0)
	if err != nil {
		return nil, false
	}
	for i := len(rows) - 1; i >= 0; i-- {
		o := rows[i]
		if o.OrderID != "" && (o.Status == "failed" || o.Status == "expired") {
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

// sectsyncAddFindingSuborder 把一条漏洞映射成 SECTS 子单并写入。分节/
// 压缩规则全部走 sectsync 包（与 create-vuln-order skill 已验证语义一致）。
func (s *Server) sectsyncAddFindingSuborder(ctx context.Context, client *sectsync.Client, pg *db.DB, row *db.SectsyncOrder, f *db.DBFinding, notes string) error {
	level, ok := sectsync.Level[f.Severity]
	if !ok {
		level = "3"
	}
	payload := sectsync.SuborderPayload{
		Name:  sectsync.BuildSuborderName(f.Severity, f.Name, f.VulnClass),
		Level: level,
		Asset: s.sectsyncAssetLabel(pg, f),
	}
	// 备注 = 用户填的推送说明 + 压缩后的漏洞人工备注；预留 200 字符给
	// notes 与拼接余量，避免 remark 超预算。
	baseRemark := strings.TrimSpace(notes)
	remarkBudget := sectsync.MaxRemark - 200 - len([]rune(baseRemark))
	if remarkBudget < 0 {
		remarkBudget = 0
	}
	if strings.TrimSpace(f.Report) != "" {
		overview, root, fix, repro, extra := sectsync.ReportSections(f.Report)
		payload.Solution = sectsync.BuildSolution(root, fix, extra, sectsync.MaxSolution)
		payload.Description = sectsync.FitLines(strings.TrimSpace(overview+"\n\n"+repro), sectsync.MaxDescription)
	} else {
		// 没有正式报告：用 summary/evidence 拼降级版本，压缩后填入。
		payload.Description = sectsync.FitLines(strings.TrimSpace(f.Summary+"\n\n"+f.Evidence), sectsync.MaxDescription)
		payload.Solution = sectsync.Condense(f.Summary, sectsync.MaxSolution)
	}
	if strings.TrimSpace(payload.Description) == "" {
		payload.Description = sectsync.FitLines(f.Summary, sectsync.MaxDescription)
	}
	payload.Remark = strings.TrimSpace(strings.TrimSpace(baseRemark + "\n\n" + sectsync.Condense(f.Remark, remarkBudget)))
	_, err := client.AddSuborder(ctx, row.OrderID, payload)
	return err
}

// sectsyncAssetLabel 取漏洞关联资产的展示名：域名优先，其次 IP/URL/应用名。
func (s *Server) sectsyncAssetLabel(pg *db.DB, f *db.DBFinding) string {
	if len(f.AssetIDs) == 0 {
		return ""
	}
	assets := s.resolveFindingAssets([]*db.DBFinding{f})
	var parts []string
	for _, id := range f.AssetIDs {
		a, ok := assets[id]
		if !ok {
			continue
		}
		for _, cand := range []string{a.Domain, a.RootDomain, a.IP, a.URL, a.AppName} {
			if v := strings.TrimSpace(cand); v != "" {
				parts = append(parts, v)
				break
			}
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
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
