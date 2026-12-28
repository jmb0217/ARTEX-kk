package sectsync

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// TokenExpiredError signals a 401-style rejection: credentials must be
// refreshed by the user; callers must never retry automatically because a
// repeated push would duplicate the order on the platform.
type TokenExpiredError struct{ Msg string }

func (e *TokenExpiredError) Error() string {
	if e.Msg == "" {
		return "SECTS token 过期或未登录"
	}
	return "SECTS token 过期或未登录：" + e.Msg
}

// Config is the SECTS integration profile stored in ARTEX settings.
type Config struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"base_url"`
	Token   string `json:"token,omitempty"`   // never serialized back to the UI
	UserID  string `json:"user_id"`           // 工号
	Mode    string `json:"mode"`              // "page" (JWT) or "api" (HMAC)
	APIKey  string `json:"api_key,omitempty"` // reserved for the backend-API gate
	// API mode (HMAC aggregated vulOrderCreate). AppSecret is never returned in plaintext.
	APIBaseURL   string `json:"api_base_url,omitempty"`
	APIAppID     string `json:"api_app_id,omitempty"`
	APIAppSecret string `json:"api_app_secret,omitempty"`
	CreatorID    string `json:"creator_id,omitempty"`
	CreatorName  string `json:"creator_name,omitempty"`
}

// Client talks to the SECTS page API. Create one per request burst.
type Client struct {
	base   string
	token  string
	cookie string
	http   *http.Client
}

func NewClient(cfg Config) *Client {
	return &Client{
		base:   strings.TrimRight(cfg.BaseURL, "/"),
		token:  cfg.Token,
		http:   &http.Client{Timeout: 20 * time.Second},
		cookie: "",
	}
}

func (c *Client) post(ctx context.Context, path string, payload any) (map[string]any, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", c.base)
	req.Header.Set("Referer", c.base+"/order/vul/handbillAdd?type=vul&tabName=entryWorkOrder&category=source")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; WOW64; rv:56.0) Gecko/20100101 Firefox/56.0")
	if c.token != "" {
		req.Header.Set("Token", c.token)
		req.Header.Set("Authorization", c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, &TokenExpiredError{Msg: "HTTP 401"}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("SECTS 响应解析失败（HTTP %d）：%s", resp.StatusCode, truncate(string(raw), 200))
	}
	if code, ok := out["code"]; ok {
		msg, _ := out["message"].(string)
		codeStr := fmt.Sprintf("%v", code)
		low := strings.ToLower(msg)
		if codeStr == "401" || strings.Contains(low, "token") || strings.Contains(msg, "登录") {
			return nil, &TokenExpiredError{Msg: msg}
		}
		if codeStr != "200" && codeStr != "0" {
			return nil, fmt.Errorf("SECTS 返回错误 code=%s：%s", codeStr, msg)
		}
	}
	return out, nil
}

// TokenSubject returns the employee id embedded in a SECTS page token (JWT
// "sub" claim), or "" when the token is not a decodable JWT. The signature is
// not verified here: the platform checks it on the probe request, this helper
// only tells us which userId to pass to PrincipalName when none was supplied.
func TokenSubject(token string) string {
	token = strings.TrimSpace(token)
	token = strings.TrimPrefix(token, "Bearer ")
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var claims struct {
		Sub any `json:"sub"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return ""
	}
	return idString(claims.Sub)
}

// PrincipalName resolves the display name for a user id (工号).
func (c *Client) PrincipalName(ctx context.Context, userID string) (string, error) {
	out, err := c.post(ctx, "/api/system/user/getPrincipalInfoById", map[string]any{"userId": userID})
	if err != nil {
		return "", err
	}
	data, _ := out["data"].(map[string]any)
	for _, obj := range []any{data["detail"], data, out} {
		m, ok := obj.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{"userName", "username", "name"} {
			if v, _ := m[key].(string); v != "" {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("未能从 getPrincipalInfoById 解析到姓名")
}

// idString 把响应里的 id 值规范成字符串。平台新建接口的 data.id 是 Long，
// JSON 解码后是 float64；数据文档也允许字符串形式，两种都要认。
func idString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == 0 {
			return ""
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return strings.TrimSpace(x.String())
	case int64:
		if x == 0 {
			return ""
		}
		return strconv.FormatInt(x, 10)
	case int:
		if x == 0 {
			return ""
		}
		return strconv.Itoa(x)
	default:
		return ""
	}
}

// firstID 按给定键顺序从对象里取第一个非空 id。
func firstID(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if id := idString(m[key]); id != "" {
			return id
		}
	}
	return ""
}

// CreateOrder creates a staging order and returns its id.
func (c *Client) CreateOrder(ctx context.Context, userID, username, orderName, priority string) (string, error) {
	payload := map[string]any{
		"category":            2,
		"orderName":           orderName,
		"source":              "2",
		"principalId":         userID,
		"priority":            priority,
		"systemPrincipalId":   userID,
		"attachmentName":      "",
		"closedCutOffTime":    nil,
		"systemPrincipalName": username,
		"fileId":              nil,
		"id":                  "",
	}
	out, err := c.post(ctx, "/api/vulAndRegulatoryManual/order/createAndUpdate", payload)
	if err != nil {
		return "", err
	}
	// 响应文档：data 是新建/更新后的完整工单对象，data.id 为 Long 自增主键。
	if data, ok := out["data"].(map[string]any); ok {
		if id := firstID(data, "id", "orderId"); id != "" {
			return id, nil
		}
	}
	// 兜底：data 直接是 id（字符串或数字），或顶层带 id。
	if id := firstID(out, "data", "id", "orderId"); id != "" {
		return id, nil
	}
	return "", fmt.Errorf("未能从 createAndUpdate 响应解析到工单 id")
}

// SuborderPayload is one finding serialized for the SECTS suborder API.
type SuborderPayload struct {
	Name         string
	Level        string
	Asset        string
	Description  string
	Solution     string
	Remark       string
	VulnClassify string
	ScannerTypes string
}

// SuborderCreated is the identity of a platform suborder returned by
// suborder/createAndUpdate. ID is the numeric primary key (used in
// suborderIdList for validation audit) and SubID is the snowflake business id.
type SuborderCreated struct {
	ID    string
	SubID string
}

// AddSuborder writes one finding into an order and returns the created
// suborder identity (ID / SubID may be empty if the platform omitted them).
func (c *Client) AddSuborder(ctx context.Context, orderID string, s SuborderPayload) (SuborderCreated, error) {
	if s.VulnClassify == "" {
		s.VulnClassify = "WEB漏洞"
	}
	if s.ScannerTypes == "" {
		s.ScannerTypes = "自测发现"
	}
	payload := map[string]any{
		"category":         2,
		"name":             s.Name,
		"vulClassify":      s.VulnClassify,
		"level":            s.Level,
		"ip":               s.Asset,
		"assetName":        s.Asset,
		"scannerTypes":     s.ScannerTypes,
		"issueDescription": s.Description,
		"issueSolution":    s.Solution,
		"otherSolution":    "",
		"remark":           s.Remark,
		"filename":         "",
		"id":               "",
		"orderId":          orderID,
		"fileId":           nil,
	}
	out, err := c.post(ctx, "/api/vulAndRegulatoryManual/suborder/createAndUpdate", payload)
	if err != nil {
		return SuborderCreated{}, err
	}
	// 响应文档：data 是入库后的子显差对象（data.id 数字主键、data.subId 业务编号）。
	// 解析不到 id 不算失败：平台已按 code=200 建好子单，调用方只做计数/回退匹配。
	var res SuborderCreated
	if data, ok := out["data"].(map[string]any); ok {
		res.ID = idString(data["id"])
		res.SubID = idString(data["subId"])
	}
	if res.ID == "" {
		res.ID = idString(out["data"])
	}
	if res.ID == "" && res.SubID == "" {
		if data, ok := out["data"].(map[string]any); ok {
			res.ID = firstID(data, "subOrderId", "suborderId")
		}
	}
	return res, nil
}

// RemoteSuborder is one suborder row returned by the verification query.
type RemoteSuborder struct {
	ID     string
	Name   string
	Status string
}

// ListSuborders pages through every suborder of an order.
func (c *Client) ListSuborders(ctx context.Context, orderID string) ([]RemoteSuborder, error) {
	var out []RemoteSuborder
	for page, size := 1, 10; ; page++ {
		body, err := c.post(ctx, "/api/vulAndRegulatoryManual/suborder/getOperationListByOrderId",
			map[string]any{"orderId": orderID, "pageNum": page, "pageSize": size})
		if err != nil {
			return nil, err
		}
		// data 可能是分页对象（list / records / rows + total），也可能直接是数组。
		var items []any
		total := 0
		switch data := body["data"].(type) {
		case map[string]any:
			for _, key := range []string{"list", "records", "rows"} {
				if v, ok := data[key].([]any); ok {
					items = v
					break
				}
			}
			if t, ok := data["total"].(float64); ok {
				total = int(t)
			}
		case []any:
			items = data
		}
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			row := RemoteSuborder{
				ID:   idString(m["id"]),
				Name: fmt.Sprintf("%v", m["name"]),
			}
			if st, ok := m["status"].(string); ok && st != "" {
				row.Status = st
			} else if st := idString(m["status"]); st != "" {
				row.Status = st
			} else if st, ok := m["state"].(string); ok {
				row.Status = st
			}
			out = append(out, row)
		}
		// 短页视为末页；total 已知时必须继续翻页直到收满，否则整页(=pageSize)
		// 恰好装满时会在 total 达成前提前停住，丢失后续页。
		if len(items) < size {
			break
		}
		if total > 0 && len(out) >= total {
			break
		}
		if page > 100 {
			break
		}
	}
	return out, nil
}

// ProcessSuborder is one row returned by getVulSuborderListByProcessId
// (the suborders a system owner submitted for this verification process).
type ProcessSuborder struct {
	ID             string
	SubID          string
	Name           string
	Level          string
	IP             string
	AssetName      string
	VulClassify    string
	VerifyMode     string
	Status         string
	ValidateResult *bool
	OtherSolution  string
}

func stringValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", x)
	}
}

func optionalBool(v any) *bool {
	switch x := v.(type) {
	case bool:
		b := x
		return &b
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1":
			b := true
			return &b
		case "false", "0":
			b := false
			return &b
		}
	case float64:
		b := x != 0
		return &b
	case json.Number:
		if n, err := x.Int64(); err == nil {
			b := n != 0
			return &b
		}
	}
	return nil
}

// ListProcessSuborders fetches all suborders of a verification process
// (getVulSuborderListByProcessId). It asks for a large page and still pages
// through total, so a process with more than one page is not truncated.
func (c *Client) ListProcessSuborders(ctx context.Context, processID string) ([]ProcessSuborder, error) {
	const pageSize = 200
	var out []ProcessSuborder
	for page := 1; ; page++ {
		body, err := c.post(ctx, "/api/vul/suborder/getVulSuborderListByProcessId",
			map[string]any{
				"processId": processID,
				"pageNum":   page,
				"pageSize":  pageSize,
				"tabName":   "process",
			})
		if err != nil {
			return nil, err
		}
		var items []any
		total := 0
		switch data := body["data"].(type) {
		case map[string]any:
			for _, key := range []string{"list", "records", "rows"} {
				if v, ok := data[key].([]any); ok {
					items = v
					break
				}
			}
			if t, ok := data["total"].(float64); ok {
				total = int(t)
			} else if t := idString(data["total"]); t != "" {
				if n, err := strconv.Atoi(t); err == nil {
					total = n
				}
			}
		case []any:
			items = data
		}
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			row := ProcessSuborder{
				ID:             idString(m["id"]),
				SubID:          idString(m["subId"]),
				Name:           stringValue(m["name"]),
				Level:          stringValue(m["level"]),
				IP:             stringValue(m["ip"]),
				AssetName:      stringValue(m["assetName"]),
				VulClassify:    stringValue(m["vulClassify"]),
				VerifyMode:     stringValue(m["verifyMode"]),
				Status:         stringValue(m["status"]),
				OtherSolution:  stringValue(m["otherSolution"]),
				ValidateResult: optionalBool(m["validateResult"]),
			}
			out = append(out, row)
		}
		if len(items) < pageSize {
			break
		}
		if total > 0 && len(out) >= total {
			break
		}
		if page >= 100 {
			break
		}
	}
	return out, nil
}

// AuditProcessOrder submits one suborder's verification result. validateResult
// is a JSON boolean: true = 通过, false = 未通过. Sending numbers (1/2) is
// coerced to true by the platform and marks every suborder as passed.
// validateRemark is HTML, e.g. "<p>已修复</p>".
func (c *Client) AuditProcessOrder(ctx context.Context, processID, suborderID, auditorID string, validateResult bool, validateRemark string) error {
	return c.AuditProcessOrders(ctx, processID, []string{suborderID}, auditorID, validateResult, validateRemark)
}

// AuditProcessOrders submits the same verification result for several
// suborders of one process in a single request. The platform sends one
// notification for the whole request, so callers use this to aggregate
// passing results (and failed groups sharing one remark).
func (c *Client) AuditProcessOrders(ctx context.Context, processID string, suborderIDs []string, auditorID string, validateResult bool, validateRemark string) error {
	pid, err := strconv.ParseInt(strings.TrimSpace(processID), 10, 64)
	if err != nil || pid <= 0 {
		return fmt.Errorf("SECTS processId 非法：%q", processID)
	}
	if len(suborderIDs) == 0 {
		return fmt.Errorf("SECTS 子单 id 列表不能为空")
	}
	sids := make([]int64, 0, len(suborderIDs))
	seen := map[int64]bool{}
	for _, raw := range suborderIDs {
		sid, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || sid <= 0 {
			return fmt.Errorf("SECTS 子单 id 非法：%q", raw)
		}
		if seen[sid] {
			continue
		}
		seen[sid] = true
		sids = append(sids, sid)
	}
	payload := map[string]any{
		"processId":              pid,
		"processIdList":          []int64{pid},
		"auditorId":              strings.TrimSpace(auditorID),
		"suborderIdList":         sids,
		"validateResult":         validateResult,
		"validateRemark":         validateRemark,
		"validateAttachmentName": "",
		"validateAttachmentUrl":  "",
	}
	_, err = c.post(ctx, "/api/vul/process/auditProcessOrder", payload)
	return err
}

// NormName strips all whitespace for the name comparison used by verification.
// Uses unicode.IsSpace to match Python's `re.sub(r"\s+", "", ...)` (which also
// strips full-width / non-breaking spaces the platform may inject).
func NormName(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}
