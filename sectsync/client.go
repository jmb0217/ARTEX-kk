package sectsync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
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

// Config is the page-mode integration profile stored in ARTEX settings.
type Config struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"base_url"`
	Token   string `json:"token,omitempty"`   // never serialized back to the UI
	UserID  string `json:"user_id"`           // 工号
	Mode    string `json:"mode"`              // "page" (JWT) now; "api" reserved
	APIKey  string `json:"api_key,omitempty"` // reserved for the backend-API gate
}

// Client talks to the SECTS page API. Create one per request burst.
type Client struct {
	base   string
	token  string
	cookie string
	http   *http.Client
}

var whitespaceNormRe = regexp.MustCompile(`\s+`)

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
	switch data := out["data"].(type) {
	case map[string]any:
		if id, _ := data["id"].(string); id != "" {
			return id, nil
		}
		if id, _ := data["orderId"].(string); id != "" {
			return id, nil
		}
	case string:
		if data != "" {
			return data, nil
		}
	}
	if id, _ := out["id"].(string); id != "" {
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

// AddSuborder writes one finding into an order and returns the suborder id.
func (c *Client) AddSuborder(ctx context.Context, orderID string, s SuborderPayload) (string, error) {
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
		return "", err
	}
	if id, _ := out["data"].(string); id != "" {
		return id, nil
	}
	return "", nil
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
		data, _ := body["data"].(map[string]any)
		var items []any
		switch v := data["list"].(type) {
		case []any:
			items = v
		default:
			if v, ok := data["records"].([]any); ok {
				items = v
			}
		}
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			row := RemoteSuborder{
				ID:   fmt.Sprintf("%v", m["id"]),
				Name: fmt.Sprintf("%v", m["name"]),
			}
			if st, ok := m["status"].(string); ok {
				row.Status = st
			} else if st, ok := m["state"].(string); ok {
				row.Status = st
			}
			out = append(out, row)
		}
		total := 0
		if t, ok := data["total"].(float64); ok {
			total = int(t)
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

// NormName strips all whitespace for the name comparison used by verification.
func NormName(s string) string { return whitespaceNormRe.ReplaceAllString(s, "") }
