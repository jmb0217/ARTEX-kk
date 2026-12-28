package sectsync

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const apiVulOrderCreatePath = "/api/v1/order/manual/vulOrderCreate"

// APIClient talks to the SECTS HMAC-authenticated aggregated manual-order API.
// It is intentionally independent from the page-JWT Client.
type APIClient struct {
	baseURL   string
	appID     string
	appSecret string
	http      *http.Client
	now       func() time.Time
	nonce     func() (string, error)
}

// NewAPIClient constructs a client for /api/v1/order/manual/vulOrderCreate.
func NewAPIClient(baseURL, appID, appSecret string) *APIClient {
	return &APIClient{
		baseURL:   strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		appID:     strings.TrimSpace(appID),
		appSecret: strings.TrimSpace(appSecret),
		http:      &http.Client{Timeout: 120 * time.Second},
		now:       time.Now,
		nonce:     randomNonceHex,
	}
}

// APIOrderPayload mirrors the JSON shape used by the aggregated create endpoint.
// Field types follow the server test script: numeric source/priority/level,
// string IDs, and string fileId.
type APIOrderPayload struct {
	Category            int           `json:"category"`
	OrderName           string        `json:"orderName"`
	Source              int           `json:"source"`
	PrincipalID         string        `json:"principalId"`
	Priority            int           `json:"priority"`
	SystemName          string        `json:"systemName"`
	SystemPrincipalID   string        `json:"systemPrincipalId"`
	SystemPrincipalName string        `json:"systemPrincipalName"`
	Remark              string        `json:"remark"`
	AttachmentName      string        `json:"attachmentName"`
	FileID              string        `json:"fileId"`
	CreatorID           string        `json:"creatorId"`
	CreatorName         string        `json:"creatorName"`
	SubOrders           []APISubOrder `json:"subOrders"`
}

// APISubOrder is one finding inside SubOrders.
type APISubOrder struct {
	Name             string `json:"name"`
	VulClassify      string `json:"vulClassify"`
	Level            int    `json:"level"`
	IP               string `json:"ip"`
	AssetName        string `json:"assetName"`
	VulType          string `json:"vulType"`
	ScannerTypes     string `json:"scannerTypes"`
	IssueDescription string `json:"issueDescription"`
	IssueSolution    string `json:"issueSolution"`
	OtherSolution    string `json:"otherSolution"`
	Remark           string `json:"remark"`
	Filename         string `json:"filename"`
	FileID           string `json:"fileId"`
}

// APISubOrderResult is the identity of a suborder returned by the aggregate API.
type APISubOrderResult struct {
	ID    string
	SubID string
	Name  string
}

// APIOrderResult is the parsed response of the aggregate create API.
type APIOrderResult struct {
	OrderID       string
	SubOrderCount int
	Status        string
	SubOrders     []APISubOrderResult
}

// CreateVulOrder signs and sends the aggregated create request. The body bytes
// signed by HMAC are the exact bytes sent over the wire.
func (c *APIClient) CreateVulOrder(ctx context.Context, payload APIOrderPayload) (*APIOrderResult, error) {
	if c.baseURL == "" || c.appID == "" || c.appSecret == "" {
		return nil, fmt.Errorf("SECTS API 配置不完整：api_base_url、api_app_id、api_app_secret 均不能为空")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("序列化 SECTS API 请求失败：%w", err)
	}
	timestamp := strconv.FormatInt(c.now().UnixMilli(), 10)
	nonce, err := c.nonce()
	if err != nil {
		return nil, fmt.Errorf("生成 SECTS API 请求随机数失败：%w", err)
	}
	signature := signAPIBody(c.appID, c.appSecret, timestamp, nonce, body)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+apiVulOrderCreatePath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-AppId", c.appID)
	req.Header.Set("X-Timestamp", timestamp)
	req.Header.Set("X-Nonce", nonce)
	req.Header.Set("X-Signature", signature)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 SECTS API 失败：%w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("读取 SECTS API 响应失败：%w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("SECTS API HTTP %d：%s", resp.StatusCode, truncate(strings.TrimSpace(string(raw)), 300))
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("SECTS API 响应解析失败：%s", truncate(strings.TrimSpace(string(raw)), 300))
	}
	code := stringValue(out["code"])
	if code == "" {
		return nil, fmt.Errorf("SECTS API 响应缺少 code：%s", truncate(strings.TrimSpace(string(raw)), 300))
	}
	if code != "200" && code != "0" {
		msg := strings.TrimSpace(stringValue(out["message"]))
		if msg == "" {
			msg = truncate(strings.TrimSpace(string(raw)), 300)
		}
		return nil, fmt.Errorf("SECTS API 返回错误 code=%s：%s", code, msg)
	}
	return parseAPIOrderResult(out)
}

func signAPIBody(appID, appSecret, timestamp, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	signBase := appID + "\n" + timestamp + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])
	mac := hmac.New(sha256.New, []byte(appSecret))
	_, _ = mac.Write([]byte(signBase))
	return hex.EncodeToString(mac.Sum(nil))
}

func randomNonceHex() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func parseAPIOrderResult(out map[string]any) (*APIOrderResult, error) {
	data, ok := out["data"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("SECTS API 响应 data 格式异常")
	}
	res := &APIOrderResult{
		OrderID: firstID(data, "orderId", "order_id", "orderID", "id"),
		Status:  stringValue(data["status"]),
	}
	if res.OrderID == "" {
		res.OrderID = firstID(out, "orderId", "order_id", "orderID", "id")
	}
	if res.OrderID == "" {
		return nil, fmt.Errorf("SECTS API 响应未能解析到工单 id")
	}
	if n, ok := apiIntValue(data["subOrderCount"]); ok {
		res.SubOrderCount = n
	} else if n, ok := apiIntValue(data["suborderCount"]); ok {
		res.SubOrderCount = n
	} else if n, ok := apiIntValue(data["sub_order_count"]); ok {
		res.SubOrderCount = n
	}
	for _, key := range []string{"subOrders", "suborders", "subOrderList", "list", "records"} {
		arr, ok := data[key].([]any)
		if !ok {
			continue
		}
		res.SubOrders = parseAPISubOrderResults(arr)
		break
	}
	if res.SubOrderCount == 0 && len(res.SubOrders) > 0 {
		res.SubOrderCount = len(res.SubOrders)
	}
	return res, nil
}

func parseAPISubOrderResults(items []any) []APISubOrderResult {
	out := make([]APISubOrderResult, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, APISubOrderResult{
			ID:    firstID(m, "id", "subOrderId", "suborderId"),
			SubID: firstID(m, "subId", "sub_id"),
			Name:  stringValue(m["name"]),
		})
	}
	return out
}

func apiIntValue(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}
