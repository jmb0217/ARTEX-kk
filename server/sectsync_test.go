package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Sectsync 集成测试模仿 core_test.go 的 harness：NewManager + signJWT +
// httptest。没有 PostgreSQL 时整体 skip（与仓库其余 PG 测试口径一致）。
func newSectsyncHarness(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s, s.Handler(), tok
}

func sectsyncDo(t *testing.T, h http.Handler, tok, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var req *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		req = httptest.NewRequest(method, path, bytes.NewReader(b))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// TestSectsyncRoutesRegistered 验证 6 条路由确实挂在 mux 上：无 token 时
// 命中返回 401（requireAuth 拦截），404 说明路由没注册。
func TestSectsyncRoutesRegistered(t *testing.T) {
	_, h, tok := newSectsyncHarness(t)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/sectsync/config"},
		{"PUT", "/api/sectsync/config"},
		{"POST", "/api/sectsync/test"},
		{"POST", "/api/sectsync/push"},
		{"GET", "/api/sectsync/orders"},
		{"POST", "/api/sectsync/orders/1/verify"},
	} {
		var req *http.Request
		if tc.method == "POST" || tc.method == "PUT" {
			req = httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		} else {
			req = httptest.NewRequest(tc.method, tc.path, nil)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusNotFound {
			t.Fatalf("%s %s: route not registered (404)", tc.method, tc.path)
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token: expected 401, got %d", tc.method, tc.path, rec.Code)
		}
		_ = tok
	}
}

func TestSectsyncConfigGetMasksToken(t *testing.T) {
	_, h, tok := newSectsyncHarness(t)
	secret := "sk-1234567890abcdef-last4"
	cfg := map[string]any{
		"enabled":  true,
		"base_url": "https://sectsync.example.com",
		"token":    secret,
		"user_id":  "0042",
		"mode":     "page",
	}
	// 通过 PUT 接口写入，再用 GET 验证掩码——顺带覆盖 PUT 的正常路径。
	code, _ := sectsyncDo(t, h, tok, "PUT", "/api/sectsync/config", cfg)
	if code != 200 {
		t.Fatalf("PUT config: %d", code)
	}
	code, out := sectsyncDo(t, h, tok, "GET", "/api/sectsync/config", nil)
	if code != 200 {
		t.Fatalf("GET config: %d", code)
	}
	if got := out["token_set"]; got != true {
		t.Fatalf("token_set: %v", got)
	}
	body := rawSectsyncBody(t, h, tok, "GET", "/api/sectsync/config")
	if strings.Contains(body, secret) {
		t.Fatalf("GET /api/sectsync/config leaked the plaintext token")
	}
	mask, _ := out["token_mask"].(string)
	if strings.Contains(mask, secret) || !strings.Contains(mask, "…") {
		t.Fatalf("token_mask looks wrong: %q", mask)
	}
	// 明文 token 字段绝不能出现在响应里。
	if _, ok := out["token"]; ok {
		t.Fatalf("response contains a token field")
	}
}

func TestSectsyncPutEmptyTokenKeepsOldValue(t *testing.T) {
	_, h, tok := newSectsyncHarness(t)
	// 先带 token 保存一次。
	code, _ := sectsyncDo(t, h, tok, "PUT", "/api/sectsync/config", map[string]any{
		"enabled":  true,
		"base_url": "https://sectsync.example.com",
		"token":    "sk-abcdef01234567-tail",
		"user_id":  "0042",
		"mode":     "page",
	})
	if code != 200 {
		t.Fatalf("PUT config: %d", code)
	}
	// 再保存一次：token 传空串，必须保留旧值。
	code, _ = sectsyncDo(t, h, tok, "PUT", "/api/sectsync/config", map[string]any{
		"enabled": false,
		"token":   "",
	})
	if code != 200 {
		t.Fatalf("PUT config #2: %d", code)
	}
	code, out := sectsyncDo(t, h, tok, "GET", "/api/sectsync/config", nil)
	if code != 200 {
		t.Fatalf("GET config: %d", code)
	}
	if out["token_set"] != true {
		t.Fatalf("empty token PUT wiped the stored token: %v", out)
	}
	mask, _ := out["token_mask"].(string)
	if !strings.HasPrefix(mask, "sk-ab") {
		t.Fatalf("token changed unexpectedly, mask=%q", mask)
	}
	if out["enabled"] != false {
		t.Fatalf("enabled not updated: %v", out)
	}
}

func TestSectsyncPutRejectsBadModeAndBaseURL(t *testing.T) {
	_, h, tok := newSectsyncHarness(t)
	code, out := sectsyncDo(t, h, tok, "PUT", "/api/sectsync/config", map[string]any{
		"mode": "graphql",
	})
	if code != 400 {
		t.Fatalf("bad mode: expected 400, got %d (%v)", code, out)
	}
	code, out = sectsyncDo(t, h, tok, "PUT", "/api/sectsync/config", map[string]any{
		"base_url": "ftp://sectsync.example.com",
	})
	if code != 400 {
		t.Fatalf("bad base_url: expected 400, got %d (%v)", code, out)
	}
}

// TestSectsyncPushWithoutConfig 未配置/未启用时 push 必须 400 且带中文说明，
// 且绝不发起任何平台请求。
func TestSectsyncPushWithoutConfig(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, _ := signJWT(s.jwtKey)

	// 需要一个真实任务 id：走 db 层 CreateTask（裸 INSERT 缺 exploration 等必填列）。
	task, err := m.PG().CreateTask("sectsync-push-test", "sectsync-push-test", nil, 0, 0)
	if err != nil {
		t.Fatalf("seed task: %v", err)
	}
	t.Cleanup(func() { _ = m.PG().DeleteTask(task.ID) })
	taskID := task.ID

	code, out := sectsyncDo(t, h, tok, "POST", "/api/sectsync/push", map[string]any{"task_id": taskID})
	if code != 400 {
		t.Fatalf("push without config: expected 400, got %d (%v)", code, out)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "SECTS") {
		t.Fatalf("error message not actionable: %q", msg)
	}
}

// TestSectsyncPushMissingTask 配置齐了但任务不存在 → 404。
func TestSectsyncPushMissingTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, _ := signJWT(s.jwtKey)
	if err := m.PG().SetSetting(db.SettingSectsyncConfig, `{"enabled":true,"base_url":"http://127.0.0.1:1","token":"tok","user_id":"1","mode":"page"}`); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	code, _ := sectsyncDo(t, h, tok, "POST", "/api/sectsync/push", map[string]any{"task_id": 999999})
	if code != 404 {
		t.Fatalf("push unknown task: expected 404, got %d", code)
	}
}

// TestSectsyncOrdersListEmpty 列表接口对空库返回 200 + {orders: []}。
func TestSectsyncOrdersListEmpty(t *testing.T) {
	_, h, tok := newSectsyncHarness(t)
	code, _ := sectsyncDo(t, h, tok, "GET", "/api/sectsync/orders", nil)
	if code != 200 {
		t.Fatalf("list orders: %d", code)
	}
	body := rawSectsyncBody(t, h, tok, "GET", "/api/sectsync/orders")
	var out struct {
		Orders []any `json:"orders"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Orders == nil {
		t.Fatalf("expected JSON object with orders array, got %s", body)
	}
}

func rawSectsyncBody(t *testing.T, h http.Handler, tok, method, path string) string {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Body.String()
}
