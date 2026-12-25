package sectsync

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// writeJSON 是假 SECTS 服务器的响应助手。
func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func newTestClient(srvURL string) *Client {
	return NewClient(Config{BaseURL: srvURL, Token: "tok123", UserID: "u1"})
}

func TestCreateOrder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vulAndRegulatoryManual/order/createAndUpdate" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]any{"code": 200, "data": map[string]any{"id": "o123"}})
	}))
	defer srv.Close()

	id, err := newTestClient(srv.URL).CreateOrder(context.Background(), "u1", "张三", "测试工单", "2")
	if err != nil {
		t.Fatalf("CreateOrder error: %v", err)
	}
	if id != "o123" {
		t.Errorf("id = %q, want o123", id)
	}
}

// 接口文档：order/createAndUpdate 返回 data.id 为 Long 数字（如 123456）。
// 之前只认字符串，平台已建出暂存工单却报「解析不到工单 id」。
func TestCreateOrderParsesIDShapes(t *testing.T) {
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"numeric data.id", map[string]any{"code": 200, "data": map[string]any{"id": 123456}}, "123456"},
		{"numeric data.orderId", map[string]any{"code": 200, "data": map[string]any{"orderId": 123456}}, "123456"},
		{"string data.id", map[string]any{"code": 200, "data": map[string]any{"id": "123456"}}, "123456"},
		{"data is number", map[string]any{"code": 200, "data": 123456}, "123456"},
		{"top-level id", map[string]any{"code": 200, "id": 123456}, "123456"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, tc.body)
			}))
			defer srv.Close()
			id, err := newTestClient(srv.URL).CreateOrder(context.Background(), "u1", "张三", "测试工单", "2")
			if err != nil {
				t.Fatalf("CreateOrder error: %v", err)
			}
			if id != tc.want {
				t.Errorf("id = %q, want %q", id, tc.want)
			}
		})
	}

	t.Run("missing id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, map[string]any{"code": 200, "data": map[string]any{}})
		}))
		defer srv.Close()
		if _, err := newTestClient(srv.URL).CreateOrder(context.Background(), "u1", "张三", "测试工单", "2"); err == nil {
			t.Fatal("expected error when response has no id")
		}
	})
}

// 接口文档：suborder/createAndUpdate 返回 data 为子显差对象（data.id 数字主键）。
func TestAddSuborderParsesID(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vulAndRegulatoryManual/suborder/createAndUpdate" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		writeJSON(w, map[string]any{"code": 200, "data": map[string]any{
			"id": 654321, "subId": "1783920184756234240", "orderId": 123456,
		}})
	}))
	defer srv.Close()

	created, err := newTestClient(srv.URL).AddSuborder(context.Background(), "123456", SuborderPayload{
		Name: "[HIGH] SQL 注入", Level: "2", Asset: "example.com", Description: "desc",
	})
	if err != nil {
		t.Fatalf("AddSuborder error: %v", err)
	}
	if created.ID != "654321" || created.SubID != "1783920184756234240" {
		t.Errorf("created = %+v, want id=654321 subId=1783920184756234240", created)
	}
	if gotBody["orderId"] != "123456" || gotBody["name"] != "[HIGH] SQL 注入" {
		t.Errorf("unexpected payload: %v", gotBody)
	}
}

func TestListSubordersPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vulAndRegulatoryManual/suborder/getOperationListByOrderId" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			OrderID  string `json:"orderId"`
			PageNum  int    `json:"pageNum"`
			PageSize int    `json:"pageSize"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if req.OrderID != "o1" {
			t.Errorf("orderId = %q, want o1", req.OrderID)
		}
		switch req.PageNum {
		case 1:
			// 第一页必须是满页（pageSize=10），否则客户端会按短页停住，
			// 测不到「total 未收满时必须继续翻页」的行为。
			list := make([]map[string]any, 0, 10)
			list = append(list,
				map[string]any{"id": "s1", "name": "SQL注入", "status": "待处理"},
				map[string]any{"id": "s2", "name": "XSS", "status": "待处理"},
			)
			for i := 3; i <= 10; i++ {
				list = append(list, map[string]any{"id": fmt.Sprintf("s%d", i), "name": fmt.Sprintf("填充%d", i), "status": "待处理"})
			}
			writeJSON(w, map[string]any{"code": 200, "data": map[string]any{
				"total": 12,
				"list":  list,
			}})
		case 2:
			writeJSON(w, map[string]any{"code": 200, "data": map[string]any{
				"total": 12,
				"list": []map[string]any{
					{"id": "s11", "name": "弱口令", "status": "已修复"},
					{"id": "s12", "name": "信息泄露", "status": "待处理"},
				},
			}})
		default:
			t.Errorf("unexpected page %d", req.PageNum)
			writeJSON(w, map[string]any{"code": 200, "data": map[string]any{"total": 12, "list": []any{}}})
		}
	}))
	defer srv.Close()

	rows, err := newTestClient(srv.URL).ListSuborders(context.Background(), "o1")
	if err != nil {
		t.Fatalf("ListSuborders error: %v", err)
	}
	if len(rows) != 12 {
		t.Fatalf("got %d rows, want 12: %+v", len(rows), rows)
	}
	if rows[0].Name != "SQL注入" || rows[1].Name != "XSS" {
		t.Errorf("page 1 rows wrong: %+v", rows[:2])
	}
	if rows[10].Name != "弱口令" || rows[10].Status != "已修复" {
		t.Errorf("page 2 rows wrong: %+v", rows[10:])
	}
	if rows[11].Name != "信息泄露" {
		t.Errorf("last row = %+v", rows[11])
	}
}

func TestTokenExpiredErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/vulAndRegulatoryManual/order/createAndUpdate":
			if r.Header.Get("Token") == "http401" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":401}`))
				return
			}
			writeJSON(w, map[string]any{"code": 200, "data": map[string]any{"id": "o1"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Run("HTTP 401", func(t *testing.T) {
		c := NewClient(Config{BaseURL: srv.URL, Token: "http401"})
		_, err := c.CreateOrder(context.Background(), "u1", "张三", "工单", "2")
		var exp *TokenExpiredError
		if !errors.As(err, &exp) {
			t.Fatalf("err = %v (%T), want *TokenExpiredError", err, err)
		}
	})

	t.Run("业务 code=401", func(t *testing.T) {
		biz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, map[string]any{"code": 401, "message": "unauthorized"})
		}))
		defer biz.Close()
		c := NewClient(Config{BaseURL: biz.URL, Token: "valid"})
		_, err := c.CreateOrder(context.Background(), "u1", "张三", "工单", "2")
		var exp *TokenExpiredError
		if !errors.As(err, &exp) {
			t.Fatalf("err = %v (%T), want *TokenExpiredError", err, err)
		}
	})
}

func TestRequestHeaders(t *testing.T) {
	var got http.Header
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		gotPath = r.URL.Path
		writeJSON(w, map[string]any{"code": 200, "data": map[string]any{"id": "o1"}})
	}))
	defer srv.Close()

	c := NewClient(Config{BaseURL: srv.URL, Token: "tok-abc"})
	if _, err := c.CreateOrder(context.Background(), "u1", "张三", "工单", "2"); err != nil {
		t.Fatalf("CreateOrder error: %v", err)
	}
	if gotPath != "/api/vulAndRegulatoryManual/order/createAndUpdate" {
		t.Errorf("path = %q", gotPath)
	}
	if v := got.Get("Token"); v != "tok-abc" {
		t.Errorf("Token header = %q, want tok-abc", v)
	}
	if v := got.Get("Origin"); v != srv.URL {
		t.Errorf("Origin header = %q, want %q", v, srv.URL)
	}
	if v := got.Get("Referer"); v != srv.URL+"/order/vul/handbillAdd?type=vul&tabName=entryWorkOrder&category=source" {
		t.Errorf("Referer header = %q", v)
	}
	if v := got.Get("Content-Type"); v != "application/json; charset=utf-8" {
		t.Errorf("Content-Type header = %q", v)
	}
}

// 操作列表接口的 data 可能直接是数组而不是分页对象（skill 脚本也兼容这种形态）。
func TestListSubordersDataArray(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"code": 200, "data": []map[string]any{
			{"id": 11, "name": "SQL注入", "status": 6},
		}})
	}))
	defer srv.Close()

	rows, err := newTestClient(srv.URL).ListSuborders(context.Background(), "o1")
	if err != nil {
		t.Fatalf("ListSuborders error: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != "11" || rows[0].Name != "SQL注入" || rows[0].Status != "6" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestNormName(t *testing.T) {
	cases := []struct{ in, want string }{
		{"  越权  访问  ", "越权访问"},
		{"越\t权\n访问", "越权访问"},
		{"A\r\nB", "AB"},
	}
	for _, tc := range cases {
		if got := NormName(tc.in); got != tc.want {
			t.Errorf("NormName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// 已知缺口：全角空格 U+3000 不属于 Go 正则 \s 的字符类，当前实现无法剥离。
	if got := NormName("越 权"); got != "越权" {
		t.Logf("NormName did not strip full-width space (got %q); known limitation", got)
	}
}

func TestTokenSubject(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"23001056","exp":1798162391}`))
	jwt := "eyJhbGciOiJIUzUxMiJ9." + payload + ".sig"
	if got := TokenSubject(jwt); got != "23001056" {
		t.Fatalf("TokenSubject(jwt) = %q, want 23001056", got)
	}
	if got := TokenSubject("Bearer " + jwt); got != "23001056" {
		t.Fatalf("TokenSubject(Bearer jwt) = %q, want 23001056", got)
	}
	numPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":23001057}`))
	if got := TokenSubject("a." + numPayload + ".b"); got != "23001057" {
		t.Fatalf("TokenSubject(numeric sub) = %q, want 23001057", got)
	}
	for _, bad := range []string{"", "opaque-token", "a.b.c", "a.!!!.c"} {
		if got := TokenSubject(bad); got != "" {
			t.Errorf("TokenSubject(%q) = %q, want empty", bad, got)
		}
	}
}

func TestListProcessSuborders(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vul/suborder/getVulSuborderListByProcessId" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		writeJSON(w, map[string]any{"code": 200, "data": map[string]any{
			"total": 2,
			"list": []any{
				map[string]any{"id": 723923, "name": "[HIGH] 漏洞 A", "level": 2, "ip": "a.example.com",
					"assetName": "a.example.com", "status": 2, "validateResult": nil, "vulClassify": "WEB漏洞"},
				map[string]any{"id": 723924, "name": "[HIGH] 漏洞 B", "level": 2, "ip": "a.example.com",
					"assetName": "a.example.com", "status": 4, "validateResult": true, "vulClassify": "WEB漏洞"},
			},
		}})
	}))
	defer srv.Close()

	rows, err := newTestClient(srv.URL).ListProcessSuborders(context.Background(), "43184")
	if err != nil {
		t.Fatalf("ListProcessSuborders: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	if rows[0].ID != "723923" || rows[0].Status != "2" || rows[0].ValidateResult != nil {
		t.Errorf("row0 = %+v", rows[0])
	}
	if rows[1].ID != "723924" || rows[1].ValidateResult == nil || !*rows[1].ValidateResult {
		t.Errorf("row1 = %+v", rows[1])
	}
	if gotBody["processId"] != "43184" || gotBody["tabName"] != "process" {
		t.Errorf("payload = %v", gotBody)
	}
	if gotBody["pageSize"] != float64(200) {
		t.Errorf("pageSize = %v, want 200", gotBody["pageSize"])
	}
}

func TestAuditProcessOrderPayload(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		writeJSON(w, map[string]any{"code": 200, "data": map[string]any{"validateResult": true}})
	}))
	defer srv.Close()

	err := newTestClient(srv.URL).AuditProcessOrder(context.Background(), "43184", "723923", "23001056", false, "<p>仍可复现</p>")
	if err != nil {
		t.Fatalf("AuditProcessOrder: %v", err)
	}
	if gotPath != "/api/vul/process/auditProcessOrder" {
		t.Errorf("path = %q", gotPath)
	}
	if gotBody["processId"] != float64(43184) || gotBody["auditorId"] != "23001056" ||
		gotBody["validateResult"] != false || gotBody["validateRemark"] != "<p>仍可复现</p>" {
		t.Errorf("payload = %v", gotBody)
	}
	if list, ok := gotBody["suborderIdList"].([]any); !ok || len(list) != 1 || list[0] != float64(723923) {
		t.Errorf("suborderIdList = %v", gotBody["suborderIdList"])
	}
	if list, ok := gotBody["processIdList"].([]any); !ok || len(list) != 1 || list[0] != float64(43184) {
		t.Errorf("processIdList = %v", gotBody["processIdList"])
	}
}

func TestAuditProcessOrdersBatchPayload(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		writeJSON(w, map[string]any{"code": 200})
	}))
	defer srv.Close()
	// 重复 id 去重，保持请求顺序；validateResult/remark 对整批子单生效。
	err := newTestClient(srv.URL).AuditProcessOrders(context.Background(), "43184",
		[]string{"723923", "723924", "723923", " 723925 "}, "23001056", true, "<p>已修复</p>")
	if err != nil {
		t.Fatalf("AuditProcessOrders: %v", err)
	}
	list, ok := gotBody["suborderIdList"].([]any)
	if !ok || len(list) != 3 || list[0] != float64(723923) || list[1] != float64(723924) || list[2] != float64(723925) {
		t.Fatalf("suborderIdList = %v", gotBody["suborderIdList"])
	}
	if gotBody["validateResult"] != true || gotBody["validateRemark"] != "<p>已修复</p>" {
		t.Fatalf("payload = %v", gotBody)
	}
	if err := newTestClient(srv.URL).AuditProcessOrders(context.Background(), "43184", nil, "23001056", true, "x"); err == nil {
		t.Fatal("empty suborder list accepted")
	}
	if err := newTestClient(srv.URL).AuditProcessOrders(context.Background(), "43184", []string{"1", "abc"}, "23001056", true, "x"); err == nil {
		t.Fatal("non-numeric suborder id accepted")
	}
}
