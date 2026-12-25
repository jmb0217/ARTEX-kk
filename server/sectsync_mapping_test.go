package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sectsync"
)

func TestSectsyncOrderName(t *testing.T) {
	cases := map[string]string{
		"example.com":     "example.com系统存在安全漏洞",
		"a.com, b.com":    "a.com系统存在安全漏洞",
		"120.24.39.16":    "120.24.39.16系统存在安全漏洞",
		"  example.com  ": "example.com系统存在安全漏洞",
		"":                "系统存在安全漏洞",
		"  ,  ":           "系统存在安全漏洞",
	}
	for in, want := range cases {
		if got := sectsyncOrderName(in); got != want {
			t.Errorf("sectsyncOrderName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSectsyncDerivePriority(t *testing.T) {
	mk := func(sevs ...string) []*db.DBFinding {
		out := make([]*db.DBFinding, 0, len(sevs))
		for _, s := range sevs {
			out = append(out, &db.DBFinding{Severity: s})
		}
		return out
	}
	cases := []struct {
		name     string
		findings []*db.DBFinding
		want     string
	}{
		{"无漏洞默认中危", nil, "3"},
		{"单个严重→高危", mk("critical"), "2"},
		{"三个高危→高危", mk("high", "high", "high"), "2"},
		{"两个高危→中危", mk("high", "high", "medium"), "3"},
		{"仅中低危→中危", mk("medium", "low", "low", "low"), "3"},
	}
	for _, tc := range cases {
		if got := sectsyncDerivePriority(tc.findings); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestSectsyncSuborderPayloadMatchesSkill 用 mock SECTS 校验子单请求体：
// 资产非空且为域名、字段映射与 skill 脚本输出一致、推送说明放在 remark 最前。
func TestSectsyncSuborderPayloadMatchesSkill(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("..", "sectsync", "testdata", "sample_report.md"))
	if err != nil {
		t.Fatalf("read report fixture: %v", err)
	}
	wantRaw, err := os.ReadFile(filepath.Join("..", "sectsync", "testdata", "sample_report_expected.json"))
	if err != nil {
		t.Fatalf("read expected fixture: %v", err)
	}
	var want map[string]string
	if err := json.Unmarshal(wantRaw, &want); err != nil {
		t.Fatalf("parse expected fixture: %v", err)
	}

	var (
		mu       sync.Mutex
		payloads []map[string]any
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vulAndRegulatoryManual/suborder/createAndUpdate" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		mu.Lock()
		payloads = append(payloads, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"message":"ok","data":{"id":101,"subId":"S-101"}}`))
	}))
	defer ts.Close()

	client := sectsync.NewClient(sectsync.Config{BaseURL: ts.URL, Token: "test-token"})
	s := &Server{}
	row := &db.SectsyncOrder{OrderID: "123"}
	f := &db.DBFinding{
		ID:        5,
		Severity:  "critical",
		Name:      "订单越权读取",
		VulnClass: "越权访问",
		Report:    string(report),
	}

	if _, err := s.sectsyncAddFindingSuborder(context.Background(), client, row, f, "example.com", ""); err != nil {
		t.Fatalf("suborder without notes: %v", err)
	}
	if _, err := s.sectsyncAddFindingSuborder(context.Background(), client, row, f, "example.com", "任务备注"); err != nil {
		t.Fatalf("suborder with notes: %v", err)
	}
	if len(payloads) != 2 {
		t.Fatalf("expected 2 suborder payloads, got %d", len(payloads))
	}

	p := payloads[0]
	if p["ip"] != "example.com" || p["assetName"] != "example.com" {
		t.Errorf("asset fields = ip:%v assetName:%v, want example.com", p["ip"], p["assetName"])
	}
	if p["orderId"] != "123" || p["name"] != "[CRITICAL] 订单越权读取" || p["level"] != "1" {
		t.Errorf("identity fields wrong: name=%v level=%v orderId=%v", p["name"], p["level"], p["orderId"])
	}
	if p["vulClassify"] != "WEB漏洞" || p["scannerTypes"] != "自测发现" {
		t.Errorf("classify fields wrong: vulClassify=%v scannerTypes=%v", p["vulClassify"], p["scannerTypes"])
	}
	if p["issueDescription"] != want["description"] {
		t.Errorf("issueDescription mismatch\n got: %q\nwant: %q", p["issueDescription"], want["description"])
	}
	if p["issueSolution"] != want["solution"] {
		t.Errorf("issueSolution mismatch\n got: %q\nwant: %q", p["issueSolution"], want["solution"])
	}
	if p["remark"] != want["remark"] {
		t.Errorf("remark mismatch\n got: %q\nwant: %q", p["remark"], want["remark"])
	}

	p2 := payloads[1]
	remark, _ := p2["remark"].(string)
	if !strings.HasPrefix(remark, "任务备注\n\n") {
		t.Errorf("notes not prefixed in remark: %q", remark)
	}
	if !strings.Contains(remark, "【PoC】") {
		t.Errorf("PoC chapter missing after notes: %q", remark)
	}
}

// TestSectsyncExcludedStatuses 锁定不推送状态口径：已修复、忽略、误报、重复、
// 风险接受都不进待推送列表/不可推送；待处理、处理中、已确认、已处理可推。
func TestSectsyncExcludedStatuses(t *testing.T) {
	for _, st := range []string{
		db.FindingFixed, db.FindingIgnored, db.FindingFalsePositive,
		db.FindingDuplicate, db.FindingRiskAccepted,
	} {
		if !sectsyncExcludedStatuses[st] {
			t.Errorf("status %q should be excluded from push", st)
		}
	}
	for _, st := range []string{
		db.FindingPending, db.FindingInProgress, db.FindingConfirmed, db.FindingResolved,
	} {
		if sectsyncExcludedStatuses[st] {
			t.Errorf("status %q should remain pushable", st)
		}
	}
}

func TestSectsyncCleanDomain(t *testing.T) {
	cases := map[string]string{
		"qysoss.haier.net":                   "qysoss.haier.net",
		"qysoss.haier.net（契约锁）":              "qysoss.haier.net",
		"qysoss.haier.net（契约锁":               "qysoss.haier.net",
		" qysoss.haier.net 契约锁 ":             "qysoss.haier.net",
		"qysoss.haier.net-契约锁":               "qysoss.haier.net",
		"QYSOSS.HAIER.NET.":                  "qysoss.haier.net",
		"https://A.Example.com:8443/a/b?q=1": "a.example.com",
		"http://host.example.com/x":          "host.example.com",
		"host.example.com:8080":              "host.example.com",
		"host.example.com/path":              "host.example.com",
		"10.0.0.5/24":                        "10.0.0.5",
		"[2001:db8::1]:443":                  "2001:db8::1",
		"2001:db8::1":                        "2001:db8::1",
		"（无域名）":                              "",
		"":                                   "",
	}
	for in, want := range cases {
		if got := sectsyncCleanDomain(in); got != want {
			t.Errorf("sectsyncCleanDomain(%q) = %q, want %q", in, got, want)
		}
	}
	if got := sectsyncCleanDomainList("qysoss.haier.net, qysoss.haier.net（契约锁）"); got != "qysoss.haier.net" {
		t.Errorf("clean list/dedupe = %q", got)
	}
	if got := sectsyncCleanDomainList("a.example.com, b.example.com"); got != "a.example.com, b.example.com" {
		t.Errorf("distinct domains = %q", got)
	}
	if got := sectsyncAssetDomain(&db.Asset{Domain: "qysoss.haier.net（契约锁）"}); got != "qysoss.haier.net" {
		t.Errorf("asset domain = %q", got)
	}
	if got := sectsyncOrderName("qysoss.haier.net（契约锁）, qysoss.haier.net"); got != "qysoss.haier.net系统存在安全漏洞" {
		t.Errorf("order name = %q", got)
	}
}
