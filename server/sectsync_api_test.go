package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSectsyncAPISubOrderMatchesSkillMapping(t *testing.T) {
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
	f := &db.DBFinding{
		ID:        5,
		Severity:  "critical",
		Name:      "订单越权读取",
		VulnClass: "越权访问",
		Report:    string(report),
	}
	sub := sectsyncAPISubOrder(f, "example.com", "")
	if sub.Name != "[CRITICAL] 订单越权读取" || sub.Level != 1 {
		t.Errorf("identity/level wrong: name=%q level=%d", sub.Name, sub.Level)
	}
	if sub.IP != "example.com" || sub.AssetName != "example.com" {
		t.Errorf("asset fields wrong: ip=%q assetName=%q", sub.IP, sub.AssetName)
	}
	if sub.VulClassify != "WEB漏洞" || sub.ScannerTypes != "自测发现" {
		t.Errorf("classify fields wrong: vulClassify=%q scannerTypes=%q", sub.VulClassify, sub.ScannerTypes)
	}
	if sub.IssueDescription != want["description"] {
		t.Errorf("issueDescription mismatch")
	}
	if sub.IssueSolution != want["solution"] {
		t.Errorf("issueSolution mismatch")
	}
	if sub.Remark != want["remark"] {
		t.Errorf("remark mismatch")
	}

	withNotes := sectsyncAPISubOrder(f, "example.com", "任务备注")
	if !strings.HasPrefix(withNotes.Remark, "任务备注\n\n") || !strings.Contains(withNotes.Remark, "【PoC】") {
		t.Errorf("notes/poc remark wrong: %q", withNotes.Remark)
	}
}

func TestSectsyncAPIPriorityMapping(t *testing.T) {
	findings := []*db.DBFinding{{Severity: "critical"}, {Severity: "low"}}
	if got := sectsyncAPIPriority("1", findings); got != 1 {
		t.Errorf("explicit priority = %d, want 1", got)
	}
	if got := sectsyncAPIPriority("", findings); got != 2 {
		t.Errorf("derived priority = %d, want 2", got)
	}
	if got := sectsyncAPIPriority("bad", findings); got != 2 {
		t.Errorf("fallback derived priority = %d, want 2", got)
	}
}

func TestSectsyncAPIConfigMasksSecret(t *testing.T) {
	_, h, tok := newSectsyncHarness(t)
	secret := "api-secret-1234567890-tail"
	code, out := sectsyncDo(t, h, tok, "PUT", "/api/sectsync/config", map[string]any{
		"enabled":        true,
		"mode":           "api",
		"api_base_url":   "http://10.0.0.1:30118",
		"api_app_id":     "S-TEST",
		"api_app_secret": secret,
		"creator_id":     "23001056",
		"creator_name":   "下发者",
	})
	if code != 200 {
		t.Fatalf("PUT config: %d %v", code, out)
	}
	code, out = sectsyncDo(t, h, tok, "GET", "/api/sectsync/config", nil)
	if code != 200 {
		t.Fatalf("GET config: %d", code)
	}
	if out["api_app_secret_set"] != true {
		t.Fatalf("api_app_secret_set = %v", out["api_app_secret_set"])
	}
	if out["creator_id"] != "23001056" || out["creator_name"] != "下发者" {
		t.Fatalf("creator fields wrong: %v", out)
	}
	raw := rawSectsyncBody(t, h, tok, "GET", "/api/sectsync/config")
	if strings.Contains(raw, secret) {
		t.Fatalf("GET /api/sectsync/config leaked the plaintext app secret")
	}
	if _, ok := out["api_app_secret"]; ok {
		t.Fatalf("response contains raw api_app_secret field")
	}
	mask, _ := out["api_app_secret_mask"].(string)
	if mask == "" || strings.Contains(mask, secret) {
		t.Fatalf("api_app_secret_mask looks wrong: %q", mask)
	}

	// Empty secret on a later save must keep the old secret.
	code, _ = sectsyncDo(t, h, tok, "PUT", "/api/sectsync/config", map[string]any{
		"mode":           "api",
		"api_app_secret": "",
		"creator_name":   "新名字",
	})
	if code != 200 {
		t.Fatalf("PUT config #2: %d", code)
	}
	code, out = sectsyncDo(t, h, tok, "GET", "/api/sectsync/config", nil)
	if code != 200 || out["api_app_secret_set"] != true || out["creator_name"] != "新名字" {
		t.Fatalf("second save did not preserve secret: %v", out)
	}

	// API mode config check uses the page-entered creatorId and does not require a JWT token.
	code, out = sectsyncDo(t, h, tok, "POST", "/api/sectsync/test", map[string]any{})
	if code != 200 || out["ok"] != true || out["user_id"] != "23001056" {
		t.Fatalf("API mode config check: %d %v", code, out)
	}
}
