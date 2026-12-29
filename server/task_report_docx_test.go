package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func TestBuildReportScopeRows(t *testing.T) {
	rows := []db.TaskScope{
		{Kind: "company", CompanyName: "示例集团", Reason: "授权主体"},
		{Kind: "root_domain", Domain: "example.com"},
		{Kind: "subdomain", Domain: "shop.example.com", Reason: "商城系统"},
		{Kind: "ip", Net: "10.0.0.1/32"},
		{Kind: "cidr", Net: "10.0.0.0/24", Reason: "内网网段"},
		{Kind: "icp", Value: "示例ICP备00000000号"},
		{Kind: "keyword", Value: "示例商城"},
		{Kind: "root_domain", Domain: "example.com"}, // duplicate
	}
	got := buildReportScopeRows(rows)
	if len(got) != 7 {
		t.Fatalf("rows = %d, want 7: %+v", len(got), got)
	}
	byName := map[string]string{}
	for _, r := range got {
		byName[r.Name] = r.Description
	}
	if byName["示例集团"] != "授权主体" {
		t.Errorf("company description = %q", byName["示例集团"])
	}
	if byName["example.com"] != "主域名" {
		t.Errorf("root domain description = %q", byName["example.com"])
	}
	if byName["shop.example.com"] != "商城系统" {
		t.Errorf("subdomain description = %q", byName["shop.example.com"])
	}
	if byName["10.0.0.0/24"] != "内网网段" {
		t.Errorf("cidr description = %q", byName["10.0.0.0/24"])
	}
}

func TestReportProjectNameFallbacks(t *testing.T) {
	port := 8080
	asset := map[int64]*db.Asset{1: {ID: 1, Type: "url", URL: "http://shop.example.com", Domain: "shop.example.com", Port: &port}}
	scope := []report.DocxScopeRow{{Name: "scope.example.com", Description: "主域名"}}
	findings := []*db.DBFinding{{ID: 1, AssetIDs: []int64{1}}}

	if got := reportProjectName(&Task{Name: "任务名", Description: "描述"}, "显式项目", scope, findings, asset); got != "显式项目" {
		t.Errorf("explicit = %q", got)
	}
	if got := reportProjectName(&Task{Name: "任务名", Description: "描述"}, "", scope, findings, asset); got != "任务名" {
		t.Errorf("task name = %q", got)
	}
	if got := reportProjectName(&Task{Description: "描述"}, "", scope, findings, asset); got != "scope.example.com" {
		t.Errorf("scope fallback = %q", got)
	}
	if got := reportProjectName(&Task{Description: "描述"}, "", nil, findings, asset); got != "http://shop.example.com" {
		t.Errorf("asset fallback = %q", got)
	}
	if got := reportProjectName(&Task{Description: "第一行\n第二行"}, "", nil, nil, nil); got != "第一行" {
		t.Errorf("description fallback = %q", got)
	}
}

func TestDocxReportFilename(t *testing.T) {
	now := time.Date(2026, 12, 25, 15, 4, 5, 0, time.Local)
	got := docxReportFilename("XX商城/系统:A?", now)
	if strings.ContainsAny(got, `/\:*?"<>|`) {
		t.Fatalf("filename contains unsafe chars: %q", got)
	}
	if !strings.Contains(got, "XX商城-系统-A") || !strings.HasSuffix(got, "20261225-150405.docx") {
		t.Fatalf("unexpected filename: %q", got)
	}
}
