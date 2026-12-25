package report

import (
	"archive/zip"
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func unzipParts(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		out[f.Name] = b
	}
	return out
}

func visibleDocText(doc []byte) string {
	re := regexp.MustCompile(`<w:t[^>]*>(.*?)</w:t>`)
	var b strings.Builder
	for _, m := range re.FindAllStringSubmatch(string(doc), -1) {
		b.WriteString(m[1])
	}
	return b.String()
}

func joinBlocks(blocks []docxBlock) string {
	var parts []string
	for _, b := range blocks {
		parts = append(parts, b.Text)
	}
	return strings.Join(parts, "\n")
}

func TestTaskReportDocxFillsTemplateAndPreservesParts(t *testing.T) {
	created := time.Date(2026, 12, 20, 10, 0, 0, 0, time.Local)
	reportDate := time.Date(2026, 12, 25, 15, 30, 0, 0, time.Local)
	assets := map[int64]*db.Asset{
		1: {ID: 1, Type: "url", URL: "http://shop.example.com"},
		2: {ID: 2, Type: "domain", Domain: "shop.example.com"},
	}
	findings := []*db.DBFinding{
		{
			ID: 1, VulnClass: "SQL注入", Name: "搜索接口 SQL 注入", Severity: "critical", Status: db.FindingPending,
			Summary: "search 接口存在注入", AssetIDs: []int64{1}, CreatedAt: created.Add(2 * time.Hour),
			Report: "## 概述\n\n搜索接口存在 SQL 注入。\n\n## 影响与危害\n\n可读取全库数据。\n\n## 复现步骤\n\n### 步骤 1：确认注入\n\n```bash\ncurl 'http://shop.example.com/search?orderby=id'\n```\n\n## 证据\n\n响应长度存在差异。\n\n## PoC\n\n```bash\nsqlmap -u http://shop.example.com/search?orderby=id\n```\n\n![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n\n## 根因分析\n\n排序参数被直接拼接进 SQL。\n\n## 修复建议\n\n使用参数化查询与字段白名单。\n",
		},
		{
			ID: 2, VulnClass: "XSS", Name: "评价内容存储型 XSS", Severity: "high", Status: db.FindingFixed,
			Summary: "评价内容未转义", AssetIDs: []int64{2}, CreatedAt: created.Add(3 * time.Hour),
			Report: "## 概述\n\n评价内容未转义。\n\n## 影响与危害\n\n可窃取管理员会话。\n\n## 复现步骤\n\n步骤 1：提交恶意评价。\n\n## 根因分析\n\n前端使用 innerHTML 渲染。\n\n## 修复建议\n\n输出时进行 HTML 编码。\n",
		},
		{
			ID: 3, VulnClass: "越权访问", Name: "订单详情水平越权", Severity: "medium", Status: db.FindingPending,
			Summary: "可遍历他人订单", AssetIDs: []int64{1}, CreatedAt: created.Add(4 * time.Hour),
			Report: "## 概述\n\n订单接口未校验归属。\n\n## 根因分析\n\n查询未带 user_id 条件。\n\n## 修复建议\n\n按当前用户过滤订单。\n",
		},
		{
			ID: 4, VulnClass: "信息泄露", Name: "调试接口泄露环境变量", Severity: "low", Status: db.FindingIgnored,
			Summary: "/debug/env 暴露配置", AssetIDs: []int64{2}, CreatedAt: created.Add(5 * time.Hour),
			Report: "## 概述\n\n生产环境保留调试接口。\n\n## 根因分析\n\n调试路由未关闭。\n\n## 修复建议\n\n关闭调试接口并轮换密钥。\n",
		},
	}
	out, err := TaskReportDocx(DocxInput{
		Meta: DocxMeta{
			ProjectName: "XX商城系统",
			ReportDate:  reportDate,
			TestStart:   created,
			Scope: []DocxScopeRow{
				{Name: "shop.example.com", Description: "主域名"},
				{Name: "120.24.39.16:8080", Description: "Web 应用服务"},
			},
		},
		TaskName:      "XX商城系统渗透测试",
		TaskCreatedAt: created,
		Findings:      findings,
		Assets:        assets,
	})
	if err != nil {
		t.Fatalf("TaskReportDocx: %v", err)
	}
	got := unzipParts(t, out)
	tpl := unzipParts(t, docxTemplate)

	if len(got) != len(tpl) {
		t.Fatalf("part count = %d, want %d", len(got), len(tpl))
	}
	for name, want := range tpl {
		if name == "word/document.xml" || name == "word/settings.xml" {
			continue
		}
		if !bytes.Equal(got[name], want) {
			t.Fatalf("part %s changed; expected template part to be preserved verbatim", name)
		}
	}
	if !bytes.Contains(got["word/settings.xml"], []byte(`w:updateFields w:val="true"`)) {
		t.Fatal("settings.xml missing updateFields=true")
	}

	doc := string(got["word/document.xml"])
	docText := visibleDocText(got["word/document.xml"])
	for _, want := range []string{
		"TOC \\o &quot;1-3&quot; \\h \\z \\u",
		"本次AI渗透测试时间为2026年12月20日至2026年12月25日",
		"安全漏洞4个，其中严重及高危漏洞2个，中危漏洞1个，低危漏洞1个",
		"搜索接口 SQL 注入",
		"评价内容存储型 XSS",
		"订单详情水平越权",
		"调试接口泄露环境变量",
		"使用参数化查询与字段白名单。",
		"排序参数被直接拼接进 SQL。",
		"涉及资产：http://shop.example.com",
		"[截图：步骤 1 截图]",
		"shop.example.com",
		"120.24.39.16:8080",
	} {
		if !strings.Contains(docText, want) {
			t.Errorf("document.xml missing %q", want)
		}
	}
	if !strings.Contains(doc, `<w:color w:val="FF0000"/>`) {
		t.Fatal("document.xml missing red summary emphasis")
	}
	if strings.Contains(doc, "填域名或IP信息") || strings.Contains(doc, "XX系统") {
		t.Fatal("document.xml still contains template placeholder text")
	}
	if strings.Contains(doc, "XX商城系统AI渗透测试报告") == false {
		t.Fatal("document.xml missing generated document name")
	}
	if got := strings.Count(doc, `<w:sectPr>`); got != 3 {
		t.Fatalf("sectPr count = %d, want 3", got)
	}
	if !strings.Contains(doc, `<w:ilvl w:val="2"/><w:numId w:val="1"/>`) {
		t.Fatal("document.xml missing level-3 auto numbering")
	}
	for _, name := range []string{"word/header1.xml", "word/header4.xml"} {
		part := string(got[name])
		if !strings.Contains(part, "内部资料 妥善保存") || !strings.Contains(part, "海尔集团渗透测试报告") {
			t.Fatalf("%s lost watermark/header text", name)
		}
	}
}

func TestTaskReportDocxNoFindings(t *testing.T) {
	out, err := TaskReportDocx(DocxInput{
		TaskName:        "空任务",
		TaskDescription: "尚未发现漏洞",
		Meta:            DocxMeta{ReportDate: time.Date(2026, 12, 25, 0, 0, 0, 0, time.Local)},
	})
	if err != nil {
		t.Fatalf("TaskReportDocx: %v", err)
	}
	doc := string(unzipParts(t, out)["word/document.xml"])
	docText := visibleDocText(unzipParts(t, out)["word/document.xml"])
	for _, want := range []string{
		"安全漏洞0个，其中严重及高危漏洞0个，中危漏洞0个，低危漏洞0个",
		"本次测试未发现该等级漏洞。",
		"空任务AI渗透测试报告",
		"任务授权范围",
	} {
		if !strings.Contains(docText, want) {
			t.Errorf("document.xml missing %q", want)
		}
	}
	if strings.Contains(doc, "xxx") {
		t.Fatal("document.xml still contains xxx placeholder")
	}
}

func TestBuildFindingContentMapsReporterMarkdown(t *testing.T) {
	assets := map[int64]*db.Asset{7: {ID: 7, Type: "url", URL: "http://target.example.com"}}
	f := &db.DBFinding{
		ID: 7, VulnClass: "XSS", Name: "存储型 XSS", Severity: "high",
		Summary: "fallback summary", AssetIDs: []int64{7},
		Report: "## 概述\n\n概述正文。\n\n## 影响与危害\n\n影响正文。\n\n## 受影响范围\n\n范围正文。\n\n## 复现步骤\n\n### 步骤 1：提交\n\n- 第一条\n\n## 证据\n\n证据正文。\n\n## PoC\n\n```bash\ncurl x\n```\n\n## 根因分析\n\n根因正文。\n\n## 修复建议\n\n修复正文。\n",
	}
	content := buildFindingContent(f, assets)
	checks := []struct {
		name   string
		blocks []docxBlock
		want   []string
	}{
		{"source", content.Source, []string{"根因正文。"}},
		{"description", content.Description, []string{"概述正文。", "影响正文。", "范围正文。", "涉及资产：http://target.example.com"}},
		{"process", content.Process, []string{"步骤 1：提交", "第一条", "证据正文。", "curl x"}},
		{"fix", content.Fix, []string{"修复正文。"}},
	}
	for _, c := range checks {
		text := joinBlocks(c.blocks)
		for _, want := range c.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q in:\n%s", c.name, want, text)
			}
		}
	}

	empty := &db.DBFinding{ID: 8, VulnClass: "信息泄露", Summary: "仅摘要", Evidence: "仅证据"}
	content = buildFindingContent(empty, nil)
	if !strings.Contains(joinBlocks(content.Description), "仅摘要") {
		t.Error("fallback description missing summary")
	}
	if !strings.Contains(joinBlocks(content.Process), "仅证据") {
		t.Error("fallback process missing evidence")
	}
	if !strings.Contains(joinBlocks(content.Source), "信息泄露") {
		t.Error("fallback source missing vuln class")
	}
}

func TestDocxRepairSentence(t *testing.T) {
	fixed := func(id int64) *db.DBFinding { return &db.DBFinding{ID: id, Status: db.FindingFixed} }
	pending := func(id int64) *db.DBFinding { return &db.DBFinding{ID: id, Status: db.FindingPending} }
	if got := docxRepairSentence([]*db.DBFinding{fixed(1), fixed(2)}, nil); got != "其中高危漏洞已完全修复。" {
		t.Errorf("all fixed = %q", got)
	}
	if got := docxRepairSentence([]*db.DBFinding{fixed(1), pending(2)}, []*db.DBFinding{pending(3)}); got != "其中高危漏洞已修复1个（共2个）、低危漏洞待修复。" {
		t.Errorf("partial fixed = %q", got)
	}
	if got := docxRepairSentence(nil, nil); got != "" {
		t.Errorf("no findings = %q", got)
	}
}
