package report

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

type docxSeverityGroup struct {
	Label        string
	SectionTitle string
	Findings     []*db.DBFinding
}

func severityKey(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "严重":
		return "critical"
	case "high", "高危", "高":
		return "high"
	case "medium", "中危", "中":
		return "medium"
	case "low", "低危", "低":
		return "low"
	default:
		return "low"
	}
}

func docxRiskLabel(s string) string {
	switch severityKey(s) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	default:
		return "低危"
	}
}

func docxSeverityRank(s string) int {
	switch severityKey(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	default:
		return 3
	}
}

func sortDocxFindings(fs []*db.DBFinding) []*db.DBFinding {
	out := append([]*db.DBFinding(nil), fs...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := docxSeverityRank(out[i].Severity), docxSeverityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func groupFindings(fs []*db.DBFinding) ([]docxSeverityGroup, []*db.DBFinding, []*db.DBFinding, []*db.DBFinding) {
	var high, medium, low []*db.DBFinding
	for _, f := range fs {
		if f == nil {
			continue
		}
		switch severityKey(f.Severity) {
		case "critical", "high":
			high = append(high, f)
		case "medium":
			medium = append(medium, f)
		default:
			low = append(low, f)
		}
	}
	high = sortDocxFindings(high)
	medium = sortDocxFindings(medium)
	low = sortDocxFindings(low)
	groups := []docxSeverityGroup{
		{Label: "严重及高危问题", SectionTitle: "高危漏洞", Findings: high},
		{Label: "中危问题", SectionTitle: "中危漏洞", Findings: medium},
		{Label: "低危问题", SectionTitle: "低危漏洞", Findings: low},
	}
	return groups, high, medium, low
}

func docxFindingTitle(f *db.DBFinding) string {
	if f == nil {
		return "未命名漏洞"
	}
	if strings.TrimSpace(f.Name) != "" {
		return strings.TrimSpace(f.Name)
	}
	if strings.TrimSpace(f.VulnClass) != "" {
		return strings.TrimSpace(f.VulnClass)
	}
	return "未命名漏洞"
}

func docxAssetLabel(a *db.Asset) string {
	if a == nil {
		return ""
	}
	switch {
	case a.URL != "":
		if a.Method != "" {
			return a.Method + " " + a.URL
		}
		return a.URL
	case a.Domain != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	case a.BundleID != "":
		return a.BundleID
	case a.ServiceName != "":
		return a.ServiceName
	case a.RootDomain != "":
		return a.RootDomain
	default:
		return fmt.Sprintf("#%d", a.ID)
	}
}

func docxFindingAssetLabels(f *db.DBFinding, assets map[int64]*db.Asset) []string {
	if f == nil {
		return nil
	}
	seen := map[int64]bool{}
	var out []string
	for _, id := range f.AssetIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		if a := assets[id]; a != nil {
			if label := docxAssetLabel(a); label != "" {
				out = append(out, label)
			}
		}
	}
	return out
}

func defaultScopeFromFindings(findings []*db.DBFinding, assets map[int64]*db.Asset, fallbackName string) []DocxScopeRow {
	seen := map[int64]bool{}
	var rows []DocxScopeRow
	for _, f := range findings {
		if f == nil {
			continue
		}
		for _, id := range f.AssetIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			a := assets[id]
			if a == nil {
				continue
			}
			desc := strings.TrimSpace(a.Type)
			if desc == "" {
				desc = "测试资产"
			}
			rows = append(rows, DocxScopeRow{Name: docxAssetLabel(a), Description: desc})
		}
	}
	if len(rows) == 0 {
		name := strings.TrimSpace(fallbackName)
		if name == "" {
			name = "任务授权范围"
		}
		rows = append(rows, DocxScopeRow{Name: name, Description: "任务授权范围"})
	}
	return rows
}

type docxFindingContent struct {
	Source      []docxBlock
	Description []docxBlock
	Process     []docxBlock
	Fix         []docxBlock
}

func joinReportSections(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			nonEmpty = append(nonEmpty, strings.TrimSpace(p))
		}
	}
	return strings.Join(nonEmpty, "\n\n")
}

func truncateDocxText(s string, maxRunes int, code bool) (string, bool) {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s, false
	}
	r := []rune(s)
	cut := maxRunes
	// For prose, prefer to stop at a sentence boundary; code lines are cut at the
	// rune limit because they have no sentence structure.
	if !code {
		for i := cut - 1; i >= cut/2; i-- {
			switch r[i] {
			case '。', '！', '？', '；', '.', '!', '?', ';', '\n':
				cut = i + 1
				i = -1
			}
		}
	}
	out := strings.TrimSpace(string(r[:cut]))
	if out == "" {
		out = string(r[:maxRunes])
	}
	return out + "…", true
}

// compactDocxBlocks keeps a finding detail cell readable by capping the number
// of paragraphs and total characters. Full evidence/PoC and long prose remain in
// the system's finding report; the Word table gets a representative excerpt.
func compactDocxBlocks(blocks []docxBlock, maxBlocks, maxRunes int) []docxBlock {
	if maxBlocks <= 0 {
		maxBlocks = len(blocks)
	}
	if maxRunes <= 0 {
		maxRunes = int(^uint(0) >> 1)
	}
	out := make([]docxBlock, 0, min(len(blocks), maxBlocks))
	used := 0
	for _, block := range blocks {
		if len(out) >= maxBlocks || used >= maxRunes {
			break
		}
		text, cut := truncateDocxText(block.Text, maxRunes-used, block.Code)
		if strings.TrimSpace(text) == "" {
			continue
		}
		out = append(out, docxBlock{Text: text, Code: block.Code, Bold: block.Bold})
		used += utf8.RuneCountInString(text)
		if cut {
			break
		}
	}
	return out
}

func buildFindingContent(f *db.DBFinding, assets map[int64]*db.Asset) docxFindingContent {
	if f == nil {
		return docxFindingContent{
			Description: []docxBlock{{Text: "暂无漏洞详情。"}},
		}
	}
	sections := splitReportSections(f.Report)
	overview := findReportSection(sections, "概述", "overview", "summary", "漏洞概述")
	impact := findReportSection(sections, "影响与危害", "影响", "impact", "危害")
	scope := findReportSection(sections, "受影响范围", "影响范围", "范围")
	root := findReportSection(sections, "根因分析", "根因", "root cause", "原因", "风险来源")
	repro := findReportSection(sections, "复现步骤", "复现", "reproduction", "reproduce")
	evidence := findReportSection(sections, "证据", "evidence")
	poc := findReportSection(sections, "PoC", "poc", "proof of concept", "利用代码")
	fix := findReportSection(sections, "修复建议", "修复", "remediation", "recommendation", "fix")

	sourceMD := root
	if sourceMD == "" {
		sourceMD = scope
	}
	if sourceMD == "" {
		sourceMD = strings.TrimSpace(f.VulnClass)
	}
	if sourceMD == "" {
		sourceMD = strings.TrimSpace(f.Summary)
	}
	if sourceMD == "" {
		sourceMD = "详见漏洞描述与测试过程。"
	}

	descMD := joinReportSections(overview, impact, scope)
	if descMD == "" {
		descMD = strings.TrimSpace(f.Summary)
	}
	if descMD == "" {
		descMD = "暂无漏洞描述。"
	}
	descBlocks := compactDocxBlocks(markdownBlocks(descMD), 5, 380)
	if assetLabels := docxFindingAssetLabels(f, assets); len(assetLabels) > 0 {
		descBlocks = append(descBlocks, docxBlock{Text: "涉及资产：" + strings.Join(assetLabels, "、")})
	}

	processMD := joinReportSections(repro, evidence, poc)
	if processMD == "" {
		processMD = strings.TrimSpace(f.Evidence)
	}
	if processMD == "" {
		processMD = "暂无复现过程。"
	}

	fixMD := fix
	if fixMD == "" {
		fixMD = strings.TrimSpace(f.Remark)
	}
	if fixMD == "" {
		fixMD = "请结合漏洞详情补充修复建议。"
	}

	return docxFindingContent{
		Source:      compactDocxBlocks(markdownBlocks(sourceMD), 2, 240),
		Description: descBlocks,
		Process:     compactDocxBlocks(markdownBlocks(processMD), 12, 700),
		Fix:         markdownBlocks(fixMD),
	}
}
