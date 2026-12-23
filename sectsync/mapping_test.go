package sectsync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// maxRune 取两者较大的 rune 数，用于安全地截取尾部做断言。
func maxRune(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func TestReportSections(t *testing.T) {
	cases := []struct {
		name                   string
		report                 string
		wantOverview, wantRoot string
		wantFix, wantRepro     string
		wantExtra              string
	}{
		{
			name: "代码围栏内的假标签不进对应桶",
			report: "测试过程：\n" +
				"```\n" +
				"修复建议：不要执行的命令\n" +
				"```\n" +
				"修复建议：升级依赖\n",
			wantRepro: "```\n修复建议：不要执行的命令\n```",
			wantFix:   "升级依赖",
		},
		{
			// skill 的 LABEL_RE 先于粗体元数据判断执行，因此粗体包裹的
			// 已知章节标签仍会被识别为分节（与脚本实测行为一致）。
			name:         "粗体章节标签按 skill 规则识别",
			report:       "**修复建议**：这不是真标签\n风险概述：真实概述\n",
			wantFix:      "这不是真标签",
			wantOverview: "真实概述",
		},
		{
			name: "多节混合分桶：同行内容、换行内容、中英文冒号",
			report: "风险概述：系统存在越权。\n" +
				"根因分析\n接口未校验权限。\n" +
				"修复建议: 增加鉴权。\n" +
				"PoC：\ncurl http://x\n" +
				"影响与危害：数据泄露\n",
			wantOverview: "系统存在越权。",
			wantRoot:     "接口未校验权限。",
			wantFix:      "增加鉴权。",
			wantRepro:    "curl http://x",
			wantExtra:    "数据泄露",
		},
		{
			// 与 Python 一致：第一个标签之前的正文默认归入 overview。
			name:         "无标签的正文默认归入概述",
			report:       "这是一段没有标签的散文。\n风险概述：概述一\n",
			wantOverview: "这是一段没有标签的散文。\n概述一",
		},
		{
			// ARTEX 报告章节标题是 `## 概述` 这类 markdown 标题，必须被识别为标签，
			// 否则 overview/root/fix 全空。PoC 标题需保留为标记行供 remark 提取。
			name: "真实报告风格的二级标题分节",
			report: "## 概述\n系统存在越权。\n" +
				"## 根因分析\n接口未校验权限。\n" +
				"## 修复建议\n增加鉴权。\n" +
				"## PoC\ncurl http://x\n" +
				"## 影响与危害\n数据泄露\n",
			wantOverview: "系统存在越权。",
			wantRoot:     "接口未校验权限。",
			wantFix:      "增加鉴权。",
			wantRepro:    "## PoC\n\ncurl http://x",
			wantExtra:    "数据泄露",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			overview, root, fix, repro, extra := ReportSections(tc.report)
			if overview != tc.wantOverview {
				t.Errorf("overview = %q, want %q", overview, tc.wantOverview)
			}
			if root != tc.wantRoot {
				t.Errorf("root = %q, want %q", root, tc.wantRoot)
			}
			if fix != tc.wantFix {
				t.Errorf("fix = %q, want %q", tc.wantFix, tc.wantFix)
			}
			if repro != tc.wantRepro {
				t.Errorf("repro = %q, want %q", repro, tc.wantRepro)
			}
			if extra != tc.wantExtra {
				t.Errorf("extra = %q, want %q", extra, tc.wantExtra)
			}
		})
	}
}

func TestFitLines(t *testing.T) {
	sentences := "AAAAAAAAAA。BBBBBBBBBB。CCCCCCCCCC。DDDDDDDDDD。EEEEEEEEEE。"
	cases := []struct {
		name  string
		text  string
		limit int
		want  string
	}{
		{
			name:  "不超限原样返回",
			text:  "第一行\n第二行",
			limit: 100,
			want:  "第一行\n第二行",
		},
		{
			name:  "恰好等于 limit 原样返回",
			text:  "一二三四五",
			limit: 5,
			want:  "一二三四五",
		},
		{
			name:  "空输入",
			text:  "  \n \t ",
			limit: 50,
			want:  "",
		},
		{
			name:  "超限时按行截断并加省略号",
			text:  "AAAAAAAAAA\nBBBBBBBBBB\nCCCCCCCCCC",
			limit: 20,
			want:  "AAAAAAAAAA……",
		},
		{
			name:  "剩余预算充足时按句边界截断",
			text:  "AAAA\n" + sentences,
			limit: 50,
			want:  "AAAA\nAAAAAAAAAA。BBBBBBBBBB。CCCCCCCCCC。……",
		},
		{
			name:  "首行独占超限且无句边界时兜底硬截断",
			text:  strings.Repeat("X", 100),
			limit: 50,
			want:  strings.Repeat("X", 48) + "……",
		},
		{
			name:  "极小预算下不输出超限结果",
			text:  strings.Repeat("X", 100),
			limit: 3,
			want:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FitLines(tc.text, tc.limit)
			if got != tc.want {
				t.Errorf("FitLines(%q, %d) = %q, want %q", tc.text, tc.limit, got, tc.want)
			}
			if runeLen(got) > tc.limit {
				t.Errorf("result %d runes exceeds limit %d: %q", runeLen(got), tc.limit, got)
			}
		})
	}
}

func TestSqueezeLine(t *testing.T) {
	exampleIn := strings.Repeat("字段", 50) + "，危险操作例如删除数据表"
	cases := []struct {
		name string
		line string
		want string
	}{
		{
			name: "括号插入语剥离",
			line: "登录接口存在越权（已验证），可以越权访问",
			want: "登录接口存在越权，可以越权访问",
		},
		{
			name: "列表标记保留",
			line: "1. 第一个问题：SQL 注入（高危）",
			want: "1. 第一个问题：SQL 注入",
		},
		{
			name: "首句截断",
			line: "越权成立。后续长篇大论全部丢弃。",
			want: "越权成立。",
		},
		{
			name: "超长首句剥离例子（例如/如/比如）",
			line: exampleIn,
			want: strings.Repeat("字段", 50) + "，危险操作",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SqueezeLine(tc.line); got != tc.want {
				t.Errorf("SqueezeLine(%q) = %q, want %q", tc.line, got, tc.want)
			}
		})
	}
}

func TestOptimizeKeepFormat(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		limit int
		want  string
	}{
		{
			name:  "不超限原样保留",
			text:  "# 标题\n正文一行",
			limit: 100,
			want:  "# 标题\n正文一行",
		},
		{
			name:  "超限丢尾时标题行永远保留",
			text:  "# 标题\nAAAAAAAAAAAAAAAAAAAA\nBBBBBBBBBBBBBBBBBBBB",
			limit: 30,
			want:  "# 标题\nAAAAAAAAAAAAAAAAAAAA……",
		},
		{
			name:  "超限先 squeeze 压缩后全部容纳则无省略号",
			text:  "# 标题\n- 项目一（补充说明）内容\n- 项目二内容",
			limit: 22,
			want:  "# 标题\n- 项目一内容\n- 项目二内容",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := OptimizeKeepFormat(tc.text, tc.limit); got != tc.want {
				t.Errorf("OptimizeKeepFormat(%q, %d) = %q, want %q", tc.text, tc.limit, got, tc.want)
			}
		})
	}
}

func TestBuildSolution(t *testing.T) {
	t.Run("两段都能容纳时原样拼接", func(t *testing.T) {
		got := BuildSolution("原因A", "建议B", "", 100)
		want := "## 根因分析\n原因A\n\n## 修复建议\n建议B"
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("根因缺失时只用修复建议段", func(t *testing.T) {
		got := BuildSolution("", "升级依赖并回归测试", "备用", 500)
		if !strings.HasPrefix(got, "## 修复建议") || strings.Contains(got, "根因分析") {
			t.Errorf("got %q, want fix-only block", got)
		}
	})

	t.Run("修复建议缺失时只用根因段", func(t *testing.T) {
		got := BuildSolution("未校验权限", "", "", 500)
		if !strings.HasPrefix(got, "## 根因分析") || strings.Contains(got, "修复建议") {
			t.Errorf("got %q, want root-only block", got)
		}
	})

	t.Run("双段超限按 45/55 分配预算", func(t *testing.T) {
		root := strings.Repeat("根因描述内容一二三四五。\n", 30)
		fix := strings.Repeat("修复步骤内容一二三四五。\n", 30)
		limit := 300
		got := BuildSolution(root, fix, "", limit)
		if runeLen(got) > limit {
			t.Errorf("result %d runes exceeds limit %d", runeLen(got), limit)
		}
		parts := strings.Split(got, "\n\n")
		if len(parts) != 2 {
			t.Fatalf("expected two blocks, got %d: %q", len(parts), got)
		}
		rootPart, fixPart := runeLen(parts[0]), runeLen(parts[1])
		if rootPart > limit*45/100 {
			t.Errorf("root part %d runes exceeds 45%% budget %d", rootPart, limit*45/100)
		}
		if rootPart < limit*45/100-20 || fixPart < 100 {
			t.Errorf("budget underused: root=%d fix=%d", rootPart, fixPart)
		}
		if !strings.HasPrefix(parts[0], "## 根因分析") || !strings.HasPrefix(parts[1], "## 修复建议") {
			t.Errorf("headers missing: %q", got)
		}
	})

	t.Run("全空且无 extra 时返回空串", func(t *testing.T) {
		if got := BuildSolution("", "", "  ", 100); got != "" {
			t.Errorf("got %q, want empty", got)
		}
	})

	t.Run("双段全空时回落到 extra", func(t *testing.T) {
		got := BuildSolution("", "", "补充说明内容", 100)
		if got != "补充说明内容" {
			t.Errorf("got %q, want extra fallback", got)
		}
	})
}

func TestCondense(t *testing.T) {
	t.Run("markdown 装饰剥离", func(t *testing.T) {
		in := "## 标题\n**加粗**和`代码`\n- 列表项\n> 引用行\n1. 编号项"
		got := Condense(in, 200)
		want := "标题\n加粗和代码\n列表项\n引用行\n编号项"
		if got != want {
			t.Errorf("Condense = %q, want %q", got, want)
		}
	})

	t.Run("超限时段落预算截断且优先句边界", func(t *testing.T) {
		in := "第一段。\n\n" + strings.Repeat("第二段很长很长。", 30)
		got := Condense(in, 100)
		if runeLen(got) > 100 {
			t.Errorf("result %d runes exceeds limit 100: %q", runeLen(got), got)
		}
		if !strings.HasPrefix(got, "第一段。") {
			t.Errorf("first paragraph dropped: %q", got)
		}
		if !strings.HasSuffix(got, "。……") {
			t.Errorf("expected sentence-boundary cut with ellipsis, got tail %q", got[maxRune(0, runeLen(got)-8):])
		}
	})

	t.Run("空输入", func(t *testing.T) {
		if got := Condense("  \n ", 50); got != "" {
			t.Errorf("got %q, want empty", got)
		}
	})
}

func TestBuildSuborderName(t *testing.T) {
	cases := []struct {
		severity, name, vulnclass, want string
	}{
		{"critical", "反射型XSS", "", "[CRITICAL] 反射型XSS"},
		{"high", "SQL注入", "", "[HIGH] SQL注入"},
		{"medium", "信息泄露", "", "[MEDIUM] 信息泄露"},
		{"low", "版本信息暴露", "", "[LOW] 版本信息暴露"},
		{"unknown-level", "", "SQL注入", "[MEDIUM] SQL注入"},
		{"", "", "越权访问", "[MEDIUM] 越权访问"},
	}
	for _, tc := range cases {
		t.Run(tc.severity+"|"+tc.name, func(t *testing.T) {
			if got := BuildSuborderName(tc.severity, tc.name, tc.vulnclass); got != tc.want {
				t.Errorf("BuildSuborderName(%q, %q, %q) = %q, want %q",
					tc.severity, tc.name, tc.vulnclass, got, tc.want)
			}
		})
	}
}

func TestLevelMaps(t *testing.T) {
	wantLevel := map[string]string{"critical": "1", "high": "2", "medium": "3", "low": "4"}
	for k, v := range wantLevel {
		if Level[k] != v {
			t.Errorf("Level[%q] = %q, want %q", k, Level[k], v)
		}
	}
	wantTag := map[string]string{"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
	for k, v := range wantTag {
		if LevelTag[k] != v {
			t.Errorf("LevelTag[%q] = %q, want %q", k, LevelTag[k], v)
		}
	}
}

// TestReportMappingMatchesSkillFixture 用与 create-vuln-order skill 脚本
// 实测输出逐字节一致的期望值锁定完整映射链路（分节 → condense /
// build_solution / build_remark）。
func TestReportMappingMatchesSkillFixture(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("testdata", "sample_report.md"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	wantRaw, err := os.ReadFile(filepath.Join("testdata", "sample_report_expected.json"))
	if err != nil {
		t.Fatalf("read expected: %v", err)
	}
	var want map[string]string
	if err := json.Unmarshal(wantRaw, &want); err != nil {
		t.Fatalf("parse expected: %v", err)
	}
	overview, root, fix, repro, extra := ReportSections(string(report))
	got := map[string]string{
		"description": Condense(overview, MaxDescription),
		"solution":    BuildSolution(root, fix, extra, MaxSolution),
		"remark":      BuildRemark(repro),
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s mismatch\n got: %q\nwant: %q", k, got[k], w)
		}
	}
}

func TestBuildRemarkOnlyPoCAndBudget(t *testing.T) {
	repro := "## PoC\n" +
		"说明（带括号补充）先看第一句。后面丢弃。\n" +
		"```bash\n" +
		"# 注释行原样保留\n" +
		"curl http://example.com\n" +
		"```\n" +
		"## 证据\n不应出现在 remark 里\n"
	got := BuildRemark(repro)
	if strings.Contains(got, "证据") || strings.Contains(got, "不应出现") {
		t.Errorf("remark leaked non-PoC chapter: %q", got)
	}
	if !strings.Contains(got, "# 注释行原样保留") || !strings.Contains(got, "--------") {
		t.Errorf("fence content/separator lost: %q", got)
	}
	if strings.Contains(got, "带括号补充") {
		t.Errorf("parenthetical aside not squeezed: %q", got)
	}
	// 超预算时保留头部并带省略标记，总长度不超 limit。
	long := "## PoC\n" + strings.Repeat("一行很长的叙述内容。\n", 500)
	cut := BuildRemarkLimit(long, 300)
	if runeLen(cut) > 300 {
		t.Errorf("truncated remark %d runes exceeds limit 300", runeLen(cut))
	}
	if !strings.Contains(cut, "后续内容略") {
		t.Errorf("expected omission marker in %q", cut)
	}
}
