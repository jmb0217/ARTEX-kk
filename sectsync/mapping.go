// Package sectsync pushes ARTEX findings into the SECTS vulnerability order
// platform. The field mapping and text-condensing rules are a line-for-line
// port of the create-vuln-order skill script (create_vuln_order.py) so payloads
// match what the platform and triage teams already expect.
package sectsync

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// MaxDescription / MaxSolution / MaxRemark are SECTS column budgets.
	MaxDescription = 1000
	MaxSolution    = 1000
	MaxRemark      = 5000
)

// Level maps an ARTEX severity to the SECTS level code.
var Level = map[string]string{
	"critical": "1",
	"high":     "2",
	"medium":   "3",
	"low":      "4",
}

// LevelTag maps a severity to the [TAG] prefix used in the suborder name.
var LevelTag = map[string]string{
	"critical": "CRITICAL",
	"high":     "HIGH",
	"medium":   "MEDIUM",
	"low":      "LOW",
}

// sectionMap / sectionOrder mirror SECTION_MAP in the skill script. Order
// matters: it is the regex alternation order (longer labels first). Lookup is
// case-sensitive, exactly like Python's dict lookup of the captured label.
var (
	sectionOrder = []string{
		"风险概述", "概述", "影响与危害", "风险来源", "根因分析", "原因分析",
		"影响", "受影响范围", "修复建议", "整改建议", "加固建议", "测试过程",
		"复现步骤", "PoC", "POC", "poc", "证据", "前置条件", "结果",
		"关联流量证据", "截图说明",
	}
	sectionMap = map[string]string{
		"风险概述": "overview", "概述": "overview",
		"影响与危害": "extra", "风险来源": "root", "根因分析": "root",
		"原因分析": "root", "影响": "extra", "受影响范围": "extra",
		"修复建议": "fix", "整改建议": "fix", "加固建议": "fix",
		"测试过程": "repro", "复现步骤": "repro", "PoC": "repro", "POC": "repro", "poc": "repro",
		"证据": "repro", "前置条件": "repro", "结果": "repro",
		"关联流量证据": "repro", "截图说明": "repro",
	}
)

var (
	labelRe     = regexp.MustCompile(`(?i)^\s*[-*#>]*\s*\**\s*(` + strings.Join(sectionOrder, "|") + `)\**\s*[：:]?\s*\**\s*(.*)$`)
	boldMetaRe  = regexp.MustCompile(`^\s*[-*#>]*\s*\*\*[^*]{1,15}\*\*\s*[：:]`)
	boldOnlyRe  = regexp.MustCompile(`^\s*[-*#>]*\s*\*\*[^*]{1,15}[：:]?\*\*\s*$`)
	headerRe    = regexp.MustCompile(`^\s*#{1,2}\s+\S`)
	h1Re        = regexp.MustCompile(`^\s*#\s`)
	fenceRe     = regexp.MustCompile(`^\s*` + "`" + `{3,}`)
	separatorRe = regexp.MustCompile(`^(?:-{3,}|\*{3,}|={3,})$`)

	// squeeze_line
	squeezeMarkerRe = regexp.MustCompile(`^(\s*(?:\d+[.、)）]|[-*•])\s*)(.*)$`)
	parenRe         = regexp.MustCompile(`[（(][^（）()]*[）)]`)
	spacesRe        = regexp.MustCompile(`\s{2,}`)
	exampleRe       = regexp.MustCompile(`(如|例如|比如).*$`)
	firstClauseEnd  = "。；;"

	// condense
	mdHeadingRe  = regexp.MustCompile(`(?m)^#{1,6}\s*`)
	mdBoldRe     = regexp.MustCompile(`(?s)\*\*(.+?)\*\*`)
	mdBacktickRe = regexp.MustCompile("`{1,3}([^`]*?)`{1,3}")
	mdBulletRe   = regexp.MustCompile(`(?m)^[\s\\]*[-*•]\s+`)
	mdNumberRe   = regexp.MustCompile(`(?m)^[\s\\]*\d+[.、)）]\s*`)
	mdQuoteRe    = regexp.MustCompile(`(?m)^>\s?`)
	mdSpacesRe   = regexp.MustCompile(`[ \t]+`)
	mdBlankRe    = regexp.MustCompile(`\n{3,}`)
	paraSplitRe  = regexp.MustCompile(`\n\s*\n`)

	// optimize_keep_format: headings are lines matching ^\s*#{1,6}\s
	anyHeadingRe = regexp.MustCompile(`^\s*#{1,6}\s`)

	// plain_text / build_remark
	mdItalicRe     = regexp.MustCompile(`\*([^*]+)\*`)
	plainHeadingRe = regexp.MustCompile(`^\s*#{1,6}\s+(.+?)\s*$`)
	bracketLineRe  = regexp.MustCompile(`^【.*】$`)
	pocHeadingRe   = regexp.MustCompile(`(?i)poc`)
	mdAnyHeadingRe = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
)

// ReportSections splits one finding's markdown report into the skill's buckets
// (overview / root / fix / repro / extra). It ports parse_vuln_md's section
// loop with these exact behaviors:
//   - lines before the first label belong to overview;
//   - `## 概述` / `## 根因分析` / `## PoC` ... headings ARE labels;
//   - PoC/repro headings are kept as a marker line (`\n## <label>\n`) so that
//     remark extraction can find the PoC chapter again;
//   - code fences stay inside the section that was active when they opened,
//     and their contents are never treated as labels;
//   - `---` / `***` / `===` rules are dropped, `# ` document titles dropped,
//     bold metadata lines (`- **类别**：…`) dropped.
func ReportSections(report string) (overview, root, fix, repro, extra string) {
	var sec [5]strings.Builder
	index := map[string]int{"overview": 0, "root": 1, "fix": 2, "repro": 3, "extra": 4}
	last := "overview"
	inFence := false
	add := func(bucket, text string) {
		sec[index[bucket]].WriteString(text)
	}
	for _, line := range strings.Split(report, "\n") {
		stripped := strings.Trim(strings.TrimSpace(line), "\\")
		if fenceRe.MatchString(line) {
			inFence = !inFence
			add(last, "```\n")
			continue
		}
		if separatorRe.MatchString(stripped) {
			continue
		}
		if stripped == "" {
			if !strings.HasSuffix(sec[index[last]].String(), "\n\n") {
				add(last, "\n")
			}
			continue
		}
		if inFence {
			add(last, stripped+"\n")
			continue
		}
		if lm := labelRe.FindStringSubmatch(line); lm != nil {
			label := strings.TrimSpace(lm[1])
			key, ok := sectionMap[label]
			if !ok {
				continue
			}
			if key == "repro" && strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
				add(key, "\n## "+label+"\n")
			}
			add(key, strings.TrimSpace(lm[2])+"\n")
			last = key
			continue
		}
		if boldMetaRe.MatchString(line) || boldOnlyRe.MatchString(line) {
			continue
		}
		if headerRe.MatchString(line) {
			if h1Re.MatchString(line) {
				continue
			}
			add(last, "\n"+stripped+"\n")
			continue
		}
		add(last, stripped+"\n")
	}
	overview = strings.TrimSpace(sec[0].String())
	root = strings.TrimSpace(sec[1].String())
	fix = strings.TrimSpace(sec[2].String())
	repro = strings.TrimSpace(sec[3].String())
	extra = strings.TrimSpace(sec[4].String())
	return
}

// splitAfter 在 enders 中任一字符之后切开，段尾保留该切点字符，与原
// `(?<=[…])` Split 语义一致；连续切点会像原实现一样产生空段。
func splitAfter(s, enders string) []string {
	var parts []string
	start := 0
	for i, r := range s {
		if strings.ContainsRune(enders, r) {
			parts = append(parts, s[start:i+utf8.RuneLen(r)])
			start = i + utf8.RuneLen(r)
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// SqueezeLine ports squeeze_line: keeps leading list/number markers, drops
// parenthetical asides, keeps only the first clause, and strips examples when
// the result is still longer than 80 chars.
func SqueezeLine(line string) string {
	marker, body := "", line
	if m := squeezeMarkerRe.FindStringSubmatch(line); m != nil {
		marker, body = m[1], m[2]
	}
	body = parenRe.ReplaceAllString(body, "")
	body = spacesRe.ReplaceAllString(body, " ")
	body = strings.TrimSpace(body)
	parts := splitAfter(body, firstClauseEnd)
	short := body
	if len(parts) > 0 {
		short = strings.TrimSpace(parts[0])
	}
	if runeLen(short) > 80 {
		short = strings.TrimSpace(exampleRe.ReplaceAllString(short, ""))
	}
	if short != "" {
		return strings.TrimSpace(marker + short)
	}
	return strings.TrimSpace(marker)
}

// FitLines keeps the original formatting and trims to limit on line/sentence
// boundaries, appending an ellipsis marker instead of hard-cutting.
func FitLines(text string, limit int) string {
	text = strings.TrimSpace(text)
	if runeLen(text) <= limit {
		return text
	}
	var out []string
	used, cut := 0, false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if line == "" {
			continue
		}
		if used+runeLen(line)+1 <= limit-2 {
			out = append(out, line)
			used += runeLen(line) + 1
			continue
		}
		remain := limit - 2 - used
		if remain >= 40 {
			tail := ""
			for _, sen := range splitAfter(line, "。！？；;.!?") {
				if runeLen(tail)+runeLen(sen) > remain {
					break
				}
				tail += sen
			}
			if strings.TrimSpace(tail) != "" {
				out = append(out, strings.TrimSpace(tail))
			}
		}
		cut = true
		break
	}
	if len(out) == 0 {
		// 省略号「……」占 2 个 rune，需预留 2 位；limit<=3 时没有正文空间。
		if limit <= 3 {
			return ""
		}
		return truncate(text, limit-2) + "……"
	}
	joined := strings.Join(out, "\n")
	if cut {
		joined += "……"
	}
	return joined
}

// OptimizeKeepFormat ports optimize_keep_format: headings verbatim, narration
// lines squeezed, tail items dropped only when squeezing was not enough.
func OptimizeKeepFormat(text string, limit int) string {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, strings.TrimRight(l, " \t\r"))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	total := 0
	for _, l := range lines {
		total += runeLen(l) + 1
	}
	if total-1 <= limit {
		return strings.Join(lines, "\n")
	}
	slim := make([]string, 0, len(lines))
	for _, l := range lines {
		if anyHeadingRe.MatchString(l) {
			slim = append(slim, l)
			continue
		}
		if s := SqueezeLine(l); s != "" {
			slim = append(slim, s)
		}
	}
	var out []string
	used, cut := 0, false
	for _, l := range slim {
		if used+runeLen(l)+1 <= limit {
			out = append(out, l)
			used += runeLen(l) + 1
		} else {
			cut = true
			break
		}
	}
	if len(out) == 0 {
		return ""
	}
	joined := strings.Join(out, "\n")
	if cut {
		joined += "……"
	}
	return joined
}

// BuildSolution ports build_solution: root cause + fix sections rendered with
// their headings; when both don't fit root keeps 45% of the budget and the rest
// goes to fix; content is condensed, never hard-cut mid-sentence.
func BuildSolution(root, fix, extra string, limit int) string {
	root, fix, extra = strings.TrimSpace(root), strings.TrimSpace(fix), strings.TrimSpace(extra)
	rootBlock := ""
	fixBlock := ""
	if root != "" {
		rootBlock = "## 根因分析\n" + root
	}
	if fix != "" {
		fixBlock = "## 修复建议\n" + fix
	}
	switch {
	case rootBlock == "" && fixBlock == "":
		if extra != "" {
			return OptimizeKeepFormat(extra, limit)
		}
		return ""
	case rootBlock == "":
		return OptimizeKeepFormat(fixBlock, limit)
	case fixBlock == "":
		return OptimizeKeepFormat(rootBlock, limit)
	}
	full := rootBlock + "\n\n" + fixBlock
	if runeLen(full) <= limit {
		return full
	}
	rootFit := OptimizeKeepFormat(rootBlock, limit*45/100)
	fixFit := OptimizeKeepFormat(fixBlock, limit-runeLen(rootFit)-3)
	parts := make([]string, 0, 2)
	if rootFit != "" {
		parts = append(parts, rootFit)
	}
	if fixFit != "" {
		parts = append(parts, fixFit)
	}
	return strings.Join(parts, "\n\n")
}

// Condense ports condense: flattens markdown decoration and trims to limit on
// paragraph / sentence boundaries with an ellipsis suffix.
func Condense(text string, limit int) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	text = strings.TrimSpace(text)
	text = mdHeadingRe.ReplaceAllString(text, "")
	text = mdBoldRe.ReplaceAllString(text, "$1")
	text = mdBacktickRe.ReplaceAllString(text, "$1")
	text = mdBulletRe.ReplaceAllString(text, "")
	text = mdNumberRe.ReplaceAllString(text, "")
	text = mdQuoteRe.ReplaceAllString(text, "")
	text = mdSpacesRe.ReplaceAllString(text, " ")
	text = mdBlankRe.ReplaceAllString(text, "\n\n")
	text = strings.TrimSpace(text)
	if runeLen(text) <= limit {
		return text
	}
	budget := limit - 4
	var kept []string
	used := 0
	for _, p := range paraSplitRe.Split(text, -1) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if used+runeLen(p)+1 <= budget {
			kept = append(kept, p)
			used += runeLen(p) + 1
			continue
		}
		remain := budget - used - 1
		if remain >= 60 {
			tail := ""
			for _, s := range splitAfter(p, "。！？.!?\n") {
				if runeLen(tail)+runeLen(s) > remain {
					break
				}
				tail += s
			}
			if runeLen(tail) >= 60 {
				kept = append(kept, strings.TrimSpace(tail))
			}
		}
		break
	}
	out := strings.Join(kept, "\n")
	out = truncate(out, limit-1)
	return out + "……"
}

// plainText ports plain_text: markdown → plain text for the platform's comment
// box (which does not render markdown). Code fence content is kept verbatim;
// fences become `--------` separators; headings become 【title】 on their own
// line with blank lines around; bold/italic/backticks are stripped.
func plainText(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	var out []string
	inFence := false
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if fenceRe.MatchString(line) {
			inFence = !inFence
			out = append(out, "--------")
			continue
		}
		if inFence {
			out = append(out, line)
			continue
		}
		line = mdBoldRe.ReplaceAllString(line, "$1")
		line = mdItalicRe.ReplaceAllString(line, "$1")
		line = mdBacktickRe.ReplaceAllString(line, "$1")
		if hm := plainHeadingRe.FindStringSubmatch(line); hm != nil {
			out = append(out, "", "【"+hm[1]+"】", "")
		} else {
			out = append(out, line)
		}
	}
	text = mdBlankRe.ReplaceAllString(strings.Join(out, "\n"), "\n\n")
	return strings.TrimSpace(text) + "\n"
}

// extractPocSections ports _extract_poc_sections: keep only chapters whose
// heading contains "poc" (case-insensitive), up to the next heading of the same
// or higher level. `#` comments inside code fences are not headings.
func extractPocSections(mdText string) string {
	lines := strings.Split(mdText, "\n")
	var out []string
	capturing := false
	level := 2
	inFence := false
	for _, line := range lines {
		if fenceRe.MatchString(line) {
			inFence = !inFence
			if capturing {
				out = append(out, line)
			}
			continue
		}
		if inFence {
			if capturing {
				out = append(out, line)
			}
			continue
		}
		if m := mdAnyHeadingRe.FindStringSubmatch(line); m != nil {
			lvl := len(m[1])
			if pocHeadingRe.MatchString(m[2]) {
				capturing, level = true, lvl
				out = append(out, line)
				continue
			}
			if capturing && lvl <= level {
				capturing = false
			}
		}
		if capturing {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// fixParens ports _fix_parens: remove unmatched opening brackets left behind by
// squeezing, then trim trailing punctuation.
func fixParens(s string) string {
	for _, pair := range [][2]string{{"（", "）"}, {"(", ")"}} {
		for strings.Count(s, pair[0]) > strings.Count(s, pair[1]) {
			i := strings.LastIndex(s, pair[0])
			if i < 0 {
				break
			}
			s = s[:i] + s[i+len(pair[0]):]
		}
	}
	return strings.TrimRight(s, "；;，, ")
}

// BuildRemark ports build_remark with the default REMARK_MAX budget: take only
// the PoC chapter of the repro bucket, convert to plain text, squeeze narration
// lines (code fences untouched), and when still over budget keep the head with
// an omission marker.
func BuildRemark(repro string) string { return BuildRemarkLimit(repro, MaxRemark) }

// BuildRemarkLimit is BuildRemark with an explicit rune budget so callers can
// reserve room for a push note prefix while staying inside MaxRemark.
func BuildRemarkLimit(repro string, limit int) string {
	pocMD := extractPocSections(repro)
	if strings.TrimSpace(pocMD) == "" {
		return ""
	}
	text := plainText(pocMD)
	var out []string
	inFence := false
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		s := strings.TrimSpace(line)
		if s == "--------" {
			inFence = !inFence
			out = append(out, line)
			continue
		}
		if inFence || s == "" || bracketLineRe.MatchString(s) {
			out = append(out, line)
			continue
		}
		out = append(out, fixParens(SqueezeLine(line)))
	}
	text = strings.TrimSpace(mdBlankRe.ReplaceAllString(strings.Join(out, "\n"), "\n\n")) + "\n"
	if runeLen(text) <= limit {
		return text
	}
	used := 0
	var kept []string
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if used+runeLen(line)+1 > limit-30 {
			break
		}
		kept = append(kept, line)
		used += runeLen(line) + 1
	}
	return strings.Join(kept, "\n") + "\n……（后续内容略，详见原始报告）……\n"
}

func runeLen(s string) int { return len([]rune(s)) }

func truncate(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit])
}

// BuildSuborderName renders the SECTS suborder title: "[CRITICAL] 标题".
func BuildSuborderName(severity, name, vulnclass string) string {
	title := strings.TrimSpace(name)
	if title == "" {
		title = strings.TrimSpace(vulnclass)
	}
	tag := LevelTag[severity]
	if tag == "" {
		tag = "MEDIUM"
	}
	return fmt.Sprintf("[%s] %s", tag, title)
}
