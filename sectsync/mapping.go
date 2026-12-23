// Package sectsync pushes ARTEX findings into the SECTS vulnerability order
// platform. The field mapping and text-condensing rules are ported from the
// battle-tested create-vuln-order skill so payloads match what triage teams
// already expect.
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

var (
	sectionKeys  = []string{"风险概述", "概述", "影响与危害", "风险来源", "根因分析", "原因分析", "影响", "受影响范围", "修复建议", "整改建议", "加固建议", "测试过程", "复现步骤", "PoC", "POC", "poc", "证据", "前置条件", "结果", "关联流量证据", "截图说明"}
	sectionAlt   = strings.Join(sectionKeys, "|")
	labelRe      = regexp.MustCompile(`(?i)^\s*[-*#>]*\s*\**\s*(` + sectionAlt + `)\**\s*[：:]?\s*\**\s*(.*)$`)
	boldMetaRe   = regexp.MustCompile(`^\s*[-*#>]*\s*\*\*[^*]{1,15}\*\*\s*[：:]`)
	boldOnlyRe   = regexp.MustCompile(`^\s*[-*#>]*\s*\*\*[^*]{1,15}[：:]?\*\*\s*$`)
	headerRe     = regexp.MustCompile(`^\s*#{1,2}\s+\S`)
	fenceRe      = regexp.MustCompile(`^\s*` + "`" + `{3,}`)
	numberLineRe = regexp.MustCompile(`^\s*(?:\d+[.、)）]|[-*•])\s*(.*)$`)
	parenRe      = regexp.MustCompile(`[（(][^（）()]*[）)]`)
	spacesRe     = regexp.MustCompile(`\s{2,}`)
	exampleRe    = regexp.MustCompile(`(如|例如|比如).*$`)
)

// sentenceCutRe / splitSentences 不能用 lookbehind 正则实现：Go 的 regexp
// (RE2) 不支持 `(?<=…)`，MustCompile 会在包初始化时直接 panic，所以句边界
// 拆分改为手写扫描。
func sentenceCutRe(s string) []string { return splitAfter(s, "。；;") }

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

func sectionBucket(label string) string {
	switch label {
	case "风险概述", "概述":
		return "overview"
	case "根因分析", "原因分析", "风险来源":
		return "root"
	case "修复建议", "整改建议", "加固建议":
		return "fix"
	case "影响与危害", "影响", "受影响范围":
		return "extra"
	default:
		return "repro"
	}
}

// ReportSections splits a finding's markdown report into overview / root / fix
// / repro buckets. Code-fence contents are never treated as section labels.
func ReportSections(report string) (overview, root, fix, repro, extra string) {
	var (
		ov, rt, fx, rp, ex []string
		bucket             = ""
		inFence            = false
	)
	for _, line := range strings.Split(report, "\n") {
		if fenceRe.MatchString(line) {
			inFence = !inFence
			if bucket == "repro" {
				rp = append(rp, line)
			}
			continue
		}
		if inFence {
			if bucket == "repro" {
				rp = append(rp, line)
			}
			continue
		}
		if m := labelRe.FindStringSubmatch(line); m != nil && !boldMetaRe.MatchString(line) && !boldOnlyRe.MatchString(line) && !headerRe.MatchString(line) {
			bucket = sectionBucket(m[1])
			rest := strings.TrimSpace(m[2])
			if rest != "" {
				appendBucket(&ov, &rt, &fx, &rp, &ex, bucket, rest)
			}
			continue
		}
		if bucket != "" {
			appendBucket(&ov, &rt, &fx, &rp, &ex, bucket, line)
		}
	}
	overview = strings.TrimSpace(strings.Join(ov, "\n"))
	root = strings.TrimSpace(strings.Join(rt, "\n"))
	fix = strings.TrimSpace(strings.Join(fx, "\n"))
	repro = strings.TrimSpace(strings.Join(rp, "\n"))
	extra = strings.TrimSpace(strings.Join(ex, "\n"))
	return
}

func appendBucket(ov, rt, fx, rp, ex *[]string, bucket, line string) {
	switch bucket {
	case "overview":
		*ov = append(*ov, line)
	case "root":
		*rt = append(*rt, line)
	case "fix":
		*fx = append(*fx, line)
	case "repro":
		*rp = append(*rp, line)
	default:
		*ex = append(*ex, line)
	}
}

// SqueezeLine compresses one narration line: drops parenthetical asides, keeps
// the first sentence, and strips examples when still too long. List markers
// are preserved.
func SqueezeLine(line string) string {
	marker, body := "", line
	if m := numberLineRe.FindStringSubmatch(line); m != nil {
		// TrimSpace 而非 TrimSuffix：剥括号后 marker 与正文之间会残留双空格，
		// 会白白吃掉预算。
		marker = strings.TrimSpace(line[:len(line)-len(m[1])])
		body = m[1]
	}
	body = parenRe.ReplaceAllString(body, "")
	body = spacesRe.ReplaceAllString(body, " ")
	body = strings.TrimSpace(body)
	parts := sentenceCutRe(body)
	short := ""
	if len(parts) > 0 {
		short = strings.TrimSpace(parts[0])
	}
	if len([]rune(short)) > 80 {
		short = strings.TrimSpace(exampleRe.ReplaceAllString(short, ""))
	}
	out := strings.TrimSpace(marker + " " + short)
	return out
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
		remain := limit - 3 - used
		if remain >= 40 {
			tail := ""
			for _, sen := range splitSentences(line) {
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

// OptimizeKeepFormat keeps headings verbatim, squeezes narration lines, and
// drops tail items only when squeezing was not enough.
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
		if headerRe.MatchString(l) || fenceRe.MatchString(l) {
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

// BuildSolution renders issueSolution with the two-section structure intact.
// When both sections do not fit, root keeps 45% of the budget and the rest
// goes to the fix section; content is condensed, never hard-cut mid-sentence.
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
	fixBudget := limit - runeLen(rootFit) - 3
	if fixBudget < 40 {
		fixBudget = 40
	}
	fixFit := OptimizeKeepFormat(fixBlock, fixBudget)
	parts := make([]string, 0, 2)
	if rootFit != "" {
		parts = append(parts, rootFit)
	}
	if fixFit != "" {
		parts = append(parts, fixFit)
	}
	return strings.Join(parts, "\n\n")
}

// Condense flattens markdown decorations and trims to limit on paragraph or
// sentence boundaries with an ellipsis suffix.
func Condense(text string, limit int) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	text = strings.TrimSpace(text)
	text = regexp.MustCompile(`(?m)^#{1,6}\s*`).ReplaceAllString(text, "")
	text = regexp.MustCompile(`(?s)\*\*(.+?)\*\*`).ReplaceAllString(text, "$1")
	text = regexp.MustCompile("`{1,3}([^`]*?)`{1,3}").ReplaceAllString(text, "$1")
	text = regexp.MustCompile(`(?m)^[\s\\]*[-*•]\s+`).ReplaceAllString(text, "")
	text = regexp.MustCompile(`(?m)^[\s\\]*\d+[.、)）]\s*`).ReplaceAllString(text, "")
	text = regexp.MustCompile(`(?m)^>\s?`).ReplaceAllString(text, "")
	text = regexp.MustCompile(`[ \t]+`).ReplaceAllString(text, " ")
	text = regexp.MustCompile(`\n{3,}`).ReplaceAllString(text, "\n\n")
	text = strings.TrimSpace(text)
	if runeLen(text) <= limit {
		return text
	}
	budget := limit - 4
	var kept []string
	used := 0
	for _, p := range regexp.MustCompile(`\n\s*\n`).Split(text, -1) {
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
			for _, s := range splitSentences(p) {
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

func splitSentences(s string) []string { return splitAfter(s, "。！？.!?\n") }

func runeLen(s string) int { return len([]rune(s)) }

func truncate(s string, limit int) string {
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
