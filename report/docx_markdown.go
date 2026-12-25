package report

import (
	"regexp"
	"strings"
)

// docxBlock is one paragraph of report prose extracted from a finding's Markdown
// report. Code lines keep their spacing and are rendered with a monospace font in
// the Word table cell; bold marks step/sub headings.
type docxBlock struct {
	Text string
	Code bool
	Bold bool
}

type markdownSection struct {
	Title string
	Body  string
}

// splitReportSections splits a finding report on level-2 Markdown headings
// (## 概述, ## 复现步骤, ...). Lines inside fenced code blocks are ignored as
// headings so a report can quote a Markdown sample safely.
func splitReportSections(md string) []markdownSection {
	var sections []markdownSection
	preamble := strings.Builder{}
	cur := -1
	fence := ""
	for _, line := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			marker := trimmed[:3]
			if fence == "" {
				fence = marker
			} else if fence == marker {
				fence = ""
			}
		}
		if fence == "" && strings.HasPrefix(trimmed, "## ") && !strings.HasPrefix(trimmed, "###") {
			sections = append(sections, markdownSection{Title: strings.TrimSpace(strings.TrimLeft(trimmed, "#"))})
			cur = len(sections) - 1
			continue
		}
		if cur >= 0 {
			sections[cur].Body += line + "\n"
		} else {
			preamble.WriteString(line + "\n")
		}
	}
	// Some ad-hoc reports start straight with a ## section; if there is no
	// level-2 structure at all, expose the whole text as a single unnamed section
	// so callers can still fall back to the raw report.
	if len(sections) == 0 && strings.TrimSpace(preamble.String()) != "" {
		sections = append(sections, markdownSection{Title: "", Body: preamble.String()})
	}
	return sections
}

func normalizeSectionTitle(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, "：: ")
	return s
}

// findReportSection returns the first section whose heading matches one of the
// aliases. Exact matches win so "影响与危害" is not confused with "受影响范围"
// when both are present.
func findReportSection(sections []markdownSection, aliases ...string) string {
	for _, section := range sections {
		title := normalizeSectionTitle(section.Title)
		for _, alias := range aliases {
			if title == normalizeSectionTitle(alias) {
				return strings.TrimSpace(section.Body)
			}
		}
	}
	for _, section := range sections {
		title := normalizeSectionTitle(section.Title)
		for _, alias := range aliases {
			a := normalizeSectionTitle(alias)
			if a != "" && strings.Contains(title, a) {
				if a == "影响" && strings.Contains(title, "范围") {
					continue
				}
				return strings.TrimSpace(section.Body)
			}
		}
	}
	return ""
}

var (
	mdImageRe   = regexp.MustCompile(`!\[([^\]]*)\]\([^)]*\)`)
	mdLinkRe    = regexp.MustCompile(`\[([^\]]+)\]\([^)]*\)`)
	mdEmphasis  = strings.NewReplacer("**", "", "__", "", "~~", "", "`", "")
	mdBulletRe  = regexp.MustCompile(`^[-*+]\s+`)
	mdOrderedRe = regexp.MustCompile(`^(\d+)[.)]\s+`)
)

func stripInlineMarkdown(s string) string {
	s = mdImageRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := mdImageRe.FindStringSubmatch(m)
		if len(sub) > 1 && strings.TrimSpace(sub[1]) != "" {
			return "[截图：" + strings.TrimSpace(sub[1]) + "]"
		}
		return ""
	})
	s = mdLinkRe.ReplaceAllString(s, `$1`)
	s = mdEmphasis.Replace(s)
	return strings.TrimSpace(s)
}

// markdownBlocks converts the subset of Markdown emitted by the reporter agent
// into paragraphs the DOCX writer can place in a table cell. It deliberately
// keeps the report content (including fenced command/output blocks) rather than
// trying to reproduce Markdown rendering inside Word.
func markdownBlocks(md string) []docxBlock {
	var out []docxBlock
	fence := ""
	for _, raw := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			marker := trimmed[:3]
			if fence == "" {
				fence = marker
			} else if fence == marker {
				fence = ""
			}
			continue
		}
		if fence != "" {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			out = append(out, docxBlock{Text: strings.TrimRight(raw, " \t"), Code: true})
			continue
		}
		if trimmed == "" {
			continue
		}
		text := trimmed
		bold := false
		if strings.HasPrefix(text, "#") {
			text = strings.TrimSpace(strings.TrimLeft(text, "#"))
			bold = true
		} else if mdBulletRe.MatchString(text) {
			text = "• " + strings.TrimSpace(mdBulletRe.ReplaceAllString(text, ""))
		} else if mdOrderedRe.MatchString(text) {
			text = mdOrderedRe.ReplaceAllString(text, "$1. ")
		} else if strings.HasPrefix(text, "> ") || strings.HasPrefix(text, ">") {
			text = strings.TrimSpace(strings.TrimPrefix(text, ">"))
		}
		text = stripInlineMarkdown(text)
		if text == "" {
			continue
		}
		out = append(out, docxBlock{Text: text, Bold: bold})
	}
	return out
}
