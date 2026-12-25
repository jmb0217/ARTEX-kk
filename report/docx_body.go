package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func docxCoverSpacerXML() string {
	return `<w:p><w:pPr><w:spacing w:line="300" w:lineRule="auto"/><w:jc w:val="center"/>` +
		`<w:rPr><w:rFonts w:ascii="微软雅黑" w:hAnsi="微软雅黑" w:eastAsia="微软雅黑"/>` +
		`<w:sz w:val="52"/><w:szCs w:val="52"/></w:rPr></w:pPr></w:p>`
}

func docxBoldTitleXML(text string) string {
	return `<w:p><w:pPr><w:rPr><w:rFonts w:hint="eastAsia"/><w:b/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr></w:pPr>` +
		`<w:r><w:rPr><w:rFonts w:hint="eastAsia"/><w:b/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr>` +
		`<w:t xml:space="preserve">` + docxEsc(text) + `</w:t></w:r></w:p>`
}

func docxHeadingXML(level int, text string) string {
	switch level {
	case 1:
		return docxParagraph("37", text, 1, 0, false, "")
	case 2:
		return docxParagraph("38", text, 1, 1, false, "")
	default:
		return docxParagraph("39", text, 1, 2, false, "")
	}
}

func docxBulletXML(text string, numID int) string {
	return docxParagraph("68", text, numID, 0, false, "")
}

func docxRepairSentence(high, low []*db.DBFinding) string {
	var parts []string
	add := func(label string, fs []*db.DBFinding) {
		if len(fs) == 0 {
			return
		}
		fixed, ignored := 0, 0
		for _, f := range fs {
			switch strings.ToLower(strings.TrimSpace(f.Status)) {
			case db.FindingFixed:
				fixed++
			case db.FindingIgnored:
				ignored++
			}
		}
		switch {
		case fixed == len(fs):
			parts = append(parts, label+"已完全修复")
		case fixed == 0 && ignored == len(fs):
			parts = append(parts, label+"已忽略")
		case fixed == 0:
			parts = append(parts, label+"待修复")
		default:
			desc := fmt.Sprintf("%s已修复%d个（共%d个）", label, fixed, len(fs))
			if ignored > 0 {
				desc += fmt.Sprintf("、已忽略%d个", ignored)
			}
			parts = append(parts, desc)
		}
	}
	add("高危漏洞", high)
	add("低危漏洞", low)
	if len(parts) == 0 {
		return ""
	}
	return "其中" + strings.Join(parts, "、") + "。"
}

type docxTextSegment struct {
	Text  string
	Color string
}

func docxRunsXML(segments []docxTextSegment) string {
	var b strings.Builder
	for _, seg := range segments {
		if seg.Text == "" {
			continue
		}
		b.WriteString(docxRunXML(seg.Text, seg.Color, false, false))
	}
	return b.String()
}

// docxSummaryParagraph2XML mirrors the template's emphasis: the filled-in dates
// and counts and the caveat sentence are red, while the surrounding prose stays
// black. Keeping these as separate runs makes the exported report visually match
// the template's placeholder styling.
func docxSummaryParagraph2XML(ctx *docxContext) string {
	total := fmt.Sprintf("%d", len(ctx.findings))
	high := fmt.Sprintf("%d", len(ctx.high))
	medium := fmt.Sprintf("%d", len(ctx.medium))
	low := fmt.Sprintf("%d", len(ctx.low))
	segs := []docxTextSegment{
		{Text: "本次AI渗透测试时间为"},
		{Text: docxChineseDate(ctx.testStart), Color: "FF0000"},
		{Text: "至"},
		{Text: docxChineseDate(ctx.reportDate), Color: "FF0000"},
		{Text: "日，经过测试发现存在安全漏洞"},
		{Text: total, Color: "FF0000"},
		{Text: "个，其中严重及高危漏洞"},
		{Text: high, Color: "FF0000"},
		{Text: "个，中危漏洞"},
		{Text: medium, Color: "FF0000"},
		{Text: "个，低危漏洞"},
		{Text: low, Color: "FF0000"},
		{Text: "个。"},
	}
	if repair := docxRepairSentence(ctx.high, ctx.low); repair != "" {
		segs = append(segs, docxTextSegment{Text: repair})
	}
	segs = append(segs,
		docxTextSegment{Text: docxSummaryP2Lead},
		docxTextSegment{Text: docxSummaryP2Caveat, Color: "FF0000"},
		docxTextSegment{Text: docxSummaryP2End},
	)
	return `<w:p><w:pPr><w:pStyle w:val="104"/></w:pPr>` + docxRunsXML(segs) + `</w:p>`
}

func docxCoverXML(ctx *docxContext, sect1 string) string {
	var b strings.Builder
	b.WriteString(docxEmptyParagraph("35"))
	for i := 0; i < 3; i++ {
		b.WriteString(docxEmptyParagraph("51"))
	}
	b.WriteString(docxParagraph("52", ctx.projectName, 0, 0, false, ""))
	b.WriteString(docxParagraph("52", "AI渗透测试报告", 0, 0, false, ""))
	for i := 0; i < 4; i++ {
		b.WriteString(docxEmptyParagraph("51"))
	}
	for i := 0; i < 4; i++ {
		b.WriteString(docxCoverSpacerXML())
	}
	b.WriteString(docxParagraph("94", ctx.organization, 0, 0, false, ""))
	b.WriteString(docxParagraph("94", docxChineseDate(ctx.reportDate), 0, 0, false, ""))
	b.WriteString(docxEmptyParagraph("35"))
	b.WriteString(`<w:p><w:pPr><w:pStyle w:val="35"/>` + sect1 + `</w:pPr></w:p>`)
	return b.String()
}

func docxSectionBreakParagraph(sectPr string) string {
	return `<w:p><w:pPr>` + sectPr + `</w:pPr></w:p>`
}

func docxFrontMatterXML(ctx *docxContext, sect2 string) string {
	var b strings.Builder
	b.WriteString(docxBoldTitleXML("文档信息"))
	b.WriteString(docxDocumentInfoTable(ctx))
	b.WriteString(docxEmptyParagraph("63"))
	b.WriteString(docxPageBreakParagraph())
	b.WriteString(docxTOCTable())
	b.WriteString(docxSectionBreakParagraph(sect2))
	return b.String()
}

func buildDocxBody(ctx *docxContext, sect1, sect2, sect3 string) string {
	var b strings.Builder
	b.WriteString(docxCoverXML(ctx, sect1))
	b.WriteString(docxFrontMatterXML(ctx, sect2))

	// 一. 摘要
	b.WriteString(docxHeadingXML(1, "摘要"))
	b.WriteString(docxParagraph("104", docxSummaryP1, 0, 0, false, ""))
	b.WriteString(docxSummaryParagraph2XML(ctx))
	b.WriteString(docxSummaryTable(ctx))

	// 二. 项目概述
	b.WriteString(docxHeadingXML(1, "项目概述"))
	b.WriteString(docxHeadingXML(2, "测试目的"))
	b.WriteString(docxParagraph("104", docxTestPurpose, 0, 0, false, ""))
	b.WriteString(docxParagraph("104", "本次测试预期达到的目标为：", 0, 0, false, ""))
	for _, item := range docxTestPurposeBullets {
		b.WriteString(docxBulletXML(item, 6))
	}
	b.WriteString(docxHeadingXML(2, "测试范围"))
	b.WriteString(docxParagraph("104", "本次测试范围如下：", 0, 0, false, ""))
	b.WriteString(docxScopeTable(ctx))
	b.WriteString(docxEmptyParagraph("35"))
	b.WriteString(docxHeadingXML(2, "测试依据"))
	b.WriteString(docxParagraph("104", docxTestBasisLead, 0, 0, false, ""))
	for _, item := range docxTestBasisBullets {
		b.WriteString(docxBulletXML(item, 3))
	}

	// 三. 问题归纳
	b.WriteString(docxHeadingXML(1, "问题归纳"))
	for _, group := range ctx.groups {
		b.WriteString(docxHeadingXML(2, group.SectionTitle))
		if len(group.Findings) == 0 {
			b.WriteString(docxParagraph("104", "本次测试未发现该等级漏洞。", 0, 0, false, ""))
			continue
		}
		for _, f := range group.Findings {
			b.WriteString(docxHeadingXML(3, docxFindingTitle(f)))
			content := buildFindingContent(f, ctx.assets)
			b.WriteString(docxFindingRiskTable(content, docxRiskLabel(f.Severity)))
			b.WriteString(docxEmptyParagraph("35"))
		}
	}

	// 四. 安全风险总结
	b.WriteString(docxHeadingXML(1, "安全风险总结"))
	b.WriteString(docxHeadingXML(2, "安全管理方面"))
	for _, item := range docxSecurityManagementBullets {
		b.WriteString(docxBulletXML(item, 3))
	}
	b.WriteString(docxHeadingXML(2, "安全技术方面"))
	for _, item := range docxSecurityTechnicalBullets {
		b.WriteString(docxBulletXML(item, 3))
	}
	b.WriteString(docxHeadingXML(2, "开发过程管理"))
	for _, item := range docxDevelopmentManagementBullets {
		b.WriteString(docxBulletXML(item, 3))
	}

	// 附录
	appendixTitle := docxParagraph("103", docxAppendixTitle, 0, 0, false, "")
	appendixTitle = strings.Replace(appendixTitle, "<w:pPr>", "<w:pPr><w:keepNext/>", 1)
	b.WriteString(appendixTitle)
	b.WriteString(docxAppendixTable())
	b.WriteString(docxEmptyParagraph("35"))
	b.WriteString(sect3)
	return b.String()
}
