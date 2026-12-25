package report

import (
	"fmt"
	"strings"
)

func docxDocumentInfoTable(ctx *docxContext) string {
	label := func(text string) docxCell {
		return docxSimpleCell(1490, text, "53", "", "", 0, true)
	}
	value := func(width int, text string) docxCell {
		return docxSimpleCell(width, text, "81", "", "", 0, false)
	}
	rows := [][]docxCell{
		{
			label("项目名称"),
			docxSimpleCell(7230, ctx.projectField, "81", "", "", 3, false),
		},
		{
			label("文档名称"),
			docxSimpleCell(7230, ctx.documentName, "81", "", "", 3, false),
		},
		{
			label("创 建 人"), value(4125, ctx.creator),
			docxSimpleCell(1478, "版本", "53", "", "", 0, true),
			value(1627, ctx.version),
		},
		{
			label("审 核 人"), value(4125, ctx.reviewer),
			docxSimpleCell(1478, "审核日期", "53", "", "", 0, true),
			value(1627, docxISODate(ctx.reviewDate)),
		},
		{
			label("接 收 方"), value(4125, ctx.receiver),
			docxSimpleCell(1478, "接收日期", "53", "", "", 0, true),
			value(1627, docxISODate(ctx.receiveDate)),
		},
	}
	return docxTableXML(8720, []int{1490, 4125, 1478, 1627}, rows, "single", 4, "single", 4, false, true)
}

const docxTOCFieldXML = `<w:p><w:pPr><w:pStyle w:val="18"/><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="8413"/></w:tabs></w:pPr>` +
	`<w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>` +
	`<w:r><w:instrText xml:space="preserve"> TOC \o &quot;1-3&quot; \h \z \u </w:instrText></w:r>` +
	`<w:r><w:fldChar w:fldCharType="separate"/></w:r>` +
	`<w:r><w:t>目录将在 Word 打开时自动更新</w:t></w:r>` +
	`<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>`

func docxTOCTable() string {
	rows := [][]docxCell{
		{{Width: 8521, Text: "目录", Style: "40", Bold: true}},
		{{Width: 8521, Raw: docxTOCFieldXML}},
	}
	return docxTableXML(8521, []int{8521}, rows, "", 0, "", 0, true, false)
}

func docxSummaryTable(ctx *docxContext) string {
	header := []docxCell{
		docxSimpleCell(1259, "漏洞等级", "99", "92CDDC", "", 0, true),
		docxSimpleCell(892, "数量", "99", "92CDDC", "", 0, true),
		docxSimpleCell(4984, "漏洞名称", "99", "92CDDC", "", 0, true),
	}
	rows := [][]docxCell{header}
	for gi, g := range ctx.groups {
		labelColor := ""
		if gi == 0 {
			labelColor = "FF0000"
		}
		names := make([]string, 0, len(g.Findings))
		for _, f := range g.Findings {
			names = append(names, docxFindingTitle(f))
		}
		if len(names) == 0 {
			names = []string{""}
		}
		for i, name := range names {
			vm := ""
			if len(names) > 1 {
				if i == 0 {
					vm = "restart"
				} else {
					vm = "continue"
				}
			}
			var labelCell, countCell docxCell
			if i == 0 {
				labelCell = docxSimpleCell(1259, g.Label, "99", "", labelColor, 0, true)
				countCell = docxSimpleCell(892, fmt.Sprintf("%d个", len(g.Findings)), "99", "", "", 0, true)
			} else {
				labelCell = docxCell{Width: 1259, VMerge: vm}
				countCell = docxCell{Width: 892, VMerge: vm}
			}
			labelCell.VMerge = vm
			countCell.VMerge = vm
			nameCell := docxSimpleCell(4984, name, "46", "", "", 0, false)
			rows = append(rows, []docxCell{labelCell, countCell, nameCell})
		}
	}
	return docxTableXML(7135, []int{1259, 892, 4984}, rows, "double", 2, "single", 4, true, false)
}

func docxScopeTable(ctx *docxContext) string {
	rows := [][]docxCell{{
		docxSimpleCell(879, "序号", "53", "8EAADB", "", 0, true),
		docxSimpleCell(2409, "名称", "53", "8EAADB", "", 0, true),
		docxSimpleCell(4988, "说明", "53", "8EAADB", "", 0, true),
	}}
	for i, row := range ctx.scope {
		desc := strings.TrimSpace(row.Description)
		if desc == "" {
			desc = "测试范围"
		}
		rows = append(rows, []docxCell{
			docxSimpleCell(879, fmt.Sprintf("%d", i+1), "81", "", "", 0, false),
			docxSimpleCell(2409, strings.TrimSpace(row.Name), "81", "", "", 0, false),
			docxSimpleCell(4988, desc, "46", "", "", 0, false),
		})
	}
	return docxTableXML(8276, []int{879, 2409, 4988}, rows, "double", 4, "single", 6, true, false)
}

func docxFindingRiskTable(content docxFindingContent, risk string) string {
	label := func(text string) docxCell {
		return docxSimpleCell(1384, text, "118", "99CCFF", "", 0, true)
	}
	value := func(blocks []docxBlock) docxCell {
		return docxCell{Width: 6975, Blocks: blocks, Style: "46", Fill: "FFFFFF"}
	}
	valueText := func(text string) docxCell {
		return docxCell{Width: 6975, Text: text, Style: "46", Fill: "FFFFFF"}
	}
	rows := [][]docxCell{
		{label("风险来源"), value(content.Source)},
		{label("风险级别"), valueText(risk)},
		{label("风险描述"), value(content.Description)},
		{label("测试过程"), value(content.Process)},
		{label("修复建议"), value(content.Fix)},
	}
	return docxTableXML(8359, []int{1384, 6975}, rows, "single", 4, "single", 4, false, false)
}

func docxAppendixTable() string {
	rows := [][]docxCell{
		{docxSimpleCell(8613, "安全风险状况说明", "53", "8EAADB", "", 2, true)},
	}
	for _, row := range docxAppendixRows {
		rows = append(rows, []docxCell{
			docxSimpleCell(1261, row.Label, "99", "", row.Color, 0, true),
			docxSimpleCell(7352, row.Description, "46", "", "", 0, false),
		})
	}
	return docxTableXML(8613, []int{1261, 7352}, rows, "single", 12, "single", 6, true, true)
}
