package report

import (
	"fmt"
	"strings"
)

var docxXMLReplacer = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")

func docxEsc(s string) string { return docxXMLReplacer.Replace(s) }

func docxRunXML(text, color string, bold, code bool) string {
	if text == "" {
		return ""
	}
	var rPr strings.Builder
	rPr.WriteString("<w:rPr>")
	if code {
		rPr.WriteString(`<w:rFonts w:hint="eastAsia" w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="宋体" w:cs="Consolas"/>`)
	} else if color != "" || bold {
		rPr.WriteString(`<w:rFonts w:hint="eastAsia"/>`)
	}
	if bold {
		rPr.WriteString("<w:b/><w:bCs/>")
	}
	if color != "" {
		fmt.Fprintf(&rPr, `<w:color w:val="%s"/>`, docxEsc(color))
	}
	if code {
		rPr.WriteString(`<w:sz w:val="18"/><w:szCs w:val="18"/>`)
	}
	rPr.WriteString("</w:rPr>")
	return "<w:r>" + rPr.String() + `<w:t xml:space="preserve">` + docxEsc(text) + "</w:t></w:r>"
}

func docxNumPrXML(numID, ilvl int) string {
	if numID <= 0 {
		return ""
	}
	return fmt.Sprintf(`<w:numPr><w:ilvl w:val="%d"/><w:numId w:val="%d"/></w:numPr>`, ilvl, numID)
}

// docxParagraph builds one body paragraph. numID=0 omits numbering; use the
// paragraph style's own numbering/list settings in that case.
func docxParagraph(style, text string, numID, ilvl int, bold bool, color string) string {
	var b strings.Builder
	b.WriteString("<w:p><w:pPr>")
	if style != "" {
		fmt.Fprintf(&b, `<w:pStyle w:val="%s"/>`, style)
	}
	b.WriteString(docxNumPrXML(numID, ilvl))
	b.WriteString("</w:pPr>")
	if text != "" {
		b.WriteString(docxRunXML(text, color, bold, false))
	}
	b.WriteString("</w:p>")
	return b.String()
}

func docxEmptyParagraph(style string) string {
	return docxParagraph(style, "", 0, 0, false, "")
}

func docxPageBreakParagraph() string {
	return `<w:p><w:pPr><w:pStyle w:val="35"/></w:pPr><w:r><w:br w:type="page"/></w:r></w:p>`
}

func docxBlockParagraph(block docxBlock, style string) string {
	if style == "" {
		style = "46"
	}
	var b strings.Builder
	b.WriteString("<w:p><w:pPr>")
	fmt.Fprintf(&b, `<w:pStyle w:val="%s"/>`, style)
	b.WriteString("</w:pPr>")
	if block.Text != "" {
		b.WriteString(docxRunXML(block.Text, "", block.Bold, block.Code))
	}
	b.WriteString("</w:p>")
	return b.String()
}

type docxCell struct {
	Width  int
	Span   int
	VMerge string // "", "restart", "continue"
	Fill   string
	Style  string
	Text   string
	Raw    string // raw paragraph XML; used for the TOC field cell
	Blocks []docxBlock
	Color  string
	Bold   bool
}

func docxCellXML(c docxCell) string {
	if c.Width == 0 {
		c.Width = 1000
	}
	var b strings.Builder
	b.WriteString("<w:tc><w:tcPr>")
	fmt.Fprintf(&b, `<w:tcW w:w="%d" w:type="dxa"/>`, c.Width)
	if c.Span > 1 {
		fmt.Fprintf(&b, `<w:gridSpan w:val="%d"/>`, c.Span)
	}
	switch c.VMerge {
	case "restart":
		b.WriteString(`<w:vMerge w:val="restart"/>`)
	case "continue":
		b.WriteString("<w:vMerge/>")
	}
	if c.Fill != "" {
		fmt.Fprintf(&b, `<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, docxEsc(c.Fill))
	}
	b.WriteString(`<w:vAlign w:val="center"/></w:tcPr>`)
	style := c.Style
	if style == "" {
		style = "46"
	}
	if c.Raw != "" {
		b.WriteString(c.Raw)
	} else if len(c.Blocks) > 0 {
		for _, block := range c.Blocks {
			b.WriteString(docxBlockParagraph(block, style))
		}
	} else {
		lines := strings.Split(c.Text, "\n")
		for _, line := range lines {
			b.WriteString(docxBlockParagraph(docxBlock{Text: line, Bold: c.Bold}, style))
		}
	}
	b.WriteString("</w:tc>")
	return b.String()
}

// docxSimpleCell is the common one-paragraph table cell constructor.
func docxSimpleCell(width int, text, style, fill, color string, span int, bold bool) docxCell {
	return docxCell{Width: width, Text: text, Style: style, Fill: fill, Color: color, Span: span, Bold: bold}
}

func docxTableXML(width int, grid []int, rows [][]docxCell, outerVal string, outerSz int, insideVal string, insideSz int, centered bool, keepTogether bool) string {
	if width <= 0 {
		for _, w := range grid {
			width += w
		}
	}
	var b strings.Builder
	b.WriteString("<w:tbl><w:tblPr>")
	if outerSz > 0 {
		fmt.Fprintf(&b, `<w:tblBorders>`+
			`<w:top w:val="%s" w:sz="%d" w:space="0" w:color="auto"/>`+
			`<w:left w:val="%s" w:sz="%d" w:space="0" w:color="auto"/>`+
			`<w:bottom w:val="%s" w:sz="%d" w:space="0" w:color="auto"/>`+
			`<w:right w:val="%s" w:sz="%d" w:space="0" w:color="auto"/>`+
			`<w:insideH w:val="%s" w:sz="%d" w:space="0" w:color="auto"/>`+
			`<w:insideV w:val="%s" w:sz="%d" w:space="0" w:color="auto"/>`+
			`</w:tblBorders>`,
			outerVal, outerSz, outerVal, outerSz, outerVal, outerSz, outerVal, outerSz,
			insideVal, insideSz, insideVal, insideSz)
	}
	fmt.Fprintf(&b, `<w:tblW w:w="%d" w:type="dxa"/>`, width)
	if centered {
		b.WriteString(`<w:jc w:val="center"/>`)
	}
	b.WriteString(`<w:tblLayout w:type="fixed"/>`)
	b.WriteString(`<w:tblCellMar><w:top w:w="28" w:type="dxa"/><w:left w:w="108" w:type="dxa"/><w:bottom w:w="28" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar>`)
	b.WriteString("</w:tblPr><w:tblGrid>")
	for _, w := range grid {
		fmt.Fprintf(&b, `<w:gridCol w:w="%d"/>`, w)
	}
	b.WriteString("</w:tblGrid>")
	for ri, row := range rows {
		var rowXML strings.Builder
		rowXML.WriteString("<w:tr>")
		if keepTogether {
			rowXML.WriteString("<w:trPr><w:cantSplit/></w:trPr>")
		}
		for _, cell := range row {
			rowXML.WriteString(docxCellXML(cell))
		}
		rowXML.WriteString("</w:tr>")
		xml := rowXML.String()
		if keepTogether && ri < len(rows)-1 {
			xml = strings.ReplaceAll(xml, "<w:pPr>", "<w:pPr><w:keepNext/>")
		}
		b.WriteString(xml)
	}
	b.WriteString("</w:tbl>")
	return b.String()
}
