package report

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The template is a copy of XX系统渗透测试报告模板.docx. Keeping it next to the
// writer lets us preserve the template's styles, three sections, headers/footers,
// VML watermark, numbering and theme while regenerating only word/document.xml.
//
//go:embed templates/penetration_report.docx
var docxTemplate []byte

// DocxScopeRow is one row of the 测试范围 table.
type DocxScopeRow struct {
	Name        string
	Description string
}

// DocxMeta carries task-level metadata the caller resolved (task, task scope,
// assets). Optional fields receive sensible defaults.
type DocxMeta struct {
	ProjectName  string
	DocumentName string
	Organization string
	Version      string
	Creator      string
	Reviewer     string
	Receiver     string
	ReviewDate   time.Time
	ReceiveDate  time.Time
	ReportDate   time.Time
	TestStart    time.Time
	Scope        []DocxScopeRow
}

// DocxInput is the data needed to export one task's report.
type DocxInput struct {
	Meta            DocxMeta
	TaskName        string
	TaskDescription string
	TaskCreatedAt   time.Time
	Findings        []*db.DBFinding
	Assets          map[int64]*db.Asset
}

type docxContext struct {
	projectName  string
	documentName string
	projectField string
	organization string
	version      string
	creator      string
	reviewer     string
	receiver     string
	reportDate   time.Time
	testStart    time.Time
	reviewDate   time.Time
	receiveDate  time.Time
	scope        []DocxScopeRow
	findings     []*db.DBFinding
	assets       map[int64]*db.Asset
	groups       []docxSeverityGroup
	high         []*db.DBFinding
	medium       []*db.DBFinding
	low          []*db.DBFinding
}

func newDocxContext(in DocxInput) *docxContext {
	now := time.Now()
	ctx := &docxContext{
		assets: in.Assets,
	}
	ctx.projectName = strings.TrimSpace(in.Meta.ProjectName)
	if ctx.projectName == "" {
		ctx.projectName = strings.TrimSpace(in.TaskName)
	}
	if ctx.projectName == "" {
		ctx.projectName = strings.TrimSpace(in.TaskDescription)
	}
	if ctx.projectName == "" {
		ctx.projectName = "未命名系统"
	}
	ctx.documentName = strings.TrimSpace(in.Meta.DocumentName)
	if ctx.documentName == "" {
		ctx.documentName = ctx.projectName
		if !strings.Contains(ctx.documentName, "报告") {
			ctx.documentName += "AI渗透测试报告"
		}
	}
	ctx.projectField = ctx.projectName
	if !strings.Contains(ctx.projectField, "渗透测试") {
		ctx.projectField += "AI渗透测试"
	}
	ctx.organization = strings.TrimSpace(in.Meta.Organization)
	if ctx.organization == "" {
		ctx.organization = docxDefaultOrganization
	}
	ctx.version = strings.TrimSpace(in.Meta.Version)
	if ctx.version == "" {
		ctx.version = "1.0"
	}
	ctx.creator = strings.TrimSpace(in.Meta.Creator)
	if ctx.creator == "" {
		ctx.creator = ctx.organization
	}
	ctx.reviewer = strings.TrimSpace(in.Meta.Reviewer)
	if ctx.reviewer == "" {
		ctx.reviewer = ctx.organization
	}
	ctx.receiver = strings.TrimSpace(in.Meta.Receiver)
	ctx.reportDate = in.Meta.ReportDate
	if ctx.reportDate.IsZero() {
		ctx.reportDate = now
	}
	ctx.reviewDate = in.Meta.ReviewDate
	if ctx.reviewDate.IsZero() {
		ctx.reviewDate = ctx.reportDate
	}
	ctx.receiveDate = in.Meta.ReceiveDate
	if ctx.receiveDate.IsZero() {
		ctx.receiveDate = ctx.reportDate
	}
	ctx.testStart = in.Meta.TestStart
	if ctx.testStart.IsZero() {
		ctx.testStart = in.TaskCreatedAt
	}
	if ctx.testStart.IsZero() && len(in.Findings) > 0 {
		ctx.testStart = in.Findings[len(in.Findings)-1].CreatedAt
	}
	if ctx.testStart.IsZero() {
		ctx.testStart = ctx.reportDate
	}
	ctx.findings = in.Findings
	ctx.groups, ctx.high, ctx.medium, ctx.low = groupFindings(in.Findings)
	ctx.scope = in.Meta.Scope
	if len(ctx.scope) == 0 {
		ctx.scope = defaultScopeFromFindings(in.Findings, in.Assets, ctx.projectName)
	}
	return ctx
}

// TaskReportDocx renders one task's penetration-test report using the supplied
// template. Only word/document.xml is regenerated; every other package part
// (headers/footers containing the watermark and header text, styles, numbering,
// theme, section page setup) is copied verbatim from the template.
func TaskReportDocx(in DocxInput) ([]byte, error) {
	ctx := newDocxContext(in)
	docXML, err := buildDocxDocumentXML(ctx)
	if err != nil {
		return nil, err
	}
	return packageDocx(docXML)
}

func packageDocx(documentXML []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(docxTemplate), int64(len(docxTemplate)))
	if err != nil {
		return nil, fmt.Errorf("open report template: %w", err)
	}
	type entry struct {
		name string
		data []byte
	}
	entries := make([]entry, 0, len(zr.File))
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("read template %s: %w", f.Name, err)
		}
		var buf bytes.Buffer
		_, copyErr := buf.ReadFrom(rc)
		closeErr := rc.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("read template %s: %w", f.Name, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close template %s: %w", f.Name, closeErr)
		}
		data := buf.Bytes()
		switch f.Name {
		case "word/document.xml":
			data = documentXML
		case "word/settings.xml":
			data = addUpdateFields(data)
		}
		entries = append(entries, entry{name: f.Name, data: data})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("report template is empty")
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("write docx %s: %w", e.name, err)
		}
		if _, err := w.Write(e.data); err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("write docx %s: %w", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalize docx: %w", err)
	}
	return out.Bytes(), nil
}

func addUpdateFields(settings []byte) []byte {
	if bytes.Contains(settings, []byte("w:updateFields")) {
		return settings
	}
	return bytes.Replace(settings, []byte("</w:settings>"), []byte(`<w:updateFields w:val="true"/></w:settings>`), 1)
}

var docxSectPrRe = regexp.MustCompile(`(?s)<w:sectPr>.*?</w:sectPr>`)

func buildDocxDocumentXML(ctx *docxContext) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(docxTemplate), int64(len(docxTemplate)))
	if err != nil {
		return nil, fmt.Errorf("open report template: %w", err)
	}
	var original []byte
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("read template document.xml: %w", err)
		}
		var buf bytes.Buffer
		_, copyErr := buf.ReadFrom(rc)
		_ = rc.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("read template document.xml: %w", copyErr)
		}
		original = buf.Bytes()
		break
	}
	if len(original) == 0 {
		return nil, fmt.Errorf("report template has no word/document.xml")
	}
	sectPrs := docxSectPrRe.FindAll(original, -1)
	if len(sectPrs) < 3 {
		return nil, fmt.Errorf("report template has %d sections, want at least 3", len(sectPrs))
	}
	bodyStart := bytes.Index(original, []byte("<w:body>"))
	bodyEnd := bytes.LastIndex(original, []byte("</w:body>"))
	if bodyStart < 0 || bodyEnd < 0 || bodyEnd <= bodyStart {
		return nil, fmt.Errorf("report template document body not found")
	}
	newBody := buildDocxBody(ctx, string(sectPrs[0]), string(sectPrs[1]), string(sectPrs[2]))
	out := make([]byte, 0, bodyStart+len(newBody)+len(original)-bodyEnd)
	out = append(out, original[:bodyStart+len("<w:body>")]...)
	out = append(out, []byte(newBody)...)
	out = append(out, original[bodyEnd:]...)
	return out, nil
}

func docxChineseDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return fmt.Sprintf("%d年%d月%d日", t.Year(), int(t.Month()), t.Day())
}

func docxISODate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02")
}
