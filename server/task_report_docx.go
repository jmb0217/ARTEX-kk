package server

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func scopeKindLabel(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "company":
		return "公司主体"
	case "root_domain":
		return "主域名"
	case "subdomain":
		return "子域名"
	case "ip":
		return "IP 地址"
	case "cidr":
		return "IP 网段"
	case "icp":
		return "ICP 备案"
	case "keyword":
		return "关键字"
	default:
		return "测试范围"
	}
}

func scopeRowName(ts db.TaskScope) string {
	switch strings.ToLower(strings.TrimSpace(ts.Kind)) {
	case "company":
		return strings.TrimSpace(ts.CompanyName)
	case "root_domain", "subdomain":
		return strings.TrimSpace(ts.Domain)
	case "ip", "cidr":
		if v := strings.TrimSpace(ts.Net); v != "" {
			return v
		}
	case "icp", "keyword":
		if v := strings.TrimSpace(ts.Value); v != "" {
			return v
		}
	}
	for _, v := range []string{ts.Domain, ts.Net, ts.Value} {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func buildReportScopeRows(rows []db.TaskScope) []report.DocxScopeRow {
	seen := map[string]bool{}
	var out []report.DocxScopeRow
	for _, ts := range rows {
		name := scopeRowName(ts)
		if name == "" {
			continue
		}
		desc := strings.TrimSpace(ts.Reason)
		if desc == "" {
			desc = scopeKindLabel(ts.Kind)
		}
		key := name + "\x00" + desc
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, report.DocxScopeRow{Name: name, Description: desc})
	}
	return out
}

func reportProjectName(t *Task, explicit string, scope []report.DocxScopeRow, findings []*db.DBFinding, assets map[int64]*db.Asset) string {
	if name := strings.TrimSpace(explicit); name != "" {
		return name
	}
	if t != nil {
		if name := strings.TrimSpace(t.Name); name != "" {
			return name
		}
	}
	for _, row := range scope {
		if name := strings.TrimSpace(row.Name); name != "" {
			return name
		}
	}
	for _, f := range findings {
		if f == nil {
			continue
		}
		for _, id := range f.AssetIDs {
			if a := assets[id]; a != nil {
				if name := docxReportAssetLabel(a); name != "" {
					return name
				}
			}
		}
	}
	if t != nil {
		desc := strings.TrimSpace(t.Description)
		if i := strings.IndexAny(desc, "\r\n"); i >= 0 {
			desc = strings.TrimSpace(desc[:i])
		}
		if desc != "" {
			if utf8.RuneCountInString(desc) > 80 {
				desc = string([]rune(desc)[:80])
			}
			return desc
		}
	}
	return ""
}

func docxReportAssetLabel(a *db.Asset) string {
	switch {
	case a == nil:
		return ""
	case a.URL != "":
		return a.URL
	case a.Domain != "":
		return a.Domain
	case a.IP != "":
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

func docxReportFilename(projectName string, now time.Time) string {
	name := strings.TrimSpace(projectName)
	if name == "" {
		name = "渗透测试"
	}
	name = strings.NewReplacer("/", "-", "\\", "-", ":", "-", "*", "", "?", "", `"`, "", "<", "", ">", "", "|", "", "\r", "", "\n", "").Replace(name)
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > 60 {
		name = string([]rune(name)[:60])
	}
	if name == "" {
		name = "渗透测试"
	}
	return fmt.Sprintf("%s-AI渗透测试报告-%s.docx", name, now.Format("20060102-150405"))
}

// taskReportFindings returns this task's findings plus findings inherited from
// direct source tasks (the same read-only related-task view shown by the task
// findings tab), de-duplicated by finding id.
func (s *Server) taskReportFindings(t *Task) ([]*db.DBFinding, error) {
	own, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
	if err != nil {
		return nil, err
	}
	if len(t.SourceTaskIDs) == 0 {
		return own, nil
	}
	seen := make(map[int64]bool, len(own))
	out := make([]*db.DBFinding, 0, len(own))
	appendUnique := func(list []*db.DBFinding) {
		for _, f := range list {
			if f == nil || seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	appendUnique(own)
	for _, sid := range t.SourceTaskIDs {
		if sid <= 0 {
			continue
		}
		more, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(sid, 10)}, nil)
		if err != nil {
			return nil, err
		}
		appendUnique(more)
	}
	return out, nil
}

// taskReportDocx exports a single task's vulnerability summary and detailed
// per-finding reports as a Word document based on the penetration-test report
// template. It preserves the template's watermark/header/footer and uses the
// template's heading numbering and TOC field so Word renumbers and refreshes the
// table of contents automatically.
func (s *Server) taskReportDocx(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	fs, err := s.taskReportFindings(t)
	if err != nil {
		log.Printf("[report.docx] task=%s findings: %v", t.ID, err)
		writeErr(w, 500, "读取任务漏洞失败: "+err.Error())
		return
	}
	var scopeRows []report.DocxScopeRow
	if as := s.m.Assets(); as != nil {
		if taskID, parseErr := strconv.ParseInt(t.ID, 10, 64); parseErr == nil {
			scope, scopeErr := as.ListTaskScope(taskID)
			if scopeErr != nil {
				log.Printf("[report.docx] task=%s scope: %v", t.ID, scopeErr)
			} else {
				scopeRows = buildReportScopeRows(scope)
			}
		}
	}
	assets := s.resolveFindingAssets(fs)
	projectName := reportProjectName(t, q.Get("project_name"), scopeRows, fs, assets)
	now := time.Now()
	var createdAt time.Time
	if t.CreatedAt > 0 {
		createdAt = time.Unix(t.CreatedAt, 0)
	}
	out, err := report.TaskReportDocx(report.DocxInput{
		Meta: report.DocxMeta{
			ProjectName:  projectName,
			DocumentName: q.Get("document_name"),
			Organization: q.Get("organization"),
			Version:      q.Get("version"),
			Reviewer:     q.Get("reviewer"),
			Receiver:     q.Get("receiver"),
			ReportDate:   now,
			TestStart:    createdAt,
			Scope:        scopeRows,
		},
		TaskName:        t.Name,
		TaskDescription: t.Description,
		TaskCreatedAt:   createdAt,
		Findings:        fs,
		Assets:          assets,
	})
	if err != nil {
		log.Printf("[report.docx] task=%s render: %v", t.ID, err)
		writeErr(w, 500, "生成 Word 报告失败: "+err.Error())
		return
	}
	filename := docxReportFilename(projectName, now)
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, sanitizeFilename(filename), url.PathEscape(filename)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(out)
}
