package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) registerAssuranceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/assurance", s.getTaskAssurance)
	mux.HandleFunc("POST /api/tasks/{id}/assurance/criteria/{cid}/resolve", s.resolveCriterionHuman)
	mux.HandleFunc("POST /api/tasks/{id}/assurance/recheck", s.recheckTaskAssurance)
}

func (s *Server) getTaskAssurance(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ctx := r.Context()
	if _, err := s.m.pg.EnsureTaskAssurance(ctx, taskID, t.ExpID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	state, err := s.m.pg.GetTaskAssurance(ctx, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	criteria, err := s.m.pg.ListCriteria(ctx, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	jobs, err := s.m.pg.ListAssuranceJobs(ctx, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	byStatus := map[string]int{}
	required, resolved := 0, 0
	for _, c := range criteria {
		byStatus[c.Status]++
		if c.Required {
			required++
			if db.IsTerminalCriterionStatus(c.Status) {
				resolved++
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"task_id":   t.ID,
		"assurance": state,
		"criteria":  criteria,
		"jobs":      jobs,
		"summary": map[string]any{
			"total": len(criteria), "required": required, "resolved": resolved, "by_status": byStatus,
		},
	})
}

func (s *Server) resolveCriterionHuman(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || cid <= 0 {
		writeErr(w, 400, "bad criterion id")
		return
	}
	var body struct {
		Status       string           `json:"status"`
		Reason       string           `json:"reason"`
		EvidenceRefs []db.EvidenceRef `json:"evidence_refs"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	status := strings.ToLower(strings.TrimSpace(body.Status))
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		writeErr(w, 400, "必须填写人工确认理由")
		return
	}
	switch status {
	case "open", "confirmed", "negative", "na", "blocked", "needs_human":
	default:
		writeErr(w, 400, "invalid status")
		return
	}
	ctx := r.Context()
	c, err := s.m.pg.GetCriterion(ctx, taskID, cid, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "criterion not found")
		return
	}
	refs := body.EvidenceRefs
	if status != "open" && len(refs) > 0 {
		valid, problems := s.validateCriterionEvidence(ctx, taskID, t.ExpID, refs)
		if len(problems) > 0 {
			writeErr(w, 400, strings.Join(problems, "；"))
			return
		}
		refs = valid
	}
	if status == "open" {
		refs = nil
	}
	updated, err := s.m.pg.ApplyCriterionVerification(ctx, taskID, cid, 0, status, "human",
		"人工确认: "+reason, refs, nil, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if status == "open" {
		_, _ = s.reconcileGapIntents(ictx, t)
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "人工将验收项 #" + strconv.FormatInt(cid, 10) + " 标记为 " + status + "：" + clipRunes(reason, 120)})
	if isTerminalStatus(s.m.TaskStatus(t.ID)) {
		s.reviveTask(t)
	} else {
		t.Notify()
	}
	writeJSON(w, 200, map[string]any{"criterion": updated})
}

func (s *Server) recheckTaskAssurance(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	ready, summary, err := s.evaluateTaskClosure(r.Context(), t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ready": ready, "summary": summary})
}
