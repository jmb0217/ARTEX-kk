package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestClosureGateBlocksUntilCriteriaVerifiedAndCriticDone(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("assurance gate", "composite target", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	ctx := context.Background()

	if _, err := m.pg.EnsureTaskAssurance(ctx, mustTaskID(t, task.ID), task.ExpID); err != nil {
		t.Fatal(err)
	}
	c, _, err := m.pg.UpsertCriterion(ctx, db.CriterionUpsert{
		TaskID: mustTaskID(t, task.ID), ExplorationID: task.ExpID,
		DedupeKey: "gate-criterion", Statement: "验证登录接口不存在 SQL 注入",
		VulnClass: "sqli", Surface: "POST /login", Kind: db.CriterionKindCoverage,
		Source: db.CriterionSourceModeler, Required: true, Priority: 8,
	})
	if err != nil {
		t.Fatal(err)
	}

	ready, summary, err := s.evaluateTaskClosure(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	if ready || !strings.Contains(summary, "验收项") {
		t.Fatalf("gate should block open criterion: ready=%v summary=%q", ready, summary)
	}
	// Gate deterministic bridge should have created a criterion-bound intent.
	after, err := m.pg.GetCriterion(ctx, mustTaskID(t, task.ID), c.ID, "")
	if err != nil || after == nil {
		t.Fatalf("GetCriterion: %v", err)
	}
	if after.Status != db.CriterionTesting || after.AttemptCount < 1 {
		t.Fatalf("criterion after gate reconcile = %+v", after)
	}

	if _, err := m.pg.ApplyCriterionVerification(ctx, mustTaskID(t, task.ID), c.ID, after.Revision, db.CriterionConfirmed, "accept", "verified", []db.EvidenceRef{{Kind: "node", ID: "1", Role: "proof"}}, nil, ""); err != nil {
		t.Fatal(err)
	}
	ready, summary, err = s.evaluateTaskClosure(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	if ready || !strings.Contains(summary, "覆盖评审") {
		t.Fatalf("gate should wait for coverage critic: ready=%v summary=%q", ready, summary)
	}
	jobs, err := m.pg.ListAssuranceJobs(ctx, mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	var critic *db.AssuranceJob
	for _, j := range jobs {
		if j.Kind == db.AssuranceJobCritic {
			critic = j
			break
		}
	}
	if critic == nil {
		t.Fatalf("critic job not enqueued: %+v", jobs)
	}
	if err := m.pg.CompleteAssuranceJob(ctx, critic.ID, map[string]any{"summary": "ok"}); err != nil {
		t.Fatal(err)
	}
	ready, summary, err = s.evaluateTaskClosure(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	if !ready || !strings.Contains(summary, "通过") {
		t.Fatalf("gate should pass after criterion + critic: ready=%v summary=%q", ready, summary)
	}
}

func TestFindingEvidenceChangeInvalidatesCriterion(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("evidence invalidation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	ctx := context.Background()
	taskID := mustTaskID(t, task.ID)

	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "x", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := m.pg.AddFinding(taskID, nodeID, "SQLi", "SQL 注入", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.EnsureTaskAssurance(ctx, taskID, task.ExpID); err != nil {
		t.Fatal(err)
	}
	c, _, err := m.pg.UpsertCriterion(ctx, db.CriterionUpsert{
		TaskID: taskID, ExplorationID: task.ExpID, DedupeKey: "ev-criterion",
		Statement: "登录接口 SQL 注入", Kind: db.CriterionKindCoverage,
		Source: db.CriterionSourceModeler, Required: true, Priority: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	refs := []db.EvidenceRef{{Kind: "finding", ID: itoa64(fid), Role: "proof"}}
	if _, err := m.pg.ApplyCriterionVerification(ctx, taskID, c.ID, 0, db.CriterionConfirmed, "accept", "ok", refs, nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.SetFindingEvidence(fid, "edited proof"); err != nil {
		t.Fatal(err)
	}
	s.invalidateFindingChange(ctx, fid)
	got, err := m.pg.GetCriterion(ctx, taskID, c.ID, "")
	if err != nil || got == nil {
		t.Fatalf("GetCriterion: %v", err)
	}
	if got.Status != db.CriterionInvalidated {
		t.Fatalf("criterion should be invalidated after finding evidence edit, got %q", got.Status)
	}
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestVerifyJobRejectsConfirmedWithoutEvidenceDeterministically(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("verify deterministic", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	ctx := context.Background()
	taskID := mustTaskID(t, task.ID)
	if _, err := m.pg.EnsureTaskAssurance(ctx, taskID, task.ExpID); err != nil {
		t.Fatal(err)
	}
	c, _, err := m.pg.UpsertCriterion(ctx, db.CriterionUpsert{
		TaskID: taskID, ExplorationID: task.ExpID, DedupeKey: "verify-empty-evidence",
		Statement: "验证任意文件读取", Kind: db.CriterionKindCoverage,
		Source: db.CriterionSourceModeler, Required: true, Priority: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, rev, err := m.pg.SubmitCriterionProposal(ctx, taskID, c.ID, db.CriterionProposal{
		Status: db.CriterionConfirmed, Reason: "seems likely", By: "worker",
	})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := m.pg.ListAssuranceJobs(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	var vj *db.AssuranceJob
	for _, j := range jobs {
		if j.Kind == db.AssuranceJobVerify {
			vj = j
			break
		}
	}
	if vj == nil {
		t.Fatalf("verify job not queued: %+v", jobs)
	}
	if payloadRev := rev; payloadRev <= 0 {
		t.Fatal("invalid proposal revision")
	}
	res, err := s.processVerifyJob(ctx, task, vj)
	if err != nil {
		t.Fatal(err)
	}
	result, _ := res.(map[string]any)
	if result["verdict"] != "reject" {
		t.Fatalf("expected deterministic reject, got %+v", res)
	}
	got, _ := m.pg.GetCriterion(ctx, taskID, c.ID, "")
	if got == nil || got.Status == db.CriterionConfirmed || got.VerifierVerdict != "reject" || got.Proposal.Status != "" {
		t.Fatalf("criterion after deterministic reject = %+v", got)
	}
	if got.Status != db.CriterionOpen && got.Status != db.CriterionTesting {
		t.Fatalf("rejected criterion should be open/testing, got %q", got.Status)
	}
}

func TestAssuranceHumanResolveAndReadAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("assurance api", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	ctx := context.Background()
	taskID := mustTaskID(t, task.ID)
	if _, err := m.pg.EnsureTaskAssurance(ctx, taskID, task.ExpID); err != nil {
		t.Fatal(err)
	}
	c, _, err := m.pg.UpsertCriterion(ctx, db.CriterionUpsert{
		TaskID: taskID, ExplorationID: task.ExpID, DedupeKey: "human-resolve",
		Statement: "业务逻辑类验收项需要人工确认", Kind: db.CriterionKindGoal,
		Source: db.CriterionSourceModeler, Required: true, Priority: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"status":"confirmed","reason":"人工核实业务规则后确认"}`
	r := httptest.NewRequest("POST", "/api/tasks/"+task.ID+"/assurance/criteria/"+itoa64(c.ID)+"/resolve", strings.NewReader(body))
	r.SetPathValue("id", task.ID)
	r.SetPathValue("cid", itoa64(c.ID))
	w := httptest.NewRecorder()
	s.resolveCriterionHuman(w, r)
	if w.Code != 200 {
		t.Fatalf("resolve status=%d body=%s", w.Code, w.Body.String())
	}
	got, _ := m.pg.GetCriterion(ctx, taskID, c.ID, "")
	if got == nil || got.Status != db.CriterionConfirmed || got.VerifierVerdict != "human" {
		t.Fatalf("resolved criterion = %+v", got)
	}
	gw := httptest.NewRecorder()
	gr := httptest.NewRequest("GET", "/api/tasks/"+task.ID+"/assurance", nil)
	gr.SetPathValue("id", task.ID)
	s.getTaskAssurance(gw, gr)
	if gw.Code != 200 {
		t.Fatalf("get assurance status=%d body=%s", gw.Code, gw.Body.String())
	}
	var resp struct {
		Summary struct {
			Total    int `json:"total"`
			Required int `json:"required"`
			Resolved int `json:"resolved"`
		} `json:"summary"`
		Criteria []db.Criterion `json:"criteria"`
	}
	if err := json.Unmarshal(gw.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Summary.Total != 1 || resp.Summary.Required != 1 || resp.Summary.Resolved != 1 || len(resp.Criteria) != 1 {
		t.Fatalf("assurance API response = %+v", resp)
	}
}
