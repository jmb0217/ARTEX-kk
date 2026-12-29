package db

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestAssuranceLedgerVerificationAndRevalidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	tk, err := d.CreateTask("assurance ledger test", "composite target", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	state, err := d.EnsureTaskAssurance(ctx, tk.ID, tk.ExplorationID)
	if err != nil || state == nil {
		t.Fatalf("EnsureTaskAssurance: state=%v err=%v", state, err)
	}
	c, created, err := d.UpsertCriterion(ctx, CriterionUpsert{
		TaskID: tk.ID, ExplorationID: tk.ExplorationID,
		DedupeKey: "sql-injection-login", Statement: "登录接口不存在 SQL 注入", VulnClass: "sqli",
		Surface: "POST /login", Kind: CriterionKindCoverage, Source: CriterionSourceModeler,
		Required: true, Priority: 8, TestGuidance: "test boolean/time-based payloads",
	})
	if err != nil || !created || c == nil {
		t.Fatalf("UpsertCriterion: c=%+v created=%v err=%v", c, created, err)
	}
	if c.Status != CriterionOpen || !c.Required {
		t.Fatalf("new criterion status=%q required=%v", c.Status, c.Required)
	}

	// Re-upserting metadata must not overwrite status/evidence.
	c, created, err = d.UpsertCriterion(ctx, CriterionUpsert{
		TaskID: tk.ID, ExplorationID: tk.ExplorationID,
		DedupeKey: "sql-injection-login", Statement: "登录接口不存在 SQL 注入（更新）",
		Kind: CriterionKindCoverage, Source: CriterionSourceModeler, Required: true, Priority: 9,
	})
	if err != nil || created || c.Statement == "" {
		t.Fatalf("re-upsert: c=%+v created=%v err=%v", c, created, err)
	}

	proposal := CriterionProposal{
		Status: CriterionConfirmed, Reason: "time-based proof",
		EvidenceRefs:   []EvidenceRef{{Kind: "finding", ID: "12345", Role: "proof"}},
		TestedSurfaces: []string{"POST /login"}, By: "worker-1",
	}
	rc, rev, err := d.SubmitCriterionProposal(ctx, tk.ID, c.ID, proposal)
	if err != nil || rc == nil || rev <= 0 {
		t.Fatalf("SubmitCriterionProposal: c=%+v rev=%d err=%v", rc, rev, err)
	}
	if rc.Proposal.Status != CriterionConfirmed {
		t.Fatalf("proposal not persisted: %+v", rc.Proposal)
	}
	// Stale revision must be rejected.
	if _, err := d.ApplyCriterionVerification(ctx, tk.ID, c.ID, rev+1, CriterionConfirmed, "accept", "ok", proposal.EvidenceRefs, nil, ""); !errors.Is(err, ErrAssuranceStaleProposal) {
		t.Fatalf("stale verification err=%v, want ErrAssuranceStaleProposal", err)
	}
	ver, err := d.ApplyCriterionVerification(ctx, tk.ID, c.ID, rev, CriterionConfirmed, "accept", "evidence verified", proposal.EvidenceRefs, proposal.TestedSurfaces, "")
	if err != nil || ver == nil || ver.Status != CriterionConfirmed {
		t.Fatalf("ApplyCriterionVerification: c=%+v err=%v", ver, err)
	}
	state, err = d.GetTaskAssurance(ctx, tk.ID)
	if err != nil || state == nil || state.Generation < 2 {
		t.Fatalf("generation after verification: %+v err=%v", state, err)
	}
	_ = d.MarkAssuranceClosed(ctx, tk.ID, AssuranceDone)

	affected, err := d.RevalidateCriteriaForEvidence(ctx, tk.ID, EvidenceRef{Kind: "finding", ID: "12345"})
	if err != nil || len(affected) != 1 || affected[0] != c.ID {
		t.Fatalf("RevalidateCriteriaForEvidence affected=%v err=%v", affected, err)
	}
	after, err := d.GetCriterion(ctx, tk.ID, c.ID, "")
	if err != nil || after == nil {
		t.Fatalf("GetCriterion: %v", err)
	}
	if after.Status != CriterionInvalidated || after.Proposal.Status != "" || after.CompletedAt != nil {
		t.Fatalf("invalidated criterion = %+v", after)
	}
	state, _ = d.GetTaskAssurance(ctx, tk.ID)
	if state.Status == AssuranceDone || state.ClosedAt != nil {
		t.Fatalf("assurance should reopen after invalidation: %+v", state)
	}
}

func TestFindingInsertEnqueuesChainAssuranceJob(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	tk, err := d.CreateTask("finding chain trigger test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "SSRF", "SSRF", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := d.ListAssuranceJobs(ctx, tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, j := range jobs {
		if j.Kind == AssuranceJobChain && j.DedupeKey == "finding:"+strconv.FormatInt(fid, 10) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("chain job not enqueued for finding %"+"d: jobs=%+v", fid, jobs)
	}
}

func TestAssuranceJobClaimRequeueAndBackoff(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	tk, err := d.CreateTask("assurance job queue test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	id, created, err := d.EnqueueAssuranceJob(ctx, tk.ID, tk.ExplorationID, AssuranceJobModeler, "modeler:test", map[string]any{"x": 1}, false)
	if err != nil || !created || id <= 0 {
		t.Fatalf("enqueue id=%d created=%v err=%v", id, created, err)
	}
	// Another task's pending job may exist; claim until this task's job is found.
	deadline := time.Now().Add(3 * time.Second)
	var job *AssuranceJob
	for time.Now().Before(deadline) && job == nil {
		j, err := d.ClaimAssuranceJob(ctx, []string{AssuranceJobModeler})
		if err != nil {
			t.Fatal(err)
		}
		if j == nil {
			break
		}
		if j.ID == id {
			job = j
		}
	}
	if job == nil || job.Attempts != 1 {
		t.Fatalf("claim job=%+v want attempts=1", job)
	}
	if err := d.RequeueAssuranceJob(ctx, job.ID, "paused"); err != nil {
		t.Fatal(err)
	}
	var status string
	var attempts int
	if err := d.QueryRowContext(ctx, `SELECT status, attempts FROM task_assurance_jobs WHERE id=$1`, job.ID).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != AssuranceJobPending || attempts != 0 {
		t.Fatalf("requeue status=%s attempts=%d", status, attempts)
	}
	_, _ = d.ExecContext(ctx, `UPDATE task_assurance_jobs SET max_attempts=1 WHERE id=$1`, job.ID)
	job, err = d.ClaimAssuranceJob(ctx, []string{AssuranceJobModeler})
	if err != nil || job == nil || job.ID != id {
		// If another job was claimed first, loop to ours.
		for i := 0; i < 20 && job != nil && job.ID != id; i++ {
			job, err = d.ClaimAssuranceJob(ctx, []string{AssuranceJobModeler})
		}
	}
	if err != nil || job == nil || job.ID != id {
		t.Fatalf("re-claim job=%+v err=%v", job, err)
	}
	if err := d.FailAssuranceJob(ctx, job.ID, "boom"); err != nil {
		t.Fatal(err)
	}
	var failed int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM task_assurance_jobs WHERE id=$1 AND status='failed'`, job.ID).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	if failed != 1 {
		t.Fatalf("job should be terminal failed after max attempts")
	}
}
