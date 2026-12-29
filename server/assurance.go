package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// assuranceJobTimeout bounds one modeler/critic/chain/verifier LLM call. Jobs
// run outside the task execution context so a paused/concurrency-blocked task
// does not abort an in-flight analysis; the task runner will only accept results
// for tasks that are still alive.
const assuranceJobTimeout = 6 * time.Minute

const assuranceWorkerCount = 2

const maxCriterionIntentsPerCriterion = 3

// closureGap describes one required ledger item that is not yet conclusively
// resolved. It is serialized into last_closure and surfaced in activity text.
type closureGap struct {
	CriterionID int64  `json:"criterion_id,omitempty"`
	Statement   string `json:"statement,omitempty"`
	Status      string `json:"status,omitempty"`
	Source      string `json:"source,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Reason      string `json:"reason"`
}

// closureReport is persisted in task_assurance.last_closure.
type closureReport struct {
	Ready        bool         `json:"ready"`
	Summary      string       `json:"summary"`
	Total        int          `json:"total"`
	Required     int          `json:"required"`
	Resolved     int          `json:"resolved"`
	Open         int          `json:"open"`
	ActiveJobs   int          `json:"active_jobs"`
	FailedJobs   int          `json:"failed_jobs"`
	ModelerRuns  int          `json:"modeler_runs"`
	CriticRuns   int          `json:"critic_runs"`
	ChainRuns    int          `json:"chain_runs"`
	VerifierRuns int          `json:"verifier_runs"`
	Gaps         []closureGap `json:"gaps"`
}

// StartAssuranceWorker starts the durable ledger job consumer. Jobs are claimed
// from PostgreSQL so restarts resume modeler/chain/verifier work.
func (s *Server) startAssuranceWorker() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	for i := 0; i < assuranceWorkerCount; i++ {
		go s.runAssuranceWorker(s.ctx)
	}
}

func (s *Server) runAssuranceWorker(ctx context.Context) {
	// Recover jobs left in running by a previous process. Best-effort; the claim
	// query also tolerates stale rows once their timestamp crosses the threshold.
	if n, err := s.m.pg.RequeueStaleAssuranceJobs(ctx, 15*time.Minute); err != nil {
		log.Printf("[assurance] recover stale jobs: %v", err)
	} else if n > 0 {
		log.Printf("[assurance] recovered %d stale jobs", n)
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		for {
			if ctx.Err() != nil {
				return
			}
			job, err := s.m.pg.ClaimAssuranceJob(ctx, nil)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("[assurance] claim job: %v", err)
				}
				break
			}
			if job == nil {
				break
			}
			s.handleAssuranceJob(ctx, job)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) handleAssuranceJob(parent context.Context, job *db.AssuranceJob) {
	if job == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[assurance] job %d (%s) panic: %v", job.ID, job.Kind, r)
			_ = s.m.pg.FailAssuranceJob(parent, job.ID, fmt.Sprintf("panic: %v", r))
		}
	}()
	ctx, cancel := context.WithTimeout(parent, assuranceJobTimeout)
	defer cancel()
	taskIDStr := strconv.FormatInt(job.TaskID, 10)
	t, ok := s.m.Task(taskIDStr)
	if !ok || t == nil {
		_ = s.m.pg.SkipAssuranceJob(ctx, job.ID, "task not loaded")
		return
	}
	if s.engine.IsDeleting(t.ID) || s.engine.IsPaused(t.ID) {
		// The task can become paused/deleted between claim and execution. Return
		// the job to pending without burning an attempt or adding backoff.
		_ = s.m.pg.RequeueAssuranceJob(ctx, job.ID, "task paused or deleting; requeued")
		return
	}
	status := s.m.TaskStatus(t.ID)
	if isTerminalStatus(status) {
		_ = s.m.pg.SkipAssuranceJob(ctx, job.ID, "task is terminal")
		return
	}
	// Ensure the ledger row exists for every job kind.
	state, err := s.m.pg.EnsureTaskAssurance(ctx, job.TaskID, job.ExplorationID)
	if err != nil {
		_ = s.m.pg.FailAssuranceJob(ctx, job.ID, err.Error())
		return
	}
	if state != nil && state.Status == db.AssurancePending {
		_ = s.m.pg.SetAssuranceStatus(ctx, job.TaskID, db.AssuranceModeling, "")
	}
	var result any
	switch job.Kind {
	case db.AssuranceJobModeler:
		result, err = s.processModelerJob(ctx, t, job)
	case db.AssuranceJobCritic:
		result, err = s.processCriticJob(ctx, t, job)
	case db.AssuranceJobChain:
		result, err = s.processChainJob(ctx, t, job)
	case db.AssuranceJobVerify:
		result, err = s.processVerifyJob(ctx, t, job)
	default:
		err = fmt.Errorf("unknown assurance job kind %q", job.Kind)
	}
	if err != nil {
		log.Printf("[assurance] task %s job #%d (%s) failed (%d/%d): %v", t.ID, job.ID, job.Kind, job.Attempts, job.MaxAttempts, err)
		_ = s.m.pg.FailAssuranceJob(ctx, job.ID, err.Error())
		if job.Attempts >= job.MaxAttempts {
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
				Summary: fmt.Sprintf("验收保障任务 %s 失败（%d/%d）：%s", job.Kind, job.Attempts, job.MaxAttempts, clipRunes(err.Error(), 300))})
		}
		s.notifyTask(t)
		return
	}
	if err := s.m.pg.CompleteAssuranceJob(ctx, job.ID, result); err != nil {
		log.Printf("[assurance] task %s complete job #%d: %v", t.ID, job.ID, err)
	}
	if err := s.m.pg.RecordAssuranceRun(ctx, job.TaskID, job.Kind); err != nil {
		log.Printf("[assurance] task %s record run %s: %v", t.ID, job.Kind, err)
	}
	s.notifyTask(t)
}

func (s *Server) notifyTask(t *Task) {
	if t == nil {
		return
	}
	// The engine planner is woken for new criteria/findings/verification results.
	t.Notify()
	// If the task was paused while the job was running, do not force a resume; the
	// user can resume explicitly. Terminal tasks naturally ignore the notify.
}

// bootstrapAssurance ensures the ledger exists and schedules initial modeling for
// a task that has no criteria yet. Called when a task starts/resumes.
func (s *Server) bootstrapAssurance(ctx context.Context, t *Task) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	if _, err := s.m.pg.EnsureTaskAssurance(ctx, taskID, t.ExpID); err != nil {
		log.Printf("[assurance] task %s ensure ledger: %v", t.ID, err)
		return
	}
	criteria, err := s.m.pg.ListCriteria(ctx, taskID)
	if err != nil {
		log.Printf("[assurance] task %s list criteria: %v", t.ID, err)
		return
	}
	if len(criteria) == 0 {
		if _, _, err := s.m.pg.EnqueueAssuranceJob(ctx, taskID, t.ExpID, db.AssuranceJobModeler, "modeler:initial",
			map[string]any{"reason": "bootstrap"}, false); err != nil {
			log.Printf("[assurance] task %s enqueue modeler: %v", t.ID, err)
		}
	}
}

func (s *Server) processModelerJob(ctx context.Context, t *Task, job *db.AssuranceJob) (any, error) {
	state, _ := s.m.pg.GetTaskAssurance(ctx, job.TaskID)
	criteria, _ := s.m.pg.ListCriteria(ctx, job.TaskID)
	profile, err := s.assuranceContextJSON(ctx, t, criteria)
	if err != nil {
		return nil, err
	}
	prompt := agent.RenderSystemPrompt("modeler", agent.ModelerDefaultPrompt, nil)
	text, err := s.assuranceComplete(ctx, t, "modeler", prompt, profile, 6000)
	if err != nil {
		return nil, err
	}
	var out modelerOutput
	if err := parseAssuranceJSON(text, &out); err != nil {
		return nil, fmt.Errorf("modeler JSON: %w", err)
	}
	created, updated := 0, 0
	items := normalizeModelerCriteria(out.Criteria)
	if len(items) == 0 {
		// Do not leave a task permanently unclosable due to an empty modeler output:
		// create one coarse goal-coverage obligation; the rest of the coverage comes
		// from planner/worker/critic and chain analysis.
		items = []criterionSpec{{
			Statement: "验证任务目标的达成情况并覆盖目标相关主要攻击面",
			VulnClass: "",
			Surface:   "任务目标与整体攻击面",
			Kind:      db.CriterionKindGoal,
			Required:  true,
			Priority:  3,
			Guidance:  "按任务目标逐项验证可复现结果；如目标涉及多个攻击面，需分别覆盖并给出证据或明确的否定结论。",
		}}
	}
	parentRefs := []db.EvidenceRef{}
	if goals, _ := t.Store.ListByKind(db.KindGoal, 100); len(goals) > 0 {
		for _, g := range goals {
			parentRefs = append(parentRefs, db.EvidenceRef{Kind: "goal", ID: strconv.FormatInt(g.ID, 10)})
		}
	}
	if err := s.upsertCriterionSpecs(ctx, t, job.TaskID, job.ExplorationID, items, db.CriterionSourceModeler, parentRefs); err != nil {
		return nil, err
	}
	for _, c := range mustListCriteria(ctx, s.m.pg, job.TaskID) {
		if c.Source == db.CriterionSourceModeler || c.Source == db.CriterionSourceBaseline {
			// Count roughly; exact deltas are not important for activity.
			if c.Status == db.CriterionOpen || c.Status == db.CriterionTesting {
				updated++
			}
		}
	}
	_ = created
	createdIntents, err := s.reconcileGapIntents(ctx, t)
	if err != nil {
		log.Printf("[assurance] task %s reconcile after modeler: %v", t.ID, err)
	}
	summary := strings.TrimSpace(out.Summary)
	if summary == "" {
		summary = fmt.Sprintf("已生成验收/覆盖账本：%d 条验收项", len(items))
	} else {
		summary = fmt.Sprintf("%s（新增/更新 %d 条验收项）", summary, len(items))
	}
	s.engine.emitActivity(t, db.Activity{Worker: "modeler", Kind: "text", Summary: summary})
	if createdIntents > 0 {
		s.engine.emitActivity(t, db.Activity{Worker: "assurance", Kind: "text",
			Summary: fmt.Sprintf("已为验收账本自动创建 %d 条测试意图，等待 worker 执行", createdIntents)})
	}
	_ = state
	_ = updated
	result := map[string]any{
		"summary":          summary,
		"criteria_written": len(items),
		"intents_created":  createdIntents,
		"notes":            clipRunes(out.Notes, 1000),
	}
	return result, nil
}

func (s *Server) processCriticJob(ctx context.Context, t *Task, job *db.AssuranceJob) (any, error) {
	criteria, err := s.m.pg.ListCriteria(ctx, job.TaskID)
	if err != nil {
		return nil, err
	}
	profile, err := s.assuranceContextJSON(ctx, t, criteria)
	if err != nil {
		return nil, err
	}
	prompt := agent.RenderSystemPrompt("coverage_critic", agent.CoverageCriticDefaultPrompt, nil)
	text, err := s.assuranceComplete(ctx, t, "coverage_critic", prompt, profile, 4000)
	if err != nil {
		return nil, err
	}
	var out criticOutput
	if err := parseAssuranceJSON(text, &out); err != nil {
		return nil, fmt.Errorf("coverage critic JSON: %w", err)
	}
	items := normalizeCriticCriteria(out.Criteria)
	if len(items) > 0 {
		if err := s.upsertCriterionSpecs(ctx, t, job.TaskID, job.ExplorationID, items, db.CriterionSourceCritic, nil); err != nil {
			return nil, err
		}
	}
	createdIntents, _ := s.reconcileGapIntents(ctx, t)
	summary := strings.TrimSpace(out.Summary)
	if summary == "" {
		if len(items) == 0 {
			summary = "覆盖评审完成：未发现需要新增的实质盲点"
		} else {
			summary = fmt.Sprintf("覆盖评审补充了 %d 条验收项", len(items))
		}
	}
	s.engine.emitActivity(t, db.Activity{Worker: "coverage_critic", Kind: "text", Summary: summary})
	if createdIntents > 0 {
		s.engine.emitActivity(t, db.Activity{Worker: "assurance", Kind: "text",
			Summary: fmt.Sprintf("覆盖评审后自动创建 %d 条测试意图", createdIntents)})
	}
	return map[string]any{"summary": summary, "criteria_written": len(items), "intents_created": createdIntents}, nil
}

func (s *Server) processChainJob(ctx context.Context, t *Task, job *db.AssuranceJob) (any, error) {
	var payload struct {
		FindingID     int64  `json:"finding_id"`
		FindingNodeID int64  `json:"finding_node_id"`
		VulnClass     string `json:"vulnclass"`
		Name          string `json:"name"`
		Severity      string `json:"severity"`
		Summary       string `json:"summary"`
	}
	_ = json.Unmarshal(job.Payload, &payload)
	if payload.FindingID <= 0 {
		return map[string]any{"skipped": "missing finding_id"}, nil
	}
	finding, err := s.m.pg.GetFinding(payload.FindingID)
	if err != nil {
		return nil, err
	}
	if finding == nil || finding.TaskID == nil || *finding.TaskID != job.TaskID {
		return map[string]any{"skipped": "finding no longer belongs to task"}, nil
	}
	criteria, err := s.m.pg.ListCriteria(ctx, job.TaskID)
	if err != nil {
		return nil, err
	}
	profile, err := s.assuranceContextJSON(ctx, t, criteria)
	if err != nil {
		return nil, err
	}
	// Append full finding details to the context snapshot. This is untrusted data;
	// the prompt treats it strictly as evidence.
	findingBlob := map[string]any{
		"id":                finding.ID,
		"vulnclass":         finding.VulnClass,
		"name":              finding.Name,
		"severity":          finding.Severity,
		"summary":           clipRunes(finding.Summary, 2000),
		"evidence":          clipRunes(finding.Evidence, 4000),
		"status":            finding.Status,
		"traffic_count":     finding.TrafficCount,
		"task_id":           job.TaskID,
		"already_confirmed": true,
	}
	if b, e := json.Marshal(map[string]any{"finding": findingBlob, "context": json.RawMessage(profile)}); e == nil {
		profile = string(b)
	}
	prompt := agent.RenderSystemPrompt("chain_hunter", agent.ChainHunterDefaultPrompt, nil)
	text, err := s.assuranceComplete(ctx, t, "chain_hunter", prompt, profile, 4000)
	if err != nil {
		return nil, err
	}
	var out chainOutput
	if err := parseAssuranceJSON(text, &out); err != nil {
		return nil, fmt.Errorf("chain hunter JSON: %w", err)
	}
	items := normalizeChainCriteria(out.Chains)
	if len(items) > 5 {
		items = items[:5]
	}
	parentRefs := []db.EvidenceRef{
		{Kind: "finding", ID: strconv.FormatInt(finding.ID, 10), Role: "parent"},
	}
	if finding.NodeID != nil && *finding.NodeID > 0 {
		parentRefs = append(parentRefs, db.EvidenceRef{Kind: "node", ID: strconv.FormatInt(*finding.NodeID, 10), Role: "parent"})
	}
	if len(items) > 0 {
		if err := s.upsertCriterionSpecs(ctx, t, job.TaskID, job.ExplorationID, items, db.CriterionSourceChain, parentRefs); err != nil {
			return nil, err
		}
	}
	createdIntents, _ := s.reconcileGapIntents(ctx, t)
	summary := strings.TrimSpace(out.Summary)
	if summary == "" {
		if len(items) == 0 {
			summary = fmt.Sprintf("链分析（finding #%d）：未发现需新增的链式验证项", finding.ID)
		} else {
			summary = fmt.Sprintf("链分析（finding #%d）派生 %d 条链式验证项", finding.ID, len(items))
		}
	}
	s.engine.emitActivity(t, db.Activity{Worker: "chain_hunter", Kind: "text", Summary: summary})
	if createdIntents > 0 {
		s.engine.emitActivity(t, db.Activity{Worker: "assurance", Kind: "text",
			Summary: fmt.Sprintf("链分析后自动创建 %d 条测试意图", createdIntents)})
	}
	return map[string]any{
		"summary":         summary,
		"chains":          len(items),
		"intents_created": createdIntents,
		"no_chain_reason": clipRunes(out.NoChainReason, 1000),
	}, nil
}

func mustListCriteria(ctx context.Context, pg *db.DB, taskID int64) []*db.Criterion {
	if pg == nil {
		return nil
	}
	list, err := pg.ListCriteria(ctx, taskID)
	if err != nil {
		return nil
	}
	return list
}

func (s *Server) upsertCriterionSpecs(ctx context.Context, t *Task, taskID, expID int64, items []criterionSpec, source string, parentRefs []db.EvidenceRef) error {
	if len(items) == 0 {
		return nil
	}
	if len(items) > 30 {
		items = items[:30]
	}
	for _, it := range items {
		statement := strings.TrimSpace(it.Statement)
		if statement == "" {
			continue
		}
		kind := strings.TrimSpace(it.Kind)
		if !validDBKind(kind) {
			kind = db.CriterionKindHypothesis
			if source == db.CriterionSourceCritic {
				kind = db.CriterionKindCoverage
			}
			if source == db.CriterionSourceChain {
				kind = db.CriterionKindChain
			}
		}
		_, _, err := s.m.pg.UpsertCriterion(ctx, db.CriterionUpsert{
			TaskID:            taskID,
			ExplorationID:     expID,
			DedupeKey:         db.CriterionDedupeKey(statement, it.VulnClass, it.Surface),
			Statement:         statement,
			VulnClass:         strings.TrimSpace(it.VulnClass),
			Surface:           strings.TrimSpace(it.Surface),
			Kind:              kind,
			Source:            source,
			Required:          it.Required,
			Priority:          it.Priority,
			ApplicabilityNote: it.ApplicabilityNote,
			TestGuidance:      it.Guidance,
			ParentRefs:        parentRefs,
		})
		if err != nil {
			return fmt.Errorf("upsert criterion %q: %w", clipRunes(statement, 80), err)
		}
	}
	return nil
}

func validDBKind(kind string) bool {
	switch kind {
	case db.CriterionKindCoverage, db.CriterionKindHypothesis, db.CriterionKindGoal,
		db.CriterionKindChain, db.CriterionKindNegativeBoundary, db.CriterionKindConstraint:
		return true
	}
	return false
}

// reconcileGapIntents creates at most one open intent per unresolved required
// criterion that has no active intent yet. This is the deterministic bridge
// between the ledger and the worker frontier: even if the planner overlooks a
// gap, workers keep testing until each criterion has evidence or hits the retry
// budget.
func (s *Server) reconcileGapIntents(ctx context.Context, t *Task) (int, error) {
	if t == nil || t.Store == nil || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return 0, nil
	}
	criteria, err := s.m.pg.ListCriteria(ctx, taskID)
	if err != nil {
		return 0, err
	}
	created := 0
	for _, c := range criteria {
		if !c.Required {
			continue
		}
		switch c.Status {
		case db.CriterionOpen, db.CriterionTesting, db.CriterionInvalidated:
		default:
			continue
		}
		if c.AttemptCount >= maxCriterionIntentsPerCriterion {
			continue
		}
		exists, err := t.Store.IntentForCriterionExists(c.ID)
		if err != nil {
			log.Printf("[assurance] task %s intent lookup criterion #%d: %v", t.ID, c.ID, err)
			continue
		}
		if exists {
			continue
		}
		// Do not duplicate a proposal that is already queued for verification.
		if c.Proposal.Status != "" {
			var activeVerify int
			if err := s.m.pg.QueryRowContext(ctx, `SELECT count(*) FROM task_assurance_jobs WHERE task_id=$1 AND kind='verify' AND status IN ('pending','running') AND payload->>'criterion_id'=$2`, taskID, strconv.FormatInt(c.ID, 10)).Scan(&activeVerify); err == nil && activeVerify > 0 {
				continue
			}
		}
		summary := fmt.Sprintf("验收项 #%d：%s", c.ID, clipRunes(c.Statement, 160))
		if c.Surface != "" {
			summary += "（面：" + clipRunes(c.Surface, 100) + "）"
		}
		guidance := c.TestGuidance
		if guidance == "" {
			guidance = c.ApplicabilityNote
		}
		if _, err := t.Store.CreateCriterionIntentWithGuidance(c.ID, summary, c.Statement, guidance, c.Priority, "assurance"); err != nil {
			log.Printf("[assurance] task %s create intent for criterion #%d: %v", t.ID, c.ID, err)
			continue
		}
		if n, err := s.m.pg.IncrementCriterionAttempts(ctx, taskID, c.ID); err != nil {
			log.Printf("[assurance] task %s bump attempts criterion #%d: %v", t.ID, c.ID, err)
		} else if n > maxCriterionIntentsPerCriterion {
			log.Printf("[assurance] task %s criterion #%d attempts=%d", t.ID, c.ID, n)
		}
		if err := s.m.pg.MarkCriterionTesting(ctx, taskID, c.ID); err != nil {
			log.Printf("[assurance] task %s mark testing criterion #%d: %v", t.ID, c.ID, err)
		}
		created++
	}
	if created > 0 {
		t.Notify()
	}
	return created, nil
}

// evaluateTaskClosure is the server-side completion gate. Planner/worker
// self-reports can never bypass it: every required ledger item must be
// conclusively verified, no background assurance job may still be pending, and
// the coverage critic must have reviewed the ledger (at most twice).
func (s *Server) evaluateTaskClosure(ctx context.Context, t *Task) (bool, string, error) {
	if t == nil || s.m == nil || s.m.pg == nil {
		return false, "验收门禁不可用", nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return false, "任务编号无效", err
	}
	state, err := s.m.pg.EnsureTaskAssurance(ctx, taskID, t.ExpID)
	if err != nil {
		return false, "", err
	}
	if state == nil {
		return false, "验收账本不可用", nil
	}
	criteria, err := s.m.pg.ListCriteria(ctx, taskID)
	if err != nil {
		return false, "", err
	}
	report := closureReport{
		Total: len(criteria),
		Gaps:  []closureGap{},
	}
	if state != nil {
		report.ModelerRuns = state.ModelerRuns
		report.CriticRuns = state.CriticRuns
		report.ChainRuns = state.ChainRuns
		report.VerifierRuns = state.VerifierRuns
	}
	// Tear down any claim that all criteria are satisfied while an active job
	// (modeler/critic/chain/verify) may still add requirements or evidence.
	activeJobs, err := s.m.pg.CountActiveAssuranceJobs(ctx, taskID)
	if err != nil {
		return false, "", err
	}
	failedJobs, err := s.m.pg.CountFailedAssuranceJobs(ctx, taskID)
	if err != nil {
		return false, "", err
	}
	report.ActiveJobs = activeJobs
	report.FailedJobs = failedJobs

	if len(criteria) == 0 {
		// Schedule initial modeling if nothing is in flight; force re-arms a
		// previously failed/skipped job so a transient LLM failure cannot leave a
		// task permanently unclosable.
		if activeJobs == 0 {
			_, _, _ = s.m.pg.EnqueueAssuranceJob(ctx, taskID, t.ExpID, db.AssuranceJobModeler, "modeler:initial",
				map[string]any{"reason": "closure_without_ledger"}, true)
		}
		report.Gaps = append(report.Gaps, closureGap{Reason: "尚未生成验收/覆盖账本（建模任务处理中）"})
		report.Summary = s.finishClosureReport(ctx, taskID, report, db.AssuranceModeling)
		return false, report.Summary, nil
	}

	for _, c := range criteria {
		if !c.Required {
			continue
		}
		report.Required++
		if db.IsTerminalCriterionStatus(c.Status) {
			report.Resolved++
			continue
		}
		report.Open++
		reason := closureCriterionGapReason(c)
		report.Gaps = append(report.Gaps, closureGap{
			CriterionID: c.ID,
			Statement:   c.Statement,
			Status:      c.Status,
			Source:      c.Source,
			Required:    c.Required,
			Reason:      reason,
		})
	}
	// If any required gap has no active intent, bridge it deterministically. This
	// is called inside the gate so a task can never "wait forever" for a planner
	// that does not notice an open criterion.
	if activeJobs == 0 && report.Open > 0 {
		if _, err := s.reconcileGapIntents(ctx, t); err != nil {
			log.Printf("[assurance] task %s reconcile gaps: %v", t.ID, err)
		}
	}
	if activeJobs > 0 {
		report.Gaps = append(report.Gaps, closureGap{Reason: fmt.Sprintf("后台验收任务处理中（%d 个）", activeJobs)})
	}
	// Failed jobs are not a permanent hard block: verify failures keep their
	// criterion non-terminal (so Open > 0 blocks anyway), modeler retries are
	// re-armed above, and critic failures are surfaced but treated as a completed
	// review attempt. Keep the count in the report for UI/API visibility.
	if report.Open > 0 || activeJobs > 0 {
		report.Ready = false
		report.Summary = s.finishClosureReport(ctx, taskID, report, db.AssuranceTesting)
		return false, report.Summary, nil
	}

	// All required criteria are conclusive and no jobs are active. Require the
	// coverage critic to have reviewed the ledger; a critic can only add blind
	// spots, which in turn reopen the gate. Cap critic passes so two bad critic
	// runs cannot prevent closure forever.
	if report.CriticRuns < 8 {
		dedupe := fmt.Sprintf("critic:g%d", state.Generation)
		job, err := s.m.pg.GetAssuranceJob(ctx, taskID, db.AssuranceJobCritic, dedupe)
		if err != nil {
			return false, "", err
		}
		if job == nil {
			if _, _, err := s.m.pg.EnqueueAssuranceJob(ctx, taskID, t.ExpID, db.AssuranceJobCritic, dedupe,
				map[string]any{"generation": state.Generation, "criteria_count": len(criteria)}, false); err != nil {
				return false, "", err
			}
			report.Gaps = append(report.Gaps, closureGap{Reason: "覆盖评审进行中（检查盲点）"})
			report.Summary = s.finishClosureReport(ctx, taskID, report, db.AssuranceClosing)
			return false, report.Summary, nil
		}
		// A critic that exhausted its retries is treated as a completed review
		// attempt (with its failure surfaced), not an eternal blocker: modeler and
		// verifier already enforce the hard coverage/evidence obligations.
		if job.Status == db.AssuranceJobFailed || job.Status == db.AssuranceJobSkipped {
			log.Printf("[assurance] task %d coverage critic ended %s: %s", taskID, job.Status, clipRunes(job.LastError, 200))
		}
		if job.Status == db.AssuranceJobPending || job.Status == db.AssuranceJobRunning {
			report.Gaps = append(report.Gaps, closureGap{Reason: "覆盖评审处理中（检查盲点）"})
			report.Summary = s.finishClosureReport(ctx, taskID, report, db.AssuranceClosing)
			return false, report.Summary, nil
		}
		// Done: fall through to ready.
	}

	report.Ready = true
	report.Summary = s.finishClosureReport(ctx, taskID, report, db.AssuranceClosing)
	return true, report.Summary, nil
}

func closureCriterionGapReason(c *db.Criterion) string {
	if c == nil {
		return "验收项不存在"
	}
	switch c.Status {
	case db.CriterionConfirmed, db.CriterionNegative, db.CriterionNA:
		return ""
	case db.CriterionBlocked:
		return "验收项阻塞：" + clipRunes(c.Reason, 200)
	case db.CriterionNeedsHuman:
		return "需要人工确认：" + clipRunes(c.Reason, 200)
	case db.CriterionInvalidated:
		return "证据已失效，需重新验证：" + clipRunes(c.VerifierReason, 200)
	}
	if c.Proposal.Status != "" {
		return fmt.Sprintf("执行者提交了 %s 结论，等待独立验证", c.Proposal.Status)
	}
	if c.Status == db.CriterionTesting {
		return "测试进行中，尚未提交可验证结论"
	}
	return "尚未测试/验收"
}

func (s *Server) finishClosureReport(ctx context.Context, taskID int64, report closureReport, status string) string {
	if report.Gaps == nil {
		report.Gaps = []closureGap{}
	}
	summary := closureSummary(report)
	raw := report
	if err := s.m.pg.SetAssuranceClosure(ctx, taskID, status, raw, summary); err != nil {
		log.Printf("[assurance] task %d persist closure: %v", taskID, err)
	}
	return summary
}

func closureSummary(r closureReport) string {
	if r.Ready {
		return fmt.Sprintf("服务端关闭门禁通过：全部 %d 条必需验收项已有结论（共 %d 条），无待处理验收任务", r.Required, r.Total)
	}
	parts := []string{fmt.Sprintf("服务端关闭门禁未通过：必需验收项 %d/%d 已结论", r.Resolved, r.Required)}
	if r.ActiveJobs > 0 {
		parts = append(parts, fmt.Sprintf("后台任务 %d 个处理中", r.ActiveJobs))
	}
	if r.FailedJobs > 0 {
		parts = append(parts, fmt.Sprintf("后台任务失败 %d 个", r.FailedJobs))
	}
	if len(r.Gaps) > 0 {
		var details []string
		for i, g := range r.Gaps {
			if i >= 5 {
				details = append(details, fmt.Sprintf("另有 %d 项", len(r.Gaps)-i))
				break
			}
			if g.CriterionID > 0 {
				details = append(details, fmt.Sprintf("#%d %s（%s）", g.CriterionID, clipRunes(g.Statement, 70), g.Reason))
			} else {
				details = append(details, g.Reason)
			}
		}
		parts = append(parts, "缺口："+strings.Join(details, "；"))
	}
	return strings.Join(parts, "；")
}

// markOpenGoalsMet is called only after the closure gate approves completion.
// Stage-1 goal nodes become met evidence of closure; the gate remains the sole
// authority for the task status.
func markOpenGoalsMet(store *db.ExplorationStore) {
	if store == nil {
		return
	}
	goals, err := store.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return
	}
	for _, g := range goals {
		if g.State == "open" {
			_ = store.SetNodeState(g.ID, "met")
		}
	}
}

// onTaskTerminalAssurance records terminal ledger status (done/partial/blocked)
// after engine status commitment. This never rewrites a done decision; it only
// labels the ledger for UI/API and future revalidation.
func (s *Server) onTaskTerminalAssurance(taskIDStr, status string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	taskID, err := strconv.ParseInt(taskIDStr, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	state, err := s.m.pg.GetTaskAssurance(ctx, taskID)
	if err != nil || state == nil {
		return
	}
	switch status {
	case "done":
		if state.Status != db.AssuranceDone {
			_ = s.m.pg.MarkAssuranceClosed(ctx, taskID, db.AssuranceDone)
		}
	case "timeout":
		_ = s.m.pg.MarkAssuranceClosed(ctx, taskID, db.AssurancePartial)
	case "failed":
		_ = s.m.pg.MarkAssuranceClosed(ctx, taskID, db.AssuranceBlocked)
	}
}

// ---------- evidence validation & context ----------

func parseEvidenceID(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n, err == nil && n > 0
}

// validateCriterionEvidence deterministically checks that every evidence ref is
// task-owned and still exists; it is the non-LLM half of independent verification.
func (s *Server) validateCriterionEvidence(ctx context.Context, taskID, expID int64, refs []db.EvidenceRef) ([]db.EvidenceRef, []string) {
	valid := make([]db.EvidenceRef, 0, len(refs))
	problems := []string{}
	for _, ref := range refs {
		r := db.EvidenceRef{Kind: strings.ToLower(strings.TrimSpace(ref.Kind)), ID: strings.TrimSpace(ref.ID), Role: strings.ToLower(strings.TrimSpace(ref.Role)), Note: strings.TrimSpace(ref.Note)}
		if r.Kind == "" || r.ID == "" {
			problems = append(problems, "证据引用缺少 kind 或 id")
			continue
		}
		if r.Role == "" {
			r.Role = "supporting"
		}
		switch r.Kind {
		case "node", "finding":
			id, ok := parseEvidenceID(r.ID)
			if !ok {
				problems = append(problems, fmt.Sprintf("证据 %s:%s 编号无效", r.Kind, r.ID))
				continue
			}
			if r.Kind == "node" {
				var kind, state string
				var nodeExp int64
				err := s.m.pg.QueryRowContext(ctx, `SELECT exploration_id, kind, state FROM exploration_nodes WHERE id=$1`, id).Scan(&nodeExp, &kind, &state)
				if err != nil || nodeExp != expID {
					problems = append(problems, fmt.Sprintf("证据节点 #%d 不存在或不属于本任务", id))
					continue
				}
				if kind != db.KindFact && kind != db.KindFinding {
					problems = append(problems, fmt.Sprintf("证据节点 #%d 不是事实/漏洞节点（kind=%s）", id, kind))
					continue
				}
				if state == "deleted" {
					problems = append(problems, fmt.Sprintf("证据节点 #%d 已删除", id))
					continue
				}
				if kind == db.KindFinding {
					// Validate the standalone finding record behind the node.
					var okFinding bool
					err := s.m.pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE node_id=$1 AND task_id=$2 AND COALESCE(status,'') NOT IN ('false_positive','duplicate','ignored'))`, id, taskID).Scan(&okFinding)
					if err != nil || !okFinding {
						problems = append(problems, fmt.Sprintf("证据节点 #%d 对应的漏洞记录不存在、不属于本任务或已标记为无效", id))
						continue
					}
				}
			} else {
				var tid sql.NullInt64
				var evidence, status string
				var trafficCount int
				err := s.m.pg.QueryRowContext(ctx, `SELECT task_id, COALESCE(evidence,''), COALESCE(status,''), (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE id=$1`, id).Scan(&tid, &evidence, &status, &trafficCount)
				if err != nil || !tid.Valid || tid.Int64 != taskID {
					problems = append(problems, fmt.Sprintf("漏洞 #%d 不存在或不属于本任务", id))
					continue
				}
				switch status {
				case "false_positive", "duplicate", "ignored":
					problems = append(problems, fmt.Sprintf("漏洞 #%d 状态为 %s，不能作为验收证据", id, status))
					continue
				}
				if strings.TrimSpace(evidence) == "" && trafficCount == 0 {
					problems = append(problems, fmt.Sprintf("漏洞 #%d 缺少可回放证据（evidence 为空且未绑定流量）", id))
					continue
				}
			}
		case "traffic":
			var bound int
			err := s.m.pg.QueryRowContext(ctx, `
SELECT count(*) FROM finding_traffic_bindings b
JOIN findings f ON f.id=b.finding_id
JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
WHERE b.snapshot_id=$1 AND f.task_id=$2 AND COALESCE(f.status,'') NOT IN ('false_positive','duplicate','ignored')
  AND s.unreferenced_at IS NULL`, r.ID, taskID).Scan(&bound)
			if err != nil || bound == 0 {
				problems = append(problems, fmt.Sprintf("流量证据 %s 未绑定到本任务的有效漏洞或已失效", r.ID))
				continue
			}
		default:
			problems = append(problems, fmt.Sprintf("不支持的证据类型 %q（仅支持 node/finding/traffic）", r.Kind))
			continue
		}
		valid = append(valid, r)
	}
	return valid, problems
}

func (s *Server) assuranceComplete(ctx context.Context, t *Task, agentKey, system, user string, maxTokens int) (string, error) {
	if s == nil || t == nil {
		return "", errors.New("assurance runtime unavailable")
	}
	rt := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: agentKey}
	if !s.taskRuntimeAvailable(t, agentKey) {
		return "", fmt.Errorf("no LLM provider available for %s", agentKey)
	}
	if maxTokens <= 0 {
		maxTokens = 3000
	}
	msg, _, _, err := rt.Complete(ctx, llmCompletionRequest(system, user, maxTokens))
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(msg.Text())
	if text == "" {
		return "", errors.New("LLM returned empty response")
	}
	return text, nil
}

func clipRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// sortCriteriaByPriority returns a stable copy sorted by priority/id.
func sortCriteriaByPriority(in []*db.Criterion) []*db.Criterion {
	out := append([]*db.Criterion(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out
}
