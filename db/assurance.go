package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrAssuranceStaleProposal is returned when a verification result targets a
// criterion proposal revision that has since been superseded.
var ErrAssuranceStaleProposal = errors.New("assurance proposal revision is stale")

// AssuranceStatus is the task-level phase of the acceptance/coverage ledger.
const (
	AssurancePending  = "pending"
	AssuranceModeling = "modeling"
	AssuranceTesting  = "testing"
	AssuranceClosing  = "closing"
	AssuranceDone     = "done"
	AssurancePartial  = "partial"
	AssuranceBlocked  = "blocked"
)

// Criterion final/in-progress statuses.
const (
	CriterionOpen        = "open"
	CriterionTesting     = "testing"
	CriterionConfirmed   = "confirmed"
	CriterionNegative    = "negative"
	CriterionNA          = "na"
	CriterionNeedsHuman  = "needs_human"
	CriterionBlocked     = "blocked"
	CriterionInvalidated = "invalidated"
)

// Criterion kinds and sources.
const (
	CriterionKindCoverage         = "coverage"
	CriterionKindHypothesis       = "hypothesis"
	CriterionKindGoal             = "goal"
	CriterionKindChain            = "chain"
	CriterionKindNegativeBoundary = "negative_boundary"
	CriterionKindConstraint       = "constraint"

	CriterionSourceBaseline = "baseline"
	CriterionSourceModeler  = "modeler"
	CriterionSourceCritic   = "critic"
	CriterionSourceChain    = "chain"
	CriterionSourcePlanner  = "planner"
	CriterionSourceWorker   = "worker"
	CriterionSourceHuman    = "human"
	CriterionSourceSystem   = "system"
)

// Assurance job kinds/statuses.
const (
	AssuranceJobModeler = "modeler"
	AssuranceJobCritic  = "critic"
	AssuranceJobChain   = "chain"
	AssuranceJobVerify  = "verify"

	AssuranceJobPending = "pending"
	AssuranceJobRunning = "running"
	AssuranceJobDone    = "done"
	AssuranceJobFailed  = "failed"
	AssuranceJobSkipped = "skipped"
)

// EvidenceRef is a durable pointer to task-owned evidence. IDs are strings so
// the same shape can point at numeric node/finding IDs and opaque traffic IDs.
type EvidenceRef struct {
	Kind string `json:"kind"` // node | finding | traffic | criterion
	ID   string `json:"id"`
	Role string `json:"role,omitempty"` // proof | baseline | verification | supporting | negative
	Note string `json:"note,omitempty"`
}

// CriterionProposal is submitted by a planner/worker and must be accepted by the
// independent verifier before it becomes final criterion state.
type CriterionProposal struct {
	Status           string        `json:"status"`
	EvidenceRefs     []EvidenceRef `json:"evidence_refs,omitempty"`
	TestedSurfaces   []string      `json:"tested_surfaces,omitempty"`
	UntestedBoundary string        `json:"untested_boundary,omitempty"`
	Reason           string        `json:"reason,omitempty"`
	By               string        `json:"by,omitempty"`
	SubmittedAt      int64         `json:"submitted_at,omitempty"`
}

// Criterion is one row of the task's acceptance/coverage ledger.
type Criterion struct {
	ID                int64             `json:"id,string"`
	TaskID            int64             `json:"task_id,string"`
	ExplorationID     int64             `json:"exploration_id,string"`
	GoalNodeID        int64             `json:"goal_node_id,omitempty,string"`
	DedupeKey         string            `json:"dedupe_key"`
	Statement         string            `json:"statement"`
	VulnClass         string            `json:"vuln_class,omitempty"`
	Surface           string            `json:"surface,omitempty"`
	Kind              string            `json:"kind"`
	Source            string            `json:"source"`
	Required          bool              `json:"required"`
	Priority          int               `json:"priority"`
	Status            string            `json:"status"`
	ApplicabilityNote string            `json:"applicability_note,omitempty"`
	TestGuidance      string            `json:"test_guidance,omitempty"`
	Reason            string            `json:"reason,omitempty"`
	TestedSurfaces    []string          `json:"tested_surfaces"`
	UntestedBoundary  string            `json:"untested_boundary,omitempty"`
	EvidenceRefs      []EvidenceRef     `json:"evidence_refs"`
	ParentRefs        []EvidenceRef     `json:"parent_refs"`
	Proposal          CriterionProposal `json:"proposal"`
	VerifierVerdict   string            `json:"verifier_verdict,omitempty"`
	VerifierReason    string            `json:"verifier_reason,omitempty"`
	VerifiedAt        *time.Time        `json:"verified_at,omitempty"`
	AttemptCount      int               `json:"attempt_count"`
	Revision          int64             `json:"revision"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
	CompletedAt       *time.Time        `json:"completed_at,omitempty"`
}

// CriterionUpsert is the input for creating/updating a ledger entry. Re-modeling
// or re-running a critic must never overwrite existing evidence or terminal state.
type CriterionUpsert struct {
	TaskID            int64
	ExplorationID     int64
	GoalNodeID        int64
	DedupeKey         string
	Statement         string
	VulnClass         string
	Surface           string
	Kind              string
	Source            string
	Required          bool
	Priority          int
	ApplicabilityNote string
	TestGuidance      string
	ParentRefs        []EvidenceRef
}

// AssuranceState is the per-task ledger/job state.
type AssuranceState struct {
	TaskID        int64           `json:"task_id,string"`
	ExplorationID int64           `json:"exploration_id,string"`
	Status        string          `json:"status"`
	Generation    int64           `json:"generation"`
	ModelerRuns   int             `json:"modeler_runs"`
	CriticRuns    int             `json:"critic_runs"`
	ChainRuns     int             `json:"chain_runs"`
	VerifierRuns  int             `json:"verifier_runs"`
	LastClosure   json.RawMessage `json:"last_closure,omitempty"`
	GapSummary    string          `json:"gap_summary,omitempty"`
	LastModeledAt *time.Time      `json:"last_modeled_at,omitempty"`
	ClosedAt      *time.Time      `json:"closed_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// AssuranceJob is one persisted modeler/critic/chain/verify job.
type AssuranceJob struct {
	ID            int64           `json:"id,string"`
	TaskID        int64           `json:"task_id,string"`
	ExplorationID int64           `json:"exploration_id,string"`
	Kind          string          `json:"kind"`
	DedupeKey     string          `json:"dedupe_key"`
	Payload       json.RawMessage `json:"payload"`
	Status        string          `json:"status"`
	Attempts      int             `json:"attempts"`
	MaxAttempts   int             `json:"max_attempts"`
	LastError     string          `json:"last_error,omitempty"`
	Result        json.RawMessage `json:"result,omitempty"`
	AvailableAt   time.Time       `json:"available_at"`
	CreatedAt     time.Time       `json:"created_at"`
	ClaimedAt     *time.Time      `json:"claimed_at,omitempty"`
	CompletedAt   *time.Time      `json:"completed_at,omitempty"`
}

// IsTerminalCriterionStatus reports whether a criterion is conclusively resolved.
// blocked/needs_human/open/testing/invalidated remain gaps for closure.
func IsTerminalCriterionStatus(status string) bool {
	switch status {
	case CriterionConfirmed, CriterionNegative, CriterionNA:
		return true
	}
	return false
}

func validCriterionStatus(status string) bool {
	switch status {
	case CriterionOpen, CriterionTesting, CriterionConfirmed, CriterionNegative,
		CriterionNA, CriterionNeedsHuman, CriterionBlocked, CriterionInvalidated:
		return true
	}
	return false
}

func validCriterionKind(kind string) bool {
	switch kind {
	case CriterionKindCoverage, CriterionKindHypothesis, CriterionKindGoal,
		CriterionKindChain, CriterionKindNegativeBoundary, CriterionKindConstraint:
		return true
	}
	return false
}

func validCriterionSource(source string) bool {
	switch source {
	case CriterionSourceBaseline, CriterionSourceModeler, CriterionSourceCritic,
		CriterionSourceChain, CriterionSourcePlanner, CriterionSourceWorker,
		CriterionSourceHuman, CriterionSourceSystem:
		return true
	}
	return false
}

// CriterionDedupeKey produces a stable key from the semantic fields so repeated
// modeler/critic/chain output collapses onto the same ledger row.
func CriterionDedupeKey(statement, vulnClass, surface string) string {
	norm := func(s string) string {
		return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(s)), " "))
	}
	sum := sha256.Sum256([]byte(norm(statement) + "\x00" + norm(vulnClass) + "\x00" + norm(surface)))
	return hex.EncodeToString(sum[:16])
}

func normalizeEvidenceRefs(refs []EvidenceRef) []EvidenceRef {
	if len(refs) == 0 {
		return []EvidenceRef{}
	}
	seen := map[string]bool{}
	out := make([]EvidenceRef, 0, len(refs))
	for _, r := range refs {
		r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
		r.ID = strings.TrimSpace(r.ID)
		r.Role = strings.ToLower(strings.TrimSpace(r.Role))
		r.Note = strings.TrimSpace(r.Note)
		if r.Kind == "" || r.ID == "" {
			continue
		}
		if r.Role == "" {
			r.Role = "supporting"
		}
		k := r.Kind + "\x00" + r.ID + "\x00" + r.Role + "\x00" + r.Note
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}

func normalizeStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func marshalJSONArray(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(jsonbClean(b))
}

func marshalJSONObject(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(jsonbClean(b))
}

func decodeEvidenceRefs(raw []byte) []EvidenceRef {
	var refs []EvidenceRef
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &refs)
	}
	return normalizeEvidenceRefs(refs)
}

func decodeStrings(raw []byte) []string {
	var v []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &v)
	}
	return normalizeStrings(v)
}

func decodeProposal(raw []byte) CriterionProposal {
	var p CriterionProposal
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	p.EvidenceRefs = normalizeEvidenceRefs(p.EvidenceRefs)
	p.TestedSurfaces = normalizeStrings(p.TestedSurfaces)
	p.Status = strings.ToLower(strings.TrimSpace(p.Status))
	p.UntestedBoundary = strings.TrimSpace(p.UntestedBoundary)
	p.Reason = strings.TrimSpace(p.Reason)
	p.By = strings.TrimSpace(p.By)
	return p
}

// EnsureTaskAssurance creates the task's ledger state row if missing.
func (d *DB) EnsureTaskAssurance(ctx context.Context, taskID, expID int64) (*AssuranceState, error) {
	if taskID <= 0 {
		return nil, errors.New("task id is required")
	}
	if expID <= 0 {
		if err := d.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
			return nil, err
		}
	}
	if _, err := d.ExecContext(ctx, `
INSERT INTO task_assurance(task_id, exploration_id, status)
VALUES ($1,$2,'modeling')
ON CONFLICT (task_id) DO NOTHING`, taskID, expID); err != nil {
		return nil, err
	}
	return d.GetTaskAssurance(ctx, taskID)
}

// GetTaskAssurance returns the ledger state row, or nil when it does not exist.
func (d *DB) GetTaskAssurance(ctx context.Context, taskID int64) (*AssuranceState, error) {
	st := &AssuranceState{}
	var closure []byte
	var modeled, closed sql.NullTime
	err := d.QueryRowContext(ctx, `
SELECT task_id, exploration_id, status, generation, modeler_runs, critic_runs, chain_runs, verifier_runs,
       last_closure, gap_summary, last_modeled_at, closed_at, created_at, updated_at
FROM task_assurance WHERE task_id=$1`, taskID).Scan(
		&st.TaskID, &st.ExplorationID, &st.Status, &st.Generation, &st.ModelerRuns, &st.CriticRuns, &st.ChainRuns, &st.VerifierRuns,
		&closure, &st.GapSummary, &modeled, &closed, &st.CreatedAt, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(closure) > 0 {
		st.LastClosure = json.RawMessage(closure)
	}
	if modeled.Valid {
		v := modeled.Time
		st.LastModeledAt = &v
	}
	if closed.Valid {
		v := closed.Time
		st.ClosedAt = &v
	}
	return st, nil
}

// SetAssuranceStatus updates the task assurance phase.
func (d *DB) SetAssuranceStatus(ctx context.Context, taskID int64, status, gapSummary string) error {
	_, err := d.ExecContext(ctx, `
UPDATE task_assurance SET status=$2, gap_summary=$3, updated_at=now() WHERE task_id=$1`, taskID, status, gapSummary)
	return err
}

// SetAssuranceClosure stores the latest server closure evaluation; optional
// status updates the phase atomically.
func (d *DB) SetAssuranceClosure(ctx context.Context, taskID int64, status string, closure any, gapSummary string) error {
	raw := marshalJSONObject(closure)
	if status == "" {
		_, err := d.ExecContext(ctx, `UPDATE task_assurance SET last_closure=$2::jsonb, gap_summary=$3, updated_at=now() WHERE task_id=$1`, taskID, raw, gapSummary)
		return err
	}
	_, err := d.ExecContext(ctx, `UPDATE task_assurance SET status=$2, last_closure=$3::jsonb, gap_summary=$4, updated_at=now() WHERE task_id=$1`, taskID, status, raw, gapSummary)
	return err
}

// MarkAssuranceClosed records the terminal assurance phase after server closure.
func (d *DB) MarkAssuranceClosed(ctx context.Context, taskID int64, status string) error {
	_, err := d.ExecContext(ctx, `
UPDATE task_assurance SET status=$2, closed_at=COALESCE(closed_at, now()), updated_at=now() WHERE task_id=$1`, taskID, status)
	return err
}

// RecordAssuranceRun increments one role counter and updates the modeled marker.
func (d *DB) RecordAssuranceRun(ctx context.Context, taskID int64, kind string) error {
	col := ""
	switch kind {
	case AssuranceJobModeler:
		col = "modeler_runs"
	case AssuranceJobCritic:
		col = "critic_runs"
	case AssuranceJobChain:
		col = "chain_runs"
	case AssuranceJobVerify:
		col = "verifier_runs"
	default:
		return fmt.Errorf("unknown assurance job kind %q", kind)
	}
	extra := ""
	if kind == AssuranceJobModeler {
		extra = ", last_modeled_at=now()"
	}
	_, err := d.ExecContext(ctx, `UPDATE task_assurance SET `+col+`=`+col+`+1`+extra+`, updated_at=now() WHERE task_id=$1`, taskID)
	return err
}

func bumpAssuranceGenerationTx(ctx context.Context, tx *sql.Tx, taskID int64) error {
	_, err := tx.ExecContext(ctx, `
UPDATE task_assurance SET generation=generation+1, updated_at=now() WHERE task_id=$1`, taskID)
	return err
}

// UpsertCriterion creates or refreshes a ledger entry without clobbering its
// evidence or final status. It returns the row and whether this call inserted
// a new criterion.
func (d *DB) UpsertCriterion(ctx context.Context, in CriterionUpsert) (*Criterion, bool, error) {
	if in.TaskID <= 0 {
		return nil, false, errors.New("task id is required")
	}
	in.Statement = strings.TrimSpace(in.Statement)
	if in.Statement == "" {
		return nil, false, errors.New("criterion statement is required")
	}
	if in.Kind == "" {
		in.Kind = CriterionKindCoverage
	}
	if !validCriterionKind(in.Kind) {
		return nil, false, fmt.Errorf("invalid criterion kind %q", in.Kind)
	}
	if in.Source == "" {
		in.Source = CriterionSourceModeler
	}
	if !validCriterionSource(in.Source) {
		return nil, false, fmt.Errorf("invalid criterion source %q", in.Source)
	}
	if in.Priority <= 0 {
		in.Priority = 5
	}
	if in.Priority > 9 {
		in.Priority = 9
	}
	if in.ExplorationID <= 0 {
		if err := d.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&in.ExplorationID); err != nil {
			return nil, false, err
		}
	}
	if in.DedupeKey == "" {
		in.DedupeKey = CriterionDedupeKey(in.Statement, in.VulnClass, in.Surface)
	}
	if len(in.DedupeKey) > 200 {
		in.DedupeKey = CriterionDedupeKey(in.Statement, in.VulnClass, in.Surface)
	}
	parents := normalizeEvidenceRefs(in.ParentRefs)
	var err error
	var created bool
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx, `
INSERT INTO task_assurance(task_id, exploration_id, status)
VALUES ($1,$2,'testing') ON CONFLICT (task_id) DO NOTHING`, in.TaskID, in.ExplorationID); e != nil {
			return e
		}
		var id int64
		e := tx.QueryRowContext(ctx, `
INSERT INTO acceptance_criteria(task_id, exploration_id, goal_node_id, dedupe_key, statement, vuln_class, surface,
    kind, source, required, priority, applicability_note, test_guidance, parent_refs)
VALUES ($1,$2,NULLIF($3,0),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb)
ON CONFLICT (task_id, dedupe_key) DO UPDATE SET
    statement=EXCLUDED.statement,
    vuln_class=EXCLUDED.vuln_class,
    surface=EXCLUDED.surface,
    kind=EXCLUDED.kind,
    priority=LEAST(acceptance_criteria.priority, EXCLUDED.priority),
    required=acceptance_criteria.required OR EXCLUDED.required,
    applicability_note=CASE WHEN EXCLUDED.applicability_note<>'' THEN EXCLUDED.applicability_note ELSE acceptance_criteria.applicability_note END,
    test_guidance=CASE WHEN EXCLUDED.test_guidance<>'' THEN EXCLUDED.test_guidance ELSE acceptance_criteria.test_guidance END,
    parent_refs=CASE WHEN acceptance_criteria.parent_refs='[]'::jsonb THEN EXCLUDED.parent_refs ELSE acceptance_criteria.parent_refs END,
    updated_at=now()
RETURNING id, (xmax = 0)`, in.TaskID, in.ExplorationID, in.GoalNodeID, in.DedupeKey, in.Statement, in.VulnClass, in.Surface,
			in.Kind, in.Source, in.Required, in.Priority, strings.TrimSpace(in.ApplicabilityNote), strings.TrimSpace(in.TestGuidance), marshalJSONArray(parents)).Scan(&id, &created)
		if e != nil {
			return e
		}
		if created {
			if e := bumpAssuranceGenerationTx(ctx, tx, in.TaskID); e != nil {
				return e
			}
		}
		_ = tx.QueryRowContext(ctx, `
UPDATE task_assurance SET status=CASE WHEN status='pending' OR status='modeling' THEN 'testing' ELSE status END, updated_at=now()
WHERE task_id=$1`, in.TaskID).Scan()
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	c, err := d.GetCriterion(ctx, in.TaskID, 0, in.DedupeKey)
	if err != nil {
		return nil, false, err
	}
	return c, created, nil
}

const criterionSelectCols = `id, task_id, exploration_id, COALESCE(goal_node_id,0), dedupe_key, statement,
	COALESCE(vuln_class,''), COALESCE(surface,''), kind, source, required, priority, status,
	COALESCE(applicability_note,''), COALESCE(test_guidance,''), COALESCE(reason,''), tested_surfaces, COALESCE(untested_boundary,''),
	evidence_refs, parent_refs, proposal, COALESCE(verifier_verdict,''), COALESCE(verifier_reason,''),
	verified_at, attempt_count, revision, created_at, updated_at, completed_at`

func scanCriterion(row interface{ Scan(...any) error }) (*Criterion, error) {
	c := &Criterion{}
	var testedRaw, evidenceRaw, parentRaw, proposalRaw []byte
	var verifiedAt, completedAt sql.NullTime
	err := row.Scan(&c.ID, &c.TaskID, &c.ExplorationID, &c.GoalNodeID, &c.DedupeKey, &c.Statement,
		&c.VulnClass, &c.Surface, &c.Kind, &c.Source, &c.Required, &c.Priority, &c.Status,
		&c.ApplicabilityNote, &c.TestGuidance, &c.Reason, &testedRaw, &c.UntestedBoundary,
		&evidenceRaw, &parentRaw, &proposalRaw, &c.VerifierVerdict, &c.VerifierReason,
		&verifiedAt, &c.AttemptCount, &c.Revision, &c.CreatedAt, &c.UpdatedAt, &completedAt)
	if err != nil {
		return nil, err
	}
	c.TestedSurfaces = decodeStrings(testedRaw)
	c.EvidenceRefs = decodeEvidenceRefs(evidenceRaw)
	c.ParentRefs = decodeEvidenceRefs(parentRaw)
	c.Proposal = decodeProposal(proposalRaw)
	if verifiedAt.Valid {
		v := verifiedAt.Time
		c.VerifiedAt = &v
	}
	if completedAt.Valid {
		v := completedAt.Time
		c.CompletedAt = &v
	}
	return c, nil
}

// ListCriteria returns the task's ledger ordered by priority then id.
func (d *DB) ListCriteria(ctx context.Context, taskID int64) ([]*Criterion, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+criterionSelectCols+` FROM acceptance_criteria
WHERE task_id=$1 ORDER BY priority ASC, id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Criterion{}
	for rows.Next() {
		c, err := scanCriterion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCriterion fetches a criterion by id (task-scoped) or by dedupe key.
func (d *DB) GetCriterion(ctx context.Context, taskID, id int64, dedupeKey string) (*Criterion, error) {
	var row *sql.Row
	if id > 0 {
		row = d.QueryRowContext(ctx, `SELECT `+criterionSelectCols+` FROM acceptance_criteria WHERE task_id=$1 AND id=$2`, taskID, id)
	} else {
		row = d.QueryRowContext(ctx, `SELECT `+criterionSelectCols+` FROM acceptance_criteria WHERE task_id=$1 AND dedupe_key=$2`, taskID, dedupeKey)
	}
	c, err := scanCriterion(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// MarkCriterionTesting moves an open criterion into testing (idempotent).
func (d *DB) MarkCriterionTesting(ctx context.Context, taskID, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE acceptance_criteria SET status='testing', updated_at=now()
WHERE task_id=$1 AND id=$2 AND status='open'`, taskID, id)
	return err
}

// SubmitCriterionProposal records a worker/planner conclusion and atomically
// enqueues a verification job. The final status is never changed here.
func (d *DB) SubmitCriterionProposal(ctx context.Context, taskID, criterionID int64, p CriterionProposal) (*Criterion, int64, error) {
	p.Status = strings.ToLower(strings.TrimSpace(p.Status))
	if !validCriterionStatus(p.Status) {
		return nil, 0, fmt.Errorf("invalid proposed criterion status %q", p.Status)
	}
	// A proposal is a claim that the criterion can be concluded; only terminal
	// verdicts (or an explicit hand-off to human/blocked) belong in a proposal.
	switch p.Status {
	case CriterionConfirmed, CriterionNegative, CriterionNA, CriterionBlocked, CriterionNeedsHuman:
	default:
		return nil, 0, fmt.Errorf("proposal status must be confirmed, negative, na, blocked or needs_human (got %q)", p.Status)
	}
	p.EvidenceRefs = normalizeEvidenceRefs(p.EvidenceRefs)
	p.TestedSurfaces = normalizeStrings(p.TestedSurfaces)
	p.UntestedBoundary = strings.TrimSpace(p.UntestedBoundary)
	p.Reason = strings.TrimSpace(p.Reason)
	p.By = strings.TrimSpace(p.By)
	p.SubmittedAt = time.Now().Unix()

	var out *Criterion
	var revision int64
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(ctx, `SELECT status FROM acceptance_criteria WHERE task_id=$1 AND id=$2 FOR UPDATE`, taskID, criterionID).Scan(&status)
		if err != nil {
			return err
		}
		if IsTerminalCriterionStatus(status) {
			return fmt.Errorf("criterion #%d already resolved as %s", criterionID, status)
		}
		raw := marshalJSONObject(p)
		if err := tx.QueryRowContext(ctx, `
UPDATE acceptance_criteria
SET proposal=$3::jsonb, revision=revision+1, status=CASE WHEN status='open' THEN 'testing' ELSE status END, updated_at=now()
WHERE task_id=$1 AND id=$2
RETURNING revision`, taskID, criterionID, raw).Scan(&revision); err != nil {
			return err
		}
		var expID int64
		if err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM acceptance_criteria WHERE task_id=$1 AND id=$2`, taskID, criterionID).Scan(&expID); err != nil {
			return err
		}
		payload := marshalJSONObject(map[string]any{"criterion_id": criterionID, "revision": revision, "proposed_status": p.Status})
		if _, err := tx.ExecContext(ctx, `
INSERT INTO task_assurance_jobs(task_id, exploration_id, kind, dedupe_key, payload)
VALUES ($1,$2,'verify',$3,$4::jsonb)
ON CONFLICT (task_id, kind, dedupe_key) DO NOTHING`, taskID, expID, fmt.Sprintf("criterion:%d:%d", criterionID, revision), payload); err != nil {
			return err
		}
		if err := bumpAssuranceGenerationTx(ctx, tx, taskID); err != nil {
			return err
		}
		out, err = scanCriterion(tx.QueryRowContext(ctx, `SELECT `+criterionSelectCols+` FROM acceptance_criteria WHERE task_id=$1 AND id=$2`, taskID, criterionID))
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	return out, revision, nil
}

// ApplyCriterionVerification commits an independent verifier's verdict. When
// revision > 0 and no longer matches the stored revision, ErrAssuranceStaleProposal
// is returned so stale verifier output can never overwrite newer evidence.
func (d *DB) ApplyCriterionVerification(ctx context.Context, taskID, criterionID, revision int64, status, verdict, reason string, refs []EvidenceRef, testedSurfaces []string, untestedBoundary string) (*Criterion, error) {
	if !validCriterionStatus(status) {
		return nil, fmt.Errorf("invalid criterion status %q", status)
	}
	refs = normalizeEvidenceRefs(refs)
	testedSurfaces = normalizeStrings(testedSurfaces)
	var out *Criterion
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var currentRevision int64
		var currentStatus string
		if err := tx.QueryRowContext(ctx, `SELECT revision, status FROM acceptance_criteria WHERE task_id=$1 AND id=$2 FOR UPDATE`, taskID, criterionID).Scan(&currentRevision, &currentStatus); err != nil {
			return err
		}
		if revision > 0 && currentRevision != revision {
			return ErrAssuranceStaleProposal
		}
		terminal := IsTerminalCriterionStatus(status)
		var completedAt any
		if terminal {
			completedAt = time.Now()
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE acceptance_criteria
SET status=$3, reason=$4, evidence_refs=$5::jsonb, tested_surfaces=$6::jsonb, untested_boundary=$7,
    verifier_verdict=$8, verifier_reason=$9, verified_at=now(), completed_at=$10,
    proposal='{}'::jsonb, revision=revision+1, updated_at=now()
WHERE task_id=$1 AND id=$2`,
			taskID, criterionID, status, strings.TrimSpace(reason), marshalJSONArray(refs), marshalJSONArray(testedSurfaces),
			strings.TrimSpace(untestedBoundary), strings.TrimSpace(verdict), strings.TrimSpace(reason), completedAt); err != nil {
			return err
		}
		if err := bumpAssuranceGenerationTx(ctx, tx, taskID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE task_assurance SET status=CASE WHEN status IN ('pending','modeling') THEN 'testing' ELSE status END, updated_at=now() WHERE task_id=$1`, taskID); err != nil {
			return err
		}
		var err error
		out, err = scanCriterion(tx.QueryRowContext(ctx, `SELECT `+criterionSelectCols+` FROM acceptance_criteria WHERE task_id=$1 AND id=$2`, taskID, criterionID))
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetCriterionStatus is used by server-side machinery (blocked/needs_human/open
// resets, manual edits). Terminal status changes should go through verification.
func (d *DB) SetCriterionStatus(ctx context.Context, taskID, id int64, status, reason string) error {
	if !validCriterionStatus(status) {
		return fmt.Errorf("invalid criterion status %q", status)
	}
	var completed any
	if IsTerminalCriterionStatus(status) {
		completed = time.Now()
	}
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE acceptance_criteria SET status=$3, reason=$4, completed_at=$5, revision=revision+1, updated_at=now() WHERE task_id=$1 AND id=$2`, taskID, id, status, strings.TrimSpace(reason), completed); err != nil {
			return err
		}
		return bumpAssuranceGenerationTx(ctx, tx, taskID)
	})
	return err
}

// IncrementCriterionAttempts records that an execution intent was spawned for a
// criterion and returns the new attempt count.
func (d *DB) IncrementCriterionAttempts(ctx context.Context, taskID, id int64) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `UPDATE acceptance_criteria SET attempt_count=attempt_count+1, updated_at=now()
WHERE task_id=$1 AND id=$2 RETURNING attempt_count`, taskID, id).Scan(&n)
	return n, err
}

// IntentForCriterionExists reports whether an open/running intent already
// references this criterion in its payload.
func (s *ExplorationStore) IntentForCriterionExists(criterionID int64) (bool, error) {
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(
		SELECT 1 FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')
		  AND payload->>'criterion_id' = $2)`, s.expID, strconv.FormatInt(criterionID, 10)).Scan(&exists)
	return exists, err
}

// CreateCriterionIntent creates an open intent targeting a criterion, anchored
// to the task's origin so the worker receives the ledger snapshot via overview.
func (s *ExplorationStore) CreateCriterionIntent(criterionID int64, summary string, priority int, origin string) (int64, error) {
	return s.CreateCriterionIntentWithGuidance(criterionID, summary, "", "", priority, origin)
}

// CreateCriterionIntentWithGuidance is CreateCriterionIntent plus the criterion
// statement/guidance so the executing worker knows what to prove or disprove.
func (s *ExplorationStore) CreateCriterionIntentWithGuidance(criterionID int64, summary, statement, guidance string, priority int, origin string) (int64, error) {
	if priority <= 0 {
		priority = 6
	}
	payload := map[string]any{
		"summary":             summary,
		"criterion_id":        criterionID,
		"criterion_statement": statement,
		"test_guidance":       guidance,
	}
	if origin == "" {
		origin = "assurance"
	}
	id, err := s.AddIntent(payload, priority, nil, origin)
	if err != nil {
		return 0, err
	}
	if originFact, _ := s.OriginFactID(); originFact > 0 && id > 0 {
		_ = s.Link(originFact, RelSpawns, id)
	}
	return id, nil
}

// EnqueueAssuranceJob inserts a job idempotently. When force is true an existing
// done/failed/skipped job is re-armed; a pending/running job is never duplicated.
func (d *DB) EnqueueAssuranceJob(ctx context.Context, taskID, expID int64, kind, dedupeKey string, payload any, force bool) (int64, bool, error) {
	switch kind {
	case AssuranceJobModeler, AssuranceJobCritic, AssuranceJobChain, AssuranceJobVerify:
	default:
		return 0, false, fmt.Errorf("unknown assurance job kind %q", kind)
	}
	if taskID <= 0 || strings.TrimSpace(dedupeKey) == "" {
		return 0, false, errors.New("task id and dedupe key are required")
	}
	if expID <= 0 {
		if err := d.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
			return 0, false, err
		}
	}
	raw := marshalJSONObject(payload)
	var id int64
	var created bool
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_assurance(task_id, exploration_id, status) VALUES ($1,$2,'modeling') ON CONFLICT (task_id) DO NOTHING`, taskID, expID); err != nil {
			return err
		}
		if force {
			err := tx.QueryRowContext(ctx, `
INSERT INTO task_assurance_jobs(task_id, exploration_id, kind, dedupe_key, payload)
VALUES ($1,$2,$3,$4,$5::jsonb)
ON CONFLICT (task_id, kind, dedupe_key) DO UPDATE SET
  payload=EXCLUDED.payload,
  status='pending',
  attempts=0,
  last_error='',
  result='{}'::jsonb,
  available_at=now(),
  completed_at=NULL,
  claimed_at=NULL
WHERE task_assurance_jobs.status IN ('done','failed','skipped')
RETURNING id, (xmax = 0)`, taskID, expID, kind, dedupeKey, raw).Scan(&id, &created)
			if errors.Is(err, sql.ErrNoRows) {
				// Existing pending/running row: report it without duplicating.
				if err := tx.QueryRowContext(ctx, `SELECT id FROM task_assurance_jobs WHERE task_id=$1 AND kind=$2 AND dedupe_key=$3`, taskID, kind, dedupeKey).Scan(&id); err != nil {
					return err
				}
				created = false
				return nil
			}
			return err
		}
		err := tx.QueryRowContext(ctx, `
INSERT INTO task_assurance_jobs(task_id, exploration_id, kind, dedupe_key, payload)
VALUES ($1,$2,$3,$4,$5::jsonb)
ON CONFLICT (task_id, kind, dedupe_key) DO NOTHING
RETURNING id, (xmax = 0)`, taskID, expID, kind, dedupeKey, raw).Scan(&id, &created)
		if errors.Is(err, sql.ErrNoRows) {
			if err := tx.QueryRowContext(ctx, `SELECT id FROM task_assurance_jobs WHERE task_id=$1 AND kind=$2 AND dedupe_key=$3`, taskID, kind, dedupeKey).Scan(&id); err != nil {
				return err
			}
			created = false
			return nil
		}
		return err
	})
	return id, created, err
}

// ClaimAssuranceJob atomically claims one pending job for a non-terminal,
// non-paused task. Returns nil when no job is available.
func (d *DB) ClaimAssuranceJob(ctx context.Context, kinds []string) (*AssuranceJob, error) {
	if len(kinds) == 0 {
		kinds = []string{AssuranceJobModeler, AssuranceJobCritic, AssuranceJobChain, AssuranceJobVerify}
	}
	j := &AssuranceJob{}
	var payload, result []byte
	var claimed, completed sql.NullTime
	err := d.QueryRowContext(ctx, `
WITH next AS (
  SELECT j.id FROM task_assurance_jobs j
  JOIN tasks t ON t.id=j.task_id
  WHERE j.status='pending' AND j.available_at<=now()
    AND t.deleted_at IS NULL AND t.paused=false AND t.queued=false
    AND t.status NOT IN ('done','failed','timeout','paused')
    AND j.kind = ANY($1)
  ORDER BY j.id
  LIMIT 1
  FOR UPDATE OF j SKIP LOCKED
)
UPDATE task_assurance_jobs j
SET status='running', attempts=attempts+1, claimed_at=now()
FROM next WHERE j.id=next.id
RETURNING j.id, j.task_id, j.exploration_id, j.kind, j.dedupe_key, j.payload, j.status,
          j.attempts, j.max_attempts, j.last_error, j.result, j.available_at, j.created_at, j.claimed_at, j.completed_at`,
		kinds).Scan(&j.ID, &j.TaskID, &j.ExplorationID, &j.Kind, &j.DedupeKey, &payload, &j.Status,
		&j.Attempts, &j.MaxAttempts, &j.LastError, &result, &j.AvailableAt, &j.CreatedAt, &claimed, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(payload) > 0 {
		j.Payload = json.RawMessage(payload)
	}
	if len(result) > 0 {
		j.Result = json.RawMessage(result)
	}
	if claimed.Valid {
		v := claimed.Time
		j.ClaimedAt = &v
	}
	if completed.Valid {
		v := completed.Time
		j.CompletedAt = &v
	}
	return j, nil
}

// CompleteAssuranceJob marks a running job done with its structured result.
func (d *DB) CompleteAssuranceJob(ctx context.Context, jobID int64, result any) error {
	raw := marshalJSONObject(result)
	_, err := d.ExecContext(ctx, `UPDATE task_assurance_jobs SET status='done', result=$2::jsonb, last_error='', completed_at=now() WHERE id=$1`, jobID, raw)
	return err
}

// FailAssuranceJob retries a job with short backoff until max_attempts is hit,
// after which it becomes failed and remains visible as a closure gap.
func (d *DB) FailAssuranceJob(ctx context.Context, jobID int64, errMsg string) error {
	errMsg = strings.TrimSpace(errMsg)
	if len(errMsg) > 2000 {
		errMsg = errMsg[:2000]
	}
	_, err := d.ExecContext(ctx, `
UPDATE task_assurance_jobs
SET last_error=$2,
    status=CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
    available_at=CASE WHEN attempts >= max_attempts THEN available_at ELSE now() + make_interval(secs => LEAST(60, attempts * 10)) END,
    claimed_at=CASE WHEN attempts >= max_attempts THEN claimed_at ELSE NULL END
WHERE id=$1`, jobID, errMsg)
	return err
}

// RequeueAssuranceJob returns a claimed job to pending without consuming an
// attempt (used when a task is paused/deleted between claim and execution).
func (d *DB) RequeueAssuranceJob(ctx context.Context, jobID int64, reason string) error {
	_, err := d.ExecContext(ctx, `
UPDATE task_assurance_jobs
SET status='pending', attempts=GREATEST(attempts-1,0), claimed_at=NULL,
    available_at=now(), last_error=$2
WHERE id=$1 AND status='running'`, jobID, strings.TrimSpace(reason))
	return err
}

// SkipAssuranceJob marks a job skipped (e.g. task no longer needs it).
func (d *DB) SkipAssuranceJob(ctx context.Context, jobID int64, reason string) error {
	_, err := d.ExecContext(ctx, `UPDATE task_assurance_jobs SET status='skipped', last_error=$2, completed_at=now() WHERE id=$1`, jobID, strings.TrimSpace(reason))
	return err
}

// RequeueStaleAssuranceJobs recovers jobs left running by a crash/restart.
func (d *DB) RequeueStaleAssuranceJobs(ctx context.Context, olderThan time.Duration) (int64, error) {
	if olderThan <= 0 {
		olderThan = 15 * time.Minute
	}
	secs := int64(olderThan.Seconds())
	res, err := d.ExecContext(ctx, `
UPDATE task_assurance_jobs
SET status=CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
    available_at=now(),
    claimed_at=NULL,
    last_error=CASE WHEN last_error='' THEN 'worker restarted before completion' ELSE last_error END
WHERE status='running' AND claimed_at < now() - make_interval(secs => $1)`, secs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountActiveAssuranceJobs counts pending/running jobs for a task, optionally of
// the given kinds.
func (d *DB) CountActiveAssuranceJobs(ctx context.Context, taskID int64, kinds ...string) (int, error) {
	var n int
	var err error
	if len(kinds) == 0 {
		err = d.QueryRowContext(ctx, `SELECT count(*) FROM task_assurance_jobs WHERE task_id=$1 AND status IN ('pending','running')`, taskID).Scan(&n)
	} else {
		err = d.QueryRowContext(ctx, `SELECT count(*) FROM task_assurance_jobs WHERE task_id=$1 AND status IN ('pending','running') AND kind = ANY($2)`, taskID, kinds).Scan(&n)
	}
	return n, err
}

// ListAssuranceJobs returns all jobs for a task (newest first) for API/debug.
func (d *DB) ListAssuranceJobs(ctx context.Context, taskID int64) ([]*AssuranceJob, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, exploration_id, kind, dedupe_key, payload, status, attempts, max_attempts,
       last_error, result, available_at, created_at, claimed_at, completed_at
FROM task_assurance_jobs WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AssuranceJob{}
	for rows.Next() {
		j := &AssuranceJob{}
		var payload, result []byte
		var claimed, completed sql.NullTime
		if err := rows.Scan(&j.ID, &j.TaskID, &j.ExplorationID, &j.Kind, &j.DedupeKey, &payload, &j.Status,
			&j.Attempts, &j.MaxAttempts, &j.LastError, &result, &j.AvailableAt, &j.CreatedAt, &claimed, &completed); err != nil {
			return nil, err
		}
		if len(payload) > 0 {
			j.Payload = json.RawMessage(payload)
		}
		if len(result) > 0 {
			j.Result = json.RawMessage(result)
		}
		if claimed.Valid {
			v := claimed.Time
			j.ClaimedAt = &v
		}
		if completed.Valid {
			v := completed.Time
			j.CompletedAt = &v
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// HasFailedAssuranceJobs reports the number of failed jobs for closure gating.
func (d *DB) CountFailedAssuranceJobs(ctx context.Context, taskID int64, kinds ...string) (int, error) {
	var n int
	var err error
	if len(kinds) == 0 {
		err = d.QueryRowContext(ctx, `SELECT count(*) FROM task_assurance_jobs WHERE task_id=$1 AND status='failed'`, taskID).Scan(&n)
	} else {
		err = d.QueryRowContext(ctx, `SELECT count(*) FROM task_assurance_jobs WHERE task_id=$1 AND status='failed' AND kind = ANY($2)`, taskID, kinds).Scan(&n)
	}
	return n, err
}

// RevalidateCriteriaForEvidence invalidates any criteria whose committed
// evidence or pending proposal references the changed evidence. It returns the
// affected criterion IDs; terminal criteria are reopened to invalidated so the
// closure gate must re-prove them (e.g. after a finding/traffic is deleted,
// unbound, or downgraded).
func (d *DB) RevalidateCriteriaForEvidence(ctx context.Context, taskID int64, ref EvidenceRef) ([]int64, error) {
	if taskID <= 0 {
		return nil, nil
	}
	ref.Kind = strings.ToLower(strings.TrimSpace(ref.Kind))
	ref.ID = strings.TrimSpace(ref.ID)
	if ref.Kind == "" || ref.ID == "" {
		return nil, nil
	}
	criteria, err := d.ListCriteria(ctx, taskID)
	if err != nil {
		return nil, err
	}
	matches := func(refs []EvidenceRef) bool {
		for _, r := range refs {
			if strings.EqualFold(r.Kind, ref.Kind) && strings.TrimSpace(r.ID) == ref.ID {
				return true
			}
		}
		return false
	}
	var affected []int64
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		for _, c := range criteria {
			hit := matches(c.EvidenceRefs) || matches(c.Proposal.EvidenceRefs) || matches(c.ParentRefs)
			if !hit {
				continue
			}
			terminal := IsTerminalCriterionStatus(c.Status)
			// Only terminal evidence-bearing criteria need invalidation; an open
			// proposal must be cleared so the verifier never evaluates stale evidence.
			if !terminal && len(c.Proposal.EvidenceRefs) == 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE acceptance_criteria
SET status=CASE WHEN status IN ('confirmed','negative','na') THEN 'invalidated' ELSE status END,
    proposal='{}'::jsonb,
    verifier_verdict='invalidated',
    verifier_reason=$3,
    verified_at=NULL,
    completed_at=NULL,
    revision=revision+1,
    updated_at=now()
WHERE task_id=$1 AND id=$2`, taskID, c.ID, fmt.Sprintf("证据 %s:%s 已变更，需重新验证", ref.Kind, ref.ID)); err != nil {
				return err
			}
			affected = append(affected, c.ID)
		}
		if len(affected) > 0 {
			if err := bumpAssuranceGenerationTx(ctx, tx, taskID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE task_assurance SET status=CASE WHEN status IN ('done','closing') THEN 'testing' ELSE status END, closed_at=NULL, updated_at=now() WHERE task_id=$1`, taskID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(affected, func(i, j int) bool { return affected[i] < affected[j] })
	return affected, nil
}

// EnsureCriterionProposalFromEvidence is a helper for the verifier/closure code:
// it returns a stable string representation of evidence refs for dedupe/logging.
func EvidenceRefKey(r EvidenceRef) string {
	return strings.ToLower(strings.TrimSpace(r.Kind)) + ":" + strings.TrimSpace(r.ID)
}

// GetAssuranceJob returns one job by its task/kind/dedupe key, or nil.
func (d *DB) GetAssuranceJob(ctx context.Context, taskID int64, kind, dedupeKey string) (*AssuranceJob, error) {
	j := &AssuranceJob{}
	var payload, result []byte
	var claimed, completed sql.NullTime
	err := d.QueryRowContext(ctx, `
SELECT id, task_id, exploration_id, kind, dedupe_key, payload, status, attempts, max_attempts,
       last_error, result, available_at, created_at, claimed_at, completed_at
FROM task_assurance_jobs WHERE task_id=$1 AND kind=$2 AND dedupe_key=$3`, taskID, kind, dedupeKey).Scan(
		&j.ID, &j.TaskID, &j.ExplorationID, &j.Kind, &j.DedupeKey, &payload, &j.Status, &j.Attempts, &j.MaxAttempts,
		&j.LastError, &result, &j.AvailableAt, &j.CreatedAt, &claimed, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(payload) > 0 {
		j.Payload = json.RawMessage(payload)
	}
	if len(result) > 0 {
		j.Result = json.RawMessage(result)
	}
	if claimed.Valid {
		v := claimed.Time
		j.ClaimedAt = &v
	}
	if completed.Valid {
		v := completed.Time
		j.CompletedAt = &v
	}
	return j, nil
}
