package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// invalidateEvidenceForFinding recomputes any acceptance criteria that relied on
// a finding/node/traffic snapshot whose evidence changed. If the task was already
// closed, affected criteria are reopened and the task is revived so the gate can
// re-evaluate it rather than leaving a stale "done" claim.
func (s *Server) invalidateEvidenceForFinding(ctx context.Context, findingID, nodeID int64, snapshotIDs []string) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	var taskID int64
	// Prefer the finding row; after deletion fall back to the finding's task_id
	// captured by the caller via taskIDForInvalidation.
	if f, err := s.m.pg.GetFinding(findingID); err == nil && f != nil && f.TaskID != nil {
		taskID = *f.TaskID
	}
	s.invalidateEvidenceRefs(ctx, taskID, findingID, nodeID, snapshotIDs)
}

// invalidateEvidenceForFindingWithTask is the delete path: the finding row is
// already gone, so the caller supplies the task id captured before deletion.
func (s *Server) invalidateEvidenceForFindingWithTask(ctx context.Context, taskID, findingID, nodeID int64, snapshotIDs []string) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return
	}
	s.invalidateEvidenceRefs(ctx, taskID, findingID, nodeID, snapshotIDs)
}

func (s *Server) invalidateEvidenceRefs(ctx context.Context, taskID, findingID, nodeID int64, snapshotIDs []string) {
	if taskID <= 0 {
		return
	}
	refs := []db.EvidenceRef{}
	if findingID > 0 {
		refs = append(refs, db.EvidenceRef{Kind: "finding", ID: strconv.FormatInt(findingID, 10)})
	}
	if nodeID > 0 {
		refs = append(refs, db.EvidenceRef{Kind: "node", ID: strconv.FormatInt(nodeID, 10)})
	}
	for _, sid := range snapshotIDs {
		if sid != "" {
			refs = append(refs, db.EvidenceRef{Kind: "traffic", ID: sid})
		}
	}
	affected := map[int64]bool{}
	for _, ref := range refs {
		ids, err := s.m.pg.RevalidateCriteriaForEvidence(ctx, taskID, ref)
		if err != nil {
			log.Printf("[assurance] task %d revalidate %s: %v", taskID, db.EvidenceRefKey(ref), err)
			continue
		}
		for _, id := range ids {
			affected[id] = true
		}
	}
	if len(affected) == 0 {
		return
	}
	// Activity is emitted outside the request's critical path; if the task is not
	// currently loaded (e.g. archived) the DB ledger is still updated.
	idStr := strconv.FormatInt(taskID, 10)
	t, ok := s.m.Task(idStr)
	if ok && t != nil {
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("证据变更导致 %d 条验收项失效/需重新验证；关闭门禁已重开，相关验收项将重新进入测试队列", len(affected))})
		status := s.m.TaskStatus(idStr)
		if isTerminalStatus(status) {
			s.reviveTask(t)
		} else {
			t.Notify()
		}
	}
}

func (s *Server) findingSnapshotIDs(ctx context.Context, findingID int64) []string {
	if s.m == nil || s.m.pg == nil || findingID <= 0 {
		return nil
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT snapshot_id FROM finding_traffic_bindings WHERE finding_id=$1 ORDER BY position, id`, findingID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sid string
		if rows.Scan(&sid) == nil && sid != "" {
			out = append(out, sid)
		}
	}
	return out
}

func (s *Server) findingTaskAndNode(ctx context.Context, findingID int64) (taskID, nodeID int64, ok bool) {
	if s.m == nil || s.m.pg == nil || findingID <= 0 {
		return 0, 0, false
	}
	var tid, nid *int64
	if err := s.m.pg.QueryRowContext(ctx, `SELECT task_id, node_id FROM findings WHERE id=$1`, findingID).Scan(&tid, &nid); err != nil {
		return 0, 0, false
	}
	if tid != nil {
		taskID = *tid
	}
	if nid != nil {
		nodeID = *nid
	}
	return taskID, nodeID, taskID > 0
}

// invalidateFindingChange is a convenience used by patchFinding after the
// mutation has committed. It captures node id from the finding row.
func (s *Server) invalidateFindingChange(ctx context.Context, findingID int64) {
	if findingID <= 0 || s.m == nil || s.m.pg == nil {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return
	}
	var nodeID int64
	if f.NodeID != nil {
		nodeID = *f.NodeID
	}
	ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	s.invalidateEvidenceRefs(ictx, *f.TaskID, findingID, nodeID, s.findingSnapshotIDs(ictx, findingID))
}

// onWorkerIntentOutcome classifies abnormal worker endings and bridges criterion
// intents back into the retry queue. "clean" still requeues when the worker did
// not submit a verified proposal; "aborted" (pause/cancel) is left to the normal
// resume path so it does not burn a criterion attempt.
func (s *Server) onWorkerIntentOutcome(ctx context.Context, t *Task, intent *db.Node, outcome string) {
	if s == nil || t == nil || intent == nil || s.m == nil || s.m.pg == nil {
		return
	}
	var p struct {
		CriterionID int64 `json:"criterion_id"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil || p.CriterionID <= 0 {
		return
	}
	if outcome == "aborted" {
		return
	}
	ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.reconcileGapIntents(ictx, t); err != nil {
		log.Printf("[assurance] task %s outcome %s reconcile criterion #%d: %v", t.ID, outcome, p.CriterionID, err)
	}
}
