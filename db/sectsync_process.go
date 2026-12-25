package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SectsyncSuborder 是推送时一条漏洞与 SECTS 子单的映射。旧记录没有这层
// 映射时，查询验证流程会用子单名做回退匹配。
type SectsyncSuborder struct {
	ID              int64     `json:"id"`
	SectsyncOrderID int64     `json:"sectsync_order_id"`
	OrderID         string    `json:"order_id"`
	FindingID       int64     `json:"finding_id"`
	SuborderID      string    `json:"suborder_id"`
	SubID           string    `json:"sub_id"`
	Name            string    `json:"name"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

const sectsyncSuborderCols = `id, sectsync_order_id, order_id, finding_id, suborder_id, sub_id, name, created_at, updated_at`

func scanSectsyncSuborder(row interface{ Scan(...any) error }) (*SectsyncSuborder, error) {
	m := &SectsyncSuborder{}
	err := row.Scan(&m.ID, &m.SectsyncOrderID, &m.OrderID, &m.FindingID, &m.SuborderID, &m.SubID,
		&m.Name, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return m, err
}

// UpsertSectsyncSuborder 记录某条推送记录中 finding ↔ 子单的映射；同一
// (推送记录, 漏洞) 重复写入时更新平台子单 id 与名称快照。
func (d *DB) UpsertSectsyncSuborder(ctx context.Context, m *SectsyncSuborder) error {
	row, err := scanSectsyncSuborder(d.QueryRowContext(ctx, `INSERT INTO sectsync_suborders
(sectsync_order_id, order_id, finding_id, suborder_id, sub_id, name)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (sectsync_order_id, finding_id) DO UPDATE SET
order_id=EXCLUDED.order_id, suborder_id=EXCLUDED.suborder_id, sub_id=EXCLUDED.sub_id,
name=EXCLUDED.name, updated_at=now()
RETURNING `+sectsyncSuborderCols,
		m.SectsyncOrderID, m.OrderID, m.FindingID, m.SuborderID, m.SubID, m.Name))
	if err != nil {
		return err
	}
	if row != nil {
		*m = *row
	}
	return nil
}

// ListSectsyncSubordersByOrder 返回某条推送记录下所有已知的 finding ↔ 子单映射。
func (d *DB) ListSectsyncSubordersByOrder(ctx context.Context, sectsyncOrderID int64) ([]*SectsyncSuborder, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+sectsyncSuborderCols+` FROM sectsync_suborders
WHERE sectsync_order_id=$1 ORDER BY id`, sectsyncOrderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SectsyncSuborder{}
	for rows.Next() {
		m, err := scanSectsyncSuborder(rows)
		if err != nil {
			return nil, err
		}
		if m != nil {
			out = append(out, m)
		}
	}
	return out, rows.Err()
}

// SectsyncSuborderOwner 是子单 id 反查到所属推送记录/工单的结果，用于校验
// 输入的 vul-valid（processId）是否属于当前推送工单。
type SectsyncSuborderOwner struct {
	SuborderID      string `json:"suborder_id"`
	SectsyncOrderID int64  `json:"sectsync_order_id"`
	OrderID         string `json:"order_id"`
	OrderName       string `json:"order_name"`
	TaskID          *int64 `json:"task_id"`
}

// ListSectsyncSubordersBySuborderIDs 按平台子单 id 批量反查所属推送工单。
func (d *DB) ListSectsyncSubordersBySuborderIDs(ctx context.Context, suborderIDs []string) ([]*SectsyncSuborderOwner, error) {
	ids := make([]string, 0, len(suborderIDs))
	seen := map[string]bool{}
	for _, raw := range suborderIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT s.suborder_id, s.sectsync_order_id,
COALESCE(o.order_id,''), COALESCE(o.name,''), o.task_id
FROM sectsync_suborders s
JOIN sectsync_orders o ON o.id = s.sectsync_order_id
WHERE s.suborder_id = ANY($1::text[])
ORDER BY s.id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*SectsyncSuborderOwner, 0, len(ids))
	for rows.Next() {
		o := &SectsyncSuborderOwner{}
		if err := rows.Scan(&o.SuborderID, &o.SectsyncOrderID, &o.OrderID, &o.OrderName, &o.TaskID); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// SectsyncRetestLink 关联一次 ARTEX 复测与一个 SECTS 验证流程子单，并保存
// 回填状态。Retest* 字段来自 JOIN finding_retests，便于界面一次展示结果。
type SectsyncRetestLink struct {
	ID             int64      `json:"id"`
	RetestID       int64      `json:"retest_id"`
	RecordID       *int64     `json:"record_id"`
	FindingID      int64      `json:"finding_id"`
	ProcessID      string     `json:"process_id"`
	SuborderID     string     `json:"suborder_id"`
	Status         string     `json:"status"`          // pending / written / failed / skipped
	ValidateResult int        `json:"validate_result"` // 0 unknown / 1 pass / 2 fail
	ValidateRemark string     `json:"validate_remark"`
	OverrideResult int        `json:"override_result"` // 0 无人工改判 / 1 人工改判通过
	OverrideReason string     `json:"override_reason"`
	OverrideBy     string     `json:"override_by"`
	OverrideAt     *time.Time `json:"override_at"`
	AuditorID      string     `json:"auditor_id"`
	Error          string     `json:"error"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	WrittenAt      *time.Time `json:"written_at"`

	RetestStatus string `json:"retest_status"`
	Verdict      string `json:"verdict"`
	Summary      string `json:"summary"`
	Evidence     string `json:"evidence"`
	RetestError  string `json:"retest_error"`
}

const sectsyncRetestLinkCols = `l.id, l.retest_id, l.record_id, l.finding_id, l.process_id, l.suborder_id,
l.status, l.validate_result, l.validate_remark, l.override_result, l.override_reason, l.override_by, l.override_at,
l.auditor_id, l.error, l.created_at, l.updated_at, l.written_at,
r.status, r.verdict, r.summary, r.evidence, r.error`

const sectsyncRetestLinkFrom = ` FROM sectsync_retest_links l JOIN finding_retests r ON r.id=l.retest_id `

func scanSectsyncRetestLink(row interface{ Scan(...any) error }) (*SectsyncRetestLink, error) {
	l := &SectsyncRetestLink{}
	err := row.Scan(&l.ID, &l.RetestID, &l.RecordID, &l.FindingID, &l.ProcessID, &l.SuborderID,
		&l.Status, &l.ValidateResult, &l.ValidateRemark, &l.OverrideResult, &l.OverrideReason, &l.OverrideBy, &l.OverrideAt,
		&l.AuditorID, &l.Error, &l.CreatedAt, &l.UpdatedAt, &l.WrittenAt,
		&l.RetestStatus, &l.Verdict, &l.Summary, &l.Evidence, &l.RetestError)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return l, err
}

var sectsyncRetestLinkStatuses = map[string]bool{
	"pending": true, "written": true, "failed": true, "skipped": true,
}

func validateSectsyncLinkStatus(status string) error {
	if !sectsyncRetestLinkStatuses[status] {
		return fmt.Errorf("无效的 SECTS 回填状态：%q", status)
	}
	return nil
}

// UpsertSectsyncRetestLink 建立复测与 SECTS 验证子单的关联。同一复测对同一
// process/suborder 重复关联时只刷新记录关联，不覆盖已有回填结果。
func (d *DB) UpsertSectsyncRetestLink(ctx context.Context, l *SectsyncRetestLink) (*SectsyncRetestLink, error) {
	if l.ProcessID == "" || l.SuborderID == "" {
		return nil, errors.New("process_id 与 suborder_id 不能为空")
	}
	if l.Status == "" {
		l.Status = "pending"
	}
	if err := validateSectsyncLinkStatus(l.Status); err != nil {
		return nil, err
	}
	var rec any
	if l.RecordID != nil {
		rec = *l.RecordID
	}
	row, err := scanSectsyncRetestLink(d.QueryRowContext(ctx, `WITH up AS (
INSERT INTO sectsync_retest_links(retest_id, record_id, finding_id, process_id, suborder_id, status)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (retest_id, process_id, suborder_id) DO UPDATE SET
record_id=COALESCE(EXCLUDED.record_id, sectsync_retest_links.record_id),
finding_id=EXCLUDED.finding_id,
updated_at=now()
RETURNING *)
SELECT `+sectsyncRetestLinkCols+` FROM up l JOIN finding_retests r ON r.id=l.retest_id`,
		l.RetestID, rec, l.FindingID, l.ProcessID, l.SuborderID, l.Status))
	if err != nil {
		return nil, err
	}
	if row != nil {
		*l = *row
	}
	return row, nil
}

// GetSectsyncRetestLink 按主键读取回填关联（含复测结果字段）。
func (d *DB) GetSectsyncRetestLink(ctx context.Context, id int64) (*SectsyncRetestLink, error) {
	return scanSectsyncRetestLink(d.QueryRowContext(ctx,
		`SELECT `+sectsyncRetestLinkCols+sectsyncRetestLinkFrom+`WHERE l.id=$1`, id))
}

// ListSectsyncRetestLinksByRetest 返回一次复测关联的所有 SECTS 验证子单。
func (d *DB) ListSectsyncRetestLinksByRetest(ctx context.Context, retestID int64) ([]*SectsyncRetestLink, error) {
	return d.listSectsyncRetestLinks(ctx, `WHERE l.retest_id=$1 ORDER BY l.id`, retestID)
}

// ListSectsyncRetestLinksByProcess 返回某个验证流程下所有回填关联，按 id 倒序；
// 调用方按 suborder_id 取第一条即最新一次复测/回填。
func (d *DB) ListSectsyncRetestLinksByProcess(ctx context.Context, processID string) ([]*SectsyncRetestLink, error) {
	return d.listSectsyncRetestLinks(ctx, `WHERE l.process_id=$1 ORDER BY l.id DESC`, processID)
}

func (d *DB) listSectsyncRetestLinks(ctx context.Context, where string, args ...any) ([]*SectsyncRetestLink, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+sectsyncRetestLinkCols+sectsyncRetestLinkFrom+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SectsyncRetestLink{}
	for rows.Next() {
		l, err := scanSectsyncRetestLink(rows)
		if err != nil {
			return nil, err
		}
		if l != nil {
			out = append(out, l)
		}
	}
	return out, rows.Err()
}

// UpdateSectsyncRetestLink 写回一次回填尝试的结果（状态/结论/说明/错误/时间）。
func (d *DB) UpdateSectsyncRetestLink(ctx context.Context, l *SectsyncRetestLink) error {
	if err := validateSectsyncLinkStatus(l.Status); err != nil {
		return err
	}
	res, err := d.ExecContext(ctx, `UPDATE sectsync_retest_links SET
status=$2, validate_result=$3, validate_remark=$4, auditor_id=$5, error=$6,
written_at=$7, override_result=$8, override_reason=$9, override_by=$10, override_at=$11, updated_at=now()
WHERE id=$1`, l.ID, l.Status, l.ValidateResult, l.ValidateRemark, l.AuditorID, l.Error, l.WrittenAt,
		l.OverrideResult, l.OverrideReason, l.OverrideBy, l.OverrideAt)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
