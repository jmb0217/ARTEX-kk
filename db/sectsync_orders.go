package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrSectsyncOrderNotFound 表示按 id 查不到工单同步记录，server 层据此返回
// 「记录不存在」类的中文提示，而不是把裸的 sql.ErrNoRows 抛给调用方。
var ErrSectsyncOrderNotFound = errors.New("SECTS 工单同步记录不存在")

// SettingSectsyncConfig 存放 sectsync.Config 的 JSON（页面 JWT 模式的集成配置）。
// 沿用 settings KV 表：配置更新频率低，也不需要按历史版本查询。
const SettingSectsyncConfig = "sectsync_config"

// SectsyncOrder 是一次「把多条漏洞子单推送到 SECTS 平台工单」的持久记录。
// 推送失败也留档：拿到的 order_id 与失败原因可用于续推/排查，避免在平台侧
// 重复建单。平台侧工单不会由本系统删除，但本地留档允许用户手动删除。
type SectsyncOrder struct {
	ID            int64      `json:"id"`
	OrderID       string     `json:"order_id"`
	Name          string     `json:"name"`
	Domain        string     `json:"domain"`
	PrincipalID   string     `json:"principal_id"`
	PrincipalName string     `json:"principal_name"`
	Status        string     `json:"status"` // creating / synced / verify_failed / failed / expired
	TaskID        *int64     `json:"task_id"`
	FindingIDs    []int64    `json:"finding_ids"`
	Error         string     `json:"error"`
	SuborderCount int        `json:"suborder_count"`
	VerifiedAt    *time.Time `json:"verified_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// sectsyncOrderStatuses 与 schema.sql 里 status 的取值集合一致。
// 写入前校验：状态拼错会让界面按状态过滤时漏行，且这种错误在推送链路里
// 很难事后发现，宁可写库时就拒绝。
var sectsyncOrderStatuses = map[string]bool{
	"creating": true, "synced": true, "verify_failed": true, "failed": true, "expired": true,
}

func validateSectsyncStatus(status string) error {
	if !sectsyncOrderStatuses[status] {
		return fmt.Errorf("无效的 SECTS 工单状态：%q", status)
	}
	return nil
}

const sectsyncOrderCols = `id, order_id, name, status, task_id, finding_ids, error, suborder_count, verified_at, created_at, updated_at, domain, principal_id, principal_name`

// scanSectsyncOrder 把 finding_ids 列扫进 []byte 再解到 []int64（与包内其他
// JSONB 列一致的处理方式）。列有 NOT NULL DEFAULT '[]'，正常不会是 NULL；
// 仍容忍空值，免得手改库或迁移残留让整页列表报错。
func scanSectsyncOrder(row interface{ Scan(...any) error }) (*SectsyncOrder, error) {
	o := &SectsyncOrder{}
	var raw []byte
	if err := row.Scan(&o.ID, &o.OrderID, &o.Name, &o.Status, &o.TaskID, &raw,
		&o.Error, &o.SuborderCount, &o.VerifiedAt, &o.CreatedAt, &o.UpdatedAt,
		&o.Domain, &o.PrincipalID, &o.PrincipalName); err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &o.FindingIDs); err != nil {
			return nil, err
		}
	}
	if o.FindingIDs == nil {
		o.FindingIDs = []int64{}
	}
	return o, nil
}

// InsertSectsyncOrder 插入一条同步记录并回填自增 id 与时间戳。
// 推送开始前以 status='creating' 落库：进程中断后仍能查到「推过但没推完」的行。
func (d *DB) InsertSectsyncOrder(ctx context.Context, o *SectsyncOrder) (*SectsyncOrder, error) {
	if err := validateSectsyncStatus(o.Status); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(o.FindingIDs)
	if err != nil {
		return nil, err
	}
	out, err := scanSectsyncOrder(d.QueryRowContext(ctx, `INSERT INTO sectsync_orders
(order_id, name, status, task_id, finding_ids, error, suborder_count, verified_at, domain, principal_id, principal_name)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
RETURNING `+sectsyncOrderCols,
		o.OrderID, o.Name, o.Status, o.TaskID, string(raw), o.Error, o.SuborderCount, o.VerifiedAt,
		o.Domain, o.PrincipalID, o.PrincipalName))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateSectsyncOrder 全字段更新（created_at 由库生成，不接受外部修改）。
// 影响行数为 0 说明记录已被删，返回 ErrSectsyncOrderNotFound 让调用方
// 停止后续推送步骤，而不是往一条不存在的记录上继续写状态。
func (d *DB) UpdateSectsyncOrder(ctx context.Context, o *SectsyncOrder) error {
	if err := validateSectsyncStatus(o.Status); err != nil {
		return err
	}
	raw, err := json.Marshal(o.FindingIDs)
	if err != nil {
		return err
	}
	res, err := d.ExecContext(ctx, `UPDATE sectsync_orders SET
	order_id=$2, name=$3, status=$4, task_id=$5, finding_ids=$6, error=$7,
	suborder_count=$8, verified_at=$9, domain=$10, principal_id=$11, principal_name=$12,
	updated_at=now()
WHERE id=$1`, o.ID, o.OrderID, o.Name, o.Status, o.TaskID, string(raw), o.Error, o.SuborderCount, o.VerifiedAt,
		o.Domain, o.PrincipalID, o.PrincipalName)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrSectsyncOrderNotFound
	}
	return nil
}

// BackfillSectsyncOrderMeta 只补齐留档的空字段（域名/负责人），已有值不覆盖。
// 列表接口对升级前老记录的补算结果落库，避免每次翻页都重复查询。
func (d *DB) BackfillSectsyncOrderMeta(ctx context.Context, id int64, domain, principalID, principalName string) error {
	_, err := d.ExecContext(ctx, `UPDATE sectsync_orders SET
	domain = CASE WHEN domain='' THEN $2 ELSE domain END,
	principal_id = CASE WHEN principal_id='' THEN $3 ELSE principal_id END,
	principal_name = CASE WHEN principal_name='' THEN $4 ELSE principal_name END
WHERE id=$1`, id, domain, principalID, principalName)
	return err
}

// SetSectsyncOrderDomain 仅更新工单域名列（用于清洗历史记录里的多余字符），
// 不触碰其他留档字段。
func (d *DB) SetSectsyncOrderDomain(ctx context.Context, id int64, domain string) error {
	_, err := d.ExecContext(ctx, `UPDATE sectsync_orders SET domain=$2, updated_at=now() WHERE id=$1`, id, domain)
	return err
}

// SetSectsyncOrderVerifyResult 只写回核验结论（状态/错误/校验时间），不碰
// 留档字段与推送进度：核验是慢调用，期间可能有并发的续推在更新同一行。
func (d *DB) SetSectsyncOrderVerifyResult(ctx context.Context, id int64, status, errMsg string, verifiedAt *time.Time) error {
	if err := validateSectsyncStatus(status); err != nil {
		return err
	}
	res, err := d.ExecContext(ctx, `UPDATE sectsync_orders SET
	status=$2, error=$3, verified_at=$4, updated_at=now()
WHERE id=$1`, id, status, errMsg, verifiedAt)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrSectsyncOrderNotFound
	}
	return nil
}

// GetSectsyncOrder 按主键查询；不存在时返回 ErrSectsyncOrderNotFound。
func (d *DB) GetSectsyncOrder(ctx context.Context, id int64) (*SectsyncOrder, error) {
	o, err := scanSectsyncOrder(d.QueryRowContext(ctx,
		`SELECT `+sectsyncOrderCols+` FROM sectsync_orders WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSectsyncOrderNotFound
	}
	return o, err
}

// ListSectsyncOrders 按 created_at 倒序返回，最新的推送在前。
// taskID<=0 表示不过滤任务；limit<=0 表示不限量。
func (d *DB) ListSectsyncOrders(ctx context.Context, taskID int64, limit int) ([]*SectsyncOrder, error) {
	q := `SELECT ` + sectsyncOrderCols + ` FROM sectsync_orders`
	var args []any
	if taskID > 0 {
		q += ` WHERE task_id=$1`
		args = append(args, taskID)
	}
	q += ` ORDER BY created_at DESC`
	if limit > 0 {
		// 占位符编号随 WHERE 分支变化；显式 ::bigint 帮助 PG 推断参数类型。
		q += fmt.Sprintf(` LIMIT $%d::bigint`, len(args)+1)
		args = append(args, limit)
	}
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SectsyncOrder{}
	for rows.Next() {
		o, err := scanSectsyncOrder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// DeleteSectsyncOrder 删除一条本地推送留档。只删本地记录，不调用 SECTS
// 删除接口，平台侧工单保持不动；记录不存在时返回 ErrSectsyncOrderNotFound。
func (d *DB) DeleteSectsyncOrder(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM sectsync_orders WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrSectsyncOrderNotFound
	}
	return nil
}
