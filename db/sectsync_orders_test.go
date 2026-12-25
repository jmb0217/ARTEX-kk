package db

import (
	"errors"
	"testing"
	"time"
)

func sectsyncDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sectsync_orders WHERE name LIKE 'sectsync-test-%'`)
		_, _ = d.Exec(`DELETE FROM tasks WHERE description LIKE 'sectsync-test%'`)
		d.Close()
	})
	return d
}

func sectsyncTask(t *testing.T, d *DB) int64 {
	t.Helper()
	task, err := d.CreateTask("sectsync-test", "sectsync-test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task.ID
}

func TestSectsyncOrderInsertUpdateAndList(t *testing.T) {
	d := sectsyncDB(t)
	ctx := t.Context()
	taskA := sectsyncTask(t, d)
	taskB := sectsyncTask(t, d)

	// 插入：状态非法应被拒绝，合法记录回填自增 id。
	if _, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{Name: "sectsync-test-bad", Status: "nope"}); err == nil {
		t.Fatal("invalid status accepted")
	}
	oid := int64(77)
	first, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{
		Name: "sectsync-test-first", Status: "creating", TaskID: &oid,
		FindingIDs: []int64{1, 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.CreatedAt.IsZero() || first.UpdatedAt.IsZero() {
		t.Fatalf("missing generated fields: %+v", first)
	}
	second, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{
		Name: "sectsync-test-second", Status: "creating", TaskID: &taskA,
		FindingIDs: []int64{3}, Domain: "example.com", PrincipalID: "23001056", PrincipalName: "张三",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 更新：全字段覆盖，updated_at 前移，created_at 不动。
	created := second.CreatedAt
	second.Status = "synced"
	second.OrderID = "SECTS-42"
	second.SuborderCount = 1
	second.FindingIDs = []int64{3, 4}
	second.Domain = "example.org"
	second.PrincipalID = "23001057"
	second.PrincipalName = "李四"
	if err := d.UpdateSectsyncOrder(ctx, second); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetSectsyncOrder(ctx, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "synced" || got.OrderID != "SECTS-42" || got.SuborderCount != 1 ||
		len(got.FindingIDs) != 2 || got.FindingIDs[1] != 4 || !got.CreatedAt.Equal(created) ||
		got.Domain != "example.org" || got.PrincipalID != "23001057" || got.PrincipalName != "李四" {
		t.Fatalf("update not persisted: %+v", got)
	}
	if err := d.UpdateSectsyncOrder(ctx, &SectsyncOrder{ID: 0, Name: "sectsync-test-ghost", Status: "synced"}); !errors.Is(err, ErrSectsyncOrderNotFound) {
		t.Fatalf("missing row accepted update: %v", err)
	}
	if _, err := d.GetSectsyncOrder(ctx, 9223372036854775807); !errors.Is(err, ErrSectsyncOrderNotFound) {
		t.Fatalf("missing row: %v", err)
	}

	// 按任务过滤：taskA 只有 second（first 不挂在 taskA 上）。
	rows, err := d.ListSectsyncOrders(ctx, taskA, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != second.ID {
		t.Fatalf("task filter mismatch: %+v", rows)
	}

	// 空任务过滤（taskID<=0）：两条都在，且 created_at 倒序（最新在前）。
	all, err := d.ListSectsyncOrders(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("want 2 rows, got %d", len(all))
	}
	if !all[0].CreatedAt.After(all[1].CreatedAt) && all[0].ID != second.ID {
		t.Fatalf("not ordered by created_at DESC: %+v", all)
	}
	// limit 生效。
	if rows, err := d.ListSectsyncOrders(ctx, 0, 1); err != nil || len(rows) != 1 {
		t.Fatalf("limit ignored: %v %v", rows, err)
	}

	// 任务删除后记录保留：task_id 被置空，全局列表仍能看到这行。
	if err := d.DeleteTask(taskB); err != nil {
		t.Fatal(err)
	}
	kept, err := d.GetSectsyncOrder(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if kept.TaskID == nil || *kept.TaskID != oid || kept.Name != "sectsync-test-first" {
		t.Fatalf("task deletion lost the sync record: %+v", kept)
	}
}

func TestSectsyncOrderBackfillAndVerifyResult(t *testing.T) {
	d := sectsyncDB(t)
	ctx := t.Context()
	oid := int64(99)
	row, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{
		Name: "sectsync-test-backfill", Status: "failed", TaskID: &oid,
		FindingIDs: []int64{1}, OrderID: "SECTS-99",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 补算只填空字段，已有值不覆盖。
	if err := d.BackfillSectsyncOrderMeta(ctx, row.ID, "a.example.com", "23001056", "张三"); err != nil {
		t.Fatal(err)
	}
	if err := d.BackfillSectsyncOrderMeta(ctx, row.ID, "other.example.com", "99999999", "李四"); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetSectsyncOrder(ctx, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Domain != "a.example.com" || got.PrincipalID != "23001056" || got.PrincipalName != "张三" {
		t.Fatalf("backfill overwrote or missed fields: %+v", got)
	}
	// 核验结果只改状态/错误/校验时间，不动留档字段。
	now := time.Now()
	if err := d.SetSectsyncOrderVerifyResult(ctx, got.ID, "synced", "", &now); err != nil {
		t.Fatal(err)
	}
	after, err := d.GetSectsyncOrder(ctx, got.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "synced" || after.VerifiedAt == nil || after.Domain != "a.example.com" || after.PrincipalID != "23001056" {
		t.Fatalf("verify result clobbered fields: %+v", after)
	}
	if err := d.SetSectsyncOrderVerifyResult(ctx, got.ID, "bogus", "", nil); err == nil {
		t.Fatal("invalid verify status accepted")
	}
}

func TestSectsyncOrderDelete(t *testing.T) {
	d := sectsyncDB(t)
	ctx := t.Context()
	o, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{Name: "sectsync-test-delete", Status: "failed"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSectsyncOrder(ctx, o.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := d.GetSectsyncOrder(ctx, o.ID); !errors.Is(err, ErrSectsyncOrderNotFound) {
		t.Fatalf("record still exists after delete: %v", err)
	}
	if err := d.DeleteSectsyncOrder(ctx, o.ID); !errors.Is(err, ErrSectsyncOrderNotFound) {
		t.Fatalf("second delete error = %v, want ErrSectsyncOrderNotFound", err)
	}
}
