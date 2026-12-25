package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestSectsyncSuborderMapping(t *testing.T) {
	d := sectsyncDB(t)
	ctx := t.Context()
	o, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{Name: "sectsync-test-suborder", Status: "synced"})
	if err != nil {
		t.Fatal(err)
	}
	m1 := &SectsyncSuborder{
		SectsyncOrderID: o.ID, OrderID: "O-1", FindingID: 11,
		SuborderID: "501", SubID: "SNOW-501", Name: "[高危] 漏洞A",
	}
	if err := d.UpsertSectsyncSuborder(ctx, m1); err != nil {
		t.Fatal(err)
	}
	if m1.ID == 0 || m1.CreatedAt.IsZero() {
		t.Fatalf("missing generated fields: %+v", m1)
	}
	m2 := &SectsyncSuborder{
		SectsyncOrderID: o.ID, OrderID: "O-1", FindingID: 12,
		SuborderID: "502", SubID: "SNOW-502", Name: "[中危] 漏洞B",
	}
	if err := d.UpsertSectsyncSuborder(ctx, m2); err != nil {
		t.Fatal(err)
	}
	// 同一 (推送记录, 漏洞) 重复写入时更新平台子单 id/名称，不新增行。
	m1.SuborderID = "501-new"
	m1.SubID = "SNOW-501-new"
	m1.Name = "[高危] 漏洞A（更新）"
	if err := d.UpsertSectsyncSuborder(ctx, m1); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListSectsyncSubordersByOrder(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("want 2 mappings, got %d", len(rows))
	}
	if rows[0].FindingID != 11 || rows[0].SuborderID != "501-new" || rows[0].Name != "[高危] 漏洞A（更新）" ||
		rows[0].SubID != "SNOW-501-new" {
		t.Fatalf("mapping not updated: %+v", rows[0])
	}
	if rows[1].FindingID != 12 || rows[1].SuborderID != "502" {
		t.Fatalf("second mapping broken: %+v", rows[1])
	}
	// 删除推送记录时映射级联删除。
	if err := d.DeleteSectsyncOrder(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	rows, err = d.ListSectsyncSubordersByOrder(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("mappings not cascaded: %+v", rows)
	}
}

func TestSectsyncSuborderOwnerLookup(t *testing.T) {
	d := sectsyncDB(t)
	ctx := t.Context()
	taskA, err := d.CreateTask("owner-task-a", "owner-task-a", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := d.CreateTask("owner-task-b", "owner-task-b", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	oA, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{
		OrderID: "1768318", Name: "order-a", Status: "synced", TaskID: &taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	oB, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{
		OrderID: "1768324", Name: "order-b", Status: "synced", TaskID: &taskB.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteSectsyncOrder(context.Background(), oA.ID)
		_ = d.DeleteSectsyncOrder(context.Background(), oB.ID)
		_ = d.DeleteTask(taskA.ID)
		_ = d.DeleteTask(taskB.ID)
	})
	if err := d.UpsertSectsyncSuborder(ctx, &SectsyncSuborder{
		SectsyncOrderID: oA.ID, OrderID: "1768318", FindingID: 1, SuborderID: "723972",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertSectsyncSuborder(ctx, &SectsyncSuborder{
		SectsyncOrderID: oB.ID, OrderID: "1768324", FindingID: 2, SuborderID: "723999",
	}); err != nil {
		t.Fatal(err)
	}
	owners, err := d.ListSectsyncSubordersBySuborderIDs(ctx, []string{"723972", "723999", "missing", "723972"})
	if err != nil {
		t.Fatal(err)
	}
	if len(owners) != 2 {
		t.Fatalf("want 2 owners, got %d: %+v", len(owners), owners)
	}
	if owners[0].SuborderID != "723972" || owners[0].SectsyncOrderID != oA.ID ||
		owners[0].OrderID != "1768318" || owners[0].OrderName != "order-a" ||
		owners[0].TaskID == nil || *owners[0].TaskID != taskA.ID {
		t.Fatalf("first owner unexpected: %+v", owners[0])
	}
	if owners[1].SuborderID != "723999" || owners[1].SectsyncOrderID != oB.ID {
		t.Fatalf("second owner unexpected: %+v", owners[1])
	}
	empty, err := d.ListSectsyncSubordersBySuborderIDs(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty lookup: %+v err=%v", empty, err)
	}
}

func TestSectsyncRetestLinkLifecycle(t *testing.T) {
	d := sectsyncDB(t)
	ctx := t.Context()
	fid, err := d.AddFinding(0, 0, "sectsync-test-vuln", "sectsync-test-link", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	convIDs := []int64{}
	t.Cleanup(func() {
		for _, id := range convIDs {
			_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, id)
		}
		_, _ = d.DeleteFinding(fid)
	})
	retest, conv, created, err := d.CreateFindingRetest(ctx, fid, "notes")
	if err != nil || !created || retest == nil || conv == nil {
		t.Fatalf("create retest: retest=%+v conv=%+v created=%v err=%v", retest, conv, created, err)
	}
	convIDs = append(convIDs, conv.ID)
	o, err := d.InsertSectsyncOrder(ctx, &SectsyncOrder{Name: "sectsync-test-links", Status: "synced"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.UpsertSectsyncRetestLink(ctx, &SectsyncRetestLink{
		RetestID: retest.ID, FindingID: fid, ProcessID: "", SuborderID: "501",
	}); err == nil {
		t.Fatal("empty process_id accepted")
	}
	if _, err := d.UpsertSectsyncRetestLink(ctx, &SectsyncRetestLink{
		RetestID: retest.ID, FindingID: fid, ProcessID: "43184", SuborderID: "501", Status: "bogus",
	}); err == nil {
		t.Fatal("invalid status accepted")
	}

	link, err := d.UpsertSectsyncRetestLink(ctx, &SectsyncRetestLink{
		RetestID: retest.ID, RecordID: &o.ID, FindingID: fid,
		ProcessID: "43184", SuborderID: "501",
	})
	if err != nil {
		t.Fatal(err)
	}
	if link.Status != "pending" || link.RetestStatus != "pending" || link.Verdict != "" ||
		link.RecordID == nil || *link.RecordID != o.ID {
		t.Fatalf("unexpected new link: %+v", link)
	}

	// 模拟复测完成并回填成功。
	if _, err := d.Exec(`UPDATE finding_retests SET verdict='reproduced', summary='仍可复现' WHERE id=$1`, retest.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(retest.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	link.Status = "written"
	link.ValidateResult = 2
	link.ValidateRemark = "<p>仍可复现</p>"
	link.AuditorID = "23001056"
	now := time.Now()
	link.WrittenAt = &now
	link.Error = ""
	if err := d.UpdateSectsyncRetestLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetSectsyncRetestLink(ctx, link.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotR, err := d.GetFindingRetest(ctx, retest.ID); err != nil || gotR == nil || gotR.Status != "completed" || gotR.Verdict != "reproduced" {
		t.Fatalf("GetFindingRetest: %+v err=%v", gotR, err)
	}
	if got == nil || got.Status != "written" || got.ValidateResult != 2 || got.AuditorID != "23001056" ||
		got.RetestStatus != "completed" || got.Verdict != "reproduced" || got.Summary != "仍可复现" ||
		got.WrittenAt == nil {
		t.Fatalf("updated link mismatch: %+v", got)
	}

	// 重复 upsert 不覆盖已回填状态/结果，只刷新记录关联。
	again, err := d.UpsertSectsyncRetestLink(ctx, &SectsyncRetestLink{
		RetestID: retest.ID, FindingID: fid, ProcessID: "43184", SuborderID: "501", Status: "pending",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.Status != "written" || again.ValidateResult != 2 || again.ValidateRemark != "<p>仍可复现</p>" ||
		again.RecordID == nil || *again.RecordID != o.ID {
		t.Fatalf("re-upsert overwrote writeback state: %+v", again)
	}

	// 同一流程同一子单的更新记录排在前面（id DESC）。
	link2, err := d.UpsertSectsyncRetestLink(ctx, &SectsyncRetestLink{
		RetestID: retest.ID, FindingID: fid, ProcessID: "43184", SuborderID: "502",
	})
	if err != nil {
		t.Fatal(err)
	}
	byProcess, err := d.ListSectsyncRetestLinksByProcess(ctx, "43184")
	if err != nil {
		t.Fatal(err)
	}
	if len(byProcess) != 2 || byProcess[0].ID != link2.ID || byProcess[1].ID != link.ID {
		t.Fatalf("links not ordered by id DESC: %+v", byProcess)
	}
	byRetest, err := d.ListSectsyncRetestLinksByRetest(ctx, retest.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(byRetest) != 2 {
		t.Fatalf("links by retest: %+v", byRetest)
	}
	if _, err := d.GetSectsyncRetestLink(ctx, 9223372036854775807); err != nil {
		t.Fatalf("missing link should return nil, nil: %v", err)
	}
	if err := d.UpdateSectsyncRetestLink(ctx, &SectsyncRetestLink{ID: 9223372036854775807, Status: "written"}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing link update error = %v, want sql.ErrNoRows", err)
	}
}
