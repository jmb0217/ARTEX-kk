package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sectsync"
	"github.com/Autumn-27/norma/llm"
)

func sectsyncTestJWT(sub string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q}`, sub)))
	return "h." + payload + ".s"
}

func TestSectsyncValidateMappingAndHelpers(t *testing.T) {
	for _, tc := range []struct {
		findingName, verdict, summary, evidence string
		wantResult                              int
		wantRemark                              string
		wantOK                                  bool
	}{
		{"漏洞A", "fixed", "修复生效", "", 1, "<p>已修复</p>", true},
		{"漏洞A", "inconclusive", "无法确认", "", 1, "<p>已修复</p>", true},
		{"漏洞A", "reproduced", "  仍可复现\n\n步骤：\n<script>alert(1)</script> & 未修复  ", "", 2,
			"<p>漏洞名称：漏洞A<br/>修复结论：仍可复现<br/><br/>步骤：<br/>&lt;script&gt;alert(1)&lt;/script&gt; &amp; 未修复</p>", true},
		{"漏洞A", "reproduced", "", "  证据\n第二行 ", 2, "<p>漏洞名称：漏洞A<br/>修复结论：证据<br/>第二行</p>", true},
		{"漏洞A", "reproduced", "", "", 2, "<p>漏洞名称：漏洞A<br/>修复结论：复测确认漏洞仍可复现</p>", true},
		{"<漏洞B>", "reproduced", "仍可复现", "", 2, "<p>漏洞名称：&lt;漏洞B&gt;<br/>修复结论：仍可复现</p>", true},
		{"漏洞A", "", "x", "y", 0, "", false},
		{"漏洞A", "bogus", "x", "y", 0, "", false},
	} {
		result, remark, ok := sectsyncValidateMapping(tc.findingName, tc.verdict, tc.summary, tc.evidence)
		if result != tc.wantResult || remark != tc.wantRemark || ok != tc.wantOK {
			t.Fatalf("mapping(%q,%q,%q,%q) = %d,%q,%v; want %d,%q,%v",
				tc.findingName, tc.verdict, tc.summary, tc.evidence, result, remark, ok, tc.wantResult, tc.wantRemark, tc.wantOK)
		}
	}
	if got := sectsyncTrimLevelPrefix("[HIGH] 漏洞A"); got != "漏洞A" {
		t.Fatalf("trim level prefix = %q", got)
	}
	if got := sectsyncTrimLevelPrefix("漏洞B"); got != "漏洞B" {
		t.Fatalf("trim without prefix = %q", got)
	}
	boolPtr := func(v bool) *bool { return &v }
	for _, tc := range []struct {
		status string
		valid  *bool
		want   bool
	}{
		{"2", nil, true},
		{"2", boolPtr(false), true},
		{"1", nil, false},
		{"4", nil, false},
		{"4", boolPtr(true), false},
		{"", nil, true},
		{"", boolPtr(true), false},
	} {
		if got := sectsyncSuborderPending(tc.status, tc.valid); got != tc.want {
			t.Fatalf("pending(%q,%v) = %v, want %v", tc.status, tc.valid, got, tc.want)
		}
	}
	if got, err := sectsyncAuditorID(sectsync.Config{Token: sectsyncTestJWT("23001056")}); err != nil || got != "23001056" {
		t.Fatalf("auditor = %q err=%v", got, err)
	}
	if _, err := sectsyncAuditorID(sectsync.Config{Token: "not-a-jwt"}); err == nil {
		t.Fatal("invalid token accepted as auditor")
	}
	// SECTS auditProcessOrder 的 validateResult 入参是布尔值（true=通过，false=未通过）。
	if got, err := sectsyncAuditProcessResult(sectsyncValidatePass); err != nil || !got {
		t.Fatalf("audit result for pass = %v, err=%v; want true", got, err)
	}
	if got, err := sectsyncAuditProcessResult(sectsyncValidateFail); err != nil || got {
		t.Fatalf("audit result for fail = %v, err=%v; want false", got, err)
	}
	if _, err := sectsyncAuditProcessResult(0); err == nil {
		t.Fatal("invalid internal validate result accepted")
	}
	merged := sectsyncMergedFailedRemark([]*sectsyncSummaryEntry{
		{findingName: "漏洞A", conclusion: "仍可复现", remark: "<p>漏洞名称：漏洞A<br/>修复结论：仍可复现</p>"},
		{findingName: "漏洞A", conclusion: "仍可复现", remark: "<p>漏洞名称：漏洞A<br/>修复结论：仍可复现</p>"},
		{findingName: "漏洞B", conclusion: "第二行\n<script>", remark: sectsyncFailedRemark("漏洞B", "第二行\n<script>")},
	})
	wantMerged := "<p>漏洞名称：漏洞A<br/>修复结论：仍可复现<br/><br/>漏洞名称：漏洞B<br/>修复结论：第二行<br/>&lt;script&gt;</p>"
	if merged != wantMerged {
		t.Fatalf("merged remark = %q, want %q", merged, wantMerged)
	}
}

func TestSectsyncProcessSubordersQuery(t *testing.T) {
	s, h, tok := newSectsyncHarness(t)
	pg := s.m.PG()
	ctx := context.Background()

	task, err := pg.CreateTask("sectsync-test-process", "sectsync-test-process", nil, 0, 0)
	if err != nil {
		t.Fatalf("seed task: %v", err)
	}
	var order *db.SectsyncOrder
	t.Cleanup(func() {
		if order != nil {
			_ = pg.DeleteSectsyncOrder(context.Background(), order.ID)
		}
		_ = pg.DeleteTask(task.ID)
	})
	fA, err := pg.AddFinding(task.ID, 0, "SQLi", "漏洞A", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	fB, err := pg.AddFinding(task.ID, 0, "XSS", "漏洞B", "medium", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	order, err = pg.InsertSectsyncOrder(ctx, &db.SectsyncOrder{
		OrderID: "9001", Name: "sectsync-test-process-order", Status: "synced",
		TaskID: &task.ID, FindingIDs: []int64{fA, fB}, Domain: "example.com", SuborderCount: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertSectsyncSuborder(ctx, &db.SectsyncSuborder{
		SectsyncOrderID: order.ID, OrderID: "9001", FindingID: fA,
		SuborderID: "501", SubID: "SNOW-501", Name: "[HIGH] 平台旧名",
	}); err != nil {
		t.Fatal(err)
	}

	var probed map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vul/suborder/getVulSuborderListByProcessId" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&probed)
		w.Header().Set("Content-Type", "application/json")
		nameB := sectsync.BuildSuborderName("medium", "漏洞B", "XSS")
		_, _ = fmt.Fprintf(w, `{"code":200,"message":"操作成功","data":{"total":3,"list":[
{"id":501,"subId":"SNOW-501","name":"[HIGH] 平台旧名","level":"HIGH","ip":"10.0.0.1","assetName":"a.example.com","vulClassify":"SQLi","verifyMode":"manual","status":"2","validateResult":null},
{"id":502,"subId":"SNOW-502","name":%q,"level":"MEDIUM","ip":"10.0.0.2","assetName":"b.example.com","vulClassify":"XSS","verifyMode":"manual","status":"4","validateResult":true},
{"id":503,"subId":"SNOW-503","name":"[LOW] 未知漏洞","level":"LOW","ip":"10.0.0.3","assetName":"c.example.com","vulClassify":"Info","verifyMode":"manual","status":"2","validateResult":null}
]}}`, nameB)
	}))
	defer srv.Close()

	if err := pg.SetSetting(db.SettingSectsyncConfig,
		fmt.Sprintf(`{"enabled":true,"base_url":%q,"token":%q,"mode":"page"}`, srv.URL, sectsyncTestJWT("23001056"))); err != nil {
		t.Fatal(err)
	}

	// 参数校验。
	if code, _ := sectsyncDo(t, h, tok, "POST", "/api/sectsync/process/suborders", map[string]any{
		"process_id": "abc", "record_id": order.ID,
	}); code != 400 {
		t.Fatalf("non-numeric process_id: got %d, want 400", code)
	}
	if code, _ := sectsyncDo(t, h, tok, "POST", "/api/sectsync/process/suborders", map[string]any{
		"process_id": "43184",
	}); code != 400 {
		t.Fatalf("missing record_id: got %d, want 400", code)
	}

	code, out := sectsyncDo(t, h, tok, "POST", "/api/sectsync/process/suborders", map[string]any{
		"process_id": "43184", "record_id": order.ID,
	})
	if code != 200 {
		t.Fatalf("query process suborders: %d %v", code, out)
	}
	if probed["processId"] != "43184" || probed["pageNum"] != float64(1) ||
		probed["pageSize"] != float64(200) || probed["tabName"] != "process" {
		t.Fatalf("unexpected list request payload: %v", probed)
	}
	if out["total"] != float64(3) || out["process_id"] != "43184" {
		t.Fatalf("unexpected response summary: %v", out)
	}
	orderOut, _ := out["order"].(map[string]any)
	if orderOut["record_id"] != float64(order.ID) || orderOut["order_id"] != "9001" ||
		orderOut["task_id"] != float64(task.ID) {
		t.Fatalf("unexpected order info: %v", orderOut)
	}
	subs, _ := out["suborders"].([]any)
	if len(subs) != 3 {
		t.Fatalf("want 3 suborders, got %d", len(subs))
	}
	row := func(i int) map[string]any { m, _ := subs[i].(map[string]any); return m }

	first := row(0)
	if first["suborder_id"] != "501" || first["pending"] != true || first["match_source"] != "mapping" {
		t.Fatalf("mapping match failed: %v", first)
	}
	firstFinding, _ := first["finding"].(map[string]any)
	if firstFinding["id"] != float64(fA) {
		t.Fatalf("mapping matched wrong finding: %v", firstFinding)
	}

	second := row(1)
	if second["pending"] != false || second["match_source"] != "name" || second["validate_result"] != true {
		t.Fatalf("name fallback/status failed: %v", second)
	}
	secondFinding, _ := second["finding"].(map[string]any)
	if secondFinding["id"] != float64(fB) {
		t.Fatalf("name fallback matched wrong finding: %v", secondFinding)
	}

	third := row(2)
	if third["pending"] != true || third["finding"] != nil {
		t.Fatalf("unmatched row unexpected: %v", third)
	}
}

func setupSectsyncMockAudit(t *testing.T) (*httptest.Server, *[]map[string]any, *atomic.Bool) {
	t.Helper()
	var mu sync.Mutex
	audits := []map[string]any{}
	fail := &atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vul/process/auditProcessOrder" {
			http.NotFound(w, r)
			return
		}
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		audits = append(audits, payload)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if fail.Load() {
			_, _ = w.Write([]byte(`{"code":500,"message":"mock boom"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":200,"message":"操作成功","data":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &audits, fail
}

func waitSectsyncLink(t *testing.T, pg *db.DB, processID string, wantStatus string) *db.SectsyncRetestLink {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		links, err := pg.ListSectsyncRetestLinksByProcess(context.Background(), processID)
		if err == nil && len(links) > 0 && links[0].Status == wantStatus {
			return links[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	links, _ := pg.ListSectsyncRetestLinksByProcess(context.Background(), processID)
	t.Fatalf("link for process %s never reached %q: %+v", processID, wantStatus, links)
	return nil
}

func sectsyncSummarySendCall(t *testing.T, s *Server, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/sectsync/process/send-summary", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	s.sectsyncSendSummary(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// 复测结束后只准备本地结果（不自动发 SECTS），汇总闸口把选中的通过项合并成
// 一次 auditProcessOrder，平台只产生一条通知。
func TestSectsyncRetestGatePassBatch(t *testing.T) {
	s, fid := newRetestServer(t)
	srv, audits, _ := setupSectsyncMockAudit(t)
	pg := s.m.pg
	if err := pg.SetSetting(db.SettingSectsyncConfig,
		fmt.Sprintf(`{"enabled":true,"base_url":%q,"token":%q,"mode":"page"}`, srv.URL, sectsyncTestJWT("23001056"))); err != nil {
		t.Fatal(err)
	}
	order, err := pg.InsertSectsyncOrder(context.Background(), &db.SectsyncOrder{
		OrderID: "ORD-GATE-PASS", Name: "sectsync-test-gate-pass", Status: "synced", FindingIDs: []int64{fid},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteSectsyncOrder(context.Background(), order.ID) })

	// 只传 process_id / suborder_id 之一必须 400。
	if w := retestRequest(s.startFindingRetest, "POST", fid, `{"sectsync_process_id":"43184"}`); w.Code != 400 {
		t.Fatalf("partial context: %d %s", w.Code, w.Body)
	}
	if w := retestRequest(s.startFindingRetest, "POST", fid, `{"sectsync_process_id":"abc","sectsync_suborder_id":"1"}`); w.Code != 400 {
		t.Fatalf("non-numeric context: %d %s", w.Code, w.Body)
	}

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "fixed-result", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"fixed","summary":"修复生效","evidence":"原触发条件失效"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("结论已保存")}}, "end_turn", llm.Usage{}, nil
	}})
	body := fmt.Sprintf(`{"notes":"gate pass","sectsync_process_id":"43184","sectsync_suborder_id":"723923","sectsync_record_id":%d}`, order.ID)
	if w := retestRequest(s.startFindingRetest, "POST", fid, body); w.Code != http.StatusAccepted {
		t.Fatalf("start retest: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)

	link := waitSectsyncLink(t, pg, "43184", "pending")
	if link.FindingID != fid || link.SuborderID != "723923" || link.ValidateResult != 1 ||
		link.ValidateRemark != "<p>已修复</p>" || link.AuditorID != "" || link.WrittenAt != nil ||
		link.RetestStatus != "completed" || link.Verdict != "fixed" || link.Error != "" {
		t.Fatalf("unexpected prepared link: %+v", link)
	}
	if len(*audits) != 0 {
		t.Fatalf("retest completion must wait at gate, got audit calls: %v", *audits)
	}

	// 同一复测关联第二个子单：通过项在闸口合并为一次提交。
	second, err := pg.UpsertSectsyncRetestLink(context.Background(), &db.SectsyncRetestLink{
		RetestID: link.RetestID, RecordID: link.RecordID, FindingID: fid,
		ProcessID: "43184", SuborderID: "723924",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 重叠/非法分组校验。
	if code, _ := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43184", "pass_link_ids": []int64{link.ID}, "fail_link_ids": []int64{link.ID},
	}); code != 400 {
		t.Fatalf("overlap lists: got %d, want 400", code)
	}
	code, out := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43184", "pass_link_ids": []int64{link.ID, second.ID},
	})
	if code != 200 {
		t.Fatalf("send pass summary: %d %v", code, out)
	}
	passOut, _ := out["pass"].(map[string]any)
	if passOut["sent"] != float64(2) || passOut["groups"] != float64(1) || passOut["error"] != nil {
		t.Fatalf("unexpected pass summary result: %v", passOut)
	}
	if len(*audits) != 1 {
		t.Fatalf("want 1 batched audit call, got %d: %v", len(*audits), *audits)
	}
	payload := (*audits)[0]
	if payload["processId"] != float64(43184) || payload["auditorId"] != "23001056" ||
		payload["validateResult"] != true || payload["validateRemark"] != "<p>已修复</p>" ||
		payload["validateAttachmentName"] != "" || payload["validateAttachmentUrl"] != "" {
		t.Fatalf("unexpected audit payload: %v", payload)
	}
	pidList, _ := payload["processIdList"].([]any)
	sidList, _ := payload["suborderIdList"].([]any)
	if len(pidList) != 1 || pidList[0] != float64(43184) || len(sidList) != 2 ||
		sidList[0] != float64(723923) || sidList[1] != float64(723924) {
		t.Fatalf("unexpected audit lists: %v", payload)
	}
	for _, id := range []int64{link.ID, second.ID} {
		got, err := pg.GetSectsyncRetestLink(context.Background(), id)
		if err != nil || got == nil {
			t.Fatalf("get link %d: %+v err=%v", id, got, err)
		}
		if got.Status != "written" || got.ValidateResult != 1 || got.ValidateRemark != "<p>已修复</p>" ||
			got.AuditorID != "23001056" || got.WrittenAt == nil || got.Error != "" {
			t.Fatalf("link %d not written: %+v", id, got)
		}
	}
	// 已回填成功后再提交会被拒绝。
	if code, _ := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43184", "pass_link_ids": []int64{link.ID},
	}); code != 400 {
		t.Fatalf("re-send written link: got %d, want 400", code)
	}

	// 本地回填状态接口直接读 DB，返回刚写入的关联。
	req := httptest.NewRequest("GET", "/api/sectsync/process/links?process_id=43184", nil)
	rec := httptest.NewRecorder()
	s.sectsyncProcessLinks(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"suborder_id":"723923"`) ||
		!strings.Contains(rec.Body.String(), `"status":"written"`) {
		t.Fatalf("process links: %d %s", rec.Code, rec.Body.String())
	}
}

func TestSectsyncRetestGateFailSendAndRetry(t *testing.T) {
	s, fid := newRetestServer(t)
	srv, audits, failAudit := setupSectsyncMockAudit(t)
	failAudit.Store(true)
	pg := s.m.pg
	if err := pg.SetSetting(db.SettingSectsyncConfig,
		fmt.Sprintf(`{"enabled":true,"base_url":%q,"token":%q,"mode":"page"}`, srv.URL, sectsyncTestJWT("23001056"))); err != nil {
		t.Fatal(err)
	}
	order, err := pg.InsertSectsyncOrder(context.Background(), &db.SectsyncOrder{
		OrderID: "ORD-GATE-FAIL", Name: "sectsync-test-gate-fail", Status: "synced", FindingIDs: []int64{fid},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteSectsyncOrder(context.Background(), order.ID) })

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			summary := "漏洞仍可复现\n\n步骤：\n<script>alert(1)</script> & 未修复"
			input, _ := json.Marshal(map[string]string{"verdict": "reproduced", "summary": summary, "evidence": "复现证据"})
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "reproduced-result", Name: "record_finding_retest_result", Input: input}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("结论已保存")}}, "end_turn", llm.Usage{}, nil
	}})
	body := fmt.Sprintf(`{"sectsync_process_id":"43185","sectsync_suborder_id":"723924","sectsync_record_id":%d}`, order.ID)
	if w := retestRequest(s.startFindingRetest, "POST", fid, body); w.Code != http.StatusAccepted {
		t.Fatalf("start retest: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)

	wantRemark := "<p>漏洞名称：复测测试<br/>修复结论：漏洞仍可复现<br/><br/>步骤：<br/>&lt;script&gt;alert(1)&lt;/script&gt; &amp; 未修复</p>"
	link := waitSectsyncLink(t, pg, "43185", "pending")
	if link.ValidateResult != 2 || link.ValidateRemark != wantRemark || link.Error != "" ||
		link.WrittenAt != nil || link.Verdict != "reproduced" {
		t.Fatalf("prepared fail link unexpected: %+v", link)
	}
	if len(*audits) != 0 {
		t.Fatalf("retest completion must wait at gate, got audit calls: %v", *audits)
	}

	// 闸口发送时平台报错：该组标记 failed，并带上分组后的 validateRemark。
	code, out := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43185", "fail_link_ids": []int64{link.ID},
	})
	if code != 200 {
		t.Fatalf("send fail summary: %d %v", code, out)
	}
	failOut, _ := out["fail"].(map[string]any)
	if failOut["sent"] != float64(0) || failOut["groups"] != float64(1) || failOut["error"] == nil {
		t.Fatalf("unexpected failed summary result: %v", failOut)
	}
	if len(*audits) != 1 || (*audits)[0]["validateResult"] != false ||
		(*audits)[0]["validateRemark"] != wantRemark {
		t.Fatalf("first audit call unexpected: %v", *audits)
	}
	failed, err := pg.GetSectsyncRetestLink(context.Background(), link.ID)
	if err != nil || failed == nil {
		t.Fatalf("get failed link: %+v err=%v", failed, err)
	}
	if failed.Status != "failed" || failed.ValidateResult != 2 || failed.ValidateRemark != wantRemark ||
		failed.Error == "" || failed.WrittenAt != nil {
		t.Fatalf("failed link unexpected: %+v", failed)
	}

	// 模拟平台恢复后重试单条回填。
	failAudit.Store(false)
	req := httptest.NewRequest("POST", fmt.Sprintf("/api/sectsync/retest-links/%d/retry", link.ID), nil)
	req.SetPathValue("id", strconv.FormatInt(link.ID, 10))
	rec := httptest.NewRecorder()
	s.sectsyncRetryWriteback(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"written"`) {
		t.Fatalf("retry writeback: %d %s", rec.Code, rec.Body.String())
	}
	after, err := pg.GetSectsyncRetestLink(context.Background(), link.ID)
	if err != nil || after == nil {
		t.Fatalf("get link: %+v err=%v", after, err)
	}
	if after.Status != "written" || after.ValidateResult != 2 || after.ValidateRemark != wantRemark ||
		after.Error != "" || after.WrittenAt == nil || after.AuditorID != "23001056" {
		t.Fatalf("retried link unexpected: %+v", after)
	}
	if len(*audits) != 2 || (*audits)[1]["suborderIdList"] == nil {
		t.Fatalf("second audit call unexpected: %v", *audits)
	}
	second := (*audits)[1]
	if second["processId"] != float64(43185) || second["auditorId"] != "23001056" ||
		second["validateResult"] != false || second["validateRemark"] != wantRemark {
		t.Fatalf("second audit payload unexpected: %v", second)
	}

	// 已回填成功的关联不再允许重复回填。
	req2 := httptest.NewRequest("POST", fmt.Sprintf("/api/sectsync/retest-links/%d/retry", link.ID), nil)
	req2.SetPathValue("id", strconv.FormatInt(link.ID, 10))
	rec2 := httptest.NewRecorder()
	s.sectsyncRetryWriteback(rec2, req2)
	if rec2.Code != 400 {
		t.Fatalf("retry already written: %d %s", rec2.Code, rec2.Body.String())
	}
}

// 未通过项按「漏洞名称 + 复测结论」分组：同组子单合并一次提交，validateRemark
// 写入该组的漏洞名称与修复结论。
func TestSectsyncRetestGateFailGrouping(t *testing.T) {
	s, fid := newRetestServer(t)
	srv, audits, _ := setupSectsyncMockAudit(t)
	pg := s.m.pg
	if err := pg.SetSetting(db.SettingSectsyncConfig,
		fmt.Sprintf(`{"enabled":true,"base_url":%q,"token":%q,"mode":"page"}`, srv.URL, sectsyncTestJWT("23001056"))); err != nil {
		t.Fatal(err)
	}
	order, err := pg.InsertSectsyncOrder(context.Background(), &db.SectsyncOrder{
		OrderID: "ORD-GATE-GROUP", Name: "sectsync-test-gate-group", Status: "synced", FindingIDs: []int64{fid},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteSectsyncOrder(context.Background(), order.ID) })

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "reproduced-result", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"reproduced","summary":"仍可复现","evidence":"复现证据"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("结论已保存")}}, "end_turn", llm.Usage{}, nil
	}})
	body := fmt.Sprintf(`{"sectsync_process_id":"43186","sectsync_suborder_id":"723930","sectsync_record_id":%d}`, order.ID)
	if w := retestRequest(s.startFindingRetest, "POST", fid, body); w.Code != http.StatusAccepted {
		t.Fatalf("start retest: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)

	link1 := waitSectsyncLink(t, pg, "43186", "pending")
	link2, err := pg.UpsertSectsyncRetestLink(context.Background(), &db.SectsyncRetestLink{
		RetestID: link1.RetestID, RecordID: link1.RecordID, FindingID: fid,
		ProcessID: "43186", SuborderID: "723931",
	})
	if err != nil {
		t.Fatal(err)
	}
	code, out := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43186", "fail_link_ids": []int64{link1.ID, link2.ID},
	})
	if code != 200 {
		t.Fatalf("send grouped fail: %d %v", code, out)
	}
	failOut, _ := out["fail"].(map[string]any)
	if failOut["sent"] != float64(2) || failOut["groups"] != float64(1) || failOut["error"] != nil {
		t.Fatalf("unexpected grouped fail result: %v", failOut)
	}
	if len(*audits) != 1 {
		t.Fatalf("want 1 grouped audit call, got %d: %v", len(*audits), *audits)
	}
	payload := (*audits)[0]
	wantRemark := "<p>漏洞名称：复测测试<br/>修复结论：仍可复现</p>"
	if payload["validateResult"] != false || payload["validateRemark"] != wantRemark {
		t.Fatalf("unexpected grouped fail payload: %v", payload)
	}
	sidList, _ := payload["suborderIdList"].([]any)
	if len(sidList) != 2 || sidList[0] != float64(723930) || sidList[1] != float64(723931) {
		t.Fatalf("grouped suborderIdList = %v", payload["suborderIdList"])
	}
	for _, id := range []int64{link1.ID, link2.ID} {
		got, err := pg.GetSectsyncRetestLink(context.Background(), id)
		if err != nil || got == nil || got.Status != "written" || got.ValidateResult != 2 ||
			got.ValidateRemark != wantRemark || got.AuditorID != "23001056" || got.WrittenAt == nil {
			t.Fatalf("grouped link %d unexpected: %+v err=%v", id, got, err)
		}
	}
}

// 列表接口会清洗历史推送记录里带注释/重复的域名并落库。
func TestSectsyncOrdersListCleansLegacyDomain(t *testing.T) {
	s, h, tok := newSectsyncHarness(t)
	pg := s.m.PG()
	ctx := context.Background()
	o, err := pg.InsertSectsyncOrder(ctx, &db.SectsyncOrder{
		OrderID: "ORD-CLEAN", Name: "sectsync-test-domain-clean", Status: "synced",
		PrincipalID: "23001056", PrincipalName: "测试",
		Domain: "qysoss.haier.net, qysoss.haier.net（契约锁）",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteSectsyncOrder(context.Background(), o.ID) })

	code, out := sectsyncDo(t, h, tok, "GET", "/api/sectsync/orders", nil)
	if code != 200 {
		t.Fatalf("list orders: %d %v", code, out)
	}
	orders, _ := out["orders"].([]any)
	var gotDomain string
	found := false
	for _, item := range orders {
		row, _ := item.(map[string]any)
		if row["id"] == float64(o.ID) {
			found = true
			gotDomain, _ = row["domain"].(string)
			break
		}
	}
	if !found || gotDomain != "qysoss.haier.net" {
		t.Fatalf("listed domain = %q (found=%v), want qysoss.haier.net", gotDomain, found)
	}
	after, err := pg.GetSectsyncOrder(ctx, o.ID)
	if err != nil || after == nil || after.Domain != "qysoss.haier.net" {
		t.Fatalf("persisted cleaned domain = %+v err=%v", after, err)
	}
}

// 人工改判通过：仍可复现的子单可填写原因改判为通过，validateRemark 如实写入
// 改判说明；改判后可撤销，已回填后不可再改判。
func TestSectsyncRetestGateManualOverride(t *testing.T) {
	s, fid := newRetestServer(t)
	srv, audits, _ := setupSectsyncMockAudit(t)
	pg := s.m.pg
	if err := pg.SetSetting(db.SettingSectsyncConfig,
		fmt.Sprintf(`{"enabled":true,"base_url":%q,"token":%q,"mode":"page"}`, srv.URL, sectsyncTestJWT("23001056"))); err != nil {
		t.Fatal(err)
	}
	order, err := pg.InsertSectsyncOrder(context.Background(), &db.SectsyncOrder{
		OrderID: "ORD-GATE-OVERRIDE", Name: "sectsync-test-gate-override", Status: "synced", FindingIDs: []int64{fid},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteSectsyncOrder(context.Background(), order.ID) })

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "reproduced-result", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"reproduced","summary":"仍可复现","evidence":"复现证据"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("结论已保存")}}, "end_turn", llm.Usage{}, nil
	}})
	body := fmt.Sprintf(`{"sectsync_process_id":"43187","sectsync_suborder_id":"723940","sectsync_record_id":%d}`, order.ID)
	if w := retestRequest(s.startFindingRetest, "POST", fid, body); w.Code != http.StatusAccepted {
		t.Fatalf("start retest: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)

	link := waitSectsyncLink(t, pg, "43187", "pending")
	if link.ValidateResult != 2 || link.Verdict != "reproduced" || link.OverrideResult != 0 {
		t.Fatalf("prepared fail link unexpected: %+v", link)
	}
	overrideCall := func(payload string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest("POST", fmt.Sprintf("/api/sectsync/retest-links/%d/override", link.ID), strings.NewReader(payload))
		req.SetPathValue("id", strconv.FormatInt(link.ID, 10))
		rec := httptest.NewRecorder()
		s.sectsyncOverrideRetestLink(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if code, _ := overrideCall(`{"result":1,"reason":"  "}`); code != 400 {
		t.Fatalf("empty override reason: got %d, want 400", code)
	}
	if code, _ := overrideCall(`{"result":2,"reason":"x"}`); code != 400 {
		t.Fatalf("invalid override result: got %d, want 400", code)
	}
	if code, out := overrideCall(`{"result":1,"reason":"危害较低，风险可接受 <评估>"}`); code != 200 {
		t.Fatalf("override to pass: %d %v", code, out)
	}
	got, err := pg.GetSectsyncRetestLink(context.Background(), link.ID)
	if err != nil || got == nil {
		t.Fatalf("get overridden link: %+v err=%v", got, err)
	}
	wantRemark := "<p>复测仍可复现，经评估风险可接受，判定通过。原因：危害较低，风险可接受 &lt;评估&gt;</p>"
	if got.OverrideResult != 1 || got.OverrideReason != "危害较低，风险可接受 <评估>" ||
		got.OverrideAt == nil || got.OverrideBy != "23001056" || got.ValidateResult != 1 ||
		got.ValidateRemark != wantRemark || got.Status != "pending" {
		t.Fatalf("overridden link unexpected: %+v", got)
	}
	if len(*audits) != 0 {
		t.Fatalf("override must not call audit immediately: %v", *audits)
	}

	// 撤销改判恢复默认未通过结论。
	if code, out := overrideCall(`{"result":0,"reason":""}`); code != 200 {
		t.Fatalf("clear override: %d %v", code, out)
	}
	cleared, err := pg.GetSectsyncRetestLink(context.Background(), link.ID)
	if err != nil || cleared == nil || cleared.OverrideResult != 0 || cleared.OverrideReason != "" ||
		cleared.OverrideAt != nil || cleared.ValidateResult != 2 ||
		cleared.ValidateRemark != "<p>漏洞名称：复测测试<br/>修复结论：仍可复现</p>" {
		t.Fatalf("cleared link unexpected: %+v err=%v", cleared, err)
	}

	// 再次改判通过，改判项必须走通过批次，不能再按未通过发送。
	if code, out := overrideCall(`{"result":1,"reason":"危害较低，风险可接受"}`); code != 200 {
		t.Fatalf("re-override: %d %v", code, out)
	}
	if code, _ := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43187", "fail_link_ids": []int64{link.ID},
	}); code != 400 {
		t.Fatalf("sending overridden item as fail: got %d, want 400", code)
	}
	code, out := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43187", "pass_link_ids": []int64{link.ID},
	})
	if code != 200 {
		t.Fatalf("send overridden pass: %d %v", code, out)
	}
	passOut, _ := out["pass"].(map[string]any)
	if passOut["sent"] != float64(1) || passOut["groups"] != float64(1) || passOut["error"] != nil {
		t.Fatalf("unexpected override pass result: %v", passOut)
	}
	wantOverrideRemark := "<p>复测仍可复现，经评估风险可接受，判定通过。原因：危害较低，风险可接受</p>"
	if len(*audits) != 1 || (*audits)[0]["validateResult"] != true ||
		(*audits)[0]["validateRemark"] != wantOverrideRemark {
		t.Fatalf("unexpected override audit call: %v", *audits)
	}
	written, err := pg.GetSectsyncRetestLink(context.Background(), link.ID)
	if err != nil || written == nil || written.Status != "written" || written.ValidateResult != 1 ||
		written.OverrideResult != 1 || written.ValidateRemark != wantOverrideRemark {
		t.Fatalf("overridden written link unexpected: %+v err=%v", written, err)
	}
	if code, _ := overrideCall(`{"result":0,"reason":""}`); code != 400 {
		t.Fatalf("override already written: got %d, want 400", code)
	}
}

// 输入的 vul-valid 若属于其他推送工单的子单，直接拒绝并提示回到对应记录点「去复测」。
func TestSectsyncProcessOwnershipMismatch(t *testing.T) {
	s, h, tok := newSectsyncHarness(t)
	pg := s.m.PG()
	ctx := context.Background()

	task, err := pg.CreateTask("sectsync-owner-test", "sectsync-owner-test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	orderA, err := pg.InsertSectsyncOrder(ctx, &db.SectsyncOrder{
		OrderID: "1768318", Name: "sectsync-owner-a", Status: "synced", TaskID: &task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	orderB, err := pg.InsertSectsyncOrder(ctx, &db.SectsyncOrder{
		OrderID: "1768324", Name: "sectsync-owner-b", Status: "synced", TaskID: &task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	orderC, err := pg.InsertSectsyncOrder(ctx, &db.SectsyncOrder{
		OrderID: "1768999", Name: "sectsync-owner-legacy", Status: "synced", TaskID: &task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteSectsyncOrder(context.Background(), orderA.ID)
		_ = pg.DeleteSectsyncOrder(context.Background(), orderB.ID)
		_ = pg.DeleteSectsyncOrder(context.Background(), orderC.ID)
		_ = pg.DeleteTask(task.ID)
	})
	if err := pg.UpsertSectsyncSuborder(ctx, &db.SectsyncSuborder{
		SectsyncOrderID: orderA.ID, OrderID: "1768318", FindingID: 1, SuborderID: "723972",
		Name: "[HIGH] 漏洞A",
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/vul/suborder/getVulSuborderListByProcessId":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			pid, _ := req["processId"].(string)
			if pid == "43222" {
				_, _ = w.Write([]byte(`{"code":200,"message":"ok","data":{"total":1,"list":[{"id":723972,"name":"[HIGH] 漏洞A","status":"2"}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":200,"message":"ok","data":{"total":1,"list":[{"id":724001,"name":"[LOW] 老记录漏洞","status":"2"}]}}`))
		case "/api/vulAndRegulatoryManual/suborder/getOperationListByOrderId":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			oid, _ := req["orderId"].(string)
			if oid == "1768999" {
				_, _ = w.Write([]byte(`{"code":200,"message":"ok","data":{"total":1,"list":[{"id":724999,"name":"[LOW] 另一个子单"}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":200,"message":"ok","data":{"total":1,"list":[{"id":723972,"name":"[HIGH] 漏洞A"}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if err := pg.SetSetting(db.SettingSectsyncConfig,
		fmt.Sprintf(`{"enabled":true,"base_url":%q,"token":%q,"mode":"page"}`, srv.URL, sectsyncTestJWT("23001056"))); err != nil {
		t.Fatal(err)
	}

	// 用 orderB 点击去复测，却输入 orderA 的 processId：按子单映射反查并拒绝。
	code, out := sectsyncDo(t, h, tok, "POST", "/api/sectsync/process/suborders", map[string]any{
		"process_id": "43222", "record_id": orderB.ID,
	})
	if code != http.StatusConflict {
		t.Fatalf("mismatched process: got %d %v, want 409", code, out)
	}
	msg := fmt.Sprint(out)
	if !strings.Contains(msg, "1768318") || !strings.Contains(msg, "1768324") || !strings.Contains(msg, "去复测") {
		t.Fatalf("mismatch message should mention both orders and retest button: %v", out)
	}
	// 同一个 processId 从正确的 orderA 进入则允许。
	if code, out := sectsyncDo(t, h, tok, "POST", "/api/sectsync/process/suborders", map[string]any{
		"process_id": "43222", "record_id": orderA.ID,
	}); code != 200 {
		t.Fatalf("matching process: got %d %v, want 200", code, out)
	}

	// 老记录没有本地子单映射时，退回比对当前工单在 SECTS 上的子单列表。
	code, out = sectsyncDo(t, h, tok, "POST", "/api/sectsync/process/suborders", map[string]any{
		"process_id": "43223", "record_id": orderC.ID,
	})
	if code != http.StatusConflict {
		t.Fatalf("legacy mismatched process: got %d %v, want 409", code, out)
	}
	msg = fmt.Sprint(out)
	if !strings.Contains(msg, "1768999") || !strings.Contains(msg, "去复测") {
		t.Fatalf("legacy mismatch message unexpected: %v", out)
	}
}

// 未通过项的「全部合并发送」模式：所有未通过子单合并为一次 auditProcessOrder，
// validateRemark 汇总所有子单结论；原有的按组发送模式继续保留。
func TestSectsyncRetestGateFailMergedMode(t *testing.T) {
	s, fid := newRetestServer(t)
	srv, audits, _ := setupSectsyncMockAudit(t)
	pg := s.m.pg
	if err := pg.SetSetting(db.SettingSectsyncConfig,
		fmt.Sprintf(`{"enabled":true,"base_url":%q,"token":%q,"mode":"page"}`, srv.URL, sectsyncTestJWT("23001056"))); err != nil {
		t.Fatal(err)
	}
	order, err := pg.InsertSectsyncOrder(context.Background(), &db.SectsyncOrder{
		OrderID: "ORD-GATE-MERGED", Name: "sectsync-test-gate-merged", Status: "synced", FindingIDs: []int64{fid},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteSectsyncOrder(context.Background(), order.ID) })

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "reproduced-result", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"reproduced","summary":"仍可复现","evidence":"复现证据"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("结论已保存")}}, "end_turn", llm.Usage{}, nil
	}})
	body := fmt.Sprintf(`{"sectsync_process_id":"43188","sectsync_suborder_id":"723950","sectsync_record_id":%d}`, order.ID)
	if w := retestRequest(s.startFindingRetest, "POST", fid, body); w.Code != http.StatusAccepted {
		t.Fatalf("start retest: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)

	link1 := waitSectsyncLink(t, pg, "43188", "pending")
	link2, err := pg.UpsertSectsyncRetestLink(context.Background(), &db.SectsyncRetestLink{
		RetestID: link1.RetestID, RecordID: link1.RecordID, FindingID: fid,
		ProcessID: "43188", SuborderID: "723951",
	})
	if err != nil {
		t.Fatal(err)
	}
	link2.Status = "pending"
	link2.ValidateResult = 2
	link2.ValidateRemark = "<p>漏洞名称：复测测试<br/>修复结论：仍可复现</p>"
	if err := pg.UpdateSectsyncRetestLink(context.Background(), link2); err != nil {
		t.Fatal(err)
	}

	if code, _ := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43188", "fail_link_ids": []int64{link1.ID, link2.ID}, "fail_mode": "bogus",
	}); code != 400 {
		t.Fatalf("invalid fail_mode: got %d, want 400", code)
	}
	code, out := sectsyncSummarySendCall(t, s, map[string]any{
		"process_id": "43188", "fail_link_ids": []int64{link1.ID, link2.ID}, "fail_mode": "merged",
	})
	if code != 200 {
		t.Fatalf("send merged fail: %d %v", code, out)
	}
	failOut, _ := out["fail"].(map[string]any)
	if failOut["sent"] != float64(2) || failOut["groups"] != float64(1) || failOut["error"] != nil {
		t.Fatalf("unexpected merged fail result: %v", failOut)
	}
	if len(*audits) != 1 {
		t.Fatalf("want 1 merged audit call, got %d: %v", len(*audits), *audits)
	}
	payload := (*audits)[0]
	wantRemark := "<p>漏洞名称：复测测试<br/>修复结论：仍可复现</p>"
	if payload["validateResult"] != false || payload["validateRemark"] != wantRemark {
		t.Fatalf("unexpected merged fail payload: %v", payload)
	}
	sidList, _ := payload["suborderIdList"].([]any)
	if len(sidList) != 2 || sidList[0] != float64(723950) || sidList[1] != float64(723951) {
		t.Fatalf("merged suborderIdList = %v", payload["suborderIdList"])
	}
	for _, id := range []int64{link1.ID, link2.ID} {
		got, err := pg.GetSectsyncRetestLink(context.Background(), id)
		if err != nil || got == nil || got.Status != "written" || got.ValidateResult != 2 ||
			got.ValidateRemark != wantRemark || got.WrittenAt == nil {
			t.Fatalf("merged link %d unexpected: %+v err=%v", id, got, err)
		}
	}
}
