package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func seedScopedExchange(t *testing.T, tr *Traffic, id, host, scope, owner, reqBody, respBody string) {
	t.Helper()
	if _, err := tr.db.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,sandbox_scope,sandbox_owner_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?)`, id, 1700000000, host, "GET", "/"+id, "http://"+host+"/"+id, 200, "application/json", len(reqBody), len(respBody), scope, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, "GET /"+id+" HTTP/1.1\nHost: "+host+"\n", []byte(reqBody), "HTTP 200\n", []byte(respBody)); err != nil {
		t.Fatal(err)
	}
}

func toolByName(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %s not found", name)
	return nil
}

func TestTrafficToolsEnforceTaskScopeAndApprovedHosts(t *testing.T) {
	tr, _ := openTraffic(t)
	seedScopedExchange(t, tr, "own1", "app.example.com", "task", "42", "req-own", "resp-own")
	seedScopedExchange(t, tr, "other1", "app.example.com", "task", "43", "req-other", "resp-other")
	seedScopedExchange(t, tr, "eviltask", "evil.example.com", "task", "42", "req-evil", "resp-evil")
	seedScopedExchange(t, tr, "legacy", "app.example.com", "", "", "req-legacy", "resp-legacy")
	if _, err := tr.db.Exec(`INSERT OR REPLACE INTO blob_refs(hash, exchange_id) VALUES(?,?)`, "hash-own", "own1"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT OR REPLACE INTO blob_refs(hash, exchange_id) VALUES(?,?)`, "hash-other", "other1"); err != nil {
		t.Fatal(err)
	}

	tools := tr.Tools()
	search := toolByName(t, tools, "traffic_search")
	get := toolByName(t, tools, "traffic_get")
	blob := toolByName(t, tools, "traffic_blob")

	ctx := WithTaskScope(context.Background(), TaskScope{TaskID: 42, AllowedHosts: []string{"app.example.com"}})
	res, err := search.Call(ctx, json.RawMessage(`{"host":"app.example.com","limit":10}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("scoped search failed: %+v err=%v", res, err)
	}
	body := toolText(res)
	if !strings.Contains(body, "own1") || strings.Contains(body, "other1") || strings.Contains(body, "legacy") {
		t.Fatalf("scoped search leaked non-owned traffic: %s", body)
	}
	// A task-owned exchange on a host outside the approved scope must also be hidden.
	res, _ = search.Call(ctx, json.RawMessage(`{"host":"evil.example.com","limit":10}`), &actool.ToolContext{})
	if strings.Contains(toolText(res), "eviltask") {
		t.Fatalf("approved-host boundary bypassed: %s", toolText(res))
	}
	// Mismatched task_id cannot widen scope.
	res, _ = search.Call(ctx, json.RawMessage(`{"host":"app.example.com","task_id":"43"}`), &actool.ToolContext{})
	if !res.IsError {
		t.Fatalf("mismatched task_id should fail: %s", toolText(res))
	}
	// With no approved hosts, strict task ownership still applies.
	noHostCtx := WithTaskScope(context.Background(), TaskScope{TaskID: 42})
	res, _ = search.Call(noHostCtx, json.RawMessage(`{"host":"evil.example.com","limit":10}`), &actool.ToolContext{})
	if !strings.Contains(toolText(res), "eviltask") || strings.Contains(toolText(res), "other1") {
		t.Fatalf("ownership-only scope wrong: %s", toolText(res))
	}

	res, _ = get.Call(ctx, json.RawMessage(`{"id":"own1"}`), &actool.ToolContext{})
	if res.IsError || !strings.Contains(toolText(res), "resp-own") {
		t.Fatalf("get own traffic failed: %s", toolText(res))
	}
	res, _ = get.Call(ctx, json.RawMessage(`{"id":"other1"}`), &actool.ToolContext{})
	if !res.IsError {
		t.Fatalf("get other task traffic should fail: %s", toolText(res))
	}
	res, _ = get.Call(ctx, json.RawMessage(`{"id":"eviltask"}`), &actool.ToolContext{})
	if !res.IsError {
		t.Fatalf("get out-of-scope host traffic should fail: %s", toolText(res))
	}
	if ok, err := tr.blobAllowed("hash-own", TaskScope{TaskID: 42, AllowedHosts: []string{"app.example.com"}}); err != nil || !ok {
		t.Fatalf("own blob should be allowed: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.blobAllowed("hash-other", TaskScope{TaskID: 42, AllowedHosts: []string{"app.example.com"}}); err != nil || ok {
		t.Fatalf("other task blob should be denied: ok=%v err=%v", ok, err)
	}
	res, _ = blob.Call(ctx, json.RawMessage(`{"hash":"hash-other"}`), &actool.ToolContext{})
	if !res.IsError {
		t.Fatalf("blob of other task should fail: %s", toolText(res))
	}
	// Chat/reporter without task scope retains access.
	res, _ = get.Call(context.Background(), json.RawMessage(`{"id":"other1"}`), &actool.ToolContext{})
	if res.IsError || !strings.Contains(toolText(res), "resp-other") {
		t.Fatalf("unscoped get failed: %s", toolText(res))
	}
}

func toolText(res actool.Result) string {
	var parts []string
	for _, b := range res.Content {
		if b.Text != "" {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, "\n")
}
