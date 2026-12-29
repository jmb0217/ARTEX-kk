package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestParseAssuranceJSONFencedAndPreamble(t *testing.T) {
	var out modelerOutput
	raw := "分析完成，下面给出建模结果：\n```json\n{\"summary\":\"ok\",\"criteria\":[{\"statement\":\"验证登录 SQL 注入\",\"vuln_class\":\"sqli\",\"surface\":\"POST /login\",\"kind\":\"coverage\",\"required\":true,\"priority\":9,\"test_guidance\":\"boolean/time-based\"}]}\n```\n以上。"
	if err := parseAssuranceJSON(raw, &out); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(out.Criteria) != 1 || out.Criteria[0].VulnClass != "sqli" {
		t.Fatalf("parsed output = %+v", out)
	}
	var chain chainOutput
	if err := parseAssuranceJSON(`{"summary":"s","chains":[{"statement":"从 SSRF 到内网 Redis 提权","impact":"server takeover"}]}`, &chain); err != nil {
		t.Fatalf("chain parse: %v", err)
	}
	if len(chain.Chains) != 1 {
		t.Fatalf("chain parsed = %+v", chain)
	}
}

func TestNormalizeModelerCriteriaDefaultsAndDedup(t *testing.T) {
	yes := true
	in := []rawCriterionSpec{
		{Statement: "验证登录 SQL 注入", VulnClass: "SQLi", Surface: "POST /login", Kind: "weird", Required: &yes, Priority: 99},
		{Statement: "验证登录 SQL 注入", VulnClass: "sqli", Surface: "POST /login", Kind: "coverage", Required: &yes, Priority: 1},
		{Statement: "  ", Required: &yes, Priority: 10},
		{Statement: "验证文件上传限制", Priority: -3},
	}
	out := normalizeModelerCriteria(in)
	if len(out) != 2 {
		t.Fatalf("dedup count=%d out=%+v", len(out), out)
	}
	if out[0].Priority != 9 || out[0].Kind != db.CriterionKindHypothesis || !out[0].Required {
		t.Fatalf("first normalized=%+v", out[0])
	}
	if out[1].Priority != 5 || !out[1].Required || out[1].Kind != db.CriterionKindHypothesis {
		t.Fatalf("second normalized=%+v", out[1])
	}
}

func TestNormalizeChainCriteriaCapsAndGuidance(t *testing.T) {
	in := make([]rawChainSpec, 0, 8)
	for i := 0; i < 8; i++ {
		in = append(in, rawChainSpec{
			Statement: "链路假设 " + strings.Repeat("x", i+1),
			VulnClass: "chain", Surface: "host",
			Impact: "内网横向", Rationale: "可组合", TestPlan: "先 SSRF 再打 Redis",
		})
	}
	out := normalizeChainCriteria(in)
	if len(out) != 5 {
		t.Fatalf("chain cap=%d, want 5", len(out))
	}
	if !out[0].Required || !strings.Contains(out[0].Guidance, "影响") || !strings.Contains(out[0].Guidance, "先 SSRF") {
		t.Fatalf("chain guidance missing: %+v", out[0])
	}
}

func TestClosureSummaryAndGapReasons(t *testing.T) {
	summary := closureSummary(closureReport{
		Total: 4, Required: 3, Resolved: 1, Open: 2, ActiveJobs: 1,
		Gaps: []closureGap{{CriterionID: 7, Statement: "验证 SQL 注入", Reason: "尚未测试/验收"}},
	})
	if !strings.Contains(summary, "1/3") || !strings.Contains(summary, "#7") || !strings.Contains(summary, "后台任务") {
		t.Fatalf("closure summary = %q", summary)
	}
	ready := closureSummary(closureReport{Total: 3, Required: 3, Resolved: 3, Ready: true})
	if !strings.Contains(ready, "通过") {
		t.Fatalf("ready summary = %q", ready)
	}
	if got := closureCriterionGapReason(&db.Criterion{Status: db.CriterionInvalidated, VerifierReason: "证据已删除"}); !strings.Contains(got, "失效") {
		t.Fatalf("invalidated gap reason = %q", got)
	}
	if got := closureCriterionGapReason(&db.Criterion{Status: db.CriterionTesting, Proposal: db.CriterionProposal{Status: db.CriterionConfirmed}}); !strings.Contains(got, "独立验证") {
		t.Fatalf("pending proposal gap reason = %q", got)
	}
}

func TestAssurancePromptSeedsContainGateContract(t *testing.T) {
	seeds := agent.BuiltinPromptSeeds()
	for _, key := range []string{"modeler", "coverage_critic", "chain_hunter", "verifier", "planner", "worker", "goals"} {
		if strings.TrimSpace(seeds[key]) == "" {
			t.Fatalf("missing prompt seed %q", key)
		}
	}
	if !strings.Contains(seeds["verifier"], "证据") || !strings.Contains(seeds["modeler"], "方法学基线") || !strings.Contains(seeds["modeler"], "不可信数据") {
		t.Fatalf("assurance prompts missing expected methodology/evidence contract")
	}
	if !strings.Contains(seeds["planner"], "关闭门禁") || !strings.Contains(seeds["planner"], "criterion_id") {
		t.Fatalf("planner prompt missing gate/criterion contract")
	}
	if !strings.Contains(seeds["worker"], "submit_criterion_result") || !strings.Contains(seeds["worker"], "list_criteria") {
		t.Fatalf("worker prompt missing criterion submission/read contract")
	}
	if !strings.Contains(seeds["goals"], "复合目标") {
		t.Fatalf("goals prompt missing composite-goal decomposition guidance")
	}
	if strings.Contains(seeds["planner"], "prove_goal 标记 met") || strings.Contains(seeds["planner"], "prove_goal 逐个标记") {
		t.Fatalf("planner prompt still claims prove_goal marks goals met")
	}
	if !strings.Contains(seeds["modeler"], "coverage|hypothesis|goal|negative_boundary") {
		t.Fatalf("modeler prompt schema missing criterion kind contract")
	}
	if strings.Contains(seeds["modeler"], "constraint 之一") {
		t.Fatalf("modeler prompt must not ask for constraint criteria")
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "set_goals" && strings.Contains(seed.Desc, "系统判定标记 met") {
			t.Fatalf("set_goals description still says the system marks met")
		}
	}
	if strings.Contains(agent.TaskTimeoutWrapupDefault("planner"), "prove_goal 标记 met") {
		t.Fatalf("planner timeout wrapup still claims prove_goal marks goals met")
	}
}
