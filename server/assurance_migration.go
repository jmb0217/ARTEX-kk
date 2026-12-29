package server

import (
	"encoding/json"
	"log"

	"github.com/Autumn-27/artex/agent"
)

// migrateAssuranceMechanism upgrades an existing database to the server-side
// acceptance/coverage gate (P0–P3):
//   - refresh goals/planner/worker prompts to the gate-aware defaults (old prompt
//     versions remain in agent_prompts history);
//   - refresh changed built-in tool descriptions/schemas (add_intent criterion_id,
//     prove_goal/goal_met no longer self-complete);
//   - new built-in tools list_criteria / submit_criterion_result are seeded by
//     wireTools (first-insert) as they did not exist in older databases.
//
// Guarded by a settings flag so it runs once per database.
func (s *Server) migrateAssuranceMechanism() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "assurance_gate_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	seeds := agent.BuiltinPromptSeeds()
	for _, key := range []string{"goals", "planner", "worker"} {
		tmpl := seeds[key]
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[assurance] reseed %s prompt: %v", key, err)
			continue
		}
		log.Printf("[assurance] %s prompt reset to gate-aware default (old version kept in history)", key)
	}

	byKey := map[string]agent.ToolSeed{}
	for _, seed := range agent.BuiltinToolSeeds() {
		byKey[seed.Key] = seed
	}
	for _, key := range []string{"add_intent", "prove_goal", "goal_met"} {
		seed, ok := byKey[key]
		if !ok {
			continue
		}
		schema, err := json.Marshal(seed.Schema)
		if err != nil {
			continue
		}
		if err := s.m.pg.RefreshToolDefaults(seed.Key, seed.Desc, schema); err != nil {
			log.Printf("[assurance] refresh tool %s: %v", key, err)
		}
	}
}

// migratePromptTemplatesV2 refreshes built-in prompts and goal-related tool
// descriptions after the prompt-template optimization pass. Existing databases
// keep every prior version in agent_prompts history; this appends the current
// code default and switches to it once (same pattern as migrateAssuranceMechanism).
func (s *Server) migratePromptTemplatesV2() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "prompt_templates_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	seeds := agent.BuiltinPromptSeeds()
	for _, key := range []string{"goals", "planner", "worker", "mainagent", "modeler", "coverage_critic", "chain_hunter", "verifier"} {
		tmpl := seeds[key]
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] refresh %s prompt v2: %v", key, err)
			continue
		}
		log.Printf("[prompts] %s prompt reset to optimized default (old version kept in history)", key)
	}

	byKey := map[string]agent.ToolSeed{}
	for _, seed := range agent.BuiltinToolSeeds() {
		byKey[seed.Key] = seed
	}
	for _, key := range []string{"set_goals", "list_goals", "add_intent"} {
		seed, ok := byKey[key]
		if !ok {
			continue
		}
		schema, err := json.Marshal(seed.Schema)
		if err != nil {
			continue
		}
		if err := s.m.pg.RefreshToolDefaults(seed.Key, seed.Desc, schema); err != nil {
			log.Printf("[prompts] refresh tool %s v2: %v", key, err)
		}
	}
}

// migrateUnlimitedRunBudgets removes the legacy per-run wall-clock defaults
// (600/1200 seconds) so Agent runs are unlimited unless the operator explicitly
// configures a limit. Task-level timeout_seconds already defaults to 0 (unlimited).
// One-time and guarded; values other than the legacy defaults are preserved.
func (s *Server) migrateUnlimitedRunBudgets() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "unlimited_agent_run_seconds_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	res, err := s.m.pg.Exec(`UPDATE agents SET run_seconds=0, updated_at=now() WHERE run_seconds IN (600,1200)`)
	if err != nil {
		log.Printf("[prompts] clear legacy agent run_seconds defaults: %v", err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		log.Printf("[prompts] cleared legacy run_seconds defaults on %d agent(s) (now unlimited)", n)
	}
	// seedPrompts() loads every built-in agent before this migration runs. The
	// raw UPDATE above bypasses SetAgentRunSeconds, so without this invalidation
	// the in-memory cache keeps the old 600/1200s budget and chat runs still
	// settle at the legacy limit even though the database says 0.
	s.m.pg.InvalidateAgentCache()
}
