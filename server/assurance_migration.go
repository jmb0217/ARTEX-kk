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
