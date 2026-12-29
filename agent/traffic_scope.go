package agent

import (
	"context"

	"github.com/Autumn-27/artex/traffic"
)

// withTaskTrafficScope binds traffic read tools to the current task's approved
// hosts. The traffic tool itself enforces ownership at query time; this only
// supplies the boundary from the task's asset scope.
func withTaskTrafficScope(ctx context.Context, t *ToolSet, taskID int64) context.Context {
	scope := traffic.TaskScope{TaskID: taskID}
	if t != nil && t.as != nil && taskID > 0 {
		if hosts, err := t.as.HostsByTaskWithSources(taskID); err == nil {
			scope.AllowedHosts = hosts
		}
	}
	return traffic.WithTaskScope(ctx, scope)
}
