package traffic

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// TaskScope carries the task/authorization boundary into traffic lookups. It is
// attached to tool-call contexts by task agents; tools that receive a scope may
// only return exchanges belonging to the task and, when the task has approved
// hosts, to those hosts. Chat/reporter sessions without a task scope keep the
// existing behaviour.
type TaskScope struct {
	TaskID       int64
	AllowedHosts []string
}

type taskScopeKey struct{}

func WithTaskScope(ctx context.Context, scope TaskScope) context.Context {
	return context.WithValue(ctx, taskScopeKey{}, scope)
}

func TaskScopeFrom(ctx context.Context) TaskScope {
	if ctx == nil {
		return TaskScope{}
	}
	if v, ok := ctx.Value(taskScopeKey{}).(TaskScope); ok {
		return v
	}
	return TaskScope{}
}

func (s TaskScope) active() bool { return s.TaskID > 0 }

// exchangeWhere returns the strict task-ownership SQL predicate. Host approval
// is checked in Go via AllowsHost (supports exact hosts, wildcard subdomains and
// CIDR ranges, which SQLite string matching cannot express).
func (s TaskScope) exchangeWhere(alias string) (string, []any) {
	prefix := ""
	if alias != "" {
		prefix = alias + "."
	}
	return "(" + prefix + "sandbox_scope='task' AND " + prefix + "sandbox_owner_id=?)",
		[]any{strconv.FormatInt(s.TaskID, 10)}
}

// AllowsHost reports whether host is within the task's approved host scope.
// An empty AllowedHosts list means no per-host restriction is known yet; callers
// still enforce strict task ownership.
func (s TaskScope) AllowsHost(host string) bool {
	if len(s.AllowedHosts) == 0 {
		return true
	}
	h := normalizeHostKey(host)
	if h == "" {
		return false
	}
	ip := net.ParseIP(h)
	for _, raw := range s.AllowedHosts {
		pattern := strings.ToLower(strings.TrimSpace(raw))
		if pattern == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(pattern); err == nil {
			if ip != nil && network.Contains(ip) {
				return true
			}
			continue
		}
		if strings.HasPrefix(pattern, "://") {
			if u, err := url.Parse(pattern); err == nil {
				pattern = u.Hostname()
			}
		}
		if hst, _, err := net.SplitHostPort(pattern); err == nil {
			pattern = hst
		}
		pattern = strings.Trim(strings.TrimSpace(pattern), "[]")
		if strings.HasPrefix(pattern, "*.") {
			base := strings.TrimPrefix(pattern, "*.")
			if base != "" && (h == base || strings.HasSuffix(h, "."+base)) {
				return true
			}
			continue
		}
		if pattern != "" && h == pattern {
			return true
		}
	}
	return false
}

func normalizeHostKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(raw, "[]"))
}
