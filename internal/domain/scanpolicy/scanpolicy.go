package scanpolicy

import (
	"time"

	"github.com/google/uuid"
)

// ScopeType for authorized scan targets.
type ScopeType string

const (
	ScopeIP   ScopeType = "ip"
	ScopeCIDR ScopeType = "cidr"
	ScopeURL  ScopeType = "url"
)

// Policy defines a scheduled or on-demand authorized scan scope.
type Policy struct {
	ID         uuid.UUID      `json:"id"`
	Name       string         `json:"name"`
	Enabled    bool           `json:"enabled"`
	CronExpr   string         `json:"cron_expr,omitempty"`
	ScopeType  ScopeType      `json:"scope_type"`
	ScopeValue string         `json:"scope_value"`
	Scanners   []string       `json:"scanners"`
	Profile    string         `json:"profile"`
	Metadata   map[string]any `json:"metadata"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}
