package iface

import (
	"context"
	"time"
)

// Profile names are allowlisted; agents never invent argv.
const (
	ProfilePassive       = "passive"
	ProfileSafe          = "safe"
	ProfileDeep          = "deep"
	ProfileLabValidation = "lab-validation"
)

// Capabilities describes what a scanner adapter can do.
type Capabilities struct {
	Name            string   `json:"name"`
	Profiles        []string `json:"profiles"`
	SupportsIPs     bool     `json:"supports_ips"`
	SupportsCIDRs   bool     `json:"supports_cidrs"`
	SupportsURLs    bool     `json:"supports_urls"`
	ProducesFindings bool    `json:"produces_findings"`
}

// TypedRequest is a structured, validated scan request (no free-form argv).
type TypedRequest struct {
	Target   string         `json:"target"`
	Profile  string         `json:"profile"`
	Options  map[string]any `json:"options,omitempty"`
	Timeout  time.Duration  `json:"timeout,omitempty"`
	JobID    string         `json:"job_id,omitempty"`
	RunID    string         `json:"run_id,omitempty"`
}

// RunResult is the immediate adapter output before persistence.
type RunResult struct {
	Raw          []byte         `json:"-"`
	ContentType  string         `json:"content_type"`
	Summary      map[string]any `json:"summary"`
	Duration     time.Duration  `json:"duration"`
}

// NormalizedHost is a parsed host observation.
type NormalizedHost struct {
	Address   string         `json:"address"`
	Hostname  string         `json:"hostname,omitempty"`
	OSFamily  string         `json:"os_family,omitempty"`
	OSVersion string         `json:"os_version,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// NormalizedService is a parsed network service observation.
type NormalizedService struct {
	Address     string         `json:"address"`
	Protocol    string         `json:"protocol"`
	Port        int            `json:"port"`
	State       string         `json:"state"`
	ServiceName string         `json:"service_name,omitempty"`
	Product     string         `json:"product,omitempty"`
	Version     string         `json:"version,omitempty"`
	Banner      string         `json:"banner,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// NormalizedEndpoint is a parsed web endpoint observation.
type NormalizedEndpoint struct {
	URL        string         `json:"url"`
	Method     string         `json:"method"`
	StatusCode *int           `json:"status_code,omitempty"`
	Title      string         `json:"title,omitempty"`
	Tech       []string       `json:"tech,omitempty"`
	Address    string         `json:"address,omitempty"`
	Port       int            `json:"port,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

// NormalizedFinding is a parsed finding observation.
type NormalizedFinding struct {
	Title       string         `json:"title"`
	Severity    string         `json:"severity"`
	Confidence  float64        `json:"confidence"`
	Description string         `json:"description,omitempty"`
	Remediation string         `json:"remediation,omitempty"`
	Address     string         `json:"address,omitempty"`
	Port        int            `json:"port,omitempty"`
	Protocol    string         `json:"protocol,omitempty"`
	URL         string         `json:"url,omitempty"`
	Evidence    map[string]any `json:"evidence,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// NormalizedBundle is the fully parsed scanner output.
type NormalizedBundle struct {
	Scanner   string               `json:"scanner"`
	Target    string               `json:"target"`
	Hosts     []NormalizedHost     `json:"hosts"`
	Services  []NormalizedService  `json:"services"`
	Endpoints []NormalizedEndpoint `json:"endpoints"`
	Findings  []NormalizedFinding  `json:"findings"`
	Metadata  map[string]any       `json:"metadata,omitempty"`
}

// Scanner is the deterministic adapter contract for all tools.
type Scanner interface {
	Name() string
	Capabilities() Capabilities
	ValidateTarget(ctx context.Context, req TypedRequest) error
	Run(ctx context.Context, req TypedRequest) (*RunResult, error)
	Parse(ctx context.Context, raw []byte) (*NormalizedBundle, error)
	HealthCheck(ctx context.Context) error
}
