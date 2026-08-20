package mock

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/alexg/my-scanner/internal/scanners/iface"
)

const Name = "mock"

// Scanner emits deterministic fake hosts/services/findings (no network I/O).
type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return Name }

func (s *Scanner) Capabilities() iface.Capabilities {
	return iface.Capabilities{
		Name:             Name,
		Profiles:         []string{iface.ProfilePassive, iface.ProfileSafe, iface.ProfileDeep},
		SupportsIPs:      true,
		SupportsCIDRs:    true,
		SupportsURLs:     true,
		ProducesFindings: true,
	}
}

func (s *Scanner) HealthCheck(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func (s *Scanner) ValidateTarget(_ context.Context, req iface.TypedRequest) error {
	if strings.TrimSpace(req.Target) == "" {
		return fmt.Errorf("mock: target is required")
	}
	profile := req.Profile
	if profile == "" {
		profile = iface.ProfileSafe
	}
	switch profile {
	case iface.ProfilePassive, iface.ProfileSafe, iface.ProfileDeep, iface.ProfileLabValidation:
	default:
		return fmt.Errorf("mock: unsupported profile %q", profile)
	}
	return nil
}

// rawPayload is the JSON shape produced by Run and consumed by Parse.
type rawPayload struct {
	Scanner   string                   `json:"scanner"`
	Target    string                   `json:"target"`
	Profile   string                   `json:"profile"`
	Generated time.Time                `json:"generated_at"`
	Hosts     []iface.NormalizedHost   `json:"hosts"`
	Services  []iface.NormalizedService `json:"services"`
	Endpoints []iface.NormalizedEndpoint `json:"endpoints"`
	Findings  []iface.NormalizedFinding `json:"findings"`
}

func (s *Scanner) Run(ctx context.Context, req iface.TypedRequest) (*iface.RunResult, error) {
	if err := s.ValidateTarget(ctx, req); err != nil {
		return nil, err
	}

	start := time.Now()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(15 * time.Millisecond): // simulate tiny work
	}

	target := strings.TrimSpace(req.Target)
	addr := resolveFakeAddress(target)
	profile := req.Profile
	if profile == "" {
		profile = iface.ProfileSafe
	}

	status200 := 200
	payload := rawPayload{
		Scanner:   Name,
		Target:    target,
		Profile:   profile,
		Generated: time.Now().UTC(),
		Hosts: []iface.NormalizedHost{
			{
				Address:   addr,
				Hostname:  "lab-mock.local",
				OSFamily:  "linux",
				OSVersion: "Ubuntu 22.04",
				Metadata:  map[string]any{"source": Name},
			},
		},
		Services: []iface.NormalizedService{
			{
				Address: addr, Protocol: "tcp", Port: 22, State: "open",
				ServiceName: "ssh", Product: "OpenSSH", Version: "8.9p1",
				Banner: "SSH-2.0-OpenSSH_8.9p1",
			},
			{
				Address: addr, Protocol: "tcp", Port: 80, State: "open",
				ServiceName: "http", Product: "nginx", Version: "1.24.0",
				Banner: "nginx/1.24.0",
			},
			{
				Address: addr, Protocol: "tcp", Port: 443, State: "open",
				ServiceName: "https", Product: "nginx", Version: "1.24.0",
			},
		},
		Endpoints: []iface.NormalizedEndpoint{
			{
				URL: fmt.Sprintf("http://%s/", addr), Method: "GET", StatusCode: &status200,
				Title: "Mock Lab Landing", Tech: []string{"nginx"}, Address: addr, Port: 80,
			},
			{
				URL: fmt.Sprintf("https://%s/admin", addr), Method: "GET", StatusCode: &status200,
				Title: "Mock Admin", Tech: []string{"nginx"}, Address: addr, Port: 443,
			},
		},
		Findings: []iface.NormalizedFinding{
			{
				Title: "Outdated OpenSSH version", Severity: "medium", Confidence: 0.85,
				Description: "Mock finding: OpenSSH 8.9p1 reported on TCP/22.",
				Remediation: "Upgrade OpenSSH to a supported release.",
				Address: addr, Port: 22, Protocol: "tcp",
				Evidence: map[string]any{"product": "OpenSSH", "version": "8.9p1"},
			},
			{
				Title: "Admin panel exposed", Severity: "high", Confidence: 0.7,
				Description: "Mock finding: /admin reachable without auth (simulated).",
				Remediation: "Restrict admin UI to VPN or add MFA.",
				Address: addr, Port: 443, Protocol: "tcp",
				URL: fmt.Sprintf("https://%s/admin", addr),
				Evidence: map[string]any{"path": "/admin", "auth": "none"},
			},
			{
				Title: "HTTP service without redirect to HTTPS", Severity: "low", Confidence: 0.6,
				Description: "Mock finding: plaintext HTTP on port 80.",
				Remediation: "Force HTTPS redirects.",
				Address: addr, Port: 80, Protocol: "tcp",
				URL: fmt.Sprintf("http://%s/", addr),
			},
		},
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("mock: marshal payload: %w", err)
	}

	return &iface.RunResult{
		Raw:         raw,
		ContentType: "application/json",
		Summary: map[string]any{
			"hosts":     len(payload.Hosts),
			"services":  len(payload.Services),
			"endpoints": len(payload.Endpoints),
			"findings":  len(payload.Findings),
			"profile":   profile,
		},
		Duration: time.Since(start),
	}, nil
}

func (s *Scanner) Parse(_ context.Context, raw []byte) (*iface.NormalizedBundle, error) {
	var payload rawPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("mock: parse raw json: %w", err)
	}
	if payload.Scanner == "" {
		payload.Scanner = Name
	}
	return &iface.NormalizedBundle{
		Scanner:   payload.Scanner,
		Target:    payload.Target,
		Hosts:     payload.Hosts,
		Services:  payload.Services,
		Endpoints: payload.Endpoints,
		Findings:  payload.Findings,
		Metadata: map[string]any{
			"profile":      payload.Profile,
			"generated_at": payload.Generated,
		},
	}, nil
}

func resolveFakeAddress(target string) string {
	t := strings.TrimSpace(target)
	if ip := net.ParseIP(t); ip != nil {
		return ip.String()
	}
	if host, _, err := net.SplitHostPort(t); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
	}
	// URL or hostname → stable lab IP for demo data
	if strings.Contains(t, "://") {
		return "10.10.10.50"
	}
	if _, ipnet, err := net.ParseCIDR(t); err == nil {
		ones, _ := ipnet.Mask.Size()
		_ = ones
		base := ipnet.IP.To4()
		if base != nil {
			base[3] = 10
			return base.String()
		}
		return "10.10.10.50"
	}
	return "10.10.10.50"
}
