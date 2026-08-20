package normalization

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/alexg/my-scanner/internal/domain/asset"
	"github.com/alexg/my-scanner/internal/domain/endpoint"
	"github.com/alexg/my-scanner/internal/domain/finding"
	"github.com/alexg/my-scanner/internal/domain/service"
	"github.com/alexg/my-scanner/internal/scanners/iface"
	"github.com/google/uuid"
)

// PreparedBundle is domain entities ready for upsert (IDs linked after persist).
type PreparedBundle struct {
	Assets    []*asset.Asset
	IPs       []*asset.IPAddress
	Hosts     []*asset.Host
	Services  []*service.NetworkService
	Endpoints []*endpoint.WebEndpoint
	Findings  []*finding.Finding
	Evidence  []*finding.Evidence // parallel to findings that include evidence
}

type assetIndex struct {
	byKey map[string]*asset.Asset
}

func newAssetIndex() *assetIndex {
	return &assetIndex{byKey: map[string]*asset.Asset{}}
}

func (idx *assetIndex) put(a *asset.Asset) { idx.byKey[a.PrimaryKey] = a }
func (idx *assetIndex) get(key string) *asset.Asset { return idx.byKey[key] }

// Normalize converts a scanner NormalizedBundle into upsertable domain entities.
func Normalize(bundle *iface.NormalizedBundle) (*PreparedBundle, error) {
	if bundle == nil {
		return nil, fmt.Errorf("normalize: bundle is nil")
	}
	scanner := bundle.Scanner
	if scanner == "" {
		return nil, fmt.Errorf("normalize: scanner name is required")
	}

	out := &PreparedBundle{}
	idx := newAssetIndex()

	for _, h := range bundle.Hosts {
		addr := strings.TrimSpace(h.Address)
		if addr == "" {
			continue
		}
		a := &asset.Asset{
			Kind:        asset.KindIP,
			DisplayName: firstNonEmpty(h.Hostname, addr),
			PrimaryKey:  addr,
			Criticality: 50,
			Tags:        []string{"discovered"},
			Metadata:    mergeMeta(h.Metadata, map[string]any{"source_scanner": scanner}),
		}
		if net.ParseIP(addr) == nil {
			a.Kind = asset.KindHost
		}
		out.Assets = append(out.Assets, a)
		idx.put(a)

		if ip := net.ParseIP(addr); ip != nil {
			version := 4
			if ip.To4() == nil {
				version = 6
			}
			out.IPs = append(out.IPs, &asset.IPAddress{
				Address:  addr,
				Version:  version,
				Metadata: map[string]any{"source_scanner": scanner, "address": addr},
			})
		}
		if h.Hostname != "" || h.OSFamily != "" {
			out.Hosts = append(out.Hosts, &asset.Host{
				Hostname:  h.Hostname,
				OSFamily:  h.OSFamily,
				OSVersion: h.OSVersion,
				Metadata:  map[string]any{"source_scanner": scanner, "address": addr},
			})
		}
	}

	if len(out.Assets) == 0 && strings.TrimSpace(bundle.Target) != "" {
		key := strings.TrimSpace(bundle.Target)
		a := &asset.Asset{
			Kind:        asset.KindUnknown,
			DisplayName: key,
			PrimaryKey:  key,
			Criticality: 50,
			Tags:        []string{"target"},
			Metadata:    map[string]any{"source_scanner": scanner},
		}
		if net.ParseIP(key) != nil {
			a.Kind = asset.KindIP
		}
		out.Assets = append(out.Assets, a)
		idx.put(a)
	}

	for _, svc := range bundle.Services {
		addr := strings.TrimSpace(svc.Address)
		a := ensureAsset(idx, out, addr, scanner)
		if a == nil {
			continue
		}
		proto := strings.ToLower(svc.Protocol)
		if proto == "" {
			proto = "tcp"
		}
		state := svc.State
		if state == "" {
			state = "open"
		}
		ns := &service.NetworkService{
			Protocol:    proto,
			Port:        svc.Port,
			State:       state,
			ServiceName: svc.ServiceName,
			Product:     svc.Product,
			Version:     svc.Version,
			Banner:      svc.Banner,
			Fingerprint: service.Fingerprint(a.PrimaryKey, proto, svc.Port, svc.Product, svc.Version),
			Metadata: mergeMeta(svc.Metadata, map[string]any{
				"source_scanner": scanner,
				"address":        a.PrimaryKey,
			}),
		}
		out.Services = append(out.Services, ns)
	}

	for _, ep := range bundle.Endpoints {
		addr := strings.TrimSpace(ep.Address)
		a := ensureAsset(idx, out, addr, scanner)
		if a == nil && len(out.Assets) > 0 {
			a = out.Assets[0]
		}
		if a == nil {
			continue
		}
		method := ep.Method
		if method == "" {
			method = "GET"
		}
		we := &endpoint.WebEndpoint{
			URL:         ep.URL,
			Method:      method,
			StatusCode:  ep.StatusCode,
			Title:       ep.Title,
			Tech:        ep.Tech,
			Fingerprint: endpoint.Fingerprint(method, ep.URL),
			Metadata: mergeMeta(ep.Metadata, map[string]any{
				"source_scanner": scanner,
				"address":        a.PrimaryKey,
				"port":           ep.Port,
			}),
		}
		out.Endpoints = append(out.Endpoints, we)
	}

	for _, nf := range bundle.Findings {
		addr := strings.TrimSpace(nf.Address)
		a := ensureAsset(idx, out, addr, scanner)
		if a == nil && len(out.Assets) > 0 {
			a = out.Assets[0]
		}
		if a == nil {
			continue
		}
		location := nf.URL
		if location == "" && nf.Port > 0 {
			proto := nf.Protocol
			if proto == "" {
				proto = "tcp"
			}
			location = fmt.Sprintf("%s/%d", proto, nf.Port)
		}
		sev := finding.Severity(strings.ToLower(nf.Severity))
		switch sev {
		case finding.SeverityInfo, finding.SeverityLow, finding.SeverityMedium,
			finding.SeverityHigh, finding.SeverityCritical:
		default:
			sev = finding.SeverityInfo
		}
		conf := nf.Confidence
		if conf <= 0 {
			conf = 0.5
		}
		f := &finding.Finding{
			Scanner:     scanner,
			Title:       nf.Title,
			Severity:    sev,
			Status:      finding.StatusOpen,
			Confidence:  conf,
			DedupKey:    finding.DedupKey(a.PrimaryKey, nf.Title, location),
			Fingerprint: finding.Fingerprint(scanner, a.PrimaryKey, nf.Title, location),
			Description: nf.Description,
			Remediation: nf.Remediation,
			Metadata: mergeMeta(nf.Metadata, map[string]any{
				"address":        a.PrimaryKey,
				"port":           nf.Port,
				"protocol":       nf.Protocol,
				"url":            nf.URL,
				"location":       location,
				"_asset_key":     a.PrimaryKey,
			}),
		}
		if nf.Port > 0 {
			proto := nf.Protocol
			if proto == "" {
				proto = "tcp"
			}
			f.Metadata["_service_key"] = fmt.Sprintf("%s|%s|%d", a.PrimaryKey, proto, nf.Port)
		}
		if nf.URL != "" {
			f.Metadata["_endpoint_url"] = nf.URL
		}
		out.Findings = append(out.Findings, f)

		if len(nf.Evidence) > 0 {
			raw, err := json.Marshal(nf.Evidence)
			if err != nil {
				return nil, fmt.Errorf("normalize: marshal evidence: %w", err)
			}
			out.Evidence = append(out.Evidence, &finding.Evidence{
				Kind:        "scanner",
				Summary:     nf.Title,
				Payload:     nf.Evidence,
				ContentHash: finding.HashPayload(raw),
			})
			f.Metadata["_evidence_idx"] = len(out.Evidence) - 1
		}
	}

	for _, a := range out.Assets {
		if a.ID == uuid.Nil {
			a.ID = uuid.New()
		}
	}
	return out, nil
}

func ensureAsset(idx *assetIndex, out *PreparedBundle, addr, scanner string) *asset.Asset {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	if a := idx.get(addr); a != nil {
		return a
	}
	a := &asset.Asset{
		Kind:        asset.KindIP,
		DisplayName: addr,
		PrimaryKey:  addr,
		Criticality: 50,
		Tags:        []string{"discovered"},
		Metadata:    map[string]any{"source_scanner": scanner},
	}
	if net.ParseIP(addr) == nil {
		a.Kind = asset.KindHost
	}
	out.Assets = append(out.Assets, a)
	idx.put(a)
	return a
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func mergeMeta(base, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}
