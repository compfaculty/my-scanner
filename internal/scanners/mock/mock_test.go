package mock_test

import (
	"context"
	"testing"

	"github.com/alexg/my-scanner/internal/application/normalization"
	"github.com/alexg/my-scanner/internal/scanners/iface"
	"github.com/alexg/my-scanner/internal/scanners/mock"
)

func TestMockRunParseNormalize(t *testing.T) {
	sc := mock.New()
	ctx := context.Background()

	if err := sc.HealthCheck(ctx); err != nil {
		t.Fatalf("health: %v", err)
	}

	res, err := sc.Run(ctx, iface.TypedRequest{Target: "10.10.10.50", Profile: iface.ProfileSafe})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Raw) == 0 {
		t.Fatal("expected raw payload")
	}

	bundle, err := sc.Parse(ctx, res.Raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(bundle.Hosts) == 0 || len(bundle.Services) == 0 || len(bundle.Findings) == 0 {
		t.Fatalf("unexpected bundle sizes: %+v", bundle)
	}

	prepared, err := normalization.Normalize(bundle)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(prepared.Assets) != 1 {
		t.Fatalf("assets=%d want 1", len(prepared.Assets))
	}
	if len(prepared.Services) != 3 {
		t.Fatalf("services=%d want 3", len(prepared.Services))
	}
	if len(prepared.Findings) != 3 {
		t.Fatalf("findings=%d want 3", len(prepared.Findings))
	}
}
