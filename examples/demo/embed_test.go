package demo_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/credgraph/credgraph/examples/demo"
	"github.com/credgraph/credgraph/internal/credgraph"
)

func TestFreshDemoPreservesFailuresAndDoesNotOverwrite(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "organization")
	now := time.Date(2030, 2, 4, 0, 0, 0, 0, time.UTC)
	if e := demo.Materialize(dest, now); e != nil {
		t.Fatal(e)
	}
	if demo.Materialize(dest, now) == nil {
		t.Fatal("overwrote destination")
	}
	c, e := credgraph.LoadConfig(filepath.Join(dest, "credgraph.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := credgraph.Inspect(context.Background(), c, credgraph.SyntheticReader{}, now)
	if e != nil {
		t.Fatal(e)
	}
	statuses := map[credgraph.Status]bool{}
	for _, f := range r.Findings {
		statuses[f.Status] = true
	}
	for _, status := range []credgraph.Status{credgraph.OK, credgraph.Overprivileged, credgraph.Insufficient, credgraph.Missing, credgraph.Expiring, credgraph.Expired, credgraph.UnusedCandidate, credgraph.Unknown} {
		if !statuses[status] {
			t.Errorf("lost fixture status %s", status)
		}
	}
	c, e = credgraph.LoadConfig(filepath.Join(dest, "rotation.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	r, e = credgraph.Inspect(context.Background(), c, credgraph.SyntheticReader{}, now)
	if e != nil {
		t.Fatal(e)
	}
	p, e := credgraph.BuildPlan(c, r, "infra-rotatable", true, now)
	if e != nil || p.Actions[0].Operation != credgraph.Rotate {
		t.Fatal("fresh demo cannot rotate")
	}
}
