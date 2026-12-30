package credgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rotationPlan(t *testing.T, c Config, r Report) Plan {
	t.Helper()
	p, e := BuildPlan(c, r, "infra-rotatable", true, testNow)
	if e != nil || len(p.Actions) != 1 || p.Actions[0].Operation != Rotate {
		t.Fatalf("no executable plan: %v %+v", e, p.Actions)
	}
	return p
}
func TestRotationSuccessVerifiesBeforeRevokeAndBlocksReplay(t *testing.T) {
	c, r := fixture(t, "rotation.yaml")
	p := rotationPlan(t, c, r)
	ex := NewSyntheticExecutor("")
	state := filepath.Join(t.TempDir(), "state")
	j, e := Reconcile(context.Background(), c, r, p, p.Digest, testNow.Add(time.Minute), ex, state)
	if e != nil {
		t.Fatal(e)
	}
	if j.OldActive || j.Status != "completed" || ex.oldActive || strings.Join(ex.events, ",") != "generate,distribute,verify,revoke_old" {
		t.Fatalf("unsafe lifecycle order: %+v %+v", j, ex.events)
	}
	b, e := os.ReadFile(filepath.Join(state, "infra-rotatable.json"))
	if e != nil {
		t.Fatal(e)
	}
	var disk Journal
	if json.Unmarshal(b, &disk) != nil || disk.Status != "completed" {
		t.Fatal("missing durable journal")
	}
	st, _ := os.Stat(filepath.Join(state, "infra-rotatable.json"))
	if st.Mode().Perm() != 0600 {
		t.Fatal("journal permissions")
	}
	ex = NewSyntheticExecutor("")
	if _, e = Reconcile(context.Background(), c, r, p, p.Digest, testNow.Add(2*time.Minute), ex, state); e != ErrReplay || len(ex.events) != 0 {
		t.Fatal("plan replay reached adapter")
	}
}
func TestRotationFailuresFailClosed(t *testing.T) {
	for _, stage := range []string{"generate", "distribute", "verify", "revoke"} {
		t.Run(stage, func(t *testing.T) {
			c, r := fixture(t, "rotation.yaml")
			p := rotationPlan(t, c, r)
			ex := NewSyntheticExecutor(stage)
			state := filepath.Join(t.TempDir(), "state")
			j, e := Reconcile(context.Background(), c, r, p, p.Digest, testNow, ex, state)
			if e == nil || !ex.oldActive || !j.OldActive || j.Status != "failed_closed" {
				t.Fatalf("failure did not close: %+v %v", j, e)
			}
			if stage != "revoke" {
				for _, event := range ex.events {
					if event == "revoke_old" {
						t.Fatal("revoked after partial result")
					}
				}
			}
			freshExec := NewSyntheticExecutor("")
			if _, e = Reconcile(context.Background(), c, r, p, p.Digest, testNow, freshExec, state); e != ErrReplay || len(freshExec.events) != 0 {
				t.Fatal("partial result allowed retry")
			}
		})
	}
}
func TestExactPlanApprovalAndPolicyAreRequiredBeforeAnyWrites(t *testing.T) {
	tests := []string{"approval", "tamper", "forged-grants", "target", "location", "self", "expired-plan", "future-plan", "stale-evidence", "partial", "unknown", "changed-source", "real-provider", "manual-op", "unknown-operation"}
	for _, name := range tests {
		t.Run(name, func(t *testing.T) {
			c, r := fixture(t, "rotation.yaml")
			p := rotationPlan(t, c, r)
			approval := p.Digest
			at := testNow
			switch name {
			case "approval":
				approval = strings.Repeat("0", 64)
			case "tamper":
				p.Actions[0].Targets = []string{"attacker/repo"}
			case "forged-grants":
				p.Actions[0].Grants = append(p.Actions[0].Grants, Permission{"credgraph-demo/infra", "administration", "admin"})
				p.Digest = planDigest(p)
				approval = p.Digest
			case "target":
				c.Policy.AllowedTargets = nil
			case "location":
				c.Policy.AllowedSecretLocations = nil
			case "self":
				c.Policy.ControllerCredential = "infra-rotatable"
			case "expired-plan":
				at = at.Add(time.Hour)
			case "future-plan":
				at = at.Add(-time.Second)
			case "stale-evidence":
				r.Snapshot.Credentials[0].VerifiedAt = at.Add(-48 * time.Hour)
			case "partial":
				r.Snapshot.Complete = false
			case "unknown":
				r.Graph.Issues = append(r.Graph.Issues, Evidence{Kind: "unresolved", Source: "fixture", Detail: "dynamic_reference"})
			case "changed-source":
				r.SourceDigest = "changed"
			case "real-provider":
				c.Provider = "github"
			case "manual-op":
				p.Actions[0].Operation = Manual
				p.Digest = planDigest(p)
				approval = p.Digest
			case "unknown-operation":
				p.Actions[0].Operation = "arbitrary_shell"
				p.Digest = planDigest(p)
				approval = p.Digest
			}
			ex := NewSyntheticExecutor("")
			state := filepath.Join(t.TempDir(), "must-not-exist")
			if _, e := Reconcile(context.Background(), c, r, p, approval, at, ex, state); e == nil || len(ex.events) != 0 {
				t.Fatal("denied plan reached executor")
			}
			if _, e := os.Stat(state); !os.IsNotExist(e) {
				t.Fatal("denied plan wrote execution state")
			}
		})
	}
}
func TestAllLocationsAndConsumersVerifiedBeforeRevocation(t *testing.T) {
	c, r := fixture(t, "rotation.yaml")
	loc := "credgraph-demo/blog/secret/SECOND_TOKEN"
	c.Bindings = append(c.Bindings, Binding{Repository: "credgraph-demo/blog", Secret: "SECOND_TOKEN", Credential: "infra-rotatable"})
	c.Policy.AllowedSecretLocations = append(c.Policy.AllowedSecretLocations, loc)
	r.Snapshot.Secrets = append(r.Snapshot.Secrets, SecretMetadata{loc, true, testNow})
	d := r.Graph.Dependencies[0]
	d.Consumer += "-second"
	d.SecretLocation = loc
	d.ID = "second"
	r.Graph.Dependencies = append(r.Graph.Dependencies, d)
	r.Findings = Audit(c, r.Graph, r.Snapshot, testNow)
	p := rotationPlan(t, c, r)
	ex := NewSyntheticExecutor("")
	_, e := Reconcile(context.Background(), c, r, p, p.Digest, testNow, ex, filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Join(ex.events, ",") != "generate,distribute,distribute,verify,verify,revoke_old" {
		t.Fatal("not all consumers verified")
	}
}
func TestSourceFingerprintDetectsWorkflowAndSnapshotChanges(t *testing.T) {
	root := copyFixture(t)
	c, e := LoadConfig(filepath.Join(root, "rotation.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := Inspect(context.Background(), c, SyntheticReader{}, testNow)
	if e != nil {
		t.Fatal(e)
	}
	p := rotationPlan(t, c, r)
	path := filepath.Join(root, "repos/rotation/.github/workflows/dispatch.yaml")
	f, e := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteString("\n# reviewed inputs changed\n"); e != nil {
		t.Fatal(e)
	}
	f.Close()
	current, e := Inspect(context.Background(), c, SyntheticReader{}, testNow)
	if e != nil {
		t.Fatal(e)
	}
	if current.SourceDigest == p.SourceDigest || ValidatePlan(c, current, p, p.Digest, testNow) == nil {
		t.Fatal("changed workflow accepted")
	}
	updatedPlan := rotationPlan(t, c, current)
	snapshotPath := filepath.Join(root, "rotation-snapshot.yaml")
	b, e := os.ReadFile(snapshotPath)
	if e != nil {
		t.Fatal(e)
	}
	var s map[string]any
	if json.Unmarshal(b, &s) != nil {
		t.Fatal("snapshot fixture")
	}
	s["usage"] = []any{map[string]any{"credential": "infra-rotatable", "action": "repository_dispatch", "target": "credgraph-demo/infra", "result": "success", "at": "2026-12-30T12:15:00Z"}}
	b, e = json.Marshal(s)
	if e != nil || os.WriteFile(snapshotPath, b, 0600) != nil {
		t.Fatal("snapshot metadata update")
	}
	changed, e := Inspect(context.Background(), c, SyntheticReader{}, testNow)
	if e != nil {
		t.Fatal(e)
	}
	if changed.SourceDigest == updatedPlan.SourceDigest || ValidatePlan(c, changed, updatedPlan, updatedPlan.Digest, testNow) == nil {
		t.Fatal("changed provider evidence accepted")
	}
}
func TestJournalSymlinkAndConcurrentLockDenied(t *testing.T) {
	c, r := fixture(t, "rotation.yaml")
	p := rotationPlan(t, c, r)
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("private directory setup")
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(dir, link) != nil {
		t.Fatal("setup symlink")
	}
	ex := NewSyntheticExecutor("")
	if _, e := Reconcile(context.Background(), c, r, p, p.Digest, testNow, ex, link); e == nil || len(ex.events) != 0 {
		t.Fatal("state symlink followed")
	}
	if os.WriteFile(filepath.Join(dir, "execution.lock"), []byte("operator review required"), 0600) != nil {
		t.Fatal("setup lock")
	}
	if _, e := Reconcile(context.Background(), c, r, p, p.Digest, testNow, ex, dir); e != ErrReplay || len(ex.events) != 0 {
		t.Fatal("lock ignored")
	}
}

func TestReplacementCannotLeakThroughFormatting(t *testing.T) {
	r := &Replacement{value: []byte("FAKE_SECRET_MEMORY_CANARY")}
	outputs := []string{fmt.Sprint(r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r), fmt.Sprintf("%+v", *r)}
	b, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	outputs = append(outputs, string(b))
	for _, out := range outputs {
		if strings.Contains(out, "FAKE_SECRET_MEMORY_CANARY") || strings.Contains(out, "70 65 75 69") {
			t.Fatal("opaque replacement formatting leaked material")
		}
	}
}
