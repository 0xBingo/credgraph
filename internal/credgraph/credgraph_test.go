package credgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)

func fixture(t *testing.T, name string) (Config, Report) {
	t.Helper()
	c, e := LoadConfig("../../examples/demo/" + name)
	if e != nil {
		t.Fatal(e)
	}
	r, e := Inspect(context.Background(), c, SyntheticReader{}, testNow)
	if e != nil {
		t.Fatal(e)
	}
	return c, r
}
func hasCode(r Report, code, id string) bool {
	for _, f := range r.Findings {
		if f.Code == code && f.Credential == id {
			return true
		}
	}
	return false
}
func copyFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	e := filepath.WalkDir("../../examples/demo", func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		rel, e := filepath.Rel("../../examples/demo", path)
		if e != nil {
			return e
		}
		dest := filepath.Join(root, rel)
		if d.IsDir() {
			return os.MkdirAll(dest, 0700)
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		return os.WriteFile(dest, b, 0600)
	})
	if e != nil {
		t.Fatal(e)
	}
	return root
}
func fileState(t *testing.T, root string) string {
	t.Helper()
	m := map[string]any{}
	e := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		b := []byte{}
		if !d.IsDir() {
			b, e = os.ReadFile(p)
			if e != nil {
				return e
			}
		}
		m[p] = struct {
			Data     []byte
			Mode     fs.FileMode
			Modified time.Time
		}{b, st.Mode(), st.ModTime()}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return digest(m)
}

func TestMotivatingDiagnosesAndAllStatuses(t *testing.T) {
	_, r := fixture(t, "credgraph.yaml")
	statuses := map[Status]bool{}
	for _, f := range r.Findings {
		statuses[f.Status] = true
		if len(f.Evidence) == 0 {
			t.Errorf("finding lacks evidence: %s", f.Code)
		}
	}
	for _, status := range []Status{OK, Overprivileged, Insufficient, Missing, Expiring, Expired, UnusedCandidate, Unknown} {
		if !statuses[status] {
			t.Errorf("missing fixture status %s", status)
		}
	}
	for _, pair := range [][2]string{{"INVALID_CREDENTIAL", "infra-invalid"}, {"GHCR_ACTIONS_ACCESS_MISSING", "infra-publisher"}, {"SECRET_MISSING", "infra-missing"}, {"PERMISSION_MISSING", "infra-narrow"}, {"BINDING_UNKNOWN", ""}, {"NO_STATIC_CONSUMERS", "dormant"}} {
		if !hasCode(r, pair[0], pair[1]) {
			t.Errorf("missing %v", pair)
		}
	}
	if hasCode(r, "GHCR_ACTIONS_ACCESS_MISSING", "infra-invalid") || hasCode(r, "INVALID_CREDENTIAL", "infra-publisher") {
		t.Fatal("identity and package diagnoses conflated")
	}
	for _, d := range r.Graph.Dependencies {
		if d.Action == "repository_dispatch" {
			if len(d.Required) != 1 || d.Required[0].Name != "contents" || d.Required[0].Level != "write" || d.Required[0].Target != "credgraph-demo/infra" {
				t.Fatal("wrong dispatch requirement")
			}
		}
	}
	kinds := map[string]bool{}
	for _, n := range r.Graph.Nodes {
		kinds[n.Kind] = true
	}
	for _, kind := range []string{"credential_identity", "secret_location", "workflow", "job", "consuming_resource", "api_action", "target", "required_permission", "issuer"} {
		if !kinds[kind] {
			t.Errorf("missing graph node kind %s", kind)
		}
	}
}
func TestAuditAndCLIHaveNoFilesystemWrites(t *testing.T) {
	root := copyFixture(t)
	before := fileState(t, root)
	c, e := LoadConfig(filepath.Join(root, "credgraph.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := Discover(context.Background(), c, SyntheticReader{})
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 3; i++ {
		_ = Audit(c, r.Graph, r.Snapshot, testNow)
	}
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), []string{"audit", "--dry-run", "--config", filepath.Join(root, "credgraph.yaml")}, &out, &errOut); code != 0 {
		t.Fatalf("audit failed: %s", errOut.String())
	}
	if after := fileState(t, root); before != after {
		t.Fatal("audit mutated input files or created state")
	}
	if code := Run(context.Background(), []string{"audit", "--config", filepath.Join(root, "credgraph.yaml")}, io.Discard, io.Discard); code != 2 {
		t.Fatal("audit accepted missing dry-run")
	}
}
func TestUnverifiedGrantsAndExpiryAreUnknown(t *testing.T) {
	c, r := fixture(t, "rotation.yaml")
	r.Snapshot.Credentials[0].GrantsKnown = false
	r.Snapshot.Credentials[0].Validity = "unknown"
	r.Findings = Audit(c, r.Graph, r.Snapshot, testNow)
	if !hasCode(r, "GRANTS_UNVERIFIED", "infra-rotatable") || hasCode(r, "PERMISSION_MISSING", "infra-rotatable") || hasCode(r, "REQUIREMENTS_COVERED", "infra-rotatable") {
		t.Fatal("unknown grants treated as verified")
	}
	r.Snapshot.Credentials[0].VerifiedAt = testNow.Add(-48 * time.Hour)
	r.Snapshot.Credentials[0].ExpiresAt = testNow.Add(-time.Hour)
	r.Findings = Audit(c, r.Graph, r.Snapshot, testNow)
	if !hasCode(r, "CREDENTIAL_METADATA_UNVERIFIED", "infra-rotatable") || hasCode(r, "CREDENTIAL_EXPIRED", "infra-rotatable") {
		t.Fatal("stale metadata accepted")
	}
}
func TestBindingsReusableAndOpaqueScripts(t *testing.T) {
	_, r := fixture(t, "credgraph.yaml")
	found := false
	for _, d := range r.Graph.Dependencies {
		if strings.Contains(d.Consumer, "/calls/") && d.Action == "repository_dispatch" {
			found = true
			if d.Credential != "infra-broad" || !strings.HasSuffix(d.SecretLocation, "/REPO_INFRA_TOKEN") {
				t.Fatal("caller binding not propagated")
			}
		}
		if strings.Contains(d.SecretLocation, "UNREGISTERED_TOKEN") && d.Credential != "" {
			t.Fatal("guessed identity from secret name")
		}
	}
	if !found {
		t.Fatal("reusable workflow not traversed")
	}
	root := copyFixture(t)
	p := filepath.Join(root, "repos/rotation/.github/workflows/dispatch.yaml")
	canary := "FAKE_SECRET_CANARY_do_not_report_12345"
	b := []byte("on: workflow_dispatch\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo " + canary + "\n          echo '${{ secrets[inputs.key] }}'\n")
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := LoadConfig(filepath.Join(root, "rotation.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	r, e = Inspect(context.Background(), c, SyntheticReader{}, testNow)
	if e != nil {
		t.Fatal(e)
	}
	output, _ := json.Marshal(r)
	if bytes.Contains(output, []byte(canary)) {
		t.Fatal("raw script value escaped to report")
	}
	if len(r.Graph.Issues) < 2 {
		t.Fatal("dynamic reference/script did not become UNKNOWN")
	}
	plan, e := BuildPlan(c, r, "infra-rotatable", true, testNow)
	if e != nil || plan.Actions[0].Operation != Manual {
		t.Fatal("opaque script permitted rotation")
	}
}
func TestWorkflowAliasesDuplicatesCyclesAndSymlinks(t *testing.T) {
	for name, body := range map[string]string{
		"alias":     "on: workflow_dispatch\nx: &x [*x]\njobs: {}\n",
		"duplicate": "on: workflow_dispatch\njobs: {}\njobs: {}\n",
		"cycle":     "on: workflow_dispatch\njobs:\n  loop:\n    uses: ./.github/workflows/dispatch.yaml\n",
		"documents": "on: workflow_dispatch\njobs: {}\n---\njobs: {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := copyFixture(t)
			p := filepath.Join(root, "repos/rotation/.github/workflows/dispatch.yaml")
			if os.WriteFile(p, []byte(body), 0600) != nil {
				t.Fatal("write fixture")
			}
			c, e := LoadConfig(filepath.Join(root, "rotation.yaml"))
			if e != nil {
				t.Fatal(e)
			}
			r, e := Inspect(context.Background(), c, SyntheticReader{}, testNow)
			if e != nil {
				t.Fatal(e)
			}
			if len(r.Graph.Issues) == 0 {
				t.Fatal("unresolved YAML accepted")
			}
		})
	}
	root := copyFixture(t)
	p := filepath.Join(root, "repos/rotation/.github/workflows/dispatch.yaml")
	if os.Remove(p) != nil || os.Symlink("/etc/passwd", p) != nil {
		t.Fatal("symlink setup")
	}
	c, e := LoadConfig(filepath.Join(root, "rotation.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Discover(context.Background(), c, SyntheticReader{}); e == nil {
		t.Fatal("followed symlink")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestGitHubAuditOnlyGETsMetadataAndDoesNotMatchByName(t *testing.T) {
	c, r := fixture(t, "rotation.yaml")
	c.Provider = "github"
	c.Credentials[0].Kind = "pat"
	c.Credentials[0].TokenID = 987
	requests := []string{}
	token := "FAKE_API_AUTH_canary"
	g := NewGitHubReader(token)
	g.now = func() time.Time { return testNow }
	g.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Host != "api.github.com" || req.Body != nil {
			t.Fatal("non-read metadata request")
		}
		if req.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("authentication not isolated")
		}
		requests = append(requests, req.URL.Path)
		body := ""
		switch req.URL.Path {
		case "/repos/credgraph-demo/blog/actions/secrets":
			body = `{"total_count":1,"secrets":[{"name":"REPO_INFRA_TOKEN","value":"FAKE_REMOTE_VALUE_never_decode"}]}`
		case "/orgs/credgraph-demo/personal-access-tokens":
			body = `[{"id":42,"token_id":987,"token_name":"FAKE_TOKEN_NAME_never_decode","repository_selection":"selected","permissions":{"repository":{"contents":"write"}},"token_expires_at":"2027-03-30T12:00:00Z"}]`
		case "/orgs/credgraph-demo/personal-access-tokens/42/repositories":
			body = `[{"full_name":"credgraph-demo/infra"}]`
		default:
			t.Fatalf("unexpected API endpoint %s", req.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	s, e := g.Snapshot(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	r.Snapshot = s
	r.Findings = Audit(c, r.Graph, s, testNow)
	if len(requests) != 3 || len(s.Credentials) != 1 || s.Credentials[0].Validity != "unknown" || !s.Credentials[0].GrantsKnown {
		t.Fatal("wrong metadata semantics")
	}
	b, _ := json.Marshal(r)
	for _, secret := range []string{token, "FAKE_REMOTE_VALUE_never_decode", "FAKE_TOKEN_NAME_never_decode"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("API value escaped to output")
		}
	}
	// An unregistered token ID is not associated by secret name or token_name.
	c.Credentials[0].TokenID = 0
	s, e = g.Snapshot(context.Background(), c)
	if e != nil || len(s.Credentials) != 0 {
		t.Fatal("inferred token identity")
	}
}
func TestGitHubPartialHTTPFailureIsUnknownAndSanitized(t *testing.T) {
	c, r := fixture(t, "rotation.yaml")
	c.Provider = "github"
	g := NewGitHubReader("")
	g.now = func() time.Time { return testNow }
	g.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" {
			t.Fatal("write attempted")
		}
		return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader("FAKE_SECRET_IN_ERROR")), Header: make(http.Header)}, nil
	})
	s, e := g.Snapshot(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if s.Complete {
		t.Fatal("partial result claimed complete")
	}
	r.Snapshot = s
	r.Findings = Audit(c, r.Graph, s, testNow)
	if !hasCode(r, "PARTIAL_INVENTORY", "") || hasCode(r, "SECRET_MISSING", "infra-rotatable") {
		t.Fatal("absence conflated with missing")
	}
	b, _ := json.Marshal(r)
	if bytes.Contains(b, []byte("FAKE_SECRET_IN_ERROR")) {
		t.Fatal("error body leaked")
	}
}
func TestSecretBearingMetadataFieldsRejectedWithoutEcho(t *testing.T) {
	root := copyFixture(t)
	p := filepath.Join(root, "rotation.yaml")
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	var raw map[string]any
	if json.Unmarshal(b, &raw) != nil {
		t.Fatal("fixture")
	}
	raw["secret_value"] = "FAKE_INPUT_CANARY"
	b, _ = json.Marshal(raw)
	if os.WriteFile(p, b, 0600) != nil {
		t.Fatal("fixture write")
	}
	var out, errOut bytes.Buffer
	if Run(context.Background(), []string{"audit", "--dry-run", "--config", p}, &out, &errOut) != 2 {
		t.Fatal("secret-bearing input accepted")
	}
	if strings.Contains(errOut.String()+out.String(), "FAKE_INPUT_CANARY") {
		t.Fatal("input reflected")
	}
}

func TestReferencesInOtherInputsAndUncalledReusableAreUnknown(t *testing.T) {
	root := copyFixture(t)
	p := filepath.Join(root, "repos/rotation/.github/workflows/dispatch.yaml")
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	b = bytes.ReplaceAll(b, []byte("event-type: rebuild-blog"), []byte("event-type: ${{ secrets.SECONDARY_TOKEN }}"))
	if os.WriteFile(p, b, 0600) != nil {
		t.Fatal("fixture")
	}
	uncalled := `on:
  workflow_call:
    secrets:
      CALLER_TOKEN:
        required: true
jobs:
  dispatch:
    runs-on: ubuntu-latest
    steps:
      - uses: peter-evans/repository-dispatch@v3
        with:
          token: ${{ secrets.CALLER_TOKEN }}
          repository: credgraph-demo/infra
`
	if os.WriteFile(filepath.Join(filepath.Dir(p), "uncalled.yaml"), []byte(uncalled), 0600) != nil {
		t.Fatal("fixture")
	}
	c, e := LoadConfig(filepath.Join(root, "rotation.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := Inspect(context.Background(), c, SyntheticReader{}, testNow)
	if e != nil {
		t.Fatal(e)
	}
	extra, unbound := false, false
	for _, d := range r.Graph.Dependencies {
		if strings.HasSuffix(d.SecretLocation, "/SECONDARY_TOKEN") && d.Action == "UNKNOWN" {
			extra = true
		}
		if strings.HasSuffix(d.Workflow, "/uncalled.yaml") && d.Credential == "" {
			unbound = true
		}
	}
	if !extra || !unbound {
		t.Fatal("missed references outside recognized token fields or an uncalled reusable workflow")
	}
}

func TestManualPlansContainEvidenceAndConcreteCandidateGrants(t *testing.T) {
	c, r := fixture(t, "credgraph.yaml")
	p, e := BuildPlan(c, r, "infra-broad", false, testNow)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, a := range p.Actions {
		if a.Reason != "review_scope_reduction" {
			continue
		}
		found = true
		if a.Operation != Manual || len(a.Evidence) == 0 || len(a.Consumers) == 0 || len(a.Locations) == 0 || len(a.ProposedGrants) != 1 || a.ProposedGrants[0] != (Permission{"credgraph-demo/infra", "contents", "write"}) {
			t.Fatalf("incomplete manual proposal: %+v", a)
		}
	}
	if !found {
		t.Fatal("no scope reduction proposal")
	}
	if ValidatePlan(c, r, p, p.Digest, testNow) == nil {
		t.Fatal("manual scope reduction became executable")
	}
}
