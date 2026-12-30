package credgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const usage = `CredGraph — credential dependencies and least-privilege evidence

  credgraph discover [--config credgraph.yaml]
  credgraph audit --dry-run [--config credgraph.yaml] [--fail-on-findings]
  credgraph explain <credential> [--config credgraph.yaml]
  credgraph plan [--credential ID] [--rotate] [--config credgraph.yaml]
  credgraph reconcile --plan FILE --approve SHA256 --state-dir DIR [--config credgraph.yaml]

All reports and plans are metadata-only JSON on stdout. Review a plan file before
passing its exact digest as approval. Only the synthetic provider can execute.
--agent emits the same constrained explanation/plan; no LLM or shell is invoked.
GitHub API auth: CREDGRAPH_GITHUB_TOKEN environment variable (never a CLI argument).
`

// Run returns an exit code. Audit/discover/explain/plan never create output files.
func Run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(out, usage)
		return 0
	}
	cmd := args[0]
	switch cmd {
	case "discover", "audit", "explain", "plan", "reconcile":
	default:
		fmt.Fprintln(errOut, "unknown command; use credgraph help")
		return 2
	}
	credentialArg := ""
	rest := args[1:]
	if cmd == "explain" && len(rest) > 0 && ident.MatchString(rest[0]) {
		credentialArg = rest[0]
		rest = rest[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "credgraph.yaml", "")
	agent := fs.Bool("agent", false, "")
	var dry, failOn, rotate bool
	var credential, planFile, approval, stateDir, failure string
	if cmd == "audit" {
		fs.BoolVar(&dry, "dry-run", false, "")
		fs.BoolVar(&failOn, "fail-on-findings", false, "")
	}
	if cmd == "plan" {
		fs.StringVar(&credential, "credential", "", "")
		fs.BoolVar(&rotate, "rotate", false, "")
	}
	if cmd == "reconcile" {
		fs.StringVar(&planFile, "plan", "", "")
		fs.StringVar(&approval, "approve", "", "")
		fs.StringVar(&stateDir, "state-dir", ".credgraph", "")
		fs.StringVar(&failure, "simulate-failure", "", "")
	}
	if fs.Parse(rest) != nil || fs.NArg() != 0 {
		fmt.Fprintln(errOut, "invalid arguments; use credgraph help (never pass secret values)")
		return 2
	}
	if cmd == "audit" && !dry {
		fmt.Fprintln(errOut, "audit requires --dry-run; audit has no write mode")
		return 2
	}
	if *agent && cmd != "explain" && cmd != "plan" {
		fmt.Fprintln(errOut, "--agent is limited to explain and plan")
		return 2
	}
	if cmd == "explain" && credentialArg == "" {
		fmt.Fprintln(errOut, "explain requires a registered credential ID")
		return 2
	}
	if cmd == "reconcile" && (planFile == "" || len(approval) != 64) {
		fmt.Fprintln(errOut, "reconcile requires a reviewed --plan and exact --approve digest")
		return 2
	}
	switch failure {
	case "", "generate", "distribute", "verify", "revoke":
	default:
		fmt.Fprintln(errOut, "invalid failure stage")
		return 2
	}
	c, e := LoadConfig(*config)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	if cmd == "reconcile" && c.Provider != "synthetic" {
		fmt.Fprintln(errOut, "reconcile supports the synthetic provider only; real provider operations remain manual")
		return 2
	}
	var reader Reader = SyntheticReader{}
	if c.Provider == "github" {
		reader = NewGitHubReader(os.Getenv("CREDGRAPH_GITHUB_TOKEN"))
	}
	now := time.Now().UTC()
	r, e := Inspect(ctx, c, reader, now)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	print := func(v any) int {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if enc.Encode(v) != nil {
			fmt.Fprintln(errOut, "unable to write metadata output")
			return 2
		}
		return 0
	}
	switch cmd {
	case "discover":
		r.Findings = nil
		return print(r)
	case "audit":
		if code := print(r); code != 0 {
			return code
		}
		if failOn {
			for _, f := range r.Findings {
				if f.Status != OK {
					return 1
				}
			}
		}
		return 0
	case "explain":
		cred := registered(c, credentialArg)
		if cred.ID == "" {
			fmt.Fprintln(errOut, "credential is not registered")
			return 2
		}
		deps := []Dependency{}
		findings := []Finding{}
		bindings := []Binding{}
		for _, d := range r.Graph.Dependencies {
			if d.Credential == cred.ID {
				deps = append(deps, d)
			}
		}
		for _, f := range r.Findings {
			if f.Credential == cred.ID || f.Credential == "" {
				findings = append(findings, f)
			}
		}
		for _, b := range c.Bindings {
			if b.Credential == cred.ID {
				bindings = append(bindings, b)
			}
		}
		m, known := metadata(r.Snapshot, cred.ID)
		return print(struct {
			Credential Credential         `json:"credential"`
			Bindings   []Binding          `json:"registered_bindings"`
			Consumers  []Dependency       `json:"consumers"`
			Metadata   CredentialMetadata `json:"provider_metadata"`
			Known      bool               `json:"metadata_available"`
			Findings   []Finding          `json:"findings"`
		}{cred, bindings, deps, m, known, findings})
	case "plan":
		p, e := BuildPlan(c, r, credential, rotate, now)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		return print(p)
	case "reconcile":
		b, e := readRegular(planFile, 4<<20)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		var p Plan
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&p) != nil {
			fmt.Fprintln(errOut, ErrInput)
			return 2
		}
		var extra any
		if dec.Decode(&extra) != io.EOF {
			fmt.Fprintln(errOut, ErrInput)
			return 2
		}
		j, e := Reconcile(ctx, c, r, p, approval, now, NewSyntheticExecutor(failure), stateDir)
		if e != nil {
			if j.Status != "denied" {
				_ = print(j)
			}
			fmt.Fprintln(errOut, e)
			return 2
		}
		return print(j)
	}
	return 2
}
