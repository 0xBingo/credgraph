package credgraph

import (
	"errors"
	"sort"
	"time"
)

type Operation string

const Rotate Operation = "rotate"
const Manual Operation = "manual"

type Action struct {
	Operation      Operation    `json:"operation"`
	Credential     string       `json:"credential"`
	Reason         string       `json:"reason"`
	Targets        []string     `json:"targets"`
	Grants         []Permission `json:"grants,omitempty"`
	Requirements   []Permission `json:"inferred_requirements,omitempty"`
	ProposedGrants []Permission `json:"proposed_grants,omitempty"`
	Evidence       []Evidence   `json:"evidence"`
	Consumers      []string     `json:"consumers"`
	Locations      []string     `json:"locations"`
	Steps          []string     `json:"steps"`
}
type Plan struct {
	Version      int       `json:"version"`
	Provider     string    `json:"provider"`
	SourceDigest string    `json:"source_digest"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Credential   string    `json:"credential,omitempty"`
	Rotation     bool      `json:"rotation"`
	Actions      []Action  `json:"actions"`
	Verification []string  `json:"verification"`
	Digest       string    `json:"digest"`
}

var ErrPolicy = errors.New("plan denied: require exact approval, fresh complete evidence, unchanged inputs, allowed targets, supported operations and no self-escalation")

func planDigest(p Plan) string { p.Digest = ""; return digest(p) }
func allowed(c Config, target string) bool {
	for _, v := range c.Policy.AllowedTargets {
		if v == target {
			return true
		}
	}
	return false
}
func BuildPlan(c Config, r Report, credential string, rotate bool, now time.Time) (Plan, error) {
	p := Plan{Version: 1, Provider: c.Provider, SourceDigest: r.SourceDigest, CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(time.Hour), Credential: credential, Rotation: rotate, Actions: []Action{}, Verification: []string{
		"Review every action, binding, target, inferred requirement and evidence timestamp.",
		"For real GitHub credentials prefer short-lived GitHub App credentials; use workload federation for supported external services. Personal PAT creation is human-assisted.",
		"Use SecretZero or ESO for supported secure distribution; do not put values in Git, CLI arguments or reports.",
		"Verify every consumer with authorized telemetry before revocation. No workflow execution or write probe occurs during audit.",
		"GHCR: inspect package settings > Manage Actions access independently; unsupported changes stay manual.",
	}}
	if credential != "" && registered(c, credential).ID == "" {
		return p, ErrInput
	}
	if rotate {
		if credential == "" {
			return p, ErrInput
		}
		a := rotationAction(c, r, credential, now)
		p.Actions = append(p.Actions, a)
	} else {
		seen := map[string]bool{}
		for _, f := range r.Findings {
			if f.Status == OK || (credential != "" && f.Credential != credential) {
				continue
			}
			key := f.Credential + ":" + string(f.Status)
			if seen[key] {
				continue
			}
			seen[key] = true
			reason := "resolve_unknown_dependency"
			steps := []string{"Inspect evidence and register missing bindings without reading stored values.", "Obtain authorized provider metadata; re-run audit before any change."}
			switch f.Status {
			case Missing:
				reason = "create_credential_or_location"
				steps = []string{"Confirm the consumer and destination, then request least-privilege GitHub App credentials or human-assisted PAT creation.", "Distribute through an existing supported secret manager, SecretZero or ESO; verify consumers manually."}
			case Overprivileged:
				reason = "review_scope_reduction"
				steps = []string{"Review static, unresolved and external consumers and observed usage before reducing any grant.", "Prepare a replacement scoped to verified requirements using the existing lifecycle tool; verify consumers before revocation."}
			case Expired, Expiring:
				reason = "review_rotation"
			case Insufficient:
				reason = "diagnose_identity_or_access_boundary"
				steps = []string{f.Message, "Keep identity validity, repository grants and package Actions access as separate checks; unsupported repairs are manual."}
			case UnusedCandidate:
				reason = "review_unused_candidate"
				steps = []string{"Check external consumers and complete usage retention; static absence never authorizes revocation."}
			}
			a := manualAction(c, r, f)
			a.Operation = Manual
			a.Reason = reason
			a.Steps = steps
			p.Actions = append(p.Actions, a)
		}
	}
	p.Digest = planDigest(p)
	return p, nil
}

func manualAction(c Config, r Report, f Finding) Action {
	a := Action{Credential: f.Credential, Evidence: []Evidence{}}
	targets, consumers, locations := map[string]bool{}, map[string]bool{}, map[string]bool{}
	reqs := map[string]Permission{}
	for _, d := range r.Graph.Dependencies {
		if (f.Credential != "" && d.Credential == f.Credential) || (f.Dependency != "" && d.ID == f.Dependency) {
			if d.Target != "" {
				targets[d.Target] = true
			}
			consumers[d.Consumer] = true
			if d.SecretLocation != "" {
				locations[d.SecretLocation] = true
			}
			for _, p := range d.Required {
				key := p.Target + ":" + p.Name
				if rank(p.Level) > rank(reqs[key].Level) {
					reqs[key] = p
				}
			}
		}
	}
	for _, b := range c.Bindings {
		if b.Credential == f.Credential {
			locations[b.Location()] = true
		}
	}
	if m, ok := metadata(r.Snapshot, f.Credential); ok {
		a.Grants = append([]Permission{}, m.Grants...)
		for _, p := range m.Grants {
			targets[p.Target] = true
		}
	}
	for _, key := range sortedKeys(reqs) {
		a.Requirements = append(a.Requirements, reqs[key])
	}
	if f.Status == Overprivileged || f.Status == Missing {
		a.ProposedGrants = append([]Permission{}, a.Requirements...)
	}
	for _, finding := range r.Findings {
		if finding.Credential == f.Credential && finding.Status == f.Status {
			a.Evidence = append(a.Evidence, finding.Evidence...)
		}
	}
	a.Targets = sortedKeys(targets)
	a.Consumers = sortedKeys(consumers)
	a.Locations = sortedKeys(locations)
	return a
}
func rotationAction(c Config, r Report, id string, now time.Time) Action {
	a := Action{Operation: Manual, Credential: id, Reason: "rotation_requires_manual_review", Targets: []string{}, Consumers: []string{}, Locations: []string{}, Steps: []string{"Generate replacement through a supported lifecycle tool or human-assisted PAT creation.", "Distribute securely to every registered location.", "Verify all consumers before revoking the old credential under approval policy."}}
	cred := registered(c, id)
	m, ok := metadata(r.Snapshot, id)
	ready := c.Provider == "synthetic" && cred.ID != "" && cred.Kind != "github_token" && id != c.Policy.ControllerCredential && r.Snapshot.Complete && len(r.Graph.Issues) == 0 && len(r.Snapshot.Issues) == 0 && ok && fresh(m.VerifiedAt, now, c) && m.GrantsKnown && m.Validity == "valid"
	if !m.ExpiresAt.IsZero() && !m.ExpiresAt.After(now) {
		ready = false
	}
	targets, consumers, locations := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, b := range c.Bindings {
		if b.Credential == id {
			locations[b.Location()] = true
			permitted := false
			for _, loc := range c.Policy.AllowedSecretLocations {
				if loc == b.Location() {
					permitted = true
				}
			}
			if !permitted {
				ready = false
			}
		}
	}
	for _, d := range r.Graph.Dependencies {
		if d.Credential == id {
			a.Evidence = append(a.Evidence, d.Evidence...)
			a.Requirements = append(a.Requirements, d.Required...)
			consumers[d.Consumer] = true
			targets[d.Target] = true
			if d.Action == "UNKNOWN" || d.SecretLocation == "" {
				ready = false
			}
		}
	}
	for _, f := range r.Findings {
		if f.Credential == id && f.Status != OK && f.Status != Overprivileged && f.Status != Expiring {
			ready = false
		}
	}
	if len(consumers) == 0 || len(locations) == 0 {
		ready = false
	}
	for _, b := range c.Bindings {
		if b.Credential != id {
			continue
		}
		present := false
		for _, sec := range r.Snapshot.Secrets {
			if sec.Location == b.Location() && sec.Present && fresh(sec.At, now, c) {
				present = true
			}
		}
		if !present {
			ready = false
		}
	}
	for _, grant := range m.Grants {
		targets[grant.Target] = true
		if !allowed(c, grant.Target) {
			ready = false
		}
	}
	for target := range targets {
		if !allowed(c, target) {
			ready = false
		}
	}
	a.Targets = sortedKeys(targets)
	a.Consumers = sortedKeys(consumers)
	a.Locations = sortedKeys(locations)
	a.Grants = append([]Permission{}, m.Grants...)
	a.Evidence = append(a.Evidence, Evidence{Kind: "provider_metadata", Source: id, Detail: "exact_grants_preserved_no_scope_change", At: m.VerifiedAt})
	sort.Slice(a.Grants, func(i, j int) bool { return digest(a.Grants[i]) < digest(a.Grants[j]) })
	if ready {
		a.Operation = Rotate
		a.Reason = "synthetic_rotation_preserves_exact_grants"
		a.Steps = []string{"generate_replacement", "distribute_all_locations", "verify_all_consumers", "revoke_old_after_verified"}
	}
	return a
}
func ValidatePlan(c Config, r Report, p Plan, approval string, now time.Time) error {
	if p.Version != 1 || p.Digest != planDigest(p) || approval != p.Digest || p.Provider != "synthetic" || c.Provider != "synthetic" || p.SourceDigest != r.SourceDigest || now.Before(p.CreatedAt) || !now.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.CreatedAt) != time.Hour {
		return ErrPolicy
	}
	expected, e := BuildPlan(c, r, p.Credential, p.Rotation, p.CreatedAt)
	if e != nil || expected.Digest != p.Digest {
		return ErrPolicy
	}
	if len(p.Actions) != 1 || p.Actions[0].Operation != Rotate {
		return ErrPolicy
	}
	// Re-evaluate freshness at execution time as well as plan creation time.
	if rotationAction(c, r, p.Credential, now).Operation != Rotate {
		return ErrPolicy
	}
	return nil
}
