package credgraph

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
func digest(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func sortSnapshot(s *Snapshot) {
	sort.Slice(s.Secrets, func(i, j int) bool { return s.Secrets[i].Location < s.Secrets[j].Location })
	sort.Slice(s.Credentials, func(i, j int) bool { return s.Credentials[i].Credential < s.Credentials[j].Credential })
}
func Discover(ctx context.Context, c Config, p Reader) (Report, error) {
	var r Report
	g, files, e := scan(c)
	if e != nil {
		return r, e
	}
	s, e := p.Snapshot(ctx, c)
	if e != nil {
		return r, e
	}
	if e = validateSnapshot(c, s); e != nil {
		return r, e
	}
	sortSnapshot(&s)
	nodes := map[string]string{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n.Kind
	}
	for _, cred := range c.Credentials {
		nodes["credential:"+cred.ID] = "credential_identity"
		nodes["issuer:"+cred.Issuer] = "issuer"
		g.Edges = append(g.Edges, Edge{"issuer:" + cred.Issuer, "credential:" + cred.ID, "issues", []Evidence{{Kind: "registration", Source: "configuration", Detail: cred.Kind}}})
	}
	for _, secret := range s.Secrets {
		nodes["secret:"+secret.Location] = "secret_location"
	}
	for _, b := range c.Bindings {
		nodes["secret:"+b.Location()] = "secret_location"
		g.Edges = append(g.Edges, Edge{"credential:" + b.Credential, "secret:" + b.Location(), "registered_at", []Evidence{{Kind: "registration", Source: "configuration", Detail: "operator_asserted_binding_not_value_verified"}}})
	}
	for _, d := range g.Dependencies {
		wf, job := "workflow:"+d.Workflow, "job:"+d.Workflow+"/"+d.Job
		nodes[wf] = "workflow"
		nodes[job] = "job"
		nodes[d.Consumer] = "consuming_resource"
		g.Edges = append(g.Edges, Edge{wf, job, "contains", d.Evidence}, Edge{job, d.Consumer, "contains", d.Evidence})
		if d.SecretLocation != "" {
			sid := "secret:" + d.SecretLocation
			nodes[sid] = "secret_location"
			g.Edges = append(g.Edges, Edge{sid, d.Consumer, "consumed_by", d.Evidence})
		}
		aid := "action:" + d.ID + ":" + d.Action
		nodes[aid] = "api_action"
		g.Edges = append(g.Edges, Edge{d.Consumer, aid, "invokes", d.Evidence})
		if d.Target != "" {
			tid := "target:" + d.Target
			nodes[tid] = "target"
			g.Edges = append(g.Edges, Edge{aid, tid, "targets", d.Evidence})
		}
		for _, p := range d.Required {
			pid := "permission:" + p.Target + ":" + p.Name + ":" + p.Level
			nodes[pid] = "required_permission"
			g.Edges = append(g.Edges, Edge{aid, pid, "requires", d.Evidence})
		}
	}
	for _, edge := range g.Edges {
		if nodes[edge.From] == "" {
			nodes[edge.From] = "consumer"
		}
		if nodes[edge.To] == "" {
			nodes[edge.To] = "workflow"
		}
	}
	g.Nodes = nil
	for _, id := range sortedKeys(nodes) {
		g.Nodes = append(g.Nodes, Node{id, nodes[id]})
	}
	r.Graph = g
	r.Snapshot = s
	// Hash raw workflow bytes without retaining them. Literal script contents never enter graph/report.
	r.SourceDigest = digest(struct {
		Config   Config
		Files    map[string][]byte
		Snapshot Snapshot
	}{c, files, s})
	return r, nil
}
func Inspect(ctx context.Context, c Config, p Reader, now time.Time) (Report, error) {
	r, e := Discover(ctx, c, p)
	if e != nil {
		return r, e
	}
	r.Findings = Audit(c, r.Graph, r.Snapshot, now)
	return r, nil
}
