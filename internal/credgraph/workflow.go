package credgraph

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var refPattern = regexp.MustCompile(`secrets(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\])`)
var exactRef = regexp.MustCompile(`^\$\{\{\s*(secrets(?:\.[A-Za-z_][A-Za-z0-9_]*|\[['"][A-Za-z_][A-Za-z0-9_]*['"]\])|github\.token)\s*\}\}$`)
var workflowName = regexp.MustCompile(`^[A-Za-z0-9_.-]+\.ya?ml$`)
var pinnedAction = regexp.MustCompile(`^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+$`)

type scanner struct {
	c       Config
	g       Graph
	files   map[string][]byte
	active  map[string]bool
	visited map[string]bool
}
type workflow struct {
	name string
	root *yaml.Node
}
type reference struct{ name, location, credential string }

func scan(c Config) (Graph, map[string][]byte, error) {
	s := scanner{c: c, files: map[string][]byte{}, active: map[string]bool{}, visited: map[string]bool{}}
	for _, r := range c.Repositories {
		root, e := localPath(c.Root, r.Path)
		if e != nil {
			return s.g, nil, e
		}
		dir, e := localPath(root, ".github/workflows")
		if e != nil {
			s.issue(r.Name, "workflows_unavailable")
			continue
		}
		entries, e := os.ReadDir(dir)
		if e != nil {
			return s.g, nil, ErrInput
		}
		workflows := map[string]workflow{}
		for _, entry := range entries {
			if entry.IsDir() || !workflowName.MatchString(entry.Name()) {
				continue
			}
			b, e := readRegular(filepath.Join(dir, entry.Name()), 1<<20)
			if e != nil {
				return s.g, nil, e
			}
			key := r.Name + "/.github/workflows/" + entry.Name()
			s.files[key] = b
			var n yaml.Node
			if decodeYAML(b, &n) != nil || len(n.Content) != 1 || !validTree(&n, 0) {
				s.issue(key, "workflow_yaml_unsupported")
				continue
			}
			workflows[entry.Name()] = workflow{entry.Name(), n.Content[0]}
		}
		keys := make([]string, 0, len(workflows))
		for k := range workflows {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			w := workflows[k]
			if lookup(lookup(w.root, "on"), "workflow_call") != nil {
				continue
			}
			s.walkWorkflow(r, w, workflows, nil, "", 0)
		}
		// Reusable definitions are inventoried even if no statically resolvable caller exists.
		for _, k := range keys {
			key := r.Name + "/.github/workflows/" + k
			if !s.visited[key] {
				s.issue(key, "reusable_call_context_unknown")
				s.walkWorkflow(r, workflows[k], workflows, map[string]reference{}, "", 0)
			}
			s.g.Nodes = append(s.g.Nodes, Node{"workflow:" + key, "workflow"})
		}
	}
	return s.g, s.files, nil
}
func validTree(n *yaml.Node, depth int) bool {
	if depth > 80 || n.Kind == yaml.AliasNode || n.Tag == "!!merge" {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || seen[key.Value] {
				return false
			}
			seen[key.Value] = true
		}
	}
	for _, v := range n.Content {
		if !validTree(v, depth+1) {
			return false
		}
	}
	return true
}
func lookup(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
func scalar(n *yaml.Node) string {
	if n != nil && n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return ""
}
func field(n *yaml.Node, key string) string { return scalar(lookup(n, key)) }
func (s *scanner) issue(source, code string) {
	s.g.Issues = append(s.g.Issues, Evidence{Kind: "unresolved", Source: source, Detail: code})
}
func (s *scanner) resolve(repo, env, name string, args map[string]reference) reference {
	if v, ok := args[name]; ok {
		return v
	}
	if args != nil && name != "GITHUB_TOKEN" {
		return reference{name: name}
	}
	return reference{name, location(repo, env, name), binding(s.c, repo, env, name)}
}
func (s *scanner) exact(n *yaml.Node, repo, env string, args map[string]reference) (reference, bool) {
	v := strings.TrimSpace(scalar(n))
	if !exactRef.MatchString(v) {
		return reference{}, false
	}
	name := "GITHUB_TOKEN"
	if m := refPattern.FindStringSubmatch(v); m != nil {
		name = m[1] + m[2]
	}
	return s.resolve(repo, env, name, args), true
}
func perms(n *yaml.Node) map[string]string {
	if n == nil {
		return nil
	}
	m := map[string]string{}
	if n.Kind != yaml.MappingNode {
		return m
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i].Value, n.Content[i+1].Value
		if ident.MatchString(key) && (val == "read" || val == "write" || val == "none") {
			m[key] = val
		}
	}
	return m
}
func (s *scanner) add(repo, file, job, consumer string, ref reference, action, target string, req []Permission, declared map[string]string, line int) {
	d := Dependency{ID: fmt.Sprintf("d%d", len(s.g.Dependencies)+1), Credential: ref.credential, SecretLocation: ref.location, Repository: repo, Workflow: file, Job: job, Consumer: consumer, Action: action, Target: target, Required: req, Declared: declared,
		Evidence: []Evidence{{Kind: "inferred", Source: fmt.Sprintf("%s:%d", file, line), Detail: "static_reference"}}}
	if ref.credential != "" {
		d.Evidence = append(d.Evidence, Evidence{Kind: "registration", Source: ref.location, Detail: "operator_asserted_binding_not_value_verified"})
	}
	s.g.Dependencies = append(s.g.Dependencies, d)
}
func (s *scanner) refs(n *yaml.Node, repo, env, file, job, consumer string, args map[string]reference, declared map[string]string) {
	if n == nil {
		return
	}
	if n.Kind == yaml.ScalarNode {
		v := n.Value
		for _, m := range refPattern.FindAllStringSubmatch(v, -1) {
			s.add(repo, file, job, consumer, s.resolve(repo, env, m[1]+m[2], args), "UNKNOWN", "", nil, declared, n.Line)
		}
		if strings.Contains(v, "github.token") {
			s.add(repo, file, job, consumer, s.resolve(repo, env, "GITHUB_TOKEN", args), "UNKNOWN", "", nil, declared, n.Line)
		}
		// Any secrets context not wholly accounted for by a static name is unresolved.
		if strings.Contains(refPattern.ReplaceAllString(v, ""), "secrets") {
			s.issue(fmt.Sprintf("%s:%d", file, n.Line), "dynamic_secret_reference")
		}
	}
	for _, v := range n.Content {
		s.refs(v, repo, env, file, job, consumer, args, declared)
	}
}

func (s *scanner) otherRefs(n *yaml.Node, skip map[string]bool, repo, env, file, job, consumer string, args map[string]reference, declared map[string]string) {
	if n == nil || n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if !skip[n.Content[i].Value] {
			s.refs(n.Content[i+1], repo, env, file, job, consumer, args, declared)
		}
	}
}
func (s *scanner) walkWorkflow(r Repository, w workflow, all map[string]workflow, args map[string]reference, caller string, depth int) {
	file := r.Name + "/.github/workflows/" + w.name
	s.visited[file] = true
	if depth > 12 || s.active[file] {
		s.issue(file, "reusable_cycle_or_depth")
		return
	}
	s.active[file] = true
	defer delete(s.active, file)
	jobs := lookup(w.root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		s.issue(file, "jobs_unresolved")
		return
	}
	s.refs(lookup(w.root, "env"), r.Name, "", file, "workflow", "environment", args, nil)
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		job, n := jobs.Content[i].Value, jobs.Content[i+1]
		if !ident.MatchString(job) {
			s.issue(file, "job_identifier_unsupported")
			continue
		}
		consumer := file + "/job/" + job
		if caller != "" {
			consumer = caller + "/calls/" + consumer
		}
		env := field(n, "environment")
		if e := lookup(n, "environment"); e != nil && e.Kind == yaml.MappingNode {
			env = field(e, "name")
		}
		if env != "" && !ident.MatchString(env) {
			s.issue(consumer, "dynamic_environment")
			env = "UNRESOLVED"
		}
		declared := perms(lookup(w.root, "permissions"))
		if lookup(n, "permissions") != nil {
			declared = perms(lookup(n, "permissions"))
		}
		s.refs(lookup(n, "env"), r.Name, env, file, job, consumer, args, declared)
		s.otherRefs(n, map[string]bool{"env": true, "steps": true, "uses": true, "with": true, "secrets": true}, r.Name, env, file, job, consumer, args, declared)
		if uses := field(n, "uses"); uses != "" {
			s.refs(lookup(n, "with"), r.Name, env, file, job, consumer, args, declared)
			pass := map[string]reference{}
			secrets := lookup(n, "secrets")
			if scalar(secrets) == "inherit" {
				// Local inherit is repository-scoped; remote inheritance is not resolved.
				pass = args
				if pass == nil {
					pass = map[string]reference{}
					for _, b := range s.c.Bindings {
						if b.Repository == r.Name && b.Environment == env {
							pass[b.Secret] = s.resolve(r.Name, env, b.Secret, args)
						}
					}
				}
			} else if secrets != nil && secrets.Kind == yaml.MappingNode {
				for k := 0; k+1 < len(secrets.Content); k += 2 {
					name := secrets.Content[k].Value
					if !secretName.MatchString(name) {
						s.issue(consumer, "dynamic_secret_mapping")
						continue
					}
					ref, ok := s.exact(secrets.Content[k+1], r.Name, env, args)
					if ok {
						pass[name] = ref
					} else {
						s.issue(consumer, "unresolved_secret_mapping")
					}
				}
			}
			child := strings.TrimPrefix(uses, "./.github/workflows/")
			if strings.HasPrefix(uses, "./.github/workflows/") && workflowName.MatchString(child) {
				if cw, ok := all[child]; ok {
					s.g.Edges = append(s.g.Edges, Edge{consumer, "workflow:" + r.Name + "/.github/workflows/" + child, "calls", []Evidence{{Kind: "inferred", Source: file, Detail: "local_reusable_workflow"}}})
					s.walkWorkflow(r, cw, all, pass, consumer, depth+1)
				} else {
					s.issue(consumer, "reusable_workflow_missing")
				}
			} else {
				s.issue(consumer, "external_or_dynamic_reusable_workflow")
				s.refs(secrets, r.Name, env, file, job, consumer, args, declared)
			}
			// Caller permission ceilings and environment inheritance need runtime verification.
			s.issue(consumer, "reusable_effective_permissions_unverified")
			continue
		}
		steps := lookup(n, "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			s.issue(consumer, "steps_unresolved")
			continue
		}
		var login reference
		loginKnown := false
		for index, step := range steps.Content {
			stepID := fmt.Sprintf("%s/step/%d", consumer, index+1)
			if run := lookup(step, "run"); run != nil {
				s.refs(step, r.Name, env, file, job, stepID, args, declared)
				s.issue(stepID, "arbitrary_script")
				loginKnown = false
				continue
			}
			uses := field(step, "uses")
			action := ""
			if pinnedAction.MatchString(uses) {
				action = strings.Split(uses, "@")[0]
			}
			switch uses {
			case "peter-evans/repository-dispatch@v3", "actions/checkout@v4", "actions/checkout@v5", "actions/checkout@v6", "docker/login-action@v3", "docker/build-push-action@v6":
			default:
				action = ""
			}
			with := lookup(step, "with")
			s.refs(lookup(step, "env"), r.Name, env, file, job, stepID, args, declared)
			s.otherRefs(step, map[string]bool{"env": true, "with": true}, r.Name, env, file, job, stepID, args, declared)
			switch action {
			case "peter-evans/repository-dispatch":
				s.otherRefs(with, map[string]bool{"token": true}, r.Name, env, file, job, stepID, args, declared)
				target := field(with, "repository")
				ref, ok := s.exact(lookup(with, "token"), r.Name, env, args)
				if ok && repoName.MatchString(target) {
					s.add(r.Name, file, job, stepID, ref, "repository_dispatch", target, []Permission{{target, "contents", "write"}}, declared, step.Line)
				} else {
					s.refs(with, r.Name, env, file, job, stepID, args, declared)
					s.issue(stepID, "dispatch_target_or_token_unresolved")
				}
			case "actions/checkout":
				s.otherRefs(with, map[string]bool{"token": true}, r.Name, env, file, job, stepID, args, declared)
				if lookup(with, "ssh-key") != nil {
					s.issue(stepID, "checkout_ssh_auth_unsupported")
					s.refs(with, r.Name, env, file, job, stepID, args, declared)
					continue
				}
				target := field(with, "repository")
				if target == "" {
					target = r.Name
				}
				ref, ok := s.exact(lookup(with, "token"), r.Name, env, args)
				if lookup(with, "token") == nil {
					ref = s.resolve(r.Name, env, "GITHUB_TOKEN", args)
					ok = true
				}
				if ok && repoName.MatchString(target) {
					s.add(r.Name, file, job, stepID, ref, "checkout", target, []Permission{{target, "contents", "read"}}, declared, step.Line)
				} else {
					s.refs(with, r.Name, env, file, job, stepID, args, declared)
					s.issue(stepID, "checkout_unresolved")
				}
			case "docker/login-action":
				s.otherRefs(with, map[string]bool{"password": true}, r.Name, env, file, job, stepID, args, declared)
				// Always inventory the login reference, even if a later opaque step invalidates correlation.
				if ref, ok := s.exact(lookup(with, "password"), r.Name, env, args); ok {
					s.add(r.Name, file, job, stepID, ref, "registry_authenticate", "ghcr.io", nil, declared, step.Line)
				}
				login, loginKnown = s.exact(lookup(with, "password"), r.Name, env, args)
				loginKnown = loginKnown && field(with, "registry") == "ghcr.io" && lookup(step, "if") == nil
				if !loginKnown {
					s.refs(with, r.Name, env, file, job, stepID, args, declared)
					s.issue(stepID, "registry_login_unresolved")
				}
			case "docker/build-push-action":
				if field(with, "push") != "true" {
					s.refs(with, r.Name, env, file, job, stepID, args, declared)
					s.issue(stepID, "build_push_condition_unresolved")
					continue
				}
				tags := strings.Fields(strings.ReplaceAll(field(with, "tags"), ",", " "))
				if len(tags) == 0 {
					s.issue(stepID, "package_target_unresolved")
				}
				for _, tag := range tags {
					target := strings.Split(tag, ":")[0]
					if loginKnown && strings.HasPrefix(target, "ghcr.io/") && targetName.MatchString(target) {
						s.add(r.Name, file, job, stepID, login, "ghcr_push", target, []Permission{{r.Name, "packages", "write"}}, declared, step.Line)
					} else {
						s.issue(stepID, "package_target_or_login_unresolved")
					}
				}
				s.refs(with, r.Name, env, file, job, stepID, args, declared)
			default:
				s.refs(with, r.Name, env, file, job, stepID, args, declared)
				s.issue(stepID, "unsupported_action")
				loginKnown = false
			}
		}
		if loginKnown { // Authentication without a recognized push still represents a reference.
			found := false
			for _, d := range s.g.Dependencies {
				if d.Consumer != consumer && strings.HasPrefix(d.Consumer, consumer+"/step/") && d.Action == "ghcr_push" {
					found = true
				}
			}
			if !found {
				s.add(r.Name, file, job, consumer, login, "UNKNOWN", "", nil, declared, n.Line)
			}
		}
	}
}
