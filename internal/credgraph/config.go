package credgraph

import (
	"bytes"
	"errors"
	"gopkg.in/yaml.v3"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var ErrInput = errors.New("invalid metadata input (check schema, identifiers, paths and duplicate entries; values are never accepted)")
var ident = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
var repoName = regexp.MustCompile(`^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$`)
var secretName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var targetName = regexp.MustCompile(`^(ghcr.io/)?[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$`)

func decodeYAML(b []byte, v any) error {
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if d.Decode(v) != nil {
		return ErrInput
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return ErrInput
	}
	return nil
}
func LoadConfig(path string) (Config, error) {
	var c Config
	b, e := readRegular(path, 1<<20)
	if e != nil {
		return c, e
	}
	if e = decodeYAML(b, &c); e != nil {
		return c, e
	}
	c.Root, e = filepath.Abs(filepath.Dir(path))
	if e != nil {
		return c, ErrInput
	}
	return c, c.Validate()
}
func (c Config) Validate() error {
	if c.Version != 1 || (c.Provider != "synthetic" && c.Provider != "github") || len(c.Repositories) == 0 || c.Policy.MaxEvidenceAgeHours < 1 || c.Policy.ExpiryWarningDays < 1 || !ident.MatchString(c.Policy.ControllerCredential) {
		return ErrInput
	}
	if c.Provider == "synthetic" && !safeRelative(c.Snapshot) {
		return ErrInput
	}
	repos, creds, bindings := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range c.Repositories {
		if !repoName.MatchString(r.Name) || repos[r.Name] || !safeRelative(r.Path) {
			return ErrInput
		}
		repos[r.Name] = true
		for _, v := range r.Environments {
			if !ident.MatchString(v) {
				return ErrInput
			}
		}
	}
	for _, v := range c.Credentials {
		if !ident.MatchString(v.ID) || creds[v.ID] || v.Issuer != "github" || !ident.MatchString(v.Purpose) || v.TokenID < 0 {
			return ErrInput
		}
		switch v.Kind {
		case "pat", "github_app", "github_token", "synthetic":
		default:
			return ErrInput
		}
		creds[v.ID] = true
	}
	for _, b := range c.Bindings {
		if !repos[b.Repository] || !creds[b.Credential] || !secretName.MatchString(b.Secret) || bindings[b.Location()] || (b.Environment != "" && !ident.MatchString(b.Environment)) {
			return ErrInput
		}
		bindings[b.Location()] = true
		if b.Secret == "GITHUB_TOKEN" && registered(c, b.Credential).Kind != "github_token" {
			return ErrInput
		}
		if b.Environment != "" {
			found := false
			for _, r := range c.Repositories {
				if r.Name == b.Repository {
					for _, env := range r.Environments {
						if env == b.Environment {
							found = true
						}
					}
				}
			}
			if !found {
				return ErrInput
			}
		}
	}
	for _, v := range c.Policy.AllowedTargets {
		if !targetName.MatchString(v) {
			return ErrInput
		}
	}
	for _, v := range c.Policy.AllowedSecretLocations {
		if !validLocation(v) {
			return ErrInput
		}
	}
	return nil
}
func safeRelative(s string) bool {
	return s != "" && !filepath.IsAbs(s) && filepath.Clean(s) == s && s != ".." && !strings.HasPrefix(s, "../")
}

// No symlink traversal: configuration points at local, explicitly chosen metadata.
func localPath(root, rel string) (string, error) {
	if !safeRelative(rel) {
		return "", ErrInput
	}
	p := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		p = filepath.Join(p, part)
		st, e := os.Lstat(p)
		if e != nil || st.Mode()&os.ModeSymlink != 0 {
			return "", ErrInput
		}
	}
	return p, nil
}
func readRegular(path string, max int64) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > max {
		return nil, ErrInput
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, ErrInput
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrInput
	}
	return b, nil
}
func binding(c Config, repo, env, name string) string {
	for _, b := range c.Bindings {
		if b.Repository == repo && b.Environment == env && b.Secret == name {
			return b.Credential
		}
	}
	// Environment secrets may shadow repository secrets; do not guess fallback.
	return ""
}
