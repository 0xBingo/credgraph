package credgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// GitHubReader has no generic request/execute method and never reads secret values.
// The only token it handles is its own caller-supplied read-only API authentication.
type GitHubReader struct {
	token  string
	client *http.Client
	now    func() time.Time
}

func (GitHubReader) String() string   { return "[GitHub metadata reader; authentication redacted]" }
func (GitHubReader) GoString() string { return "[GitHub metadata reader; authentication redacted]" }

func NewGitHubReader(token string) *GitHubReader {
	return &GitHubReader{token: token, client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, now: time.Now}
}
func (g *GitHubReader) get(ctx context.Context, path string, out any) error {
	// Paths are assembled exclusively from validated config identifiers and numeric IDs.
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com"+path, nil)
	if e != nil {
		return ErrInput
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	res, e := g.client.Do(req)
	if e != nil {
		return fmt.Errorf("GitHub metadata request failed")
	}
	defer res.Body.Close()
	// Never include remote bodies, URLs, token names, owner names or transport errors.
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub metadata unavailable (HTTP %d)", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if e != nil || len(b) > 4<<20 {
		return ErrInput
	}
	if json.Unmarshal(b, out) != nil {
		return ErrInput
	}
	return nil
}
func (g *GitHubReader) Snapshot(ctx context.Context, c Config) (Snapshot, error) {
	s := Snapshot{Complete: true}
	at := g.now().UTC()
	for _, r := range c.Repositories {
		for _, env := range append([]string{""}, r.Environments...) {
			prefix := "/repos/" + r.Name + "/actions/secrets"
			if env != "" {
				prefix = "/repos/" + r.Name + "/environments/" + env + "/secrets"
			}
			names := map[string]bool{}
			complete := false
			for page := 1; page <= 100; page++ {
				var res struct {
					Total   int `json:"total_count"`
					Secrets []struct {
						Name string `json:"name"`
					} `json:"secrets"`
				}
				if g.get(ctx, prefix+fmt.Sprintf("?per_page=100&page=%d", page), &res) != nil {
					break
				}
				for _, v := range res.Secrets {
					if !secretName.MatchString(v.Name) {
						return Snapshot{}, ErrInput
					}
					names[v.Name] = true
				}
				if len(names) >= res.Total && len(res.Secrets) < 100 {
					complete = true
					break
				}
				if len(res.Secrets) == 0 {
					break
				}
			}
			if !complete {
				s.Complete = false
				s.Issues = append(s.Issues, "secret_inventory_incomplete")
			}
			// Store positive names; absence is only evidence at a registered exact location.
			for name := range names {
				s.Secrets = append(s.Secrets, SecretMetadata{location(r.Name, env, name), true, at})
			}
			if complete {
				for _, b := range c.Bindings {
					if b.Repository == r.Name && b.Environment == env && b.Secret != "GITHUB_TOKEN" && !names[b.Secret] {
						s.Secrets = append(s.Secrets, SecretMetadata{b.Location(), false, at})
					}
				}
			}
		}
	}
	orgs := map[string]bool{}
	for _, r := range c.Repositories {
		orgs[strings.Split(r.Name, "/")[0]] = true
	}
	for _, org := range sortedKeys(orgs) {
		for page := 1; page <= 100; page++ {
			var records []struct {
				ID          int64     `json:"id"`
				TokenID     int64     `json:"token_id"`
				Expired     bool      `json:"token_expired"`
				ExpiresAt   time.Time `json:"token_expires_at"`
				LastUsedAt  time.Time `json:"token_last_used_at"`
				Selection   string    `json:"repository_selection"`
				Permissions struct {
					Repository   map[string]string `json:"repository"`
					Organization map[string]string `json:"organization"`
				} `json:"permissions"`
			}
			if g.get(ctx, "/orgs/"+org+fmt.Sprintf("/personal-access-tokens?per_page=100&page=%d", page), &records) != nil {
				s.Complete = false
				s.Issues = append(s.Issues, "token_metadata_unavailable")
				break
			}
			for _, record := range records {
				for _, cred := range c.Credentials {
					if cred.Kind != "pat" || cred.TokenID == 0 || cred.TokenID != record.TokenID {
						continue
					}
					// Do not merge ambiguous cross-organization records into global grants.
					duplicate := false
					for _, m := range s.Credentials {
						if m.Credential == cred.ID {
							duplicate = true
						}
					}
					if duplicate {
						s.Complete = false
						s.Issues = append(s.Issues, "multi_org_token_metadata_unsupported")
						continue
					}
					m := CredentialMetadata{Credential: cred.ID, VerifiedAt: at, Validity: "unknown", ExpiresAt: record.ExpiresAt, LastUsedAt: record.LastUsedAt, GrantsKnown: true}
					if record.Expired {
						m.Validity = "invalid"
					}
					targets := []string{}
					if record.Selection == "all" {
						// Organization-wide selection cannot be represented as exact repository grants safely.
						m.GrantsKnown = false
						s.Issues = append(s.Issues, "all_repositories_grant_requires_review")
					} else if record.Selection == "selected" {
						done := false
						for p := 1; p <= 100; p++ {
							var rs []struct {
								FullName string `json:"full_name"`
							}
							if g.get(ctx, "/orgs/"+org+"/personal-access-tokens/"+strconv.FormatInt(record.ID, 10)+fmt.Sprintf("/repositories?per_page=100&page=%d", p), &rs) != nil {
								break
							}
							for _, r := range rs {
								if !repoName.MatchString(r.FullName) {
									return Snapshot{}, ErrInput
								}
								targets = append(targets, r.FullName)
							}
							if len(rs) < 100 {
								done = true
								break
							}
						}
						if !done {
							m.GrantsKnown = false
							s.Complete = false
							s.Issues = append(s.Issues, "token_repositories_incomplete")
						}
					} else {
						m.GrantsKnown = false
					}
					for _, target := range targets {
						for _, name := range sortedKeys(record.Permissions.Repository) {
							level := record.Permissions.Repository[name]
							perm := Permission{target, name, level}
							if !validPermission(perm) {
								return Snapshot{}, ErrInput
							}
							m.Grants = append(m.Grants, perm)
						}
					}
					for _, name := range sortedKeys(record.Permissions.Organization) {
						p := Permission{org + "/organization", name, record.Permissions.Organization[name]}
						if !validPermission(p) {
							return Snapshot{}, ErrInput
						}
						m.Grants = append(m.Grants, p)
					}
					s.Credentials = append(s.Credentials, m)
				}
			}
			if len(records) < 100 {
				break
			}
			if page == 100 {
				s.Complete = false
				s.Issues = append(s.Issues, "token_inventory_truncated")
			}
		}
	}
	// Package Actions access and actual API usage are not inferred from secret names,
	// scopes, workflows or successful listing. Their absence remains UNKNOWN.
	sortSnapshot(&s)
	return s, validateSnapshot(c, s)
}
