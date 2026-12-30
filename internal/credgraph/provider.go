package credgraph

import (
	"context"
	"regexp"
	"time"
)

var locationPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+/(environment/[A-Za-z0-9_.-]+/)?secret/[A-Za-z_][A-Za-z0-9_]*$`)

// Reader is intentionally incapable of performing lifecycle operations.
type Reader interface {
	Snapshot(context.Context, Config) (Snapshot, error)
}
type SyntheticReader struct{}

func (SyntheticReader) Snapshot(_ context.Context, c Config) (Snapshot, error) {
	var s Snapshot
	p, e := localPath(c.Root, c.Snapshot)
	if e != nil {
		return s, e
	}
	b, e := readRegular(p, 4<<20)
	if e != nil {
		return s, e
	}
	if e = decodeYAML(b, &s); e != nil {
		return s, e
	}
	return s, validateSnapshot(c, s)
}
func validateSnapshot(c Config, s Snapshot) error {
	ids := map[string]bool{}
	for _, v := range c.Credentials {
		ids[v.ID] = true
	}
	seen := map[string]bool{}
	for _, m := range s.Credentials {
		if !ids[m.Credential] || seen[m.Credential] || m.VerifiedAt.IsZero() {
			return ErrInput
		}
		seen[m.Credential] = true
		switch m.Validity {
		case "valid", "invalid", "unknown":
		default:
			return ErrInput
		}
		for _, p := range m.Grants {
			if !validPermission(p) {
				return ErrInput
			}
		}
	}
	seen = map[string]bool{}
	for _, v := range s.Secrets {
		if !validLocation(v.Location) || seen[v.Location] || v.At.IsZero() {
			return ErrInput
		}
		seen[v.Location] = true
	}
	for _, v := range s.Packages {
		if !targetName.MatchString(v.Target) || !repoName.MatchString(v.Repository) || v.At.IsZero() {
			return ErrInput
		}
	}
	for _, v := range s.Usage {
		if !ids[v.Credential] || !ident.MatchString(v.Action) || !targetName.MatchString(v.Target) || v.At.IsZero() {
			return ErrInput
		}
		switch v.Result {
		case "success", "invalid_credential", "package_access_denied", "denied":
		default:
			return ErrInput
		}
	}
	for _, v := range s.Issues {
		if !ident.MatchString(v) {
			return ErrInput
		}
	}
	return nil
}
func validPermission(p Permission) bool {
	return (p.Target == "*" || targetName.MatchString(p.Target)) && ident.MatchString(p.Name) && (p.Level == "read" || p.Level == "write" || p.Level == "admin")
}
func validLocation(s string) bool {
	return locationPattern.MatchString(s)
}
func fresh(at, now time.Time, c Config) bool {
	return !at.IsZero() && !at.After(now.Add(time.Minute)) && now.Sub(at) <= time.Duration(c.Policy.MaxEvidenceAgeHours)*time.Hour
}
