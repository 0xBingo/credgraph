package credgraph

import (
	"strings"
	"time"
)

func rank(s string) int {
	switch s {
	case "read":
		return 1
	case "write":
		return 2
	case "admin":
		return 3
	}
	return 0
}
func metadata(s Snapshot, id string) (CredentialMetadata, bool) {
	for _, m := range s.Credentials {
		if m.Credential == id {
			return m, true
		}
	}
	return CredentialMetadata{}, false
}
func registered(c Config, id string) Credential {
	for _, v := range c.Credentials {
		if v.ID == id {
			return v
		}
	}
	return Credential{}
}
func hasGrant(grants []Permission, req Permission) bool {
	for _, p := range grants {
		if (p.Target == req.Target || p.Target == "*") && p.Name == req.Name && rank(p.Level) >= rank(req.Level) {
			return true
		}
	}
	return false
}

// Audit is a pure function. It cannot reach a provider, a filesystem or an executor.
func Audit(c Config, g Graph, s Snapshot, now time.Time) []Finding {
	out := []Finding{}
	add := func(status Status, code, id, dep, msg string, ev []Evidence) {
		out = append(out, Finding{status, code, id, dep, msg, ev})
	}
	if !s.Complete {
		add(Unknown, "PARTIAL_INVENTORY", "", "", "Provider metadata collection is incomplete; absence cannot prove removal or invalidity.", []Evidence{{Kind: "provider_metadata", Source: c.Provider, Detail: "incomplete_snapshot"}})
	}
	for _, issue := range s.Issues {
		add(Unknown, "PROVIDER_LIMITATION", "", "", "Provider metadata needs manual review.", []Evidence{{Kind: "provider_metadata", Source: c.Provider, Detail: issue}})
	}
	for _, issue := range g.Issues {
		add(Unknown, "UNRESOLVED_DEPENDENCY", "", "", "Dependency could not be resolved statically.", []Evidence{issue})
	}
	for _, cred := range c.Credentials {
		m, ok := metadata(s, cred.ID)
		ev := []Evidence{{Kind: "provider_metadata", Source: cred.ID, Detail: "credential_metadata", At: m.VerifiedAt}}
		if !ok || !fresh(m.VerifiedAt, now, c) {
			add(Unknown, "CREDENTIAL_METADATA_UNVERIFIED", cred.ID, "", "Credential metadata is unavailable or stale; no validity or grant claim is made.", ev)
			continue
		}
		if !m.ExpiresAt.IsZero() {
			if !m.ExpiresAt.After(now) {
				add(Expired, "CREDENTIAL_EXPIRED", cred.ID, "", "Issuer-reported expiration has passed.", ev)
			} else if m.ExpiresAt.Sub(now) <= time.Duration(c.Policy.ExpiryWarningDays)*24*time.Hour {
				add(Expiring, "CREDENTIAL_EXPIRING", cred.ID, "", "Issuer-reported expiration is within the warning window.", ev)
			}
		} else if cred.Kind != "github_token" {
			add(Unknown, "EXPIRATION_UNKNOWN", cred.ID, "", "No known expiration; do not assume perpetual validity.", ev)
		}
		if m.Validity == "invalid" {
			add(Insufficient, "INVALID_CREDENTIAL", cred.ID, "", "Provider reports an invalid credential; this is an identity failure, not a package access failure.", ev)
		} else if m.Validity != "valid" {
			add(Unknown, "VALIDITY_UNKNOWN", cred.ID, "", "Available metadata does not verify that the stored credential is valid.", ev)
		}
		if !m.GrantsKnown {
			add(Unknown, "GRANTS_UNKNOWN", cred.ID, "", "No complete verified grant set is available.", ev)
		}
		used := false
		required := []Permission{}
		for _, d := range g.Dependencies {
			if d.Credential == cred.ID {
				used = true
				required = append(required, d.Required...)
			}
		}
		if !used && (m.LastUsedAt.IsZero() || now.Sub(m.LastUsedAt) > time.Duration(c.Policy.MaxEvidenceAgeHours)*time.Hour) {
			add(UnusedCandidate, "NO_STATIC_CONSUMERS", cred.ID, "", "No resolved static consumer found. Check external consumers and usage retention before removal.", ev)
		}
		if used && m.GrantsKnown {
			for _, grant := range m.Grants {
				if grant.Name == "metadata" && grant.Level == "read" {
					continue
				}
				needed := 0
				for _, p := range required {
					if p.Target == grant.Target && p.Name == grant.Name && rank(p.Level) > needed {
						needed = rank(p.Level)
					}
				}
				if rank(grant.Level) > needed {
					add(Overprivileged, "SUSPICIOUSLY_BROAD_GRANT", cred.ID, "", "Grant exceeds the resolved static requirement set. Reduction requires review of unresolved and external consumers.", append(append([]Evidence{}, ev...), Evidence{Kind: "verified_grant", Source: grant.Target, Detail: grant.Name + ":" + grant.Level, At: m.VerifiedAt}))
				}
			}
		}
	}
	for _, d := range g.Dependencies {
		good := true
		ev := append([]Evidence{}, d.Evidence...)
		fail := func(st Status, code, msg string) { good = false; add(st, code, d.Credential, d.ID, msg, ev) }
		if d.Credential == "" {
			fail(Unknown, "BINDING_UNKNOWN", "No explicit credential-to-secret registration. Secret names and metadata do not identify their values.")
		}
		if d.SecretLocation != "" && !strings.HasSuffix(d.SecretLocation, "/secret/GITHUB_TOKEN") {
			found := false
			for _, sec := range s.Secrets {
				if sec.Location == d.SecretLocation && fresh(sec.At, now, c) {
					found = true
					ev = append(ev, Evidence{Kind: "provider_metadata", Source: sec.Location, Detail: "secret_presence_metadata", At: sec.At})
					if !sec.Present {
						fail(Missing, "SECRET_MISSING", "The registered secret location is absent in verified metadata.")
					}
				}
			}
			if !found {
				fail(Unknown, "SECRET_PRESENCE_UNKNOWN", "Secret presence at the exact location is unverified. Organization scope, environment precedence and unavailable metadata require review.")
			}
		}
		if d.Action == "UNKNOWN" || d.Target == "" || len(d.Required) == 0 {
			fail(Unknown, "ACTION_UNKNOWN", "Required API action or target is unresolved; arbitrary scripts are never interpreted as permission evidence.")
		}
		m, exists := metadata(s, d.Credential)
		if d.Credential != "" {
			if !exists || !fresh(m.VerifiedAt, now, c) || !m.GrantsKnown {
				fail(Unknown, "GRANTS_UNVERIFIED", "Required permissions are inferred; complete current provider grants are unavailable.")
			} else {
				ev = append(ev, Evidence{Kind: "provider_metadata", Source: d.Credential, Detail: "verified_grants", At: m.VerifiedAt})
				if m.Validity != "valid" {
					good = false
				}
				if !m.ExpiresAt.IsZero() && !m.ExpiresAt.After(now) {
					good = false
				}
				for _, req := range d.Required {
					if !hasGrant(m.Grants, req) {
						fail(Insufficient, "PERMISSION_MISSING", "Verified grants do not cover "+req.Name+":"+req.Level+" on "+req.Target+".")
					}
					if registered(c, d.Credential).Kind == "github_token" && d.Declared != nil && rank(d.Declared[req.Name]) < rank(req.Level) {
						fail(Insufficient, "WORKFLOW_PERMISSION_CEILING", "Workflow/job permissions omit or restrict "+req.Name+":"+req.Level+". Declared permissions are ceilings, not verified grants.")
					}
				}
			}
		}
		if d.Action == "ghcr_push" {
			found := false
			for _, p := range s.Packages {
				if p.Target == d.Target && p.Repository == d.Repository && fresh(p.At, now, c) {
					found = true
					ev = append(ev, Evidence{Kind: "provider_metadata", Source: p.Target, Detail: "package_actions_access", At: p.At})
					if !p.Allowed {
						fail(Insufficient, "GHCR_ACTIONS_ACCESS_MISSING", "Package-level Actions access is missing for the consuming repository. Review package settings > Manage Actions access manually; PAT rotation will not repair this boundary.")
					}
				}
			}
			if !found {
				fail(Unknown, "GHCR_ACTIONS_ACCESS_UNKNOWN", "Package-level Actions access is unverified. Inspect package settings > Manage Actions access; no supported mutation is implemented.")
			}
		}
		for _, u := range s.Usage {
			if u.Credential != d.Credential || u.Target != d.Target || u.Action != d.Action || !fresh(u.At, now, c) {
				continue
			}
			ev = append(ev, Evidence{Kind: "observed_usage", Source: u.Target, Detail: u.Action + ":" + u.Result, At: u.At})
			switch u.Result {
			case "invalid_credential":
				fail(Insufficient, "OBSERVED_INVALID_CREDENTIAL", "Observed identity authentication failure. Verify or replace the registered credential with human assistance.")
			case "package_access_denied":
				fail(Insufficient, "OBSERVED_PACKAGE_ACCESS_DENIED", "Observed package access failure; inspect package Actions access independently of PAT validity.")
			case "denied":
				fail(Unknown, "OBSERVED_ACCESS_DENIED", "Access was denied; the cause is unresolved and no permission broadening is authorized.")
			}
		}
		if good {
			add(OK, "REQUIREMENTS_COVERED", d.Credential, d.ID, "Resolved requirements are covered by current metadata. Static coverage does not prove runtime success or binding contents.", ev)
		}
	}
	return out
}
