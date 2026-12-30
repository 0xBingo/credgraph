// Package credgraph models credential dependency metadata. Domain reports have no secret-value fields.
package credgraph

import "time"

type Status string

const (
	OK              Status = "OK"
	Overprivileged  Status = "OVERPRIVILEGED"
	Insufficient    Status = "INSUFFICIENT"
	Missing         Status = "MISSING"
	Expiring        Status = "EXPIRING"
	Expired         Status = "EXPIRED"
	UnusedCandidate Status = "UNUSED_CANDIDATE"
	Unknown         Status = "UNKNOWN"
)

type Config struct {
	Version      int          `yaml:"version" json:"version"`
	Provider     string       `yaml:"provider" json:"provider"`
	Snapshot     string       `yaml:"snapshot,omitempty" json:"snapshot,omitempty"`
	Repositories []Repository `yaml:"repositories" json:"repositories"`
	Credentials  []Credential `yaml:"credentials" json:"credentials"`
	Bindings     []Binding    `yaml:"bindings" json:"bindings"`
	Policy       Policy       `yaml:"policy" json:"policy"`
	Root         string       `yaml:"-" json:"-"`
}
type Repository struct {
	Name         string   `yaml:"name" json:"name"`
	Path         string   `yaml:"path" json:"path"`
	Environments []string `yaml:"environments,omitempty" json:"environments,omitempty"`
}
type Credential struct {
	ID      string `yaml:"id" json:"id"`
	Kind    string `yaml:"kind" json:"kind"`
	Issuer  string `yaml:"issuer" json:"issuer"`
	Purpose string `yaml:"purpose" json:"purpose"`
	TokenID int64  `yaml:"token_id,omitempty" json:"token_id,omitempty"`
}
type Binding struct {
	Repository  string `yaml:"repository" json:"repository"`
	Environment string `yaml:"environment,omitempty" json:"environment,omitempty"`
	Secret      string `yaml:"secret" json:"secret"`
	Credential  string `yaml:"credential" json:"credential"`
}

func (b Binding) Location() string { return location(b.Repository, b.Environment, b.Secret) }
func location(repo, env, name string) string {
	if env != "" {
		return repo + "/environment/" + env + "/secret/" + name
	}
	return repo + "/secret/" + name
}

type Policy struct {
	AllowedSecretLocations []string `yaml:"allowed_secret_locations" json:"allowed_secret_locations"`
	AllowedTargets         []string `yaml:"allowed_targets" json:"allowed_targets"`
	ControllerCredential   string   `yaml:"controller_credential" json:"controller_credential"`
	MaxEvidenceAgeHours    int      `yaml:"max_evidence_age_hours" json:"max_evidence_age_hours"`
	ExpiryWarningDays      int      `yaml:"expiry_warning_days" json:"expiry_warning_days"`
}
type Permission struct {
	Target string `yaml:"target" json:"target"`
	Name   string `yaml:"name" json:"name"`
	Level  string `yaml:"level" json:"level"`
}
type Evidence struct {
	Kind   string    `json:"kind"`
	Source string    `json:"source"`
	Detail string    `json:"detail"`
	At     time.Time `json:"at,omitempty"`
}
type SecretMetadata struct {
	Location string    `yaml:"location" json:"location"`
	Present  bool      `yaml:"present" json:"present"`
	At       time.Time `yaml:"at" json:"at"`
}
type CredentialMetadata struct {
	Credential  string       `yaml:"credential" json:"credential"`
	VerifiedAt  time.Time    `yaml:"verified_at" json:"verified_at"`
	Validity    string       `yaml:"validity" json:"validity"`
	ExpiresAt   time.Time    `yaml:"expires_at,omitempty" json:"expires_at,omitempty"`
	LastUsedAt  time.Time    `yaml:"last_used_at,omitempty" json:"last_used_at,omitempty"`
	GrantsKnown bool         `yaml:"grants_known" json:"grants_known"`
	Grants      []Permission `yaml:"grants" json:"grants"`
}
type PackageAccess struct {
	Target     string    `yaml:"target" json:"target"`
	Repository string    `yaml:"repository" json:"repository"`
	Allowed    bool      `yaml:"allowed" json:"allowed"`
	At         time.Time `yaml:"at" json:"at"`
}
type Usage struct {
	Credential string    `yaml:"credential" json:"credential"`
	Action     string    `yaml:"action" json:"action"`
	Target     string    `yaml:"target" json:"target"`
	Result     string    `yaml:"result" json:"result"`
	At         time.Time `yaml:"at" json:"at"`
}
type Snapshot struct {
	Secrets     []SecretMetadata     `yaml:"secrets" json:"secrets"`
	Credentials []CredentialMetadata `yaml:"credentials" json:"credentials"`
	Packages    []PackageAccess      `yaml:"packages" json:"packages"`
	Usage       []Usage              `yaml:"usage" json:"usage"`
	// Complete covers requested metadata collection, not all possible credential usage.
	Complete bool     `yaml:"complete" json:"complete"`
	Issues   []string `yaml:"issues,omitempty" json:"issues,omitempty"`
}
type Dependency struct {
	ID             string            `json:"id"`
	Credential     string            `json:"credential,omitempty"`
	SecretLocation string            `json:"secret_location,omitempty"`
	Repository     string            `json:"repository"`
	Workflow       string            `json:"workflow"`
	Job            string            `json:"job"`
	Consumer       string            `json:"consumer"`
	Action         string            `json:"action"`
	Target         string            `json:"target,omitempty"`
	Required       []Permission      `json:"required"`
	Declared       map[string]string `json:"declared,omitempty"`
	Evidence       []Evidence        `json:"evidence"`
}
type Node struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}
type Edge struct {
	From     string     `json:"from"`
	To       string     `json:"to"`
	Relation string     `json:"relation"`
	Evidence []Evidence `json:"evidence"`
}
type Graph struct {
	Nodes        []Node       `json:"nodes"`
	Edges        []Edge       `json:"edges"`
	Dependencies []Dependency `json:"dependencies"`
	Issues       []Evidence   `json:"issues"`
}
type Finding struct {
	Status     Status     `json:"status"`
	Code       string     `json:"code"`
	Credential string     `json:"credential,omitempty"`
	Dependency string     `json:"dependency,omitempty"`
	Message    string     `json:"message"`
	Evidence   []Evidence `json:"evidence"`
}
type Report struct {
	Graph        Graph     `json:"graph"`
	Snapshot     Snapshot  `json:"snapshot"`
	Findings     []Finding `json:"findings"`
	SourceDigest string    `json:"source_digest"`
}
