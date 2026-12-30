# CredGraph

**Renovate for authentication dependencies.** A Go CLI that maps credentials to
their consumers, API actions and permission boundaries, then produces reviewable
remediation plans. MIT licensed. This MVP runs locally; it has no hosted service,
vault, chatbot, telemetry or LLM integration.

The working execution provider is **synthetic only**. GitHub is a metadata-only
reader. Kubernetes adapters and automatic SecretZero/ESO/GitGuardian integration
are future work. [Prior-art investigation and reuse decisions](docs/research.md)
were written before implementation.

## Try it

Requires Go 1.23 or newer. `jq` is used below only to extract the plan digest.

```sh
git clone https://github.com/0xBingo/credgraph.git
cd credgraph

go test -race ./...
go build -o bin/credgraph ./cmd/credgraph
go run ./cmd/demo-fixtures --out /tmp/credgraph-demo

bin/credgraph discover --config /tmp/credgraph-demo/credgraph.yaml
bin/credgraph audit --dry-run --config /tmp/credgraph-demo/credgraph.yaml
bin/credgraph explain infra-invalid --config /tmp/credgraph-demo/credgraph.yaml
bin/credgraph explain infra-publisher --config /tmp/credgraph-demo/credgraph.yaml
bin/credgraph plan --config /tmp/credgraph-demo/credgraph.yaml > /tmp/credgraph-remediation.json
```

Choose a new demo directory if that path exists. The demo generator advances
fixture timestamps to the current time while preserving missing, expired,
expiring, insufficient, broad, unused-candidate and unknown scenarios. Checked-in
fixtures are frozen at 2026-12-30 for reproducible tests; the freshness policy will
correctly classify their evidence as stale later.

The motivating workflow is modeled as two independent paths:

```mermaid
flowchart LR
  PAT[Registered PAT identity] --> SECRET[Blog / REPO_INFRA_TOKEN]
  SECRET --> DISPATCH[Blog workflow / repository_dispatch]
  DISPATCH --> INFRA[Infrastructure repository]
  DISPATCH --> CONTENTS[Requires Contents: Write on infrastructure]
  BUILTIN[Infrastructure GITHUB_TOKEN] --> PUSH[Infrastructure build / GHCR push]
  PUSH --> SCOPES[Requires packages: write]
  PUSH --> ACCESS[Requires package Actions access for infrastructure]
```

`infra-invalid` reports `INVALID_CREDENTIAL` and observed identity failure.
`infra-publisher` has packages: write but reports `GHCR_ACTIONS_ACCESS_MISSING`.
Rotating the blog PAT does not fix a package-level Actions permission.

## Reviewed synthetic rotation

The separate clean scenario has one registered credential and a resolved consumer.
No real token or GitHub resource is created. Replacement bytes exist only in the
synthetic executor's memory; journals contain operation metadata only.

```sh
bin/credgraph plan --config /tmp/credgraph-demo/rotation.yaml \
  --credential infra-rotatable --rotate > /tmp/credgraph-rotation.json

# Read all actions, scopes, targets, locations, steps and verification instructions.
cat /tmp/credgraph-rotation.json

# Run this only after reviewing the plan. The digest is public metadata, not a secret.
bin/credgraph reconcile --config /tmp/credgraph-demo/rotation.yaml \
  --plan /tmp/credgraph-rotation.json \
  --approve "$(jq -r .digest /tmp/credgraph-rotation.json)" \
  --state-dir /tmp/credgraph-demo/success-state

# Isolated failure simulation: old credential remains active, no revocation occurs.
bin/credgraph reconcile --config /tmp/credgraph-demo/rotation.yaml \
  --plan /tmp/credgraph-rotation.json \
  --approve "$(jq -r .digest /tmp/credgraph-rotation.json)" \
  --state-dir /tmp/credgraph-demo/failed-state --simulate-failure verify
```

Plans expire after one hour. Reconcile checks current metadata and workflow/config
fingerprints, exact plan content and digest, typed operations, target and secret
location allowlists, and the controller identity before writing a journal. The
approved rotation includes revocation **only after every location is distributed
and every consumer verifies**. Scope changes and real provider operations stay
manual. The synthetic grant set is preserved exactly.

Manual creation and scope-review actions include consumers, locations, targets,
current grants, inferred requirements, candidate proposed grants and evidence.
Candidate grants require human review; unknown or external consumers can require
permissions absent from the static model. These proposals cannot be executed.

Failure injection supports `generate`, `distribute`, `verify`, and `revoke`.
Failures return exit code 2 and a `failed_closed` journal. Every credential journal
blocks replay; a directory lock serializes execution. Crash recovery and real
provider rollback are deliberately manual. Do not delete journals to retry a real
operation. Different state directories above represent independent simulated
organizations; they are not a production replay protection mechanism.

## Commands and findings

| Command | Behavior |
| --- | --- |
| `discover` | Parse local checked-out workflow YAML, collect provider metadata, emit graph and snapshot JSON |
| `audit --dry-run` | Pure comparison of graph and metadata; no filesystem writes, credential probes, workflow execution or lifecycle operations |
| `explain ID` | Purpose, issuer, registered locations, consumers, targets, inferred requirements, verified scopes, verification times and findings |
| `plan` | Manual creation, scope-review, rotation and unresolved-dependency handoffs, with verification steps |
| `plan --credential ID --rotate` | A synthetic executable rotation if every policy precondition passes; otherwise a manual action |
| `reconcile --plan FILE --approve DIGEST` | Execute one exact approved synthetic rotation; reject manual, unknown and real-provider operations |

All output is JSON on stdout; the caller can redirect it. Read commands have no
output-file flag, state initialization, cache or metrics. `--agent` is accepted
only by `explain` and `plan` and uses exactly the same deterministic engine. It
has no execution capability or external model. Flags follow the command;
`explain` takes the credential ID before its flags.

| Status | Meaning |
| --- | --- |
| `OK` | Resolved dependency requirements covered by current metadata; no proof of runtime success or stored binding contents |
| `OVERPRIVILEGED` | Suspicious grant exceeds resolved static requirements; review external/unknown consumers before reduction |
| `INSUFFICIENT` | Verified permission gap, invalid identity or separately identified package access failure |
| `MISSING` | Verified absence at an explicitly registered secret location |
| `EXPIRING`, `EXPIRED` | Fresh metadata contains a known expiry near or past the current time |
| `UNUSED_CANDIDATE` | No resolved static consumers and no recent reported use; never an assertion of disuse |
| `UNKNOWN` | Missing binding, unavailable/stale/partial metadata, dynamic reference or unsupported behavior |

Findings are independent, each with evidence. A credential can have multiple
findings; an `OK` dependency does not erase broader or unresolved findings. Static
requirements are `inferred`, explicit bindings are `registration`, provider
grants are `provider_metadata`/`verified_grant`, and usage is `observed_usage`.
Successful usage does not imply a complete grant set. `audit --fail-on-findings`
returns 1 when any non-OK finding exists; usage and execution failures return 2.

## Declarative configuration and GitHub

Commit the metadata-only configuration through your normal Git review process.
The example `.yaml` manifests use JSON syntax, a valid YAML subset. Never put
credential values, ciphertext, token names containing values, passwords, private
keys or free-form API responses in these files. Identity purposes are short
symbolic labels, such as `trigger-infrastructure`.

```yaml
version: 1
provider: github
repositories:
  - name: example/blog
    path: repos/blog              # relative to the config; local checkout
credentials:
  - id: infra-dispatch
    kind: pat                    # pat, github_app, github_token, synthetic
    issuer: github
    purpose: trigger-infrastructure
    token_id: 98716               # optional explicit provider ID, never a PAT
bindings:
  - repository: example/blog
    secret: REPO_INFRA_TOKEN
    credential: infra-dispatch
policy:
  controller_credential: credgraph-reader
  allowed_targets: [example/infra]
  allowed_secret_locations: [example/blog/secret/REPO_INFRA_TOKEN]
  max_evidence_age_hours: 24
  expiry_warning_days: 14
```

Use ambient `CREDGRAPH_GITHUB_TOKEN` from your existing credential manager for
the reader's own authentication. Never pass a token in CLI arguments or commit it.
An authorized GitHub App needs repository Secrets: read and, where used,
organization Personal access tokens: read. Metadata availability depends on your
installation permissions. CredGraph neither requests privileges nor creates an
App/token. Use a separate identity for lifecycle tools.

The reader only calls fixed `https://api.github.com` GET endpoints for repository
and configured environment secret metadata, organization fine-grained PAT
metadata, and that PAT access record's repository list. Pagination and response
sizes are bounded; truncation or inaccessible pages produce UNKNOWN. Redirects
are disabled. It never uses discovered credentials to test access. Provider token
names and response/error bodies are discarded. Secret values are not requested.

PAT metadata is matched **only by registered token ID**, never by a secret or PAT
name. Provider metadata does not prove which value is stored in the secret.
Organization PAT records do not verify runtime validity of stored contents; live
validity remains UNKNOWN. Classic PATs, GitHub App grant metadata, runtime
GITHUB_TOKEN grants and usage telemetry are not collected in this MVP. GHCR
package Actions access is UNKNOWN in live mode and requires manual inspection.
Positive/negative package access and usage evidence in the demo are synthetic.

Configured environment bindings name an exact environment location. Environment
fallback and organization-level secret availability are not inferred; unavailable
locations stay UNKNOWN. Organization secret inventory is not implemented.

## Workflow coverage and limits

The scanner inventories `.github/workflows/*.yml` and `*.yaml`, recognizes static
`secrets.NAME`, `secrets['NAME']`, `secrets["NAME"]` and `github.token` references,
and follows local reusable workflows with explicit mappings or local `inherit`.
Call edges retain their source location; effective reusable-workflow permission
ceilings remain UNKNOWN. Cycles, YAML aliases/merge keys, duplicate mappings,
symlinks, dynamic references and remote reusable workflows fail closed.

The small inferred-requirement catalogue covers
`peter-evans/repository-dispatch@v3`, `actions/checkout@v4/v5/v6`, and same-job
`docker/login-action@v3` → `docker/build-push-action@v6` with a literal GHCR package
target and `push: true`. This catalogue is a static model, not verification of
downloaded action code. Other versions, SHA-pinned variants and actions are
UNKNOWN until a reviewed rule is added. Scripts are never parsed into API calls,
run or sent to a model. Raw YAML/script contents are never included in evidence.
Only recognized metadata identifiers and source positions appear in reports.

This is a repository snapshot, not an organization-wide runtime census. It does
not inspect all branches, pull-request workflow trust, containers, composite
actions, runner state or external consumers. It cannot certify least privilege
from static analysis. All scope reduction and creation proposals are manual.

## Development

```sh
go test -race -cover ./...
go vet ./...
go build ./cmd/credgraph ./cmd/demo-fixtures
```

See [architecture and adapter contract](docs/architecture.md),
[security boundaries](SECURITY.md), and [contributing](CONTRIBUTING.md).
