# MVP validation

Validated locally on 2026-12-30 using Go 1.27.5, linux/amd64.

- `go vet ./...` passed.
- `go test -race -cover ./...` passed. Core package statement coverage: 76.8%;
  embedded demo package: 89.5%. Command entry points were also exercised as built
  binaries in the integration run; their Go unit-test coverage is 0%.
- Both CLI binaries built successfully.
- CLI integration created a fresh synthetic organization and exercised discover,
  audit, explain, manual planning, agent planning and approved reconciliation.
- The audit produced every supported status: OK, OVERPRIVILEGED, INSUFFICIENT,
  MISSING, EXPIRING, EXPIRED, UNUSED_CANDIDATE and UNKNOWN, with evidence.
- File hashes and modification times were identical before and after read-only
  discovery/audit. Unit tests additionally compare directories and file modes.
- Invalid PAT and missing GHCR package Actions access had different diagnoses.
- Successful rotation completed generate → distribute → verify → revoke old.
- Failed verification retained the old credential and never attempted revocation.
- Replay and `--agent` execution were rejected.

Tests cover exact approval, tampering even with a recomputed digest, grant
injection, target/location allowlists, self-rotation, plan expiry, future plans,
stale evidence, partial inventory, unknown dependencies, changed workflow and
provider metadata, unsupported/manual operations, journal locks/symlinks,
all-location/all-consumer ordering, and failures at every rotation stage.

Mocked GitHub tests inspect every outgoing request: GET only, fixed host, known
metadata paths and no request bodies. Provider token IDs are matched only after
explicit registration; names, remote values and error bodies never appear in
reports. Canary tests cover literal script material, secret-bearing input fields,
API authentication, response fields and accidental replacement formatting.
No live GitHub organization, credential, secret or package was modified or used
for these tests. Synthetic verification does not establish real consumer health.

Local integration artifacts are in the ignored `.credgraph/validation/` directory:
`results.json`, `audit.json`, `discover.json`, `remediation-plan.json`,
`rotation-plan.json`, `success.json`, `failed.json` and execution journals.
They are synthetic metadata only and are not part of the source distribution.

Reproduce the checks using a working Go installation:

```sh
go vet ./...
go test -race -cover ./...
go build ./cmd/...
```

See the README for building the CLI and generating fresh synthetic fixtures.
