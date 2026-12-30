# Contributing

Use Go 1.23+. Run `go test -race ./...`, `go vet ./...` and `go build ./cmd/...`.
Use only synthetic identifiers and metadata in fixtures. Never submit live
credentials or value-bearing response captures.

New workflow rules must label inferred requirements, include positive and unknown
variants, retain evidence, and never interpret arbitrary scripts. New readers
must prove their calls are read-only and keep permission/identity absence UNKNOWN
on incomplete collection. New execution adapters require separate security
review; a Reader must never gain execution capabilities implicitly.

Keep the CLI deterministic and metadata-only. Changes to plan content or policy
must invalidate prior approvals. Preserve failure, replay, allowlist,
self-escalation and no-write tests. Add regression tests for meaningful behavior
changes, not trivial plumbing.
