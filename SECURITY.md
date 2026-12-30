# Security boundaries

- Discovery never retrieves credential values. GitHub auth uses only the
  reader's ambient API token and sends it to fixed api.github.com GET endpoints.
- Config/snapshot schemas accept metadata only; unknown fields fail with a
  sanitized error. Do not put secret material into metadata identifiers either.
  This is not a scanner capable of recognizing all secrets disguised as names.
- Reports, graphs, plans and journals contain no secret-value fields. Raw
  workflows, scripts, remote response bodies and underlying transport/YAML parse
  errors are never echoed. There is no telemetry, LLM call or arbitrary execution.
- Audit is pure after read-only collection. It has no executor dependency, no
  write API client and no filesystem output mode.
- Explicit bindings are operator assertions. Metadata and names never prove the
  stored value's identity. Unavailable grants/expiry/usage remain UNKNOWN.
- Reconcile permits only an unchanged, unexpired, exactly approved synthetic
  rotation. Source and plan digests, complete fresh evidence, target AND secret
  location allowlists, exact existing grants and controller identity checks apply.
- Personal PAT creation, scope changes, real GHCR permissions and unsupported
  provider operations remain manual. The controller cannot rotate its own
  registered identity. Policy/config must be protected by the operator's Git
  review and filesystem access controls; the tool cannot defend against a local
  administrator replacing policy, binaries or execution state.
- The plan digest is explicit local approval, not signer authentication or a
  multi-party approval system. Production execution is disabled.
- Synthetic journals are private files (0600) inside a private directory (0700).
  Symlinks and existing state/locks are rejected. Directory ownership/permissions
  and immutable reviewed inputs are operator responsibilities. This MVP does not
  claim protection against a hostile concurrent local filesystem administrator.
- A failed generate/distribution/verification stops before revocation. Failed
  verification retains the old credential and stops; partial distribution may
  leave consumers on different versions. Recovery is manual. A durable intent
  without a success record is uncertain and must be investigated, never retried
  blindly. Successful adapter calls followed by a journal failure are also
  uncertain; fail-closed means stop, not proof that nothing changed.
- Fake replacement bytes never enter persistence or output and are overwritten
  when the transaction exits. Go/OS memory lifetime is not a vault-grade zeroing
  guarantee. No real credential generation/distribution is implemented.

Report security issues privately to the maintainers through the repository's
security advisory channel once hosted. Do not include real tokens or values in
issues, reproductions or pull requests. No hosted repository has been configured
by this local MVP.
