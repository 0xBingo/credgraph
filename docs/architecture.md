# Architecture

```text
Git-reviewed metadata config + local workflows
                    |
           static scanner + Reader (metadata GET only)
                    |
       graph: identity → location → job → resource → action → target → permission
                    |
         Audit(config, graph, snapshot, clock) — pure function
                    |
         plan builder — manual handoffs or exact synthetic rotation
                    |
 review plan file + explicit digest approval
                    |
 ValidatePlan (rebuild expected plan, policy, source, expiry, freshness)
                    |
 durable journal → Executor (generate → distribute all → verify all → revoke old)
```

`internal/credgraph` contains the domain model, workflow scanner, pure audit,
plan policy, CLI and adapters. `cmd/credgraph` only wires cancellation and streams.
`cmd/demo-fixtures` creates isolated, fresh copies of embedded fake organization
metadata. No value-bearing workflow object crosses into the graph model.

Reader and Executor are different interfaces. The GitHub reader does not
implement Executor. An executor receives a typed Action whose exact scopes,
targets, locations, consumers and step list were validated against a regenerated
plan. It cannot receive a URL, shell command, script, arbitrary API verb or a
permission-broadening request. New providers must expose capabilities narrowly;
unsupported creation, grant changes or distribution remain manual.

Source digests cover normalized configuration, workflow file bytes and snapshot
metadata. They bind approval to reviewed inputs; raw workflow bytes are transient
and never emitted. Plan digests cover the canonical JSON struct excluding its
digest field. Neither digest is an authentication credential or a digital
signature. Approval attests to the local caller's review; a production controller
needs an external trusted approval authority, protected config and durable state.

Reconciliation is intentionally a single credential transaction. The synthetic
adapter creates opaque replacement bytes in process memory, marks distribution,
verifies all simulated consumers, and only then marks the old credential revoked.
It is a behavior simulation, not a real issuer, secret transport or vault. The
metadata journal is synced before each step, and an existing journal blocks
replay, including after failure. No automated crash recovery or partial rollback.

Future Kubernetes discovery should read workload references and service account
metadata, not Secret data. Workload federation and short-lived App credentials
are preferred where the destination supports them. Reuse ESO for distribution,
SecretZero for supported lifecycle generation, and authorized GitGuardian
metadata for evidence. None is automatically installed or invoked by this MVP.
