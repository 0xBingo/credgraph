# Prior art and implementation decision

Reviewed before implementation, 2026-12-30. These are integration boundaries,
not claims of implemented integrations.

| Project | Existing capability | CredGraph decision |
| --- | --- | --- |
| [SecretZero](https://github.com/zloeber/SecretZero), Apache-2.0 | Declarative manifests, generators, destination seeding, rotation policies and lifecycle tracking | Do not implement a vault, generator framework or sync engine. Produce manual handoffs to SecretZero for supported lifecycle work. Never invoke its CLI with values. |
| [External Secrets Operator GitHub provider](https://external-secrets.io/latest/provider/github/) | PushSecret distributes GitHub Actions/Dependabot secrets; GitHub secrets cannot be fetched | Reuse ESO for future Kubernetes-to-GitHub distribution. MVP does not run ESO or read Kubernetes Secrets. |
| [GitGuardian NHI Governance sources](https://docs.gitguardian.com/nhi-governance/integrate-your-sources), [ggscout](https://docs.gitguardian.com/ggscout-docs/what-is-ggscout), [posture](https://docs.gitguardian.com/nhi-governance/improve-your-posture) | NHI inventory, metadata, validity, usage and posture. ggscout can collect values locally for hashing/checks | Complement with Git-reviewed workflow dependency and action/permission graphs. Do not copy secret scanning, hashing, value-based identity matching or validity probes. A future adapter may ingest explicitly authorized metadata-only exports. No GitGuardian integration is claimed. |

GitHub implementation references:

- [Actions secret metadata](https://docs.github.com/en/rest/actions/secrets): names and timestamps, never values. An explicit binding is an operator assertion, not proof of stored contents.
- [Repository dispatch](https://docs.github.com/en/rest/repos/repos#create-a-repository-dispatch-event): Contents: write on the destination repository for fine-grained credentials. Classic PAT scopes are not equivalent to fine-grained permission maps.
- [Organization PAT metadata](https://docs.github.com/en/rest/orgs/personal-access-tokens): approved fine-grained PAT grants/expiry/last use, only with authorized GitHub App access. The access record ID and token ID are different; use the access record ID for listing repositories, token ID for explicit registration matching. Missing records do not prove invalidity.
- [Package access](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility): package Actions access and token packages: write are separate. No package-level permission mutation is implemented; inspect package settings and Manage Actions access manually.

Reuse in the MVP is an explicit manual integration handoff, not linked libraries
or automatic execution. Live GitHub reads are deliberately narrow. Unsupported
metadata and incomplete collection become UNKNOWN. Discovery does not download
or execute actions, fetch arbitrary reusable workflow URLs, inspect token values,
call token validation endpoints or trigger workflows.
