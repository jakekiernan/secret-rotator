# secret-rotator plan

Kubernetes operator that rotates database and API credentials through HashiCorp Vault with no downtime, rollback, and audit evidence.

This document is the v1 design record. Implementation follows the milestones at the end. Docs only claim behavior that is implemented and tested.

## Scope

### In scope (v1)

- Namespaced CRD `RotationPolicy`: target Secret, provider, schedule (cron or interval), grace period, rollout strategy, verification probe.
- Providers:
  - **mock** — in-cluster/synthetic credentials for tests and the offline demo.
  - **vaultPostgres** — HashiCorp Vault database secrets engine, dynamic or static roles, authenticated with the Kubernetes auth method.
  - **webhook** — HTTP provider interface so other systems can plug in issue/revoke/verify without forking the operator.
- Zero-downtime dual-credential flow: issue a new credential, write it to the Kubernetes Secret (current + previous keys), trigger a rolling restart or a hot-reload annotation, verify application health, then revoke the old credential after the grace period.
- Rollback: if verification fails, restore the previous credential, revoke the unused new credential, and mark the policy `Degraded` with a status condition and Kubernetes event.
- Observability: Prometheus metrics, Kubernetes events, structured JSON-lines audit log. No secret values in logs, events, metrics labels, or status.
- Security: least-privilege RBAC; Vault auth via Kubernetes auth (no static Vault tokens); synthetic data only.
- Admission: validating webhook for cron, grace period, and namespace isolation; dry-run simulation.
- Canary: SQL ping or HTTP check of a newly issued credential before the target Secret changes.
- Reload: opt-in Deployment or StatefulSet rolling reload for restart-only consumers, gated on readiness and PodDisruptionBudget before the previous credential is revoked.

### Out of scope (v1)

- Multi-cluster rotation, Vault Enterprise namespaces/performance replication.
- Automatic discovery of every Secret in a cluster.
- In-place mutation of application source code. Consumers must tolerate a rolling restart or reload credentials on Secret change / annotation.
- Replacing Vault Agent or the Secrets Store CSI driver. The operator can write a Kubernetes Secret that those tools already sync; CSI-only delivery is a documented follow-on.
- Cloud-provider IAM user rotation (AWS/GCP/Azure access keys). The webhook provider is the extension point.

## Architecture

```mermaid
flowchart LR
  RP[RotationPolicy CR]
  C[RotationPolicy controller]
  SM[Rotation state machine]
  P[Provider interface]
  M[Mock provider]
  V[Vault PostgreSQL provider]
  W[Webhook provider]
  S[Target Secret]
  WL[Workload Deployment]
  PR[Verification probe]
  VA[Vault]
  PG[(PostgreSQL)]
  AUD[JSON-lines audit log]
  MET[Prometheus metrics]

  RP --> C --> SM
  SM --> P
  P --> M
  P --> V
  P --> W
  V --> VA
  VA --> PG
  SM --> S
  SM --> WL
  SM --> PR
  SM --> AUD
  SM --> MET
```

### Control loop

1. Watch `RotationPolicy` objects and owned Secrets.
2. Compute the next rotation time from `spec.schedule` (interval or cron) and `status.lastRotationTime`.
3. When a rotation is due, or `secret-rotator.io/rotate-now` is annotated, run the state machine. Persist phase in `status` so a restart resumes instead of issuing a second live credential.
4. Requeue at the next deadline (schedule, grace period, probe retry, or rollout wait).

### Dual-credential Secret layout

The operator writes well-known keys on the target Secret. Values never appear in CR status.

| Key | Meaning |
| --- | --- |
| `username` / `password` (configurable) | Credential the application should use now |
| `previous-username` / `previous-password` | Credential still valid during the grace period |
| annotations `secret-rotator.io/credential-id` | Provider ID of the current credential (lease ID, mock ID, webhook ID) |
| annotations `secret-rotator.io/previous-credential-id` | Provider ID of the credential waiting for revocation |

Applications that only read `username`/`password` keep working. During grace, both credentials authenticate. After grace, the previous keys are removed and the old credential is revoked.

### State machine

```
Idle → Issuing → Publishing → RollingOut → Verifying → GracePeriod → Revoking → Idle
                                      ↘ Verifying failed → RollingBack → Degraded
```

- **Issuing**: provider creates a new credential. The previous credential stays valid.
- **Publishing**: Secret is updated so current keys hold the new credential and previous keys hold the old one.
- **RollingOut**: either patch the target Deployment (rolling restart) or set a hot-reload annotation. `none` skips this step for apps that watch the Secret. A workload annotated `secret-rotator.io/reload=true` is patched and must reach readiness, subject to PodDisruptionBudget, before verification and revoke.
- **Verifying**: run the configured probe until success or timeout.
- **GracePeriod**: wait `spec.gracePeriod` so in-flight requests and unreloaded replicas can finish with the old credential.
- **Revoking**: provider revokes the previous credential; previous Secret keys are cleared.
- **RollingBack**: restore previous Secret data, revoke the new credential, set `Degraded=True`.

### Provider interface

```go
type Provider interface {
    Issue(ctx context.Context, req IssueRequest) (*Credential, error)
    Revoke(ctx context.Context, credentialID string) error
}
```

`Credential` carries an ID, Secret key/value map, and expiry. The controller never logs `Credential` values.

Vault PostgreSQL uses two slots (role A / role B, or dynamic leases) so the old login remains valid until revoke. A single static role whose password is overwritten in place cannot be zero-downtime; that limitation is documented on the CRD.

Webhook provider POSTs JSON to configured URLs with a bearer token from a referenced Secret. Responses must not be echoed into status.

### Vault authentication

The operator ServiceAccount logs in with the Vault Kubernetes auth method. The Vault role is bound to that ServiceAccount and namespace, with a policy that can only:

- read/issue the configured database roles
- revoke leases it created
- look up its own token

Static Vault tokens in environment variables or Secrets are rejected by configuration validation.

## Threat model summary

Full analysis lives in `docs/threat-model.md` (milestone 2+). Summary of assets, adversaries, and controls:

| Asset | Threat | Control |
| --- | --- | --- |
| Database and API credentials | Theft from logs, events, CR status, metrics | Redact by construction; status stores IDs and timestamps only; tests assert secrets never appear in logs |
| Target Secret | Operator or attacker overwrite / leak | RBAC limited to Secrets in watched namespaces; optional namespace allow-list |
| Vault | Stolen long-lived token | Kubernetes auth, short-lived Vault tokens, no static tokens |
| PostgreSQL | Old credential remains valid forever | Revoke after grace; Degraded if revoke fails |
| Application availability | Rotation breaks live traffic | Dual credentials + probe + rollback |
| Audit trail | Tampering or gaps | Append-only JSON-lines with rotation ID, actor, outcome; no secret material |
| Webhook provider | SSRF, token leak, malicious provider | HTTPS by default, allow-listed URL schemes, token from Secret, timeouts, no redirect following to unexpected hosts |
| CI / supply chain | Compromised action or dependency | Actions pinned by commit SHA, least-privilege `permissions`, govulncheck, Dependabot |

Trust boundaries: Kubernetes API, Vault, the target database, webhook endpoints, and the operator process. Compromise of the operator ServiceAccount is equivalent to control of every Secret it can write; RBAC and namespace scope are the primary containment.

## Key design tradeoffs

1. **Write a Kubernetes Secret vs Vault Agent/CSI only.** Writing a Secret matches how most apps already consume credentials and makes rollback a Secret restore. CSI remains compatible if the Secret is the sync target. Tradeoff: the credential exists in etcd (encrypted at rest if the cluster is configured that way).

2. **Two live credentials vs in-place password change.** Dual credentials are required for zero downtime. Static Vault roles that rotate a single username need a second role/slot. Documented rather than hidden.

3. **Controller-owned state machine vs Job-per-rotation.** A state machine in the reconciler survives restarts with status as the checkpoint. Jobs would isolate credentials in a Pod but add RBAC and failure modes. Status never stores secret values; in-flight credential material lives in the target Secret (and provider).

4. **Hot-reload annotation vs forced rolling restart.** Restart is the safe default. Hot-reload is opt-in for apps that watch files or annotations. Probe verification is what makes either strategy safe.

5. **Grace period vs immediate revoke.** Immediate revoke causes a thundering herd of auth failures on old connections. Grace period extends the window where a stolen old credential still works. Default is minutes, not hours; metrics expose credential age.

6. **Mock provider in the same binary.** Tests and `make demo` stay offline and deterministic. The mock provider is disabled unless a policy explicitly selects it; production clusters should omit mock policies via admission or policy engine (documented, not enforced by a bundled webhook in v1).

7. **Webhook provider vs compiled-in cloud providers.** A narrow HTTP contract keeps the operator small and auditable. Callers must run their own issuer.

## Milestones

Each milestone is one pull request.

1. **Scaffold, CRD, mock provider, full flow, tests.** Kubebuilder layout, `RotationPolicy`, mock provider, dual-credential state machine, envtest, unit tests including negative security tests, CI, linters, `make demo` offline.
2. **Vault PostgreSQL provider and kind demo.** Kubernetes auth, dynamic and static roles, kind demo with Vault dev mode, PostgreSQL, sample app, rotation path.
3. **Rollback, metrics, audit log.** Verification-failure rollback, Degraded condition, Prometheus metrics, JSON-lines audit, forced rollback in the demo.
4. **Webhook provider, Helm chart, release.** Webhook provider, Helm chart, Dockerfile/ko or goreleaser, SECURITY.md, CONTRIBUTING.md, threat model, blog post.

## Toolchain (pinned at plan time)

- Go 1.27.5
- kubebuilder v4.16.0 / controller-runtime v0.25.3 / Kubernetes libraries v0.37.x
- golangci-lint v2.16.0
- kind v0.33.0, Helm 3.22.2 or 4.3.3
- Vault 2.2.x

CI uses these patched versions. Vulnerability scanners fail the build on known-unfixed toolchain issues.
