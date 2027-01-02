# secret-rotator

secret-rotator is a Kubernetes operator that rotates database and API credentials without taking the application down. It issues a new credential, keeps the previous credential valid through a grace period, verifies application health, and only then revokes the old credential. If verification fails, it restores the previous credential and marks the policy Degraded. Secret values never appear in logs, events, metrics labels, or custom resource status.

The operator rotates credentials with a mock provider, a Vault PostgreSQL provider, and a generic webhook provider. Vault access uses the Kubernetes auth method and rejects static Vault tokens. A validating admission webhook rejects unsafe RotationPolicy specs. A Helm chart is included under `charts/secret-rotator`.

## Why rotation breaks applications

Most rotation jobs overwrite a password in place and hope every replica reconnects. That fails in three common ways:

1. The database accepts only the new password while some pods still hold the old one.
2. Connection pools keep authenticated sessions until they recycle, then fail closed.
3. A failed rollout leaves the only remaining credential revoked, so the outage lasts until a human restores a backup.

The dual-credential flow avoids that window. Both credentials work until the probe succeeds and the grace period ends.

```mermaid
sequenceDiagram
  participant Policy as RotationPolicy
  participant Op as secret-rotator
  participant Prov as Provider
  participant Sec as Secret
  participant App as Workload
  participant Probe as Health probe

  Policy->>Op: rotation due or rotate-now
  Op->>Prov: Issue new credential
  Prov-->>Op: credential ID + values
  Op->>Prov: canary the new credential
  Op->>Sec: write current=new, previous=old
  Op->>App: rolling restart, annotated reload, or hot-reload annotation
  Op->>Probe: verify health
  alt probe succeeds
    Op->>Op: wait grace period
    Op->>Prov: Revoke previous credential
    Op->>Sec: drop previous keys
  else probe fails
    Op->>Sec: restore previous credential
    Op->>Prov: Revoke unused new credential
    Op->>Policy: Degraded=True
  end
```

## Architecture

```mermaid
flowchart LR
  RP[RotationPolicy]
  C[Controller]
  E[State machine]
  M[Mock provider]
  V[Vault PostgreSQL provider]
  H[Webhook provider]
  S[Target Secret]
  W[Workload]
  P[Probe]

  RP --> C --> E
  E --> M
  E --> V
  E --> H
  E --> S
  E --> W
  E --> P
```

## 30-second quickstart

Requires Go 1.27.5. The demo is fully offline and uses synthetic data only.

```bash
git clone https://github.com/jakekiernan/secret-rotator.git
cd secret-rotator
make demo
```

Example output (credential IDs change every run; secret values are never printed):

```
secret-rotator offline demo (synthetic data only)
1) bootstrap initial credential
  [after bootstrap] phase=Idle credentialID=d8370a12-725a-42ab-a461-7eda9b5622a1 usernameKeyPresent=true passwordKeyPresent=true previousPasswordPresent=false
2) rotate with dual credentials, verify, then revoke the old credential
  [after successful rotation] phase=Idle credentialID=c5e12dc8-7063-4418-a9ba-068e94ad1d6f usernameKeyPresent=true passwordKeyPresent=true previousPasswordPresent=false
3) force verification failure and roll back
  [after rollback] phase=Degraded credentialID=5436a994-f3a3-4057-a00f-7778f002d8a5 usernameKeyPresent=true passwordKeyPresent=true previousPasswordPresent=false
rollback restored the previous credential; policy is Degraded
demo complete
```

Run the unit and envtest suites:

```bash
make test
make coverage
```

Latest local coverage from `make test`: **51.1%** of statements. The uncovered remainder is mostly generated API code, `cmd/main.go`, and e2e helpers.

## RotationPolicy

```yaml
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: payments-db
spec:
  targetSecret:
    name: payments-db
  provider:
    type: mock
    mock:
      usernamePrefix: payments
  schedule:
    interval: 24h
  gracePeriod: 5m
  rollout:
    strategy: none
  verification:
    type: mock
    timeout: 30s
```

| Field | Purpose |
| --- | --- |
| `spec.targetSecret` | Secret name and optional key names. Defaults: `username`, `password`, `previous-username`, `previous-password`. |
| `spec.provider.type` | `mock`, `vaultPostgres`, or `webhook`. |
| `spec.schedule` | Exactly one of `interval` or `cron` (UTC, five fields). |
| `spec.gracePeriod` | How long the previous credential stays valid after a successful probe. |
| `spec.rollout.strategy` | `rollingRestart`, `hotReload`, or `none`. Restart and hot-reload require `workloadRef`. |
| `spec.rollout.workloadRef` | Deployment or StatefulSet in the policy namespace. Required for restart, hot-reload, and annotated reload. |
| `spec.rollout.timeout` | How long to wait for an annotated reload. Defaults to 5m. |
| `spec.verification` | `secretKeys`, `http`, `mock`, or `none`. |
| `spec.canary` | Optional pre-publish check: `sql` (connect and ping), `http`, `mock`, or `none`. |
| `spec.dryRun` | When true, the controller writes a status preview and does not issue credentials or update the Secret. |
| `status` | Phase, credential IDs, timestamps, conditions, dry-run preview. No secret values. |

Annotate a policy with `secret-rotator.io/rotate-now=true` to rotate immediately.

The validating webhook rejects a policy when:
- `spec.schedule.cron` is invalid or fires more often than `--min-cron-interval` (default 5m)
- `spec.gracePeriod` is shorter than `--min-grace-period` or the referenced workload `terminationGracePeriodSeconds`
- `spec.targetSecret.namespace` is set to a namespace other than the policy namespace
- the policy namespace is outside `--allowed-namespaces` when that flag is set

`kubectl apply --dry-run=server` runs the same admission checks without persisting the object.

If the canary fails, the operator revokes the unused credential and leaves the target Secret unchanged.

Annotate a Deployment or StatefulSet with `secret-rotator.io/reload=true` when the process reads the Secret only at startup. After the canary succeeds and the Secret is updated, the operator patches the pod template, waits until the rollout is ready, and respects a matching PodDisruptionBudget. The previous credential is revoked only after that readiness gate. Workloads without the annotation keep the configured `spec.rollout.strategy` behavior, including no restart when the strategy is `none`.

During grace, the Secret contains both current and previous keys. Applications that read only `username`/`password` keep working.

## Metrics

| Metric | Type | Meaning |
| --- | --- | --- |
| `secret_rotator_rotations_total` | counter | Rotation attempts by result and provider |
| `secret_rotator_failures_total` | counter | Failed rotations by provider and reason |
| `secret_rotator_credential_age_seconds` | gauge | Age of the current credential |
| `secret_rotator_time_since_last_rotation_seconds` | gauge | Seconds since the last successful rotation |

The operator also writes JSON-lines audit events to stdout. Each event includes the rotation ID, policy, provider, action, and credential ID. It does not include secret values.

## Security defaults

- The operator ClusterRole can manage RotationPolicies, Secrets, Deployments, StatefulSets, PodDisruptionBudgets, Pods, and Events. It cannot delete Secrets.
- Logs and status store credential IDs, not passwords.
- The validating webhook enforces namespace isolation and rejects aggressive cron schedules.
- The mock provider is for tests and demos. Do not use it for production credentials.
- The Helm chart generates webhook serving certificates and installs a `ValidatingWebhookConfiguration`.

See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).

## Development

```bash
make lint
make test
make demo
```

Kind e2e tests (`make test-e2e`) require Docker, kind, and kubectl. CI runs them on every pull request.

The Vault demo needs the same tools:

```bash
make demo-kind
```

That target creates a kind cluster, starts Vault dev mode and PostgreSQL with synthetic credentials, deploys the operator, and runs a Vault-backed rotation. It does not print secret values.

## License

Apache License 2.0. See [LICENSE](LICENSE).
