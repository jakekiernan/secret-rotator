# secret-rotator

secret-rotator is a Kubernetes operator that rotates database and API credentials without taking the application down. It issues a new credential, keeps the previous credential valid through a grace period, verifies application health, and only then revokes the old credential. If verification fails, it restores the previous credential and marks the policy Degraded. Secret values never appear in logs, events, metrics labels, or custom resource status.

The operator currently rotates credentials with the mock provider and the Vault PostgreSQL provider. The Vault provider authenticates with the Kubernetes auth method and rejects static Vault tokens. The webhook provider, Prometheus metrics, and Helm chart land in later milestones.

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
  Op->>Sec: write current=new, previous=old
  Op->>App: rolling restart or hot-reload annotation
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
  S[Target Secret]
  W[Workload]
  P[Probe]

  RP --> C --> E
  E --> M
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

Latest local coverage from `make test`: **40.3%** of statements. The uncovered remainder is mostly generated API code, `cmd/main.go`, and e2e helpers.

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
| `spec.provider.type` | `mock` is implemented. `vaultPostgres` and `webhook` are reserved on the CRD and rejected until those providers are enabled. |
| `spec.schedule` | Exactly one of `interval` or `cron` (UTC, five fields). |
| `spec.gracePeriod` | How long the previous credential stays valid after a successful probe. |
| `spec.rollout.strategy` | `rollingRestart`, `hotReload`, or `none`. Restart and hot-reload require `workloadRef`. |
| `spec.verification` | `secretKeys`, `http`, `mock`, or `none`. |
| `status` | Phase, credential IDs, timestamps, conditions. No secret values. |

Annotate a policy with `secret-rotator.io/rotate-now=true` to rotate immediately.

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

- The operator ClusterRole can manage RotationPolicies, Secrets, Deployments, and Events. It cannot delete Secrets.
- Logs and status store credential IDs, not passwords.
- The mock provider is for tests and demos. Do not use it for production credentials.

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
