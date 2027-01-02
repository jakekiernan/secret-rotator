# Threat model

This document describes the v1 threat model for secret-rotator. It covers the mock, Vault PostgreSQL, and webhook providers.

## Assets

- Database and API credentials
- Target Kubernetes Secrets
- RotationPolicy objects and status
- Operator ServiceAccount credentials
- Vault tokens
- Audit and event history

## Adversaries

- A tenant who can create RotationPolicies in a namespace
- A compromised application Pod that can read its own Secret
- A cluster user who can read logs, events, or CR status
- A network attacker between the operator and Vault or a webhook
- A compromised CI workflow

## Trust boundaries

1. Kubernetes API server
2. Operator process
3. Credential provider (mock, Vault PostgreSQL, or webhook)
4. Application workload
5. CI runners

Compromise of the operator ServiceAccount is equivalent to write access on every Secret the operator can reach. Namespace scope and RBAC are the containment boundary.

## Threats and controls

| Threat | Control | Residual risk |
| --- | --- | --- |
| Credential values leak through logs or status | Status stores IDs only; demo and e2e assert secrets are absent from status and logs | A future debug log could regress; tests must stay in CI |
| In-place password overwrite causes an outage | Dual-credential Secret keys and grace period | Apps that cache credentials forever still need a reload or restart |
| Failed rollout revokes the only working credential | Probe before revoke; annotated reload waits for readiness and PDB; rollback restores previous keys | Rollback fails if previous keys were deleted out of band |
| Restart-only app keeps the old credential in process memory | Opt-in `secret-rotator.io/reload` annotation triggers a rolling restart and blocks revoke until ready | Workloads without the annotation are not restarted |
| Newly issued credential cannot authenticate | SQL or HTTP canary runs before the target Secret is updated | Canary is skipped when `spec.canary` is unset |
| Operator reads unrelated Secrets | ClusterRole is limited to Secrets, Deployments, StatefulSets, PodDisruptionBudgets, Pods, policies, and events | ClusterRole is cluster-wide; production installs should consider namespaced Roles |
| Stolen long-lived Vault token | Kubernetes auth only; static Vault tokens are rejected | Compromise of the operator ServiceAccount still yields Vault login |
| Webhook SSRF | URL scheme allow-list (`http`/`https`); redirects are not followed | A tenant who can create policies can still target in-cluster HTTP URLs |
| Malicious RotationPolicy | Validating webhook rejects invalid or aggressive cron, short grace periods, and cross-namespace Secret targets | A cluster admin can disable the webhook |
| Supply-chain compromise in CI | Actions pinned by commit SHA; least-privilege `permissions`; govulncheck | Runner compromise remains possible |

## What this operator does not claim

- etcd encryption at rest (cluster configuration)
- Protection against a principal who can already read the target Secret
- Automatic rotation of credentials the operator did not issue
