# Rotating secrets without outages

I built secret-rotator because in-place password rotation kept showing up as an availability problem. A job would change the database password, some replicas would reconnect, and the rest would fail until someone restarted them. The credential was "rotated," and the application was down.

The fix is older than this operator: keep two credentials valid at once. Issue a new login, write it where the app already looks, reload or restart the workload, prove the app is healthy, wait a grace period, then revoke the old login. If the health check fails, put the old credential back and mark the policy Degraded.

That flow is simple to describe and easy to get wrong in the details. Status objects and logs must never hold the password. Vault access should use Kubernetes auth, not a long-lived token sitting in an environment variable. Rollback has to restore the previous Secret keys before the new credential is revoked. And a static database role that overwrites a single username cannot do this without downtime, so the Vault provider uses two roles.

`make demo` runs the mock path offline. `make demo-kind` runs the Vault PostgreSQL path on a local cluster with synthetic data. Both print phases and credential IDs. Neither prints secret values.

I still treat the operator ServiceAccount as highly privileged. It can write the Secrets it rotates. Least-privilege RBAC and namespace scope are the containment boundary, not a substitute for protecting that identity.
