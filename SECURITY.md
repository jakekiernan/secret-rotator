# Security Policy

## Supported versions

This project is pre-1.0. Security fixes land on `main`.

## Reporting a vulnerability

Please do not open a public GitHub issue for a vulnerability.

Email the maintainer through the GitHub security advisory flow on
[jakekiernan/secret-rotator](https://github.com/jakekiernan/secret-rotator/security/advisories/new).

Include:

- affected version or commit
- impact
- reproduction steps using synthetic data only

You should receive an acknowledgement within seven days.

## Security properties

- Secret values are written only to Kubernetes Secrets.
- RotationPolicy status, events, and logs must not contain credential values.
- The operator RBAC is limited to the resources it reconciles.
- Production Vault access, when implemented, uses the Kubernetes auth method. Static Vault tokens are out of scope.

## Out of scope reports

- Findings that require cluster-admin or the ability to read Secrets directly.
- Issues in third-party demo dependencies that this repository does not ship.
