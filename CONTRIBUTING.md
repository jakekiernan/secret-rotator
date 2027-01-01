# Contributing

Thanks for looking at secret-rotator.

## Development

1. Install Go 1.27.5.
2. Run `make test` and `make lint`.
3. Run `make demo` to exercise the offline rotation flow.

Use synthetic credentials only. Do not commit real secrets, kubeconfigs, or Vault tokens.

## Pull requests

- Keep changes focused.
- Add or update tests, including a negative case when you change auth, RBAC, or secret handling.
- Do not log secret values.
- Pin GitHub Actions by full commit SHA.

## Code layout

- `api/v1alpha1` CRD types
- `internal/controller` reconciler
- `internal/rotation` state machine
- `internal/provider` credential backends
- `config` kustomize manifests

## License

By contributing, you agree that your contributions are licensed under Apache-2.0.
