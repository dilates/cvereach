# Governance

cvereach is a small, single-maintainer project. This document records how decisions are made so
contributors know what to expect.

## Roles

- **Maintainer** — merges PRs, cuts releases, holds final say on scope.
- **Contributors** — propose changes via issues and pull requests.

## Decision making

- Bug fixes and documentation: maintainer review, merged on green CI.
- New features: open an issue first. Accepted when they fit the principles in
  `CONTRIBUTING.md` (facts before narrative, determinism, offline, fail closed).
- Breaking changes to `facts.json` bump `schema_version` in `facts.py`.

## Releases

Semantic versioning. `CHANGELOG.md` is the source of truth. A release is tagged from `main`
after `pytest`, `ruff` and `mypy` pass.
