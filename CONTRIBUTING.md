# Contributing to NPS

Start with the [local demo](README.en.md), the [architecture](docs/ARCHITECTURE.md) and the [acceptance scenarios](docs/ACCEPTANCE.md). User-facing strings belong in both English and Polish. Use English for code, stable identifiers and commit summaries.

## Choose the right channel

- Report vulnerabilities through [GitHub's private security form](https://github.com/nerdrip/na-pohybel-skurwysynom/security/advisories/new). See [SECURITY.md](SECURITY.md).
- For a reproducible defect, open a public issue with versions, a synthetic example and the observed and expected outcomes.
- Discuss new sensors, data exports or changes to a versioned contract before implementing them. Include the minimum privileges, time and space limits, failure mode and redaction rules.

Never attach customer information, identifiers from real incidents, log extracts, secrets, private hostnames, screenshots of production systems or real samples. Use reserved documentation addresses, fictitious accounts and temporary directories. Do not exercise a live server to demonstrate an issue.

## Branches and reviews

| Branch | Purpose | Merge path |
|---|---|---|
| `main` | Public integration snapshot before the first release, then reviewed releases | A release or hotfix pull request |
| `develop` | Integration of reviewed work | Start a release branch here |
| `feature/<topic>` | One small improvement, based on `develop` | Pull request to `develop` |
| `release/X.Y.Z` | Stabilization, acceptance evidence and release notes | Pull request to `main`, then merge the changes back into `develop` |
| `hotfix/<topic>` | Urgent correction based on the released `main` | Pull request to `main` and backport to `develop` and any affected open release |

Only an approved, signed version tag identifies a stable release. The initial import establishes the baseline for all three long-lived lines of work. The release branch is temporary. Do not assume the initial snapshot has passed VM acceptance.

For a clone of your fork with the upstream repository configured as `upstream`, start a change with

```sh
git fetch upstream
git switch -c feature/source-health upstream/develop
```

Write small commits such as `fix(source): retain the gap after a failed read`. Explain any compatibility change in the body. Preserve the review history. Avoid rewriting shared branches. Delete merged topic branches only after the changes are present in the target branch.

## Before opening a pull request

1. Reproduce the problem with a failing synthetic test. Add a positive case and a refusal or recovery case. Check restart, duplicates and clock boundaries when relevant.
2. Run the tests in a disposable Linux environment using the [build guide](docs/RUN.md). Run `make test` during development, `make verify` for the full check and `node tests/demo.mjs` for the static preview.
3. For dependency changes, verify the pinned versions and checksums, then run `make build` and `python3 tools/notices.py` offline with the verified module cache. Review the changes to [third-party notices](THIRD_PARTY_NOTICES.txt). Repeat `make verify`.
4. Update tests, documentation and [the changelog](CHANGELOG.md) together. Distinguish a fixture, an isolated container and a deployment test. State what is untested.
5. Check `git diff --cached --check` and inspect the complete staged diff, including generated files. Do not commit generated binaries, package archives, local configuration or credentials.

The [CI workflow](docs/CI.md) runs with read-only repository permissions. Review [the release checklist](docs/RELEASE.md) before proposing a version. There is no automatic production deployment.

Unless explicitly agreed otherwise, contributions are made under the [Apache License 2.0](LICENSE). Keep third-party copyright and attribution notices intact.
