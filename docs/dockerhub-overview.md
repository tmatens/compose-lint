# compose-lint

**Docker Compose security linter.** Catches dangerous misconfigurations in `compose.yml` before they reach production — and auto-fixes the unambiguous ones, dry-run first. Grounded in the [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) and [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker).

In a study of 11,111 public Docker Compose files on GitHub, **99% of the 5,907 ordinary files that lint had at least one security finding**. 41% had a finding rated HIGH or CRITICAL, and 11% had a CRITICAL. [Read the full *State of Docker Compose Security* report →](https://tmatens.github.io/compose-lint/state-of-compose/)

![compose-lint scanning a docker-compose.yml: severity-sorted findings with fix guidance and reference URLs, then the FAIL verdict.](https://raw.githubusercontent.com/tmatens/compose-lint/main/docs/assets/demo.gif)

**What it catches** — 28 rules, each citing its OWASP/CIS grounding ([full rules table](https://tmatens.github.io/compose-lint/#rules)):

- Privilege flaws — `privileged: true`, missing `cap_drop`, `no-new-privileges` not set, root user, host namespace sharing
- Network exposure — wildcard port binds, `network_mode: host`
- Supply-chain — unpinned images, missing digest pins
- Filesystem and credential leaks — Docker socket mounts, sensitive host paths, plaintext credentials in `environment:`

It grades the stack Compose would build, not only the file you name: a sibling `compose.override.yml` is merged in, `.env` fills `${VAR}` references, and `include:` and `extends:` are followed, so a `privileged: true` set in an override is caught like one in the main file. Details: [What a run reads](https://tmatens.github.io/compose-lint/what-a-run-reads/).

## Usage

```bash
docker run --rm -v "$(pwd):/src" composelint/compose-lint            # lint the current directory
docker run --rm -v "$(pwd):/src" composelint/compose-lint fix        # preview auto-fixes (dry-run diff)
docker run --rm -v "$(pwd):/src" composelint/compose-lint --explain CL-0001
```

Auto-detects `compose.yml` / `docker-compose.yml` variants; pass filenames to lint specific files. `fix --apply` writes the mechanically unambiguous fixes in place (atomic, re-parsed and re-linted before writing); context-dependent findings are never auto-edited; each is listed with the fix to make by hand. Unambiguous is not harmless — the guarantee is about the edit, not the outcome, so edits that change runtime behavior (e.g. `read_only: true`) are labelled `⚠ behavior-changing` in the diff. Read those before `--apply`. The report is plain text unless you add `-t` at a terminal; see [Color](https://tmatens.github.io/compose-lint/cli/#color). Writing (`fix --apply`, `init`, `check --output`) needs `--user "$(id -u):$(id -g)"`, and a project that references files above its own directory needs the repository root mounted; see [Running from the Docker image](https://tmatens.github.io/compose-lint/cli/#running-from-the-docker-image). Also on PyPI: `pip install compose-lint` (Python 3.11+).

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No findings at or above the `--fail-on` threshold (default: `high`) |
| 1 | One or more findings at or above the threshold |
| 2 | compose-lint couldn't run, or couldn't see the whole stack (a [coverage gap](https://tmatens.github.io/compose-lint/compatibility/#coverage-gaps-are-not-findings)) |

Output formats: human `text` (default), `json`, and `sarif` — SARIF uploads render findings and suggested fixes directly on GitHub pull requests. Suppressions live in a reviewable `.compose-lint.yml` with per-service reasons and stay visible in output, marked SUPPRESSED. See [configuration](https://tmatens.github.io/compose-lint/configuration/), the [GitHub Action](https://tmatens.github.io/compose-lint/github-action/), and [CI integration recipes](https://github.com/tmatens/compose-lint#ci-integration) (GitHub Actions, GitLab, Forgejo/Gitea, pre-commit).

## This image

- No base image (`FROM scratch`): built from [Wolfi](https://github.com/wolfi-dev/os) packages installed at locked versions into an empty root, multi-arch (`linux/amd64` + `linux/arm64`), nonroot UID 65532, no shell or package manager at runtime. The image contains third-party software under its own licences, listed in its SBOM.
- Every release ships SLSA build provenance, Sigstore attestations, and an [OpenVEX](https://openvex.dev/) document; Docker Scout scans the published image daily. To verify an image's signature, see [Verifying a release](https://tmatens.github.io/compose-lint/verifying/).
- Tracked on [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/tmatens/compose-lint) and [OpenSSF Best Practices](https://www.bestpractices.dev/projects/12472).
- To run the container itself fully hardened, see [Running with full hardening](https://tmatens.github.io/compose-lint/running-hardened/).

## Links

[Documentation](https://tmatens.github.io/compose-lint/) · [GitHub](https://github.com/tmatens/compose-lint) · [PyPI](https://pypi.org/project/compose-lint/) · [Rule docs](https://tmatens.github.io/compose-lint/#rules) · [Changelog](https://github.com/tmatens/compose-lint/blob/main/CHANGELOG.md) · [Security policy](https://github.com/tmatens/compose-lint/blob/main/.github/SECURITY.md) · [MIT license](https://github.com/tmatens/compose-lint/blob/main/LICENSE)
