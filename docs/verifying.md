# Verifying a compose-lint release

Every release is signed in CI without a long-lived key. The release workflow's GitHub OIDC token gets a short-lived [Sigstore](https://www.sigstore.dev/) certificate that names the workflow and the tag it ran for, and the signature is recorded in Sigstore's public transparency log. Verifying a release means checking that certificate, so pin both of these:

- **Identity:** `https://github.com/tmatens/compose-lint/.github/workflows/publish.yml@refs/tags/vX.Y.Z`
- **Issuer:** `https://token.actions.githubusercontent.com`

A check that only asks "is there a valid signature" proves nothing, since anyone can sign anything with their own identity.

## Docker image

With [cosign](https://github.com/sigstore/cosign) 3 (the signatures are stored as OCI referrers in the Sigstore bundle format):

```bash
VERSION=0.34.0
cosign verify \
  --certificate-identity "https://github.com/tmatens/compose-lint/.github/workflows/publish.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "composelint/compose-lint:${VERSION}"
```

Pin the exact tag rather than a pattern. A pattern accepts any release's signature, so it cannot tell when a version tag has been moved onto an older, legitimately signed image; the exact identity can. Then pin the verified digest in your Compose file or CI, as the [hardening walkthrough](hardening.md) shows.

To accept any release, for example when checking `latest`, anchor the pattern at both ends:

```bash
cosign verify \
  --certificate-identity-regexp '^https://github\.com/tmatens/compose-lint/\.github/workflows/publish\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  composelint/compose-lint:latest
```

The image also carries an SPDX SBOM, attested with the same identity. `cosign verify-attestation` needs `--type` to find it:

```bash
cosign verify-attestation --type spdxjson \
  --certificate-identity "https://github.com/tmatens/compose-lint/.github/workflows/publish.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "composelint/compose-lint:${VERSION}"
```

From the release after 1.8.2, the image index also holds an SBOM that BuildKit wrote during the build, next to the build provenance. It is there so Docker Hub's Vulnerabilities column has an SBOM to read. It is not signed with the identity above, so verify the cosign one.

## What a scan of the image reports

From the release after 1.10.1 the image is built from [Wolfi](https://github.com/wolfi-dev/os) packages, installed at the versions listed in [`docker/wolfi-runtime.lock`](https://github.com/tmatens/compose-lint/blob/main/docker/wolfi-runtime.lock). The package database and `/etc/os-release` are kept in the image, so a scanner identifies each package and matches it against Wolfi's own advisory data. [ADR-045](adr/045-runtime-image-from-wolfi-packages.md) records what four scanners reported when the base was chosen.

**Open, with no fix to take.** None at present. A finding that has no fix is recorded, with the reason, in [`docker/open-findings.json`](https://github.com/tmatens/compose-lint/blob/main/docker/open-findings.json), and listed here.

Any other finding is new. If a fix exists it arrives with a package update: the lock file is refreshed as Wolfi publishes new builds, and the next release ships it. One that still has no fix 14 days after publication is reviewed and added to the list above; a daily check compares a scan of the published image with that list and raises anything missing from it.

**pip.** pip is not installed in the venv compose-lint runs from. The build deletes pip's package and commands from that venv and keeps its metadata, so a scanner still identifies pip and reports a CVE against it when the installed version is affected. The build upgrades pip to the newest release first, so a fixed CVE does not match. A pip CVE that has no fixed release yet is reported like any other finding and handled as above, although nothing in the image runs pip. A smoke test run inside every image built checks that pip's code is absent from the venv.

One copy of pip's code is in the image. Wolfi's Python package depends on `py3-pip-wheel`, which puts a pip wheel in `/usr/share/python-wheels` for Python to use when it creates a venv. It is an archive, it is not on the import path, and compose-lint never creates a venv. A scanner reports it as the Wolfi package `py3-pip-wheel`, and its version follows the lock file, not the pip release in the venv.

**libyaml.** PyYAML's wheel includes a C extension with a copy of libyaml compiled into it. No package database or metadata file names that copy, so a scan does not list it: Grype, Trivy and OSV-Scanner did not when run on 1.11.1. compose-lint parses with PyYAML's Python loaders and does not use the C ones, so the extension is loaded with PyYAML and never parses a file.

**Releases 0.5.1 to 1.11.0** have an OpenVEX document attested to the image, which marked CVEs a scanner reported as `not_affected`. By 1.11.0 it held six statements, all for pip, and none matched a finding, because the image already carried a pip release with every fix. Later releases have no document ([ADR-046](adr/046-remove-the-openvex-document.md)). [Applying the OpenVEX document of an older release](#applying-the-openvex-document-of-an-older-release) has the commands for the releases that carry one.

**Releases up to 1.10.1** were built on a distroless Debian base, and a scan of one reports that base's CVEs. The document attested to each of those releases has statements for that base, 56 of them at 1.10.1.

**Third-party software.** The image contains the Wolfi packages named in the lock file, each under its own upstream licence, alongside compose-lint (MIT) and PyYAML (MIT). The SBOM attached to the image lists them. PyYAML's wheel also includes libyaml (MIT), which the SBOM does not list. compose-lint is not affiliated with or endorsed by the Wolfi project.

### Applying the OpenVEX document of an older release

This applies to releases 0.5.1 to 1.11.0, so set `VERSION` to one of them. No scanner applies the document by default. These commands were tested on 1.8.2 with Trivy 0.76, Grype 0.122, Docker Scout 1.30 and OSV-Scanner 2.7.

Trivy can find the attested document itself:

```bash
trivy image --vex oci "composelint/compose-lint:${VERSION}"
```

Trivy marks this option experimental, and its documentation does not say whether it checks who signed the attestation. Run the `cosign verify-attestation` command above first if that matters to you.

Grype and Docker Scout do not look for the attestation, so they need the document as a file. This verifies the attestation and writes the document out of it:

```bash
cosign verify-attestation --type openvex \
  --certificate-identity "https://github.com/tmatens/compose-lint/.github/workflows/publish.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "composelint/compose-lint:${VERSION}" \
  | jq -r '.payload' | base64 -d | jq '.predicate' > compose-lint.openvex.json
```

```bash
grype "composelint/compose-lint:${VERSION}" --vex compose-lint.openvex.json

docker scout cves --vex-location compose-lint.openvex.json --vex-author '.*' \
  "composelint/compose-lint:${VERSION}"
```

Docker Scout accepts VEX statements only from Docker's own authors unless `--vex-author` says otherwise. Without that option it loads the document and applies none of it. The Vulnerabilities column on Docker Hub does not apply the document either.

OSV-Scanner has no option to read a VEX document.

## Python package

From 0.3.7 on, the wheel and sdist on PyPI are also attached to the [GitHub Release](https://github.com/tmatens/compose-lint/releases), each with a Sigstore bundle beside it. With [sigstore-python](https://github.com/sigstore/sigstore-python):

```bash
VERSION=0.34.0
pip download "compose-lint==${VERSION}" --no-deps --only-binary :all: -d .
gh release download "v${VERSION}" -R tmatens/compose-lint -p '*.whl.sigstore.json'
python -m sigstore verify identity \
  --cert-identity "https://github.com/tmatens/compose-lint/.github/workflows/publish.yml@refs/tags/v${VERSION}" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --bundle "compose_lint-${VERSION}-py3-none-any.whl.sigstore.json" \
  "compose_lint-${VERSION}-py3-none-any.whl"
```

From 0.4.1 on, the same files also carry SLSA build provenance, which the GitHub CLI verifies:

```bash
gh attestation verify "compose_lint-${VERSION}-py3-none-any.whl" \
  --repo tmatens/compose-lint \
  --signer-workflow tmatens/compose-lint/.github/workflows/publish.yml
```

Every release on PyPI, including the earliest, also has PyPI's own [PEP 740](https://peps.python.org/pep-0740/) attestations, shown under "Provenance" on the [project page](https://pypi.org/project/compose-lint/).

## Reproducible install

`pip install compose-lint` resolves the newest release, and whatever
dependency versions its ranges allow, at install time. For CI or production
tooling, pin the version and install the dependencies from that release's
hash-pinned lockfile, which release automation keeps current:

```bash
curl -fsSLO https://raw.githubusercontent.com/tmatens/compose-lint/v1.11.1/requirements.lock
pip install --require-hashes -r requirements.lock   # dependencies, hash-pinned
pip install --no-deps compose-lint==1.11.1          # the tool, version-pinned
```

## What each release carries

Every image listed here is signed, and every release on PyPI carries PyPI's attestations; a "no" means an additional artifact did not exist yet, not that the release is unsigned. Run against a release that lacks the artifact, a command fails without implying tampering: `cosign verify-attestation` reports "none of the attestations matched the predicate type", `gh attestation verify` returns HTTP 404, and `gh release download` finds no bundle.

| Releases | Image signing identity | Image SBOM | Image VEX | Wheel Sigstore bundle | SLSA provenance |
| --- | --- | --- | --- | --- | --- |
| After 1.11.0 | `publish.yml@refs/tags/vX.Y.Z` | yes | no | yes | yes |
| 0.5.1 – 1.11.0 | `publish.yml@refs/tags/vX.Y.Z` | yes | yes | yes | yes |
| 0.4.1 – 0.5.0 | `publish.yml@refs/tags/vX.Y.Z` | yes | no | yes | yes |
| 0.3.7 – 0.4.0 | `publish.yml@refs/tags/vX.Y.Z` | yes | no | yes | no |
| 0.3.6 | `publish.yml@refs/tags/v0.3.6` | yes | no | no | no |
| 0.3.4 | `publish-channel.yml@refs/tags/v0.3.4` | no | no | no | no |
| 0.3.3 | `docker-publish.yml@refs/tags/v0.3.3` | no | no | no | no |

0.3.3 and 0.3.4 were signed by workflows that have since been removed: 0.3.3 by the first Docker workflow, which `publish.yml` replaced, and 0.3.4 by a republish workflow. Verify them with the identity in the table; the any-release pattern above does not match them. A republish now runs inside `publish.yml` on the release tag, so it signs with the same identity as the release itself.

The 0.3.2 image was published and signed by the first Docker workflow, then removed from Docker Hub. 0.3.0, 0.3.1 and 0.3.5 never had an image: the Docker workflow did not yet exist for 0.3.0, and the other two publishes failed before pushing.
