# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **The packages in the published image are updated.** `docker/wolfi-runtime.lock` is now `sha256:5e1f245c…`; its diff since the previous release lists each package that moved.

## [1.12.2] - 2027-01-01

### Changed

- **The packages in the published image are updated.** `docker/wolfi-runtime.lock` is now `sha256:f59ad2d5…`; its diff since the previous release lists each package that moved.

### Fixed

- **CL-0005 no longer flags a port that its network binds to loopback.** A
  bridge network can set the default host address for published ports with
  the `com.docker.network.bridge.host_binding_ipv4` driver option. CL-0005 read
  the `ports:` entry only, so `"8080:80"` on a network that sets the option to
  `127.0.0.1` was reported as bound to all interfaces while Docker bound it to
  `127.0.0.1`. An entry with no host address is now not flagged when every
  network the service attaches to is defined in the file and sets the option
  to a literal IPv4 loopback address; a service with no `networks:` key is
  read as attached to `default`. Still flagged: an entry that names a wildcard
  address (`"0.0.0.0:8080:80"`), which overrides the option; a service that is
  also on a network without the option, because the address then depends on
  which network supplies the default gateway; an `external` network, whose
  options are not in the file; a non-bridge `driver`; and a value that is not
  an IPv4 loopback address, including a `${VAR}` with no default. Measured on
  Docker Engine 29.10.2 with Compose 5.5.0, and re-checked in CI by a new
  premise check. A variant file linted without the base file it is deployed
  with shows only its own networks, so lint files the way they are deployed;
  the rule page describes the limit. In the 11,111-file test corpus 11
  findings on 10 services in 3 files are no longer reported, all in variant
  files linted on their own, and no other finding changes (#1505).

## [1.12.1] - 2026-12-23

### Changed

- **The packages in the published image are updated.** `docker/wolfi-runtime.lock` is now `sha256:0be5c64c…`; its diff since the previous release lists each package that moved.

## [1.12.0] - 2026-12-17

### Changed

- **A host path keeps its Code Scanning alert however it is spelled.** The
  SARIF fingerprint of a CL-0001, CL-0013 or CL-0025 finding was derived from
  the mount's host source as written, so `/etc`, `/etc/`, `//etc` and `/etc/.`
  were four identities for one directory, and adding a trailing slash closed
  an alert and opened the same finding as new. The fingerprint is now derived
  from the cleaned source, the same form the rules match on. **This re-keys
  existing alerts once, for sources written with a trailing slash, a doubled
  slash, or a `.` or `..` segment:** on upgrade, GitHub closes them and opens
  the same findings as new, so dismissals on them are lost. An alert for a
  source already written clean keeps its identity. No finding fires
  differently, and messages and the JSON and text output are unchanged. In the
  11,111-file test corpus this re-keys 61 of 1,505 alerts for the three rules:
  1 of 896 for CL-0001, 49 of 501 for CL-0013 and 11 of 108 for CL-0025. Of
  those, 55 write a trailing slash and 6, all in one file, a doubled slash. See
  the amendment to
  [ADR-024](docs/adr/024-finding-identity-is-not-prose.md) (#1021).
- **A shared mount is identified by its source and target.** The SARIF
  fingerprint of a CL-0017 finding was derived from the whole short-syntax
  entry as written, so adding `ro` beside `shared` re-keyed the alert. A
  long-syntax entry was identified by its source alone, so one source mounted
  shared at two targets was one alert. Both syntaxes now use the cleaned source
  and target, as the other mount rules do. **This re-keys every CL-0017 alert
  once:** on upgrade, GitHub closes them and opens the same findings as new, so
  dismissals on them are lost. The 11,111-file test corpus has 7. No finding
  fires differently, and messages and the JSON and text output are unchanged
  (#1021).
- **The packages in the published image are updated.** `docker/wolfi-runtime.lock` is now `sha256:81e3b0be…`; its diff since the previous release lists each package that moved.

### Fixed

- **Every spelling of systemd's private socket is CL-0001.** The rule looked for
  a socket's name in the host source as written, so `/run/systemd//private`,
  `/run/systemd/./private` and `/run/systemd/x/../private` were reported by
  CL-0013 at HIGH instead of by CL-0001 at CRITICAL. Docker mounts the same
  socket for all of them. The name is now looked for in the cleaned path. For
  the same reason, a path that only passes through a socket's name
  (`/srv/docker.sock/../data`) no longer fires. No file in the 11,111-file test
  corpus is graded differently.
- **A short-syntax mount mode is read the way Compose reads it.** Compose
  splits the mode on commas, compares each token exactly, and lets the last of
  `ro` and `rw` decide. compose-lint took any `ro` token, with surrounding
  spaces removed, as a read-only mount. So `/etc:/host:ro,rw` and a padded
  `"/etc:/host: ro"`, both writable mounts, were reported by CL-0013 as
  read-only disclosure instead of by CL-0025, and the same spellings on a path
  whose read-only mount is exempt (`/usr/bin`, `/lib/modules`, the timezone
  files) produced no finding. They are now graded as the writable mounts they
  are; `rw,ro` stays read-only. The same applies to the mode written on a
  named volume that is a host bind underneath (`driver_opts` with
  `type: none` and a `device:` path): `data:/x:ro,rw` is now a writable mount
  of that host path. The volume's own `o:` options are read as before. A new
  premise check mounts fourteen mode spellings through Compose and attempts a
  write. These spellings are rare: no file in the 11,111-file test corpus
  writes `ro` and `rw` together, pads a mode with a space, or writes one in
  upper case, so no finding there changes (#1021).

## [1.11.1] - 2026-12-12

### Changed

- **The packages in the published image are updated.** `docker/wolfi-runtime.lock` is now `sha256:d17ec863…`; its diff since the previous release lists each package that moved.

### Removed

- **The Docker image no longer carries an OpenVEX document.** Releases
  0.5.1 to 1.11.0 attested one to the image and attached it to the GitHub
  Release. At 1.11.0 it held six statements, all for pip, and none changed
  a scan result, because the image already has a pip release with every
  fix. Later releases have no document, so `cosign verify-attestation
  --type openvex` finds nothing on them. Older releases keep theirs. A
  finding left open is listed with its reason in
  [What a scan of the image reports](docs/verifying.md#what-a-scan-of-the-image-reports)
  ([ADR-046](docs/adr/046-remove-the-openvex-document.md), #1442).

### Fixed

- **A project's `.env` that is a link loop is named.** A `.env` that is a
  symbolic link to itself, or part of a loop of links, was read as if the
  project had no `.env`, and the run said nothing. Compose refuses to load
  such a project, so no deployed stack was graded wrongly. The run now prints
  a note naming the link. The exit code and the JSON and SARIF output are
  unchanged. A `.env` link whose target is missing, a looping `.env` beside
  an included file, and an override that is a link leading nowhere are all
  ignored by Compose and stay absent here
  ([What a run reads](docs/what-a-run-reads.md#a-sibling-env-is-read-because-compose-reads-it),
  #1399).

## [1.11.0] - 2026-12-02

### Changed

- **A `.env` or an override that is a named pipe is a coverage gap (exit
  2).** 1.9.1 and 1.10.0 announced this with a warning. Compose opens a
  named pipe where it expects the project's `.env`, an included file's own
  `.env` or `compose.override.yml`, and deploys what it reads from it.
  compose-lint does not read a pipe, so what the pipe supplies is not
  graded. A run with one now exits 2 and reports a `coverage_gap` error, as
  for any other part of a stack it could not see. `--allow-partial-coverage`
  accepts it, and `--no-env` reads no `.env` at all. `fix` and `init`
  report the gap without failing on it
  ([Compatibility](docs/compatibility.md#coverage-gaps-are-not-findings),
  #1424).
- **A config that is a link leading nowhere is an error (exit 2).** 1.9.1
  and 1.10.0 announced this with a warning. A `.compose-lint.yml` or
  `.compose-lint.yaml` that is a symbolic link to itself, to a loop, or to a
  missing target cannot be read, so none of its suppressions or severities
  are in force. The run now stops and names the link instead of going on
  without the config. The other spelling, or a config in the run directory,
  is not used in its place (#1424).
- **The Docker image is built from Wolfi packages and ships Python 3.15.**
  It used to run on a distroless Debian base with Python 3.13. It now has
  no base image: the final stage is `FROM scratch`, holding only the
  packages named in the lock. A scan of
  the 1.10.0 image with no VEX applied reported about 104 findings from
  Grype and Trivy; the same release built this way reported 7 and 0. The
  image still has no shell and no package manager, runs as UID 65532, and
  is published for `linux/amd64` and `linux/arm64`. The `nonroot` account,
  its home directory and `LANG` are kept. Timezone data is no longer in
  the image. The packages are installed at
  the versions in `docker/wolfi-runtime.lock` (`sha256:b0570b61…`). The
  image contains third-party software under its own licences, listed in
  its SBOM. The wheel and the Linux packages are unchanged
  ([ADR-045](docs/adr/045-runtime-image-from-wolfi-packages.md), #1379).
- **The OpenVEX document no longer has statements for the Debian base.**
  The 56 statements described packages the image no longer contains. The
  six pip statements remain. A scan of 1.10.1 or earlier with the current
  document reports that base's CVEs again; the document attested to each
  of those releases still has its statements
  ([Verifying a release](docs/verifying.md)).
- **SARIF output no longer loads Python's networking modules.** On Python
  3.14 and later, writing a `file:` URI through the standard library loaded
  `ssl`, `socket` and `http.client` into a process that opens no
  connection. The URIs are now built without them and are the same,
  character for character. No other format loaded them.

## [1.10.1] - 2026-12-02

### Fixed

- **A variable now has the value Compose gives it in three cases where it
  did not.** In each, compose-lint graded a different value from the one
  Compose deploys, so a setting supplied through a variable, such as
  `privileged: ${PRIV}`, could deploy as `true` while the run passed with
  nothing said. All three were measured against Compose 5.8.1 and are in
  1.10.0. The first was confirmed back to 1.0.0.
  - **A quoted value with a comment after it.** `PRIV="true" # note` is
    `true` to Compose. compose-lint kept the quotes as part of the value
    unless the line also ended with one. A quoted value now ends at its
    closing quote, and what follows is read as Compose reads it: a comment
    or a statement of its own.
  - **A `COMPOSE_FILE` list that starts in another directory.** With
    `COMPOSE_FILE=sub/base.yml` in `./.env`, Compose applies what `./.env`
    sets, ahead of `sub/.env`. compose-lint read `sub/.env` alone. It now
    reads both in Compose's order, and the header names both.
  - **A colon for the separator.** `PRIV: true` is `PRIV=true` to Compose
    and was skipped as a malformed line.

  A single-quoted value with `\'` in it is also read as Compose reads it.
  The other direction is fixed by the same change: a value compose-lint
  misread as set is no longer reported. ADR-026 is amended, and
  `tests/test_env_values_like_compose.py` asks Compose again wherever one is
  installed.

## [1.10.0] - 2026-12-01

### Added

- **`init -o -` prints the config to stdout.** `init` could only write a
  file, so from the Docker image it needed a writable mount and `--user`.
  `compose-lint init FILE -o -` prints the config and writes nothing, and
  stdout carries only the config: the status line, notes, warnings and errors
  stay on stderr, as they do for `check --format json` and the `fix` diff. So
  `init FILE -o - > .compose-lint.yml` leaves the file `init` would have
  written, and it works with a read-only mount. `--force` is ignored with
  `-o -`, and a file with no findings prints nothing and exits 0. ADR-011 is
  amended ([#1417](https://github.com/tmatens/compose-lint/issues/1417)).
- **`init` with no file named uses the Compose file in the current
  directory.** `compose-lint init` was a usage error, while `compose-lint`
  alone finds the file. `init` now looks where `check` looks: the current
  directory, for the four standard names or for the list a `COMPOSE_FILE` in
  the `.env` selects, and a note says which file it used. When two or more
  standard-named files are present it exits 2 and asks for one by name,
  because `check` grades each of them and `init` writes one config for one
  project. It also exits 2 when a `COMPOSE_FILE` list starts with a file in
  another directory, since the config is written beside the first file and
  none was named. It does not search parent directories. `check` is
  unchanged. ADR-011 is amended
  ([#1418](https://github.com/tmatens/compose-lint/issues/1418)).

### Changed

- **The two changes 1.9.1 announced for 1.10.0 are enforced in 1.11.0
  instead.** 1.9.1 began warning about a `.env` or an override that is a
  named pipe, and about a config that is a link leading nowhere, and said
  1.10.0 would turn the first into a coverage gap and the second into an
  error. Both stay warnings in this release, so they are out for a full
  release before any exit code changes, and the warnings now name 1.11.0.
  Nothing that passes today fails sooner than 1.9.1 said it would
  ([#1424](https://github.com/tmatens/compose-lint/issues/1424)).
- **The CLI reference says how to run the Docker image when it has to write,
  or read above the project.** `fix --apply`, `init` and `check --output`
  stop with `Permission denied` under the README's `docker run` form, because
  the image runs as UID 65532 and the mounted directory belongs to you. A
  project whose `extends:` or `include:` names `../shared/...` stops because
  only its own directory was mounted. Both exit 2 with a message, and neither
  was documented. The new
  [Running from the Docker image](docs/cli.md#running-from-the-docker-image)
  section gives the `--user` form for writes and the repository-root mount
  with `-w` for the second case. The Docker Hub overview links to it.
- **`-o -` is stdout, for `init` and for `check`, and no longer a file named
  `-`.** Both wrote that file before this release. `init -o -` prints the
  config, as above. `check --output -` prints the report, the same as leaving
  `--output` out, so the two subcommands agree on what `-` means. Name the
  file as `-o ./-`.
- **`init` escapes what a terminal or a CI log would act on in a service
  name.** The config can now be printed, so a name in it gets what the other
  stdout surfaces get. A character that reorders or hides text, U+202E for
  example, was written as it was and is now a YAML escape. The bracket of a
  CI log command opener, `##[` or `##vso[`, is written as an escape as well,
  as it is in `--format json`. Both reload as the same name, and other names
  are written as before.

### Fixed

- **`init` no longer writes a config `check` cannot read when a service name
  is very long.** PyYAML reads a mapping key written on one line only up to
  1,024 characters, and `init` wrote every name that way. A name past that
  length, or a shorter one of characters YAML writes as long escapes, gave a
  config that `check` refused with `Invalid YAML in config file` (exit 2),
  after `init` had reported success. Such a name is now written in YAML's
  explicit `? key` form, which has no limit.

## [1.9.1] - 2026-11-30

### Changed

- **The OpenVEX document covers two more Expat CVEs.** Docker Scout began
  reporting CVE-2026-137992 and CVE-2026-137951 against the `libexpat` in
  the distroless base, and Debian has no fixed package. Both are flaws in
  Expat's XML parser, and both are now marked `not_affected`: the Python
  interpreter links the library, but compose-lint never imports `pyexpat`,
  so no parser is created. The Docker smoke checked that inside the 1.9.0
  image on both platforms, and `tests/smoke/assert_vex_claims.py` now guards
  the two statements with the other Expat ones. The document carries 56
  base-image statements. Document version 8.
- **The CLI reference says how to get color under `docker run`.** The image
  prints plain text unless the container has a terminal. The
  [Color](docs/cli.md#color) section now shows `-t` for a terminal session
  and `FORCE_COLOR=1` as the alternative, and says what each does to output
  sent to a file or a pipe. The Docker Hub overview links to it.
- **The coverage-gap list names every cause of an unread `.env`.** The entry
  in [compatibility.md](docs/compatibility.md) listed a `.env` that is not
  valid UTF-8, is over the read cap, or links out of reach. A `.env` the
  process may not read has been reported as the same gap all along, and one
  whose presence could not be told is since the fix below. Both are named
  now. No run changes: this is the list catching up with the tool.
- **Announced: a `.env` or an override that is a named pipe becomes a
  coverage gap in 1.10.0.** Compose opens a named pipe where it expects the
  project's `.env`, an included file's own `.env`, or `compose.override.yml`,
  and deploys what it reads from it (measured on 5.5.0 and 5.8.1).
  compose-lint reads regular files only, and it treated the pipe as an absent
  file: a value or a key supplied through one deployed, the run passed, and
  nothing said the file had not been read. It is now an `unread_input`
  warning, on stderr and in JSON `warnings[]` and SARIF notifications, that
  names the file. It changes no exit code in this release. 1.10.0 makes it a
  coverage gap (exit 2), accepted by `--allow-partial-coverage` like any
  other ([#1399](https://github.com/tmatens/compose-lint/issues/1399)).
- **Announced: a config that is a link leading nowhere becomes an error in
  1.10.0.** A `.compose-lint.yml` or `.compose-lint.yaml` that is a symbolic
  link to itself, to a loop, or to a missing target was read as no config:
  the banner said `config: none`, and none of its suppressions or severities
  applied, with nothing saying so. It is now a `Warning:` on stderr that
  names the link, and it changes no exit code in this release. 1.10.0 makes
  it a config error (exit 2), as a config that is a directory or cannot be
  opened already is. `--strict-config` makes it one today
  ([#1399](https://github.com/tmatens/compose-lint/issues/1399)).

### Fixed

- **A path that cannot be examined is reported as that, not as an internal
  error.** A directory the process may not search, a file name over 255
  bytes, or a NUL byte written in a path in the Compose file ended the run
  with a Python traceback and "This is a bug in compose-lint; please report
  it". The commonest case was the Docker image, which runs as UID 65532,
  against a project directory with mode 700. `check`, `fix` and `init` were
  all affected, through a file argument, `-f`, `--config`, `init -o`, a
  service's `env_file:`, an `include:` or `extends:` path, or the working
  directory itself. Each now prints one `Error:` line that names the path
  and the reason. The exit code was already 2 and still is, and the rest of
  a batch is still linted. No coverage-gap condition is added: a directory
  that cannot be searched for a Compose file is an error, as a file that
  cannot be read is. A config file that cannot be looked for is a config
  error and is not treated as absent.
  A working directory that cannot be named is one error too: one removed
  under the run, or on macOS one that may not be searched, where
  `os.getcwd()` fails and Linux's does not.

## [1.9.0] - 2026-11-28

### Added

- **A guide to linting at edit time with a coding agent hook.**
  [docs/agent-hook.md](docs/agent-hook.md) has a hook script and the
  Claude Code settings that run `compose-lint check` after each edit to a
  Compose file and hand the findings back to the agent. It covers the
  threshold, why exit 1 and exit 2 get different instructions, and what to
  expect. Tested with Claude Code 2.1.332.
- **A MegaLinter plugin.** MegaLinter can now run compose-lint as an
  external plugin: one `PLUGINS` line in `.mega-linter.yml` naming the
  descriptor in `mega-linter-plugin-compose-lint/` at a release tag. The
  descriptor installs that release in its own virtual environment, fails
  the run on high and critical findings, writes SARIF when MegaLinter's
  SARIF reporter is on, and explains a coverage gap when one stops the
  run. [docs/megalinter.md](docs/megalinter.md) has the line to add and
  what a run does. Tested with MegaLinter 10.2.0.

### Changed

- **CL-0026 names only the limit that is missing.** A service that set a
  memory limit and no CPU limit was told "Docker imposes neither by
  default" and to "bound both", and the same the other way round. The
  message and the fix now speak of the one missing limit: "Docker imposes
  none by default", the one key to add, and the one reservation key that
  is not a limit. A service with neither limit reads as before. Which
  services the rule reports is unchanged.
- **The image is built with an SBOM attestation for Docker Hub.** Docker
  Hub showed "None found" under Vulnerabilities for 1.8.1 and 1.8.2 while
  the Scout CLI reported 60 or more CVEs on the same digests. Those images
  had no build-time SBOM, so Hub analysed them itself. The release build
  now asks BuildKit for one, with the scanner image pinned. The SBOM
  attested with cosign is unchanged and is still the one
  [docs/verifying.md](docs/verifying.md) verifies. Whether Hub's numbers
  then match a scan is checked on the first release that has it.
- **The verification guide says what an image scan reports.** A new section
  in [docs/verifying.md](docs/verifying.md) separates the CVEs the OpenVEX
  document marks `not_affected` from the three findings that stay open
  because no fix exists: CVE-2019-1010022, CVE-2019-1010024 and
  CVE-2019-1010025, mitigation-bypass reports against glibc that upstream
  does not treat as security bugs and Debian lists as unfixed. It says why
  they carry no VEX statement. The README's security posture section now
  describes the document's full scope, not pip alone, and links there.
- **The verification guide shows how to apply the OpenVEX document in a
  scan.** No scanner applies it by default. [docs/verifying.md](docs/verifying.md)
  now has the Trivy option that finds the attested document, and the
  commands that extract it for Grype and Docker Scout, which do not look
  for it.
- **An image CVE with no fix now gets a decision.** The daily vulnerability
  report scanned the published image for fixable CVEs only, so one with no
  fix became a code-scanning alert and reached nobody. It now also scans
  without that filter, with the OpenVEX document applied, and compares the
  result with the document and with a new list,
  `.vex/open-findings.json`, of findings left open because no fix exists
  and no justification is true of them. A finding in neither is raised in
  the rolling issue once it is 14 days past publication and a second scan
  reports it too. An entry in the list that has gained a fix or a statement,
  or that both scans have dropped, is raised as stale. A test holds the
  list, the statement counts and the section in
  [docs/verifying.md](docs/verifying.md) together.
- **The tool comparison leads with the run built from the OWASP cheat sheet.**
  [docs/compare.md](docs/compare.md) showed the fixture built from
  compose-lint's own rules first, where compose-lint scores 16 of 16. That
  run now comes last and opens by saying a full score on it only shows that
  those rules fire. Table cells are words (Yes, Missed, No rule, Base only)
  in place of symbols, and `scripts/compare/score.py` prints the same
  words. The page says who ran the tools, gives counts where it ranked
  them, and scopes "only" and "no tool" to the tools that were run. A
  Semgrep fix it pointed to was withdrawn by its author, and the page now
  says so.
- **The tool comparison was rerun on current versions.** The three runs in
  [docs/compare.md](docs/compare.md) were repeated on 2026-11-28 with
  compose-lint 1.8.2, Semgrep 1.187.0 and Checkov 3.4.11. The other five
  tools had no newer release. Every cell came out the same as on
  2026-11-15.
- **The published image moves to a newer distroless base.**
  `gcr.io/distroless/python3-debian13:nonroot` is repinned from
  `sha256:e36c26ad…` to `sha256:72de1dda…`, picking up the base image's own
  updates.

## [1.8.2] - 2026-11-24

### Changed

- **The OpenVEX document covers 54 Debian base-image CVEs.** Docker Scout
  1.28.0 began reporting the CVEs of the distroless base's Debian packages.
  Fifty-four are now marked `not_affected`, each after its claim was checked
  against the published image: 18 whose affected code is not in the image
  (most of krb5's server side, `chfn`, SQLite's zipfile extension, `xmlwf`),
  34 whose code is present and never loaded or called by compose-lint (the
  krb5 and libtirpc libraries, `libssl`, the `libcrypto` interfaces `hashlib`
  does not use, Expat, and parts of glibc and the Python standard library),
  and two whose trigger input to compose-lint cannot reach. Each impact
  statement says what was checked. These statements name no package version,
  the only form Docker Scout and Trivy both honour, so a new Docker smoke,
  `tests/smoke/assert_vex_claims.py`, re-checks the facts they rely on inside
  every image built, on pull requests and at release. Document version 7.
  See the amendment to
  [ADR-012](docs/adr/012-vex-product-identifier.md). (#1365)
- **The published image moves to a newer distroless base.**
  `gcr.io/distroless/python3-debian13:nonroot` is repinned from
  `sha256:6c4cb3bf…` to `sha256:e36c26ad…`, picking up the base image's own
  updates.
- **The Docker image and the GitHub Action's default install use PyYAML
  6.0.4.** `requirements.lock` moves from 6.0.3. Installing with pip is
  unchanged: compose-lint still accepts any PyYAML from 6.0.2 below 7.

## [1.8.1] - 2026-11-23

1.8.0 was tagged but never published: the release pipeline stopped before
its approval gate, and the version cannot be uploaded again. This release
carries the changes 1.8.0 would have shipped.

### Changed

- **A job's `extends:` follows Compose 5.8.0.** Compose 5.8.0 resolves a
  job's `extends:` as it does a service's, within `jobs:`, and compose-lint
  now does the same. A cross-file `extends: {file:}` on a job inherits the
  other file's *job* rather than its service, so a job pointing at a file with
  no such job is a coverage gap (exit 2) that Compose refuses too. `!reset`
  and `!override` now apply to a job's merge, so `cap_drop: !reset []` removes
  the base's `cap_drop` and the absence rules report it. Earlier Compose
  releases took the service and ignored both tags. No file in the
  11,111-file corpus declares `jobs:`. See the second amendment to
  [ADR-040](docs/adr/040-grade-every-container-the-file-deploys.md).
- **The `env_file:` notes now match Compose 5.8.0.** compose-lint already
  read a bare `KEY` on a file's last line, with no final newline, as a lookup
  like any other bare line, and already skipped a line with no name
  (`=value`) and said that Compose refuses the file. Compose 5.8.0 now does
  both. Before it, Compose read each as a variable with an empty name. Nothing
  compose-lint reports changes.

### Fixed

- **`-f` no longer says an override it merged was "not merged".** With
  `-f compose.yaml -f compose.override.yml`, the note that the override
  beside the first file is not merged was printed next to the warning that
  it was. The note now appears only when `-f` does not name that file. The
  merge itself was always right.
- **CL-0026 no longer credits `mem_limit: 1.5` as a memory limit.** An
  unquoted number with a fractional part was counted as a limit once it
  reached one byte. Compose 5.7.1 and earlier deploy no memory limit for it,
  whatever its size, and 5.8.0 refuses the file. A quoted `"1.5g"` and a
  whole number are unchanged.
- **A bare `KEY` line in a `.env` is no longer read as an empty value.**
  Compose takes the name from its own environment, so the line sets nothing
  and `${KEY-default}` ships the default. compose-lint read it as `KEY=`. A
  document's `${KEY}` is now left as written, as it is when the `.env` does
  not mention the name, and a value the `.env` builds from it is unknown
  rather than built from an empty string. A rule that graded the empty
  string can change its answer.
- **An included project's `.env` resolves its references against the
  including project.** With `P=proj` in the project's `.env`, an included
  `.env` holding `K=${P}/data` ships `proj/data`, and the project's value is
  read ahead of the file's own definition of `P`. compose-lint left the value
  unresolved, or built it from the file's own name.
- **An `include:` entry's `env_file:` is read.** Compose reads the files an
  entry names in place of the included project's own `.env`, and compose-lint
  parsed the key without using it. It graded the `${VAR:-default}` fallback
  instead: `privileged: ${PRIV:-false}` passed as `false` when the entry's
  env file set `PRIV=true`, and a value from a `.env` Compose no longer reads
  could raise a finding that does not deploy. The files are now read as
  Compose 5.8.0 reads them, through the same containment and size limits as
  every other reference. One that cannot be read is a coverage gap (exit 2),
  listed in `docs/compatibility.md`, so a project whose entry names a missing
  or out-of-repository env file now exits 2 where it exited 0 or 1. See the
  amendment to
  [ADR-036](docs/adr/036-resolve-references-that-stay-inside-the-project.md)
  ([#1348](https://github.com/tmatens/compose-lint/issues/1348)).

## [1.7.1] - 2026-11-22

### Changed

- **"What a run reads" says what changes when you lint `docker compose
  config` output.** The docs recommend it to cover a gap, and did not say
  that the output leaves out a service behind an inactive profile, or that
  it holds resolved values which CL-0020 and CL-0021 then report and the
  text report quotes. The page now covers both, with the `--profile '*'`
  render that keeps every service
  ([#1316](https://github.com/tmatens/compose-lint/issues/1316)).

### Fixed

- **`fix` names a file reached through `extends:` or `include:` by its
  relative path.** The "findings come from" line and the list under it
  printed the absolute path of such a file, while `check` printed the
  relative one for the same file. `fix` now uses the same spelling as
  `check`: relative to the working directory, with `/` separators, and
  absolute only for a file outside it.
- **A service header in the text report no longer gives a line that
  belongs to another file.** The report is headed by the first file, and
  each service header gave the line of that service's first finding. When
  the finding was merged in from an overlay or an `extends:` base, the
  number was a line of that other file. The header now gives a line only
  when every finding for the service is written in the first file. Each
  finding still names its own file and line. JSON, SARIF and single-file
  text output are unchanged.

## [1.7.0] - 2026-11-21

### Added

- **`-f FILE` names several files as one project.** `compose-lint -f
  compose.yaml -f a.yaml` merges the files in that order and lints the one
  configuration `docker compose -f` runs. Until now each file on the command
  line was its own project, so an overlay that only added a network to a
  shared service was graded as a whole service, once per overlay. The flag is
  on `check`, `fix` and `init`, and cannot be combined with a positional
  file. A `COMPOSE_FILE` in the sibling `.env` and the `compose.override.yml`
  beside the first file are not merged, as Compose does not merge them under
  `-f`. A file that is missing or links outside the repository stops the
  whole project (exit 2). `fix` edits the first file only. Measured against
  Compose 5.5.0 and 5.8.0
  ([ADR-044](docs/adr/044-name-a-project-with-f.md),
  [#1315](https://github.com/tmatens/compose-lint/issues/1315)).
  Thanks [@mprokopiev](https://github.com/mprokopiev) for the report
  ([#1218](https://github.com/tmatens/compose-lint/discussions/1218)).

### Changed

- **CL-0026's fix text names `cpu_count` or `cpu_percent` when the service
  sets one.** A service with `cpu_count: 2` was told it had no CPU limit and
  nothing more. The fix now adds that the key applies to Windows containers
  only and to use `cpus`. What the rule flags is unchanged, and so is the fix
  text for a service that sets neither key
  ([#1314](https://github.com/tmatens/compose-lint/issues/1314)).
  Thanks [@mprokopiev](https://github.com/mprokopiev) for the report
  ([#1218](https://github.com/tmatens/compose-lint/discussions/1218)).
- **The CL-0026 page says why `cpu_count` and `cpu_percent` are not CPU
  limits.** Both apply to Windows containers only. On a Linux daemon Compose
  accepts them and sets nothing, so a service with `cpu_count: 2` is as
  unbounded as one with no CPU key (measured on Docker 29.9.3 with Compose
  5.5.0). The page now says so and points to `cpus`. It also covers
  `cpu_period` set without `cpu_quota`, and `cpuset`. What the rule flags is
  unchanged
  ([#1314](https://github.com/tmatens/compose-lint/issues/1314)).
  Thanks [@mprokopiev](https://github.com/mprokopiev) for the report
  ([#1218](https://github.com/tmatens/compose-lint/discussions/1218)).

### Fixed

- **Help and usage text no longer show escaped colour codes on Python 3.14.**
  From 3.14, `argparse` colours its help and usage on a terminal.
  compose-lint sanitizes that text before printing it, so each colour code
  came out as a literal `\u001b[...m`. `--help` and the usage line above an
  argument error were affected. Findings were not, and `NO_COLOR=1` avoided
  it. Help and usage are now plain on every Python version.
  Thanks [@mprokopiev](https://github.com/mprokopiev) for the report
  ([#1218](https://github.com/tmatens/compose-lint/discussions/1218)).

## [1.6.1] - 2026-11-18

### Changed

- **The CL-0031 page describes `use_api_socket` as Compose 5.7.0 makes it.**
  Compose 5.7.0 narrowed the credential copy: nothing is copied when the
  deploying user holds no logins, the placed file is mode 600 and no longer
  readable by every uid, and a service that sets its own `DOCKER_CONFIG`
  keeps the socket and receives no file. The page said the opposite on each
  point, from measurements on Compose 5.0.0. It now gives both behaviours,
  with the version each was measured on, and shows the service-level
  `DOCKER_CONFIG` line as a way to drop the credential half on 5.7.0 and
  later. The rule, its severity and what it fires on are unchanged: the
  socket is still mounted read-write, and a service that reaches the daemon
  reads the file through it whatever its mode.
- **CL-0001 and CL-0031 state the non-root case as a scoping assumption.**
  A service running as a non-root uid outside the socket's group cannot open
  the mounted socket. Both rules still fire on it, because the score does
  not branch on `user:` or on the uid an image sets. A new premise check
  measures it on every CI run.
- **The CL-0031 premise check runs on a fixture Docker config.** It used to
  depend on whether the host user had registry logins, and on a host that
  had some it copied them into the probe container. It now points Compose at
  a throwaway config with one login for a registry that does not exist, so
  the result is the same on every host and CI proves the copy itself, the
  file mode, and the two cases where Compose 5.7.0 copies nothing.
- **The published image moves to a newer distroless base.**
  `gcr.io/distroless/python3-debian13:nonroot` is repinned from
  `sha256:c3ed2b61…` to `sha256:6c4cb3bf…`, picking up the base image's own
  updates.

### Security

- **The docs say that the GitHub Action trusts the job it runs in.** The
  action's steps run in the calling job with that job's environment (`PATH`,
  `HOME`, Python and pip settings, values earlier steps wrote to
  `GITHUB_ENV`), so a step that runs untrusted code before the action can
  change what it installs and runs. This was always so and is now stated in
  the [action reference](docs/github-action.md#the-action-trusts-the-job-it-runs-in)
  and in the security expectations. The action is unchanged. No advisory:
  it needs code already running in the job, which the workflow's author
  controls.

## [1.6.0] - 2026-11-14

### Added

- **SARIF rules are tagged with their CIS, OWASP and MITRE ATT&CK mapping.**
  Each rule in `--format sarif` output now has `properties.tags`, for
  example `external/cis-docker/5.4`, `external/owasp-docker/rule-3` and
  `external/mitre-attack/T1611`. GitHub Code Scanning can filter alerts on
  them with `tag:`. The mapping is the one the rules already cited; the new
  [standards mapping](docs/standards.md) page lists it for every rule and
  says what a tag claims. Existing alerts keep their identity: tags are not
  part of the fingerprint. The tags are informational and can change in any
  release ([ADR-043](docs/adr/043-standards-mappings-are-sarif-tags.md)).
  There is no `security` tag.
- **CL-0014 cites CIS Docker Benchmark 2.14**, the control on centralized
  and remote logging. It is a daemon-level control, so the rule relates to
  it and does not satisfy it.

### Changed

- **CIS Docker Benchmark citations are pinned to v1.9.0.** They were pinned
  to v1.7.0. Every control number a rule cites was checked against the
  v1.9.0 text, and the numbers the other rules cite are unchanged.

### Fixed

- **CL-0026 cites the right CIS controls.** It cited 5.10 for memory limits
  and 5.11 for CPU priority. Those controls are 5.11 and 5.12; 5.10 is the
  host network namespace, which CL-0008 cites.
- **CL-0010's rule description no longer cites CIS 5.21 and 5.31.** Those
  are the UTS and user namespace controls, which the rule stopped grading
  before 1.0. Its findings already cited only 5.16 and 5.17.
- **CL-0009 gives CIS 5.22 its published title.**
- **The rule pages for CL-0024 to CL-0028 list their references.** The rules
  cited OWASP and CIS sources that their pages did not show.

- **A YAML value its type cannot hold is reported as invalid YAML.** A file
  with an explicit type tag on a value that does not fit it, such as
  `!!int "abc"`, made `check` print a traceback and "internal error ... This
  is a bug". It is now the ordinary "Invalid YAML" error with a line and
  column, in text, JSON and SARIF, for a Compose file, an included file and
  the policy file. The exit code was already 2 and still is. The same holds
  for an untagged number too long to convert and, in the policy file, a
  date-shaped value naming a date that does not exist. `init` no longer
  stops on a service whose name is such a value.
- **CL-0008 and CL-0010 no longer cite an OWASP rule that does not cover
  them.** CL-0008 (host network mode) cited the cheat sheet's Rule 5, which
  is about traffic between containers, and CL-0010 (host PID and IPC
  namespaces) cited Rule 3, which is about capabilities. Neither rule
  mentions what these two grade. Both keep their CIS references, which
  match exactly. In text output the reference line for these two rules is
  now the CIS control.

## [1.5.0] - 2026-11-13

### Added

- **The GitHub Action's `files:` input takes one path per line.** A list
  with a line break in it is read one entry per line, so a path that
  contains a space can be listed. A single line is still split on spaces
  and tabs. A list with a line break used to be refused.

### Changed

- **The GitHub Action fails on a `files:` entry outside the workspace.** A
  workflow that passed the Action an absolute path outside the checkout, or
  a path through a directory link leading out of it, now gets exit 2. Run
  the CLI directly to lint such a file.
- **A `--config` path that is a link out of the repository is refused.**
  `--config policy.yml`, and the Action's `config:` input, used to follow
  `policy.yml` wherever it linked. A link whose target leaves the repository
  holding it is now a configuration error, exit 2, as it already was for a
  `.compose-lint.yml` found without being named. A link to a file inside the
  repository is still followed, and a plain path is still read wherever it
  is. To use a policy file kept outside the repository, pass its own path.

### Security

- **The GitHub Action refuses a `files:` entry outside the workspace.** The
  input is split on spaces, so a workflow that passed a space-joined list of
  changed files let a pull request add entries of its own: a committed path
  such as `compose.yml /tmp/x.yml` reads as `compose.yml` and `/tmp/x.yml`.
  The Action linted that second file on the runner, and the text output
  printed the lines its findings point at. Every entry is now resolved, and
  one outside the workspace, as an absolute path or through a directory that
  is a link, fails the step with exit 2 before anything is linted. Use the
  one-path-per-line form for a list of changed files. See
  GHSA-cmpf-mw4r-grh2.
- **A named policy file cannot be swapped for one outside the
  repository.** A workflow that passes a policy file from the checkout as
  `--config` names whatever the pull request committed there. Committed as a
  link to a policy elsewhere on the runner, it was followed, so the run was
  graded under a policy that is not in the pull request, and an error about
  the target could name its top-level keys. The link is now refused before
  the target is opened. No advisory: the link is visible in the pull
  request, the effect on the result matches editing the policy file there,
  and no value from the target was printed.

## [1.4.1] - 2026-11-13

### Changed

- **The pre-commit hook fails on a Compose file that is a link to nothing.**
  This follows from the fix below: a linked Compose file now reaches
  compose-lint, and one whose target is missing is reported as "file not
  found", exit 2, where the hook used to skip it. Compose cannot load that
  file either. The hook also declares `minimum_pre_commit_version: 2.9.0`,
  the release that added `types_or`.

### Fixed

- **A usage error indents what follows a line break in an argument.** An
  argument the parser rejects is echoed in its `error:` line, and a path
  from the repository is an argument when a caller passes paths without
  `--` first. A line break in it left the rest of the argument at the start
  of a line on stderr, where it could read as a line of the report. The
  `error:` line now goes through the same sink as every other error, which
  indents continuation lines. A usage error with no line break is
  unchanged, and the exit code is 2 as before
  ([#1258](https://github.com/tmatens/compose-lint/issues/1258)).

- **A link that leads back to itself no longer ends the run as an internal
  error on Python 3.11 and 3.12.** Before Python 3.13, resolving a link loop
  raises an error the handlers around it did not catch, so an `include:`,
  an `extends:` file, an `env_file:`, a sibling env file or a named path
  that was such a link, alone or as a pair pointing at each other, printed
  a traceback and "This is a bug in compose-lint". Every supported Python
  now gives the answer 3.13 gave: the reference is reported as one that
  could not be read, with the same message and exit code
  ([#1259](https://github.com/tmatens/compose-lint/issues/1259)).

- **A named link that leaves the repository is refused before it is opened,
  whatever it points at.** A Compose file committed as a symbolic link to a
  file outside the repository is refused without being read. The test asked
  first whether the path was a regular file, following the link, so a link
  to a device, a FIFO or a directory, and a link whose target is missing,
  skipped the rule and was opened before the reader refused it. Nothing was
  read from it. The rule now applies to every link, so these are reported as
  a link outside the repository, exit 2 as before. A link whose missing
  target is outside the repository is reported the same way where it was
  "file not found", so the message no longer says whether a path outside
  the checkout exists
  ([#1260](https://github.com/tmatens/compose-lint/issues/1260)).

- **The pre-commit hook lints a Compose file committed as a symbolic link.**
  pre-commit tags a link `symlink` and not `file` or `yaml`, and the hook
  asked for `types: [yaml]`, so a `compose.yml` that links to a file
  elsewhere in the repository was never passed to compose-lint and the hook
  passed without looking at it. A bare run and the Action's default list
  both lint that file. The hook now sets `types: []` with
  `types_or: [yaml, symlink]`; the `files` pattern still limits it to
  Compose file names, and a link that leaves the repository is refused by
  compose-lint as it is on every other surface
  ([#1253](https://github.com/tmatens/compose-lint/issues/1253)).

- **`fix` refuses a service that inherits through a merge key however the
  key is spelled.** A mapping with a merge key takes values from an anchor,
  so `fix` cannot tell which of the two an edit belongs in and lists the
  finding under "fix by hand". The test read the line for a leading `<<`, so
  `!!merge <<: *base`, the verbatim tag and the explicit form `? <<` over
  `: *base` were not recognised, and the fixers for CL-0003, CL-0005,
  CL-0009, CL-0014 and CL-0022 edited such a service. Whether a key is a
  merge key is now read from the parsed document. A file that was edited
  before and is now listed for a fix by hand is the intended effect; a
  quoted `"<<"` is an ordinary key, as before

- **`fix` no longer removes `logging: {driver: none}` from a service that
  uses `extends:`.** The CL-0014 fix deletes the block and says the default
  driver is restored. A service that extends another can inherit a
  `logging:` block, which takes effect once the local one is gone, so the
  file then deployed the base's driver and options, not the default. Such a
  service is now listed under "fix by hand" with that reason. The base of
  an `extends:` and a service with no `extends:` are fixed as before
  ([#1252](https://github.com/tmatens/compose-lint/issues/1252)).

### Security

- **The `.git` directory is not read under any spelling.** A reference into
  the repository's `.git` is refused, because a CI checkout writes the job's
  credential into `.git/config`. The test compared the name exactly, so on a
  filesystem that ignores case, the default on macOS and Windows,
  `env_file: ../.GIT/config`, an `include:` or `extends:` of it, or a `.env`
  linked to it was opened and parsed. The name is now compared without case
  and without trailing dots or spaces, on every platform, and a directory
  on the path is also compared with the repository's `.git` by device and
  inode. No advisory: no value from the file reached any output in text,
  JSON or SARIF on 1.4.0, where values a run reads are quoted as `${NAME}`;
  what a run disclosed was which lines were not `KEY=value`.

## [1.4.0] - 2026-11-13

### Added

- **`check --output PATH` writes the report to a file.** `-o PATH` sends
  what `check` would print to stdout, in any `--format`, to `PATH` as one
  atomic replacement; stderr and the exit code are unchanged. It is built
  for CI, where a pull request decides what is already at the path: a
  `PATH` written inside the repository that holds the working directory is
  refused when a symbolic link in it leads out of the repository or into
  `.git`, a missing parent directory is created, and a symbolic link, a
  directory, any other non-regular file, a hard-linked file or a read-only
  file at `PATH` is refused, as is a Compose or config file the run read. A
  `PATH` written outside the repository, such as `/tmp/report.sarif`, is
  written as given. A refusal or a
  failed write is exit 2 and names the path as it was given. See the
  [CLI reference](docs/cli.md#writing-the-report-to-a-file).

### Changed

- **Rules mark the document text they quote, and a `.env` value is replaced
  anywhere inside it.** Until now a finished message was searched for the
  whole value and its `/`- or `:`-separated parts, so a piece a rule had cut
  elsewhere could be printed. Every value a rule takes from the document is
  now marked, and inside a mark any run of 8 or more characters of a value
  the service used is replaced by its `${NAME}`. A test fails the build for
  a rule that quotes the document unmarked, and a sweep puts a marker
  through every string of every fixture and requires it in no output
  ([ADR-042](docs/adr/042-rules-mark-the-document-text-they-quote.md)).
- **A SARIF fingerprint no longer depends on a `.env` value.** The identity
  a fingerprint is built from now holds the reference where it held the
  value. The fingerprint of a finding about a substituted value changes once
  on upgrade, so Code Scanning closes that alert and opens it again, and it
  then stays the same when the value changes.

- **The GitHub Action installs its locked dependencies by default.** With
  `version:` empty, the Action pinned compose-lint to its own release but
  let pip resolve PyYAML fresh on every run, so a SHA-pinned `uses:` was
  not the reproducible check the docs promise, and a new PyYAML release
  reached every run the day it was uploaded. The default install now runs
  `pip install --require-hashes -r requirements.lock` from the action's own
  checkout, then compose-lint with `--no-deps`. An explicit `version:` or
  `latest` resolves dependencies from PyPI as before.
- **The GitHub Action fails when a requested SARIF file is not produced.**
  With `sarif-file` set, a SARIF run that exited 0 and wrote nothing printed
  an error and left the step green. The step now exits non-zero.

### Security

- **The GitHub Action keeps workflow commands off until its lint step
  ends.** The step turned command processing back on after each
  compose-lint run, then moved the SARIF file into place. When that move
  failed, its error named the resolved `sarif-file` path, and a symbolic
  link committed in a pull request could put a directory name of the pull
  request's choosing in that path, which the runner read as a workflow
  command. Command processing now goes off before the first run and comes
  back on as the step's last line, the errors of the shell commands in
  between are discarded, and what the step reports afterwards is fixed text
  plus the `sarif-file` input as written. See GHSA-r3vf-vcmg-vp42.
- **The GitHub Action no longer writes SARIF into a directory or through a
  symbolic link at `sarif-file`.** The containment check covered the
  directory the file goes in, not what a pull request had committed at the
  path itself. With a directory there, the SARIF file was moved inside it
  and reported as written, and the upload step read every `*.sarif` in that
  directory, the pull request's included; with a link to a directory
  outside the workspace, the file was written there. A directory, a
  symbolic link or any other non-regular file at the path is now refused,
  the write goes through `check --output`, which never follows the last
  path component (a `version:` without that option gets the same checks in
  the step), and `sarif-written` is set only when this run put a regular
  file at that path. See GHSA-r827-h7r9-j3g6.
- **A relative mount path quotes `${NAME}`, not the `.env` value.** The
  parser rewrites a relative bind source to the absolute path it names, and
  the rewritten path was no longer recognised as carrying a value a sibling
  `.env` filled in. A finding about `./${NAME}/docker.sock`, in short or long
  syntax or as the `file:` of a top-level `secrets:` or `configs:` entry,
  named the value in text, JSON and SARIF. The rewrite now keeps the record.
  See GHSA-4923-jg9h-5w44.
- **A finding about an `env_file:` value quotes `${NAME}`, not the value it
  was filled in with.** A reference inside an `env_file:` target is filled in
  from the sibling `.env`, or from a file listed before it, by a separate
  step that recorded nothing. CL-0021 names a connection string's scheme, so
  `DB_URL=${NAME}://...` put the value into its message and fix. Those
  values are now recorded per service and quoted like the rest. See
  GHSA-g5qx-4j8p-9ch5.
- **The `env_file:` note quotes `${NAME}` when the value holds a backslash or
  quote characters.** The note about a target that was not read formatted
  its path with the characters escaped, and the escaped text was not
  replaced. The path is now written as it is, and every message is also
  searched for the escaped spellings of a value. See GHSA-4pqv-x435-ppj6.

## [1.3.1] - 2026-11-12

### Changed

- **The published image moves to a newer distroless base.**
  `gcr.io/distroless/python3-debian13:nonroot` is repinned from
  `sha256:1c32c372…` to `sha256:c3ed2b61…`, picking up the base image's own
  updates.

### Fixed

- **CL-0020 no longer flags settings and addresses named after a
  credential.** Two shapes fired at `high` with nothing to move into a
  secret:

  - A rate limit or count: `LIMITER_GET_PASSWORDS: 2`,
    `ACCOUNT_MAX_PASSWORDS: 1000`, `PASSWORDMAXCHAR: 250`. `LIMITER`, `MAX_`
    and `MAXCHAR` join the quantity-knob words under the same rule as the
    rest: the value must also be a bare quantity, so `DB_PASSWORD: 12345678`
    still fires.
  - A URL that locates a credential without holding one:
    `MAILER_DSN: smtp://mailpit:1025`, `OIDC_TOKEN_URI: http://dex:5556/token`.
    A key ending `_DSN`, `_URI`, `_URL` or `_ENDPOINT` is exempt when its
    value is a URL with no userinfo, no credential-named query parameter and
    no fragment. `postgres://app:hunter2@db/app` still fires, and so does a
    Sentry DSN, which keeps its key in the username slot. A `file://` URL is
    exempt under any key: like a `*_FILE` key, it names the file the secret
    is read from.

  Both apply to `environment:`, `env_file:` and argument lists. Over the
  11,111-file corpus, 40 findings are removed from 26 files and none are
  added; no other rule's output changes, and 10 files stop failing at the
  default `--fail-on high`. Over five self-hosted app catalogs (Coolify,
  Dokploy, Umbrel, CasaOS and Runtipi; 1,845 files), 49 findings are removed
  from 14 files, and 7 stop failing. Every removed value was checked by
  hand; none held a credential.

  A secret written into a URL's path under one of those keys, such as a
  webhook URL with the token as a path segment, is no longer reported.
  Finding it means judging the value, which this rule does not do.

### Security

- **Coverage gaps, notes and errors quote `${NAME}`, not the `.env`
  value.** 0.32.0 replaces each value a sibling `.env` filled in with its
  reference in findings, but other messages were built from the substituted
  text. An `include:` path, an `extends:` file or service name, or an
  `env_file:` target that did not resolve was named with the value in it, on
  stderr, in JSON `errors[]` and `warnings[]`, and in the SARIF
  notifications. Every such message is now quoted where it is written out.
  See GHSA-8m7x-x63m-5vv5.
- **A mount defined at the top level quotes `${NAME}`, not the `.env`
  value.** 0.32.0 quotes the references a service used in its own fields,
  but a host path a mount rule reads from a top-level definition the
  service attaches was quoted as substituted: a `secrets:` or `configs:`
  entry's `file:`, or a bind-backed named volume's `device:`. CL-0013,
  CL-0001 and CL-0025 named the value in their message and fix in text,
  JSON and SARIF. The top-level `volumes:`, `secrets:` and `configs:`
  blocks are now quoted with each service's own. See GHSA-4hjx-hvw6-pcw6.

## [1.3.0] - 2026-11-10

### Added

- **Suppressions can expire.** An `exclude_services` entry can be a mapping
  with a `reason` and an `expires` date, and a rule block can carry `expires`
  beside `enabled: false`. The entry suppresses through the named UTC day.
  From the day after, the finding is reported and counts toward `--fail-on`
  again, marked with the date it expired. In the last 14 days the text report
  shows `(expires in N days)`, which never changes the exit code. A dated
  entry needs a reason, and the date must be `YYYY-MM-DD`; both are config
  errors otherwise. JSON gains `suppression_expires` and
  `suppression_expired`, SARIF the suppression's `properties.expires` and the
  result's `properties.suppressionExpired`, all additive. `check` and `fix`
  take `--as-of YYYY-MM-DD` to judge dates as of another day, for tests and
  for reproducing a past run, and the Action passes both of its runs the
  same day. String and list entries, `init` and the Action's upload are
  unchanged. A config with no `expires:` behaves exactly as before. See
  [ADR-041](docs/adr/041-suppressions-can-expire.md) (#1207).

### Changed

- **A job that uses `extends:` is graded.** 1.2.0 skipped it with an
  `unread_input` warning and announced that the next minor would exit 2.
  It is resolved instead, as a service's `extends:` is, and the warning is
  gone. Three Compose behaviours, measured on 5.7.0, are followed: an in-file
  `extends:` names another job; a cross-file `extends: {file:}` inherits the
  other file's *service*; and `!reset` and `!override` do not apply to a
  job's `extends:` merge, so `cap_drop: !reset []` keeps the base's
  `cap_drop`. A base that cannot be followed is a coverage gap (exit 2), as
  it is for a service. No file in the 11,111-file corpus declares `jobs:`,
  so none changes. See the amendment to
  [ADR-040](docs/adr/040-grade-every-container-the-file-deploys.md).
- **A gap Compose refuses too says to fix the reference.** An `extends:`
  or `include:` whose target is missing or that loops is a coverage gap
  that Compose also refuses, so the old closing advice, "Lint the merged
  output (docker compose config)", pointed at output that does not exist.
  Those gaps now say "Compose refuses it as well, so correct the reference"
  in `check`, `fix` and `init`. Measured on Compose 5.7.0 for each case
  marked. Gaps Compose can resolve, such as a base outside the repository,
  keep the merged-output advice. The message is not contract; the exit code
  and `kind` are unchanged.
- **Every SARIF result carries `suppressions`.** It is an empty array when
  the finding is not suppressed. SARIF 2.1.0 (§3.27.23) requires the
  property to be present on every result in a run or on none, and
  compose-lint wrote it only on suppressed results. **A consumer that
  decides whether a result is suppressed by checking whether `suppressions`
  is present must check whether it is empty instead**; otherwise every
  result reads as suppressed. GitHub Code Scanning does not read the
  property, so alerts are unaffected (#1207).
- **A `pre_start` hook's `env_file:` is read.** Compose 5.7.0 applies env
  files to `pre_start` hooks: a hook receives its service's `env_file:`
  values and then its own, a key both set taking the hook's value, while
  `environment:` still wins over every file. compose-lint now reads a hook's
  own `env_file:` targets as it reads a service's, with the same containment,
  and grades the keys whose value the hook deploys and its service does not.
  A value that reaches the hook unchanged stays the service's finding. On
  Compose 5.6 and earlier a hook's `env_file:` is ignored, so a finding there
  describes a value those releases do not deploy. No file in the 11,111-file
  corpus changes: none sets `env_file:` on a hook or on a service that has
  one. See the amendment to
  [ADR-040](docs/adr/040-grade-every-container-the-file-deploys.md) (#1220).
- **One host path mounted at two targets is two Code Scanning alerts.** The
  SARIF fingerprint of a CL-0001, CL-0013, CL-0016 (device) or CL-0025
  finding identified a mount by its host side only, so the Docker socket
  mounted once read-only and once read-write was one alert, and dismissing
  it hid the other. Those findings now include the container target in their
  identity, cleaned as Compose cleans it. In the same change, CL-0005 no
  longer keys a port on how its protocol is spelled (`8080:80`, `8080:80/tcp`
  and `8080:80/TCP` are one alert), and CL-0022 no longer keys a tmpfs path
  on a trailing slash. **This re-keys existing alerts for these rules once:**
  on upgrade, GitHub closes them and opens the same findings as new, so
  dismissals on them are lost. No finding fires differently, no other rule's
  fingerprint changes, and the JSON and text output are unchanged. Measured
  on the 11,111-file corpus: 1,842 fingerprints change across these rules,
  and both colliding identities it held are gone. See the amendment to
  [ADR-024](docs/adr/024-finding-identity-is-not-prose.md) (#1208).
- **The published image moves to a newer distroless base.**
  `gcr.io/distroless/python3-debian13:nonroot` is repinned from
  `sha256:64e54c4b…` to `sha256:1c32c372…`, picking up the base image's own
  updates.

### Removed

- **A document past 4,096 services, hooks and jobs is refused, no longer
  graded in part.** 1.2.0 graded only the services of a document that
  crossed the bound once its hooks and jobs were counted, with an
  `unread_input` warning that the next minor would refuse it. It is now a
  `parse` error (exit 2), as a document with too many services always was,
  and `--allow-partial-coverage` does not lift it. The bound counts each
  hook list once per service that uses it, and is checked again once
  `include:` files are folded in. No real file comes close: the most units
  in one document across the 11,111-file corpus is 64. See the amendment to
  [ADR-040](docs/adr/040-grade-every-container-the-file-deploys.md).

## [1.2.0] - 2026-10-31

### Added

- **Every container a file deploys is graded, not only `services.<name>`.**
  `pre_start` init containers (Compose 5.3), `post_start` and `pre_stop`
  exec hooks (Compose 2.30) and top-level `jobs:` (Compose 5.6) are each
  handed to the existing rules as a unit of their own, named by their path
  below `services:` (`app.pre_start[0]`, `app.post_start[1]`,
  `jobs.migrate`). That name is the finding's `service`, what the text
  report groups under, and what the SARIF logical location and fingerprint
  use, so a hook's finding and its service's are separate alerts. A hook is
  graded as the container it deploys, the service's scalar keys overlaid by
  its own, and reports only the keys it wrote: what it inherits, or what is
  missing from both, stays the service's finding. An exec hook is graded on
  its `user` and `environment` only; `privileged` on an exec is not graded,
  because measured on Compose 5.6.1 it leaves seccomp filtering and the
  device cgroup in place. Measured on the 11,111-file corpus: 13 new
  findings in 9 files, all on hooks (CL-0004 x6, CL-0019 x3 and CL-0020 x2
  on `pre_start` units, CL-0018 x2 on `post_start` units); the two CL-0020
  findings are literal object-storage keys in an init container whose
  service has no `environment:` at all. The hook inheritance, the exec grant
  shape, the inert hook `env_file:` and the job container are re-proven on
  every CI run. See
  [graded units](docs/compatibility.md#graded-units) and
  [ADR-040](docs/adr/040-grade-every-container-the-file-deploys.md)
  (#1185).
- **`exclude_services` accepts unit names and hook kind names.** A hook's
  kind name, the unit name without its index (`app.pre_start`), covers every
  hook of that kind on the service and survives the list being reordered,
  so it is the form to write. An exclusion for a service does not cover its
  hooks. See [configuration](docs/configuration.md#hooks-and-jobs).

### Changed

- **A file with `jobs:` and no `services:` is linted.** It is valid Compose,
  and 1.1.0 refused it as "missing 'services' key" (exit 2).
- **`fix` reports hook and job findings to fix by hand** with the note "fix
  edits service blocks only; hook and job units are reported, not edited".
  Fixes on the file's services still apply.
- **Announced: two conditions become exit 2 in the next minor release.**
  Each is an `unread_input` warning in this release, on stderr and in JSON
  `warnings[]` and SARIF notifications, and changes no exit code yet:
  a job that uses `extends:`, which compose-lint does not resolve for jobs
  yet and does not grade, becomes a coverage gap; and a document with more
  than 4,096 services, hooks and jobs together, which grades its services
  only in this release, is refused like one with more than 4,096 services.

### Fixed

- **A `provider:` service is no longer graded as a container.** Compose
  2.36 and later hands such a service to an external plugin and creates no
  container for it, applying none of the container-only keys written on it.
  compose-lint reported the absence rules on every provider service, and the
  presence rules too when the service also carried `privileged`, a socket
  mount or a credential-shaped environment literal (three CRITICAL findings
  and exit 1 on a service that deploys nothing), and `fix` offered to write
  `security_opt` into it. No rule runs on a service whose `provider` is a
  mapping; the sibling services are graded as before. See
  [compatibility](docs/compatibility.md#services-compose-does-not-run-as-containers)
  (#1186).

## [1.1.0] - 2026-10-31

### Added

- **CL-0031 — engine API delegated with registry credentials** (CRITICAL):
  flags `use_api_socket: true`, the Compose key (2.37.1 and later) that
  bind-mounts the host's Docker socket read-write into the service and copies
  the registry logins of the user running the stack in beside it, at
  `/run/secrets/docker/config.json` with `DOCKER_CONFIG` pointed at it. The
  socket is CL-0001's grant; the credential copy is a second grant no socket
  mount makes, so the key takes its own id under the ownership check that
  [ADR-028](docs/adr/028-pre-1.0-rule-id-sweep.md)'s post-1.0 amendment
  records. Measured on Docker Engine 29.1.3 with Compose v5.0.0: the daemon
  answers from inside the service, a login and a credential-helper entry on
  the host both land in the file in plain JSON, a non-root `user:` reads it,
  and a push to an authenticated registry through the socket succeeds with
  the key and is refused with a plain socket volume. The premise is re-proven
  on every CI run (`_cl0031_api_socket`). Only the YAML boolean is graded:
  Compose rejects the quoted string and any interpolated form as `must be a
  boolean`, so those never deploy. Eight files in the 11,111-file corpus set
  the key, five of them Docker's MCP gateway; none also mounted the socket
  under `volumes:`, so each is a new CRITICAL.
  ([#1178](https://github.com/tmatens/compose-lint/issues/1178))

### Changed

- **A key that bundles grants takes its own rule id.** The severity model's
  scoring procedure gains step 8, an ownership check: a key whose furthest
  reach lands in an existing rule's cell joins that rule when it is a second
  spelling of the same grant, and takes its own id when it bundles grants
  beyond the rule's subject, so that an exclusion written for the rule would
  silently accept the second grant. `privileged: true` beside CL-0024 is the
  precedent already in the registry; `use_api_socket: true` beside CL-0001 is
  the case that asked for the line to be written down. Recorded as a post-1.0
  amendment to [ADR-028](docs/adr/028-pre-1.0-rule-id-sweep.md). A tightening
  under ADR-030: no existing assignment moves, and nothing is promised less
  than before. ([#1178](https://github.com/tmatens/compose-lint/issues/1178))
- **The CL-0007 fixer refuses a service that sets `use_api_socket: true`**,
  with the reason on stderr. Compose copies that key's credentials file into
  the root filesystem rather than mounting it and refuses to create it in a
  read-only service (`cannot create config "" in read-only service`), so the
  inserted `read_only: true` would lint clean and fail `up`. The key has to
  go first, which is CL-0031's finding.
  ([#1178](https://github.com/tmatens/compose-lint/issues/1178))

## [1.0.0] - 2026-10-30

### Added

- **The moving `v1` Action tag.** `uses: tmatens/compose-lint@v1` now
  resolves, and the publish pipeline moves it to each 1.x release. It is a
  lightweight, unsigned convenience pointer; the signed claim is the release
  tag, so pin the commit SHA where integrity matters, as the README snippet
  does. [docs/github-action.md](docs/github-action.md) describes the trade.

### Changed

- **1.0: the stability contract is in force.** Nothing in the package
  changes between 0.36.3 and this release; what changes is the promise. From
  this version the CLI surface (subcommands, flags, and the environment
  variables the CLI reads), the exit-code contract, the `.compose-lint.yml`
  schema and the JSON and SARIF output shapes are stable under the rules in
  [docs/compatibility.md](docs/compatibility.md): new and tightened rules
  and severity downgrades ship in MINOR releases, a severity upgrade is
  announced one release ahead, and removing a flag, a config key, an output
  field or an exit-code meaning takes a MAJOR. Rule IDs are permanent and
  never reused; a rule leaves only through the deprecation lifecycle. Pin the
  version, or gate on `--fail-on`, for deterministic CI. The maintainer-facing
  bump rules in [docs/RELEASING.md](docs/RELEASING.md) switch to their
  post-1.0 column.
- **PyPI classifier is `Development Status :: 5 - Production/Stable`**,
  previously `4 - Beta`. Nothing else in the wheel's metadata changes.

## [0.36.3] - 2026-10-30

### Added

- **Python 3.15 in the test matrix.** CPython 3.15.0 was released on
  2026-10-09, and the roadmap adds each new minor within three months of
  its October release. The `test` job now runs the suite on 3.11 through
  3.15 and the wheel's classifiers list 3.15. Nothing in the package
  changes; `requires-python` stays at 3.11.

## [0.36.2] - 2026-10-27

### Fixed

- **The release SBOM names the package.** The SPDX document attached to
  each GitHub Release as the bill of materials for the wheel and sdist
  listed one package, the `dist/` directory, because syft's directory scan
  does not open an archive; every release through 0.36.1 shipped that. It
  is now generated from the unpacked distributions with syft's Python
  catalogers, so it carries `compose-lint` at the released version, its
  licence, its PyPI purl and the dependencies the wheel declares, and the
  release fails if that record is missing. Earlier releases' SBOM assets
  are unchanged.

## [0.36.1] - 2026-10-18

### Changed

- **Text output names `--explain` once per run.** A `check` with findings now
  prints `Details on any rule: compose-lint --explain <RULE-ID>`, with a real
  rule id from the run as the example, between the summary and the verdict.
  Before, only some rules' fix guidance mentioned `--explain`, so a finding
  such as CL-0020's gave no hint that its rule page holds the full procedure.
  Not printed under `-q`, on a clean run, or in JSON or SARIF.
- **CL-0021's interim fix says what it leaves behind.** The fix guidance
  offered `${DB_PASSWORD}` substitution as "pull the credential from process
  env", which read as if the exposure went away. It now says the substitution
  takes the literal out of the file, and that Compose fills it in at deploy,
  so the password still reaches the container's environment, as the rule
  page already said.

## [0.36.0] - 2026-10-15

### Changed

- **The config beside the Compose file is read.** With no `--config`,
  `.compose-lint.yml` (or `.compose-lint.yaml`) is now looked for in the first
  linted Compose file's directory — Compose's project directory — before the
  working directory. `compose-lint app/docker-compose.yml` run from the
  repository root reads `app/.compose-lint.yml`, which it used to ignore; a
  single root config still covers projects with none of their own. Parent
  directories are not searched. ([ADR-039](docs/adr/039-read-the-config-beside-the-compose-file.md))
- **`fix` names what it leaves to fix by hand.** The summary used to say
  `N finding(s) need manual review`, which read as if no fix were known. It
  now lists each one under `N to fix by hand:` with its line, rule and the
  opening instruction of the rule's fix guidance — `line 3  CL-0019  Add a
  digest pin: image: …@sha256:<digest>`. Under `--apply` the line numbers are
  the written file's, so they match the `check` that follows. Findings
  deferred to an overlay or `extends:` base are listed the same way.
- **`fix`'s dry-run diff is colored on a terminal**, as `git diff` colors one:
  removals red, additions green, `@@` lines cyan, behavior-changing caveats
  yellow. The same `NO_COLOR`/`FORCE_COLOR` rules as `check` apply, so a
  redirected `fix > changes.diff` is still a plain patch. Its stderr status
  lines are colored too, judged by whether stderr is a terminal: the
  `--apply` caveats yellow as on the dry run, `applied N fix(es)` green,
  `N to fix by hand:` bold, and each rule id dim as in `check`.

- **`init` writes beside the Compose file.** With no `-o`, `init FILE` writes
  `.compose-lint.yml` beside `FILE`, where `check` now looks first, rather
  than in the working directory, where `check app/compose.yml` would not read
  it once a config existed beside the file. It says so on stderr when the new
  file takes over from the working directory's config, since the two do not
  merge. `-o` is unchanged.
- **`--explain` renders the rule doc on a terminal.** Headings and bold print
  bold, inline code cyan, links keep their text (web links show the address,
  dimmed), tables line up or become one record per row, and prose re-wraps to
  the terminal. Piped output is still the raw markdown, byte for byte
  (ADR-034 amendment).

### Removed

- **The "no config found" note.** A failing `check` or a `fix` with work to do
  printed `Note: no .compose-lint.yml or .compose-lint.yaml found in …` on
  stderr whenever no config was loaded — including every first run, where
  there was nothing to act on. The banner's `config:` field already says
  which file, if any, was read.

### Fixed

- **Color on the classic Windows console.** cmd.exe and PowerShell windows on
  Windows 10 and Server printed every colored line's escape sequences
  literally (`←[31mCRITICAL←[0m`), because that console interprets them only
  when a program enables it. compose-lint now enables it for a console it
  colors, and prints plain text where the console cannot (Windows 8.1, early
  Windows 10). Windows Terminal, VS Code and Git Bash are unchanged. (#1089)

## [0.35.0] - 2026-10-15

### Changed

- **CL-0020 reads `command:`, `entrypoint:` and `healthcheck.test`.** A
  credential literal passed as an argument — `redis-server --requirepass
  hunter2`, `--admin-password=admin`, `PGPASSWORD=hunter2 psql` inside a shell
  line, mysql's `-phunter2` in a healthcheck — reaches `docker inspect`
  (`Config.Cmd`, `Config.Entrypoint`, `Config.Healthcheck`) and the
  world-readable `/proc/<pid>/cmdline` exactly as an `environment:` literal
  reaches `Config.Env`, and no rule read it. The same key-shaped test now
  applies to each token that names a value, with the existing exemptions and
  two that only make sense in an argument list: `$$VAR` is what the shell
  expands at runtime (a reference, not the literal it is under
  `environment:`), and a path-shaped value is the fix pattern. Over the
  11,111-file corpus this adds findings on 170 services in 153 files, 111 of
  them services with no credential finding before; 64 further files that pass
  `$$REDIS_PASSWORD` or a secrets path are correctly left alone. Labels are
  not read (every candidate was a secret's name, not a secret). (#1077)

## [0.34.1] - 2026-10-12

### Added

- **The daily vulnerability report checks the OpenVEX document is complete.**
  Scanners match pip CVEs against the pip metadata the image keeps, so an
  advisory covering a pip version that any published tag retains is reported
  against that tag until a statement names it. Only `latest` was ever
  scanned, and it upgrades pip before stripping it, so an advisory published
  and fixed between two releases never reached a scanner. The report now
  diffs pip's advisory list from OSV against the statement names and lists
  any missing identifier in the rolling issue, with the fixed version and a
  summary; no image is pulled. Advisories whose every fix predates the
  oldest pip a published tag carries are out of scope.

- **The Docker smokes prove the OpenVEX justification.** Every pip CVE in
  `.vex/compose-lint.openvex.json` is `not_affected` because the image
  strips pip's code and keeps only its metadata, and nothing verified that
  the build still did so. A step in the PR and release Docker smokes now
  fails if pip is importable, its package directory or console scripts
  exist, or its `.dist-info` is missing, so a Dockerfile change cannot turn
  the statements false without a red run.

- **A "Verifying a release" docs page.** `cosign verify` for the image,
  pinning the release workflow's certificate identity for the exact tag and
  GitHub's OIDC issuer; the `--type` needed to find the SBOM and OpenVEX
  attestations; sigstore-python and `gh attestation verify` for the wheel and
  sdist; and which signatures and attestations each release carries. The README and
  the Docker Hub overview link to it.

### Changed

- **The published image moves to a newer distroless base.**
  `gcr.io/distroless/python3-debian13:nonroot` is repinned from
  `sha256:774595d6…` to `sha256:83aa8d4f…`, picking up the base image's own
  updates.

- **OpenVEX document covers CVE-2026-8643 and CVE-2026-13346.** Both are pip
  advisories published after the document was last updated. The pip code they
  live in is stripped from the runtime image, so images whose retained pip
  metadata predates the fixes (0.4.1 to 0.13.0) are marked `not_affected` with
  `vulnerable_code_not_present`, the same as the four existing statements.
  Document version 5.

- **Hardened Docker image signing to the exact index the release pushed.**
  The publish job resolved the version tag on Docker Hub after pushing and
  signed the digest it pointed to. Reaching that path requires write access to
  the Docker Hub repository and moving the tag within the seconds between the
  push and the signing step; in that unlikely case the release would sign an
  index it did not build. The job now checks that the index's manifests are
  exactly the ones the per-platform build jobs pushed by digest, and fails the
  release otherwise, so signatures vouch only for what the release workflow
  built. The post-sign check also verifies against this workflow's exact
  identity (`publish.yml` or `publish-channel.yml` at the ref it ran on)
  instead of any workflow in the repository.

- **A Docker image republish now signs with the same identity as a
  release.** The separate manual publish workflow is gone; republishing an
  existing release's image is `publish.yml`'s own `workflow_dispatch`, run on
  the release tag, so the image is signed as
  `publish.yml@refs/tags/vX.Y.Z` like every release instead of under a second
  workflow's identity (as 0.3.4 was). The republish path goes through the
  same `release-gate` approval, Docker smokes and Scout scan as a release,
  touches neither PyPI nor the GitHub Release, and `verify-tag` now refuses
  any run that is not on the tag it verifies. A failed PyPI publish is
  recovered by re-running the job or with a patch release; there is no
  longer a single-channel PyPI publish.
- **Image aliases never move backwards.** `X.Y`, `X` and `latest` are pushed
  only when the release is the highest one they cover, so a backport or a
  republish of an older version leaves them on the newest release. Every
  release so far, being the newest, is tagged exactly as before.

## [0.34.0] - 2026-10-05

### Added

- **A multi-file corpus for the loader** (`scripts/corpus/multi/`, development
  tooling). The main corpus stores files singly, so an `include:`, a cross-file
  `extends:`, an `env_file:` or a `COMPOSE_FILE` list never resolves there.
  These scripts keep whole repositories (388 in the October 2026 sample, 1,821
  Compose projects), record Compose's own verdict beside compose-lint's, and
  diff two builds project by project: exit class moved, regressions, newly
  graded, rule sets changed. It is the evidence behind ADR-038 and the four
  loader fixes that preceded it. Data stays out of tree under
  `~/.cache/compose-lint-corpus-multi/`, as `LICENSE-corpus.md` requires.

### Changed

- **An `include:`, `extends:` or `env_file:` reference may reach anywhere
  inside the repository.** A path written with `..` was contained to the
  Compose project directory while a symlink could reach the directory the run
  started in, so `include: ../shared/compose.yml` was a coverage gap (exit 2)
  and a committed link to the same file was followed. Both are now contained
  to the repository holding the Compose file — the nearest directory above it
  with a `.git` entry, found without running git; without one, the directory
  compose-lint was run from when it contains the project, else the project
  directory. The `.git` directory itself is never read, by path or by link.
  Over a sample of 1,821 Compose projects from public multi-file repositories,
  235 of the 1,324 Compose accepts moved from exit 2 to a verdict, and 7
  already-graded projects gained CL-0020 findings from an `env_file:` above
  the project that is now read; nothing else changed. A reference leaving the
  repository, an absolute path, and `COMPOSE_FILE` written with `..` stay as
  they were. Retiring a coverage gap is a MINOR
  ([ADR-038](docs/adr/038-contain-references-to-the-repository.md)).

## [0.33.0] - 2026-10-05

### Changed

- **CL-0016 flags a `c` device cgroup rule that opens `/dev/kmsg` or
  `/dev/loop-control`.** `device_cgroup_rules:` was graded for block
  devices only, so `c 1:11 w` plus the default `MKNOD` capability reached
  `/dev/kmsg`, a node CL-0016 flags when it is mapped, with no finding. A `c`
  rule with `r` or `w` that covers `1:11` or `10:237` (`/dev/loop-control`),
  including `c 1:*` and `c *:*`, is now flagged on the same terms as a `b`
  rule: only when the container can obtain the node. Measured: with the
  rule a created node opened, and without it the device cgroup refused the
  open (premise check `_cl0016_cgroup_char`).

- **CL-0016 flags `/dev/char/<major>:<minor>` spellings of the character
  devices it already flags.** `/dev/char` holds the kernel's `<major>:<minor>`
  symlink for each character device, so a long-syntax
  `devices: [{source: "/dev/char/1:11", ...}]` maps the same node as
  `/dev/kmsg`, and `/dev/char/10:237` the same node as `/dev/loop-control`,
  without matching either row. Both numbers are matched exactly: `1:1` and
  `1:4` are `/dev/mem` and `/dev/port`, and misc major 10 also holds
  `/dev/net/tun`, so no wider pattern is safe. Proven on a live daemon at
  Docker defaults (premise check `_cl0016_dev_char`). No corpus file uses a
  `/dev/char` source.

- **CL-0016 flags a `/dev/block/<major>:<minor>` device source.** `/dev/block`
  holds the kernel's `<major>:<minor>` symlink for every block device, so a
  long-syntax `devices: [{source: "/dev/block/259:0", ...}]` resolves to the
  host disk and reads it at default capabilities — the same CRITICAL exposure
  as `/dev/sda`, reached by a spelling the pattern table did not match. (Short
  syntax cannot name it: the colon is the field delimiter.) Proven on an
  `ubuntu-26.04` runner at Docker defaults (premise check `_cl0016_dev_block`).
  Across the 11,111-file corpus this adds no findings and removes none — no
  corpus file uses the `/dev/block` spelling, consistent with it being a
  deliberate, uncommon form rather than one seen in published files.

- **CL-0005 grades a port written with an unbraced variable.** Compose reads
  `$HTTP_PORT` and `${HTTP_PORT}` alike, but CL-0005's port pattern accepted
  only the braced form, so `"$HTTP_PORT:80"` did not parse and was skipped
  while `"${HTTP_PORT}:80"` was flagged as bound to all interfaces. Both now
  fire, and `"127.0.0.1:$HTTP_PORT:80"` still passes. Across the 11,111-file
  corpus this adds 37 CL-0005 findings in 23 files and removes none.

- **A long flag must be spelled in full.** argparse accepted any unambiguous
  prefix, so `compose-lint fix --app` applied fixes and `--form json` chose
  the format. Accepted prefixes would be part of the CLI that 1.0 freezes, and
  a later flag sharing one (`--apply-only` beside `--apply`) would turn a
  working invocation into an "ambiguous option" error. A prefix is now an
  unrecognized argument (exit 2). Spell the flag in full.

- **An `env_file:` that exists but cannot be read is an `unread_input`
  warning.** Compose 5.5.0 deploys a target that is not valid UTF-8, but
  compose-lint only reported it on stderr, while a target outside the project
  also reached JSON `warnings[]` and SARIF. Both are now warnings, as the
  documentation already said. A missing target stays a note: Compose refuses
  a required one and deploys without an optional one.

- **The 1.0 contract now says what it does not cover.** `compatibility.md`
  lists the SARIF fields a consumer may rely on (ADR-015 amendment), and
  excludes prose inside JSON and SARIF, result order, and the dry-run `fix`
  diff as a patch format, which escapes workflow-command lines and so is not
  promised to `git apply` (use `fix --apply`, then `git diff`). A new
  diagnostic `kind` is declared a MINOR: handle an unknown one by its
  channel. The resource limits are listed with their values, and lowering
  one is announced a release ahead like a new coverage gap. Adding a CLI
  environment variable is a MINOR, and removing one or changing its meaning
  a MAJOR.

- **A truncated SARIF log keeps the most severe results.** Past 5,000
  results the log kept the first 5,000 in file and line order, so a critical
  late in a large batch could be dropped from Code Scanning while lows before
  it stayed. It now keeps critical results first and suppressed ones last,
  in file and line order within a severity. Untruncated logs are unchanged.

- **An included fragment is merged, not a coverage gap.** An `include:`
  target declaring only `volumes:`, `networks:`, `configs:`, `secrets:` or
  `x-*` keys failed the run with exit 2, although Compose includes it and
  the same file linted on its own is skipped. It is now merged like a
  fragment overlay. A v1-shaped or `.compose-lint.yml`-shaped include is
  still a gap, because Compose refuses those.

- **An overlay in a subdirectory resolves against the project directory.**
  With `COMPOSE_FILE=compose.yml:ops/dev.yml`, the overlay was loaded as a
  project of its own: its relative bind sources, `extends: {file:}` base
  and `${VAR}` interpolation came from `ops/` and `ops/.env`. Compose
  resolves every file in the list against the first file's directory and
  its `.env`, so a value set only in the project `.env` went ungraded and
  one set only in `ops/.env` was graded though Compose never reads it.
  Both now match Compose, in `check` and in the re-merge `fix` verifies
  an edit against.

- **An `include:` entry whose `project_directory:` cannot be placed is a
  coverage gap.** One written with `..` out of the project, absolute,
  interpolated, or a directory symlink out of reach was silently replaced
  by the included file's own directory, so the entry was graded against a
  `.env` and bind-source base Compose does not use, with exit 0: a value
  the named directory's `.env` supplies, such as a `cap_add:`, went
  ungraded. Every file in the entry is now reported instead (exit 2,
  `coverage_gap`), like an `include:` target that cannot be placed.
  `--allow-partial-coverage` accepts it.

- **A symlink inside the checkout is followed wherever it is read.** A
  linked Compose file was already followed while its target stayed inside
  the directory the run started in (the checkout, in CI), but every other
  read refused the same link when it left the project directory: a `.env`
  linked to a shared one (`svc/.env -> ../.env`) failed the run with exit 2,
  and so did a linked `COMPOSE_FILE` entry, `include:` or `extends:` target,
  while a linked `env_file:` or `project_directory:` was skipped. Compose
  follows all of them. They now use the Compose file's rule. A link whose
  target leaves the checkout is still refused, and so is a path written
  with `..` that climbs out of the project.

- **What counts as a vulnerability is written down.** `SECURITY.md`
  now defines it as a defect that someone with less trust than you can
  cause, that breaks one of eight security properties listed in
  `docs/SECURITY-EXPECTATIONS.md`, and that shipped in a release. False
  negatives, including files crafted to be missed, and resource
  exhaustion stay ordinary bugs. Advisories are scored with CVSS 4.0 and
  list the package, the Action and pre-commit hook, and the image
  separately. Every `### Security` changelog entry now records
  whether it got an advisory, and CI checks that it does.

- **A value too long to interpolate is a coverage gap instead of silent.**
  A scalar carrying `${...}` that is longer than 8 KiB, nests more than 32
  deep, or resolves past 128 KiB was left as written with no signal, so
  `privileged: "${<an 8,200-character name>:-}true"`, which Compose deploys
  as privileged, was graded as that literal text: no CL-0002, exit 0. It now
  exits 2 with a `coverage_gap`, which `--allow-partial-coverage` accepts. A
  long value with no reference, and an ordinary `${VAR}` with no default, are
  unaffected. No file in the 11,111-file corpus changes.

- **Two work budgets are coverage gaps instead of silent.** Past 8 MiB
  of interpolated text in one document, a `${VAR}` value was left as written,
  so a capability a `.env` supplied after that point was graded as the
  literal `${CAP}` and its finding was missing, with exit 0. And a document
  that repeats one aliased mapping past the line budget dropped the
  `!reset`/`!override` tags of a mapping reached again after it, so the merge
  kept hardening Compose deletes. Both now exit 2 with a `coverage_gap`,
  which `--allow-partial-coverage` accepts. No file in the 11,111-file corpus
  comes near either budget.

### Fixed

- **CL-0026 no longer counts a memory limit under one byte.** Compose
  converts `mem_limit` and `deploy.resources.limits.memory` to whole bytes
  and drops a 0, so `mem_limit: "0.5"` deploys with no memory limit at all,
  but CL-0026 credited it and reported only the missing CPU limit. It now
  reports no memory limit. `cpus: 0.5` is unaffected (half a CPU is a
  limit), and so is any value of one byte or more.

- **An `extends:` base resolves only the service it was opened for.**
  Compose follows the `extends:` chain of the service a document names, but
  compose-lint resolved every service in the base file. A sibling that
  extends another service in its own file was followed back into that file
  and reported as a cycle, and a sibling with a broken `extends:` was a
  coverage gap in a project that never uses it, both exiting 2 on projects
  Compose accepts. The requested service and the in-file bases it inherits
  from are resolved as before, and a real cycle is still a gap.

- **A service no file gives a body is a parse error, not a crash in every
  rule.** A merge half may write `web:` with no body, which Compose merges as
  "no changes" when another file defines `web`. When no file did, every rule
  raised on the empty service (exit 2 with one `rule_crash` per rule).
  Compose refuses such a project (`services.api must be a mapping`), so
  compose-lint now reports that as a parse error, whether the bodiless
  service is in the base, an override or an included file.

- **A remote `include:` says it was not fetched.** An `include:` naming a
  git URL, an `oci://` reference or an scp-style `git@` address is still a
  coverage gap, because compose-lint reads the checkout and Compose fetches
  these over the network, but the message said "the file was not found". It
  now says the include is a remote resource compose-lint does not fetch.

- **An empty overlay or included file contributes nothing instead of
  failing the run.** A `compose.override.yaml` holding only commented-out
  examples, an empty COMPOSE_FILE entry, or an empty `include:` target made
  compose-lint exit 2 ("file is empty"), although Compose 5.5.0 accepts each
  and merges nothing from it. Any file of a merged set may now be empty, the
  first included, as long as another supplies the project. A lone empty
  file, a set that is empty as a whole, and an empty `extends:` base still
  fail, as they do in Compose.

- **CL-0016 no longer flags a device granted without read or write.**
  `devices: ["/dev/sda:/dev/sda:m"]` was reported CRITICAL, but a grant
  whose permissions carry no `r` or `w` cannot read or write the disk:
  measured on Compose 5.5.0 and Docker Engine (cgroup v2), `m`, `M`, `mm`
  and `R` start and every read is refused, including through a node the
  container creates itself. Such a grant is now skipped, in short and long
  syntax. Two fields stay flagged: Compose reads `/dev/sda:m` as
  host and container path, which maps the disk at `/m` with full access.

- **The pre-commit hook lints every selected file in one run.** pre-commit
  splits a long file list across parallel processes unless a hook opts
  out, so each process saw only part of the project. A
  `.compose-lint.yml` naming a service that another process received read
  as stale, and with `--strict-config` a valid config failed the hook with
  exit 2. The hook now sets `require_serial: true`.

- **SARIF no longer suggests an edit at the wrong lines for an inherited
  finding.** A finding whose line is written in a base that the file
  `extends:` from another file carried a suggested change computed against
  the file being linted, at the base's line numbers, so accepting it in
  Code Scanning edited whatever that file had at those lines. Such a
  finding now carries no suggested change, as `fix` already defers it to
  manual review.

- **A fixer that fails no longer changes the verdict or loses findings.**
  A fixer that raised escaped the run: `check --format sarif` exited 2
  with no results for any file, while text and JSON graded the same files
  and exited 1, and `fix` stopped at that file without handling the rest.
  A fixer that named a position outside the file cost that file's findings
  in SARIF and exited 2. Now the failure costs only that finding's edit.
  SARIF reports the finding without a suggested change and adds a
  `rule_crash` warning, so all three formats give the same exit code.
  `fix` refuses that file with exit 2, writes nothing to it, and goes on
  with the rest of the batch.

- **A file name that is not valid UTF-8 no longer crashes the report.**
  `--format sarif` exited 2 with no results, and text did the same
  wherever stdout encodes strictly (a UTF-8 locale other than `C`, or
  `PYTHONIOENCODING=utf-8`), while JSON graded the file and exited 1. The
  name is now shown with the byte escaped (`c\udce9.yml`) in text, and
  percent-encoded as the byte on disk (`c%E9.yml`) in a SARIF URI, so all
  three formats report the file and give the same exit code.

- **`fix` says why it refused an interpolated deletion or a wrapped port.**
  CL-0014 and CL-0009 decline to delete a line whose value comes from a
  `${...}` default, and CL-0005 declines to insert `host_ip:` into a
  long-syntax port whose first value continues onto the next line. Both
  refusals are deliberate, but they printed nothing, so the findings read as
  ones the fixer gave up on. Each now prints a line naming the rule, the
  service and the reason, as the anchor-shared refusal already did.

- **A second service sharing an aliased list no longer gets a wrong line.**
  When two services extended the same base and wrote the same aliased list
  (`cap_add: *caps`), the second one's findings were placed on the lines
  of its own list before the merge, so an inherited `NET_ADMIN` was
  reported on the `- SYS_ADMIN` line. Those findings now point at the
  service's `cap_add:` key. The first service still gets each item's exact
  line.

- **The finding-limit message gives the real count.** A run past the
  20,000-finding limit said grading "stopped at 20000 findings", but it
  reports every finding of the rule that crossed the limit, so the report
  held more. It now says how many were graded and what the limit is.

### Security

- **A run stopped at the finding limit quotes `${NAME}`, not the `.env`
  value.** 0.32.0 replaces each value a sibling `.env` filled in with its
  reference before reporting a finding, but a document producing more than
  20,000 findings stopped grading before that step, so the findings it
  still reported quoted the resolved value in text, JSON and SARIF, with
  `--allow-partial-coverage` or without. They are now quoted like every
  other run's. See GHSA-rm8w-w798-g545.

## [0.32.0] - 2026-09-28

### Changed

- **A value quoted in fix guidance stays on one line.** A line break inside
  a quoted value, such as an `image:` written with `\n`, started a line of
  its own in the text report. A problem matcher registered earlier in a CI
  job (`actions/setup-python` adds one) keeps reading output while workflow
  commands are stopped, so two such lines could become an annotation. The
  break is now shown as `\u000a`. No advisory: a problem matcher is a
  parser the workflow set up, not a command compose-lint's output issues,
  and the verdict is unaffected (see `docs/github-action.md`).

- **A `.env` that could not be read fails the run.** A sibling `.env` that is
  not UTF-8, is over the 256 KiB read cap, or resolves outside the project,
  and a `COMPOSE_FILE` list refused for naming a file outside the project or
  a missing one, are now coverage gaps: exit 2, a JSON `errors[]` entry of
  kind `coverage_gap`, and SARIF `executionSuccessful: false`. They were an
  `unread_input` warning on a run that could still pass, though Compose
  deploys what the file sets. An included file's own `.env` that could not be
  read was not reported at all; it is the same gap now.
  `--allow-partial-coverage` accepts them. A refused `env_file:` target stays
  an `unread_input` warning. No advisory: the file is part of the change
  under review, and 0.31.0 already reported it as not read.

### Fixed

- **Merging an overlay or an `extends:` base no longer grows with what
  aliases expand to.** Three merge steps did work in the size of an expanded
  value rather than of the file. A long-form `ports:` entry was keyed by
  rendering each field as text, so a `host_ip` written as a doubling alias
  chain (under 1 KB, with a one-line `compose.override.yml`) ran out of
  memory. Append-style lists (`dns`, `cap_add`, ...) were deduplicated by
  comparing each entry with every earlier one, which took 47 s on 1.6 KB
  holding two alias chains of the same shape, and was quadratic in a long
  list. And each merged list item re-scanned the whole line map, so a
  20,000-entry `dns:` under a one-line overlay took 16 s. All three are now
  linear: a port entry whose fields are not strings or numbers is not keyed
  (Compose rejects it), the dedupe hashes a bounded canonical form, and a
  subtree's lines are found by bisection. No advisory: resource use is a
  robustness bug, and runners that lint untrusted pull requests are
  isolated and limited by whoever operates them.

- **A file that is not UTF-8 no longer crashes the run.** An `include:`
  target or a cross-file `extends:` base that is not UTF-8 raised a
  traceback and exited 1, the findings code, with empty JSON and SARIF
  output; it is now a coverage gap, as an unreadable target already was. A
  `.compose-lint.yml` that is not UTF-8 is a configuration error (exit 2).
  Any exception nothing else handles now exits 2 with the JSON or SARIF
  envelope and a request to report it, instead of exiting 1.

- **A node shared by many paths no longer multiplies the line map.** A
  line or tag position was recorded once per path that reached a node, and
  once per `extends:` child for every line it inherited. One `labels:`
  anchor aliased into 4,000 services (372 KB), the same through a merge key
  (218 KB), and 2,000 `extends:` children of a 4,000-label base (112 KB)
  each ran out of 2 GiB; a mapping of `!reset` keys aliased the same way
  took 634 MiB. Repeated records now share one budget per load, 262,144,
  over 200 times the largest a real file in the test corpus uses; past it,
  a repeat is not recorded and its finding reports no line, which `fix`
  already treats as "do not edit". All four now load in about a second
  under 130 MiB. Grouping the line map by service also no longer cuts every
  path at every dot of a service name, which cost seconds for a name with
  thousands of dots.

- **Env files cost their size once, not once per use.** One `.env` value
  of 130 KB, under the per-value cap, referenced from 20,000 labels was a
  389 KB file that substituted to 2.6 GB and ran out of memory. Identical
  values now share one result, and what substitution adds to a document is
  capped at 8 MB in total; past it a value is left as written, as one over
  the per-value cap already was. And an `env_file:` named by many services
  was read, parsed and graded once per service: 169 KB named by 2,000
  services ran for over a minute and now takes half a second. Findings are
  unchanged.

- **A document that multiplies its findings stops being graded, and says
  so.** A rule reports one finding per item, and an aliased list is one set
  of items in every service that uses it: a 1,000-entry `ports:` anchor in
  2,000 services (103 KB) built two million findings and ran out of memory
  in every format, SARIF included, since its 5,000-result cap applied only
  when the log was written. Grading now stops at 20,000 findings per
  document, over 60 times the most any file in the test corpus produces.
  What was not graded is a coverage gap (exit 2, `--allow-partial-coverage`
  accepts it) and the findings graded so far are reported; `fix` and
  `init` refuse such a file.

- **An override is merged whatever its spelling.** `compose.yaml` beside
  a `docker-compose.override.yml` (or any other mismatched pair) was graded
  as the base alone, while Compose merges and deploys the override. Any of
  the four base names now takes whichever override exists, and with several,
  the one Compose picks: `compose.override.yml`, then `.yaml`, then the
  `docker-compose.override.*` pair.

- **SARIF fix regions are placed correctly after an emoji.** A suggested
  fix's columns were counted in code points, and the log did not say so;
  JavaScript consumers (Code Scanning, the VS Code SARIF viewer) index in
  UTF-16 code units, so an edit on a line holding a character outside the
  Basic Multilingual Plane landed one column short per character. Columns
  are now UTF-16 code units, and the run declares
  `"columnKind": "utf16CodeUnits"`.

- **Two remaining costs are bounded.** A service name thousands of
  characters long was repeated in every line-map key under it, so one
  8,000-character name over 60,000 labels made a 1 MB file cost 600 MB; the
  map's key characters now have a budget (32 M, over 250 times the largest in
  the test corpus), and a key past it reports no line. And past the
  substitution budget, each distinct reference to a large `.env` value was
  still built in full before being discarded, which took seconds; a value
  that cannot fit is now left as written without being built.

### Security

- **A `.compose-lint.yml` committed as a symlink to a file outside the
  project is no longer read.** The policy file discovered in the working
  directory was followed wherever it pointed, and a parse error quoted part
  of the target's line into stderr, JSON `errors[]` and the SARIF
  notifications. It is now refused with exit 2. Config parse errors also no
  longer quote the line PyYAML failed on, matching the Compose loader since
  0.25.0. `--config` is read as given. See GHSA-88f4-frh5-gmcr.
- **A Compose file that links out of the checkout is not followed.** A
  discovered `compose.yml`, a sibling `compose.override.yml`, and a Compose
  file named on the command line (the Action's default list, `pattern:`,
  `files:` and pre-commit all pass paths the checkout chose), committed as a
  link to a file elsewhere on the machine, were read and merged, so a
  Compose-shaped target's values reached findings. A link is now followed
  only while its target stays inside the directory the run started in (the
  checkout, in CI) or inside the link's own directory; a target outside both
  is a coverage gap, exit 2, which `--allow-partial-coverage` accepts when
  another file is left to grade. A shared file symlinked into a monorepo's
  service directories is still graded from the repository root, and a plain
  path is read as before.
  No advisory: since 0.25.0 only values from a target that is itself a
  Compose file reached output; releases before that are covered by
  GHSA-whr6-fgpq-fpv9.
- **A finding quotes the `${NAME}` a `.env` filled in, not its value.**
  Values under `environment:` were never resolved from the sibling `.env`,
  but `image:` and every other field were, and CL-0004 and CL-0019 quoted
  the resolved image in their message and fix. A pull request changing one
  line to `image: "${DB_PASSWORD}"`, in a workflow that writes secrets into
  that `.env`, got the value into the job log, JSON and the SARIF uploaded
  to Code Scanning. Rules still grade the resolved value; findings now quote
  the reference in its place, for any value of eight or more characters, in
  text, JSON, SARIF and fix guidance. See GHSA-jf3h-8jvx-vcrg.
- **No output path lets Compose file text issue a CI command.** The 0.31.0
  fix left four routes. A no-break space, an ideographic space or any other
  Unicode white space before a line-leading `::` got past the sanitizer,
  which allowed only space and tab, while the runner strips them all. That
  reached quoted values and also file names, which start the report's file
  heading and summary lines, so a repository directory's name was enough.
  `--format json` and `--format sarif` printed to the log were not escaped
  at all. argparse echoed a rejected argument, such as a repository path
  passed without `--`, raw to stderr. And Azure Pipelines' `##vso[` was not
  escaped anywhere. In the Action, a failed `mkdir` for `sarif-file:` printed
  the resolved directory, which a committed symlink can make a pull
  request's own directory name, outside the `stop-commands` window. Every
  route is now escaped, JSON and SARIF stay byte-for-byte equivalent data,
  and the Action names the `sarif-file:` input as written. As hardening,
  the Action's `pattern:` discovery, whose `find` errors name directories,
  now runs inside a `stop-commands` window of its own. See
  GHSA-r7j4-crjv-h467 (Unicode white space), GHSA-hr4h-4c45-v4q4 (JSON
  and SARIF), GHSA-8v59-qmwv-4p6q (argparse), GHSA-m4xg-839g-24cv (Azure
  Pipelines) and GHSA-xcf7-88g6-7xr8 (the Action's `sarif-file:` message).

## [0.31.0] - 2026-09-27

### Added

- **An unread input is a machine-readable warning.** A new diagnostic kind,
  `unread_input`, appears on JSON `warnings[]` and as a SARIF `level:
  warning` notification when a `.env`, `env_file:` or `COMPOSE_FILE` entry
  is refused for leaving the project or cannot be read. The run still passes
  or fails on its findings; the warning says which values were not graded.
  These refusals used to reach stderr only.

### Changed

- **Every path in JSON and SARIF has one form.** `file`, `graded_file` and
  SARIF's artifact `uri` are relative to the working directory, with `/`
  separators, and absolute only for a file outside it. An `include:` or
  cross-file `extends:` document was the lint host's absolute path in JSON;
  an `env_file:` finding named the file as the Compose file wrote it
  (`env/settings.txt`), which does not exist from a run started above the
  project, in JSON and SARIF alike; and `./compose.yml` was echoed as typed.
  SARIF alerts on an `env_file:` finding in a stack below the working
  directory move to the correct path once.

- **A truncated SARIF log no longer changes the exit code.** Past 5,000
  results the SARIF log is cut so GitHub Code Scanning accepts it. That used
  to exit 2 and set `executionSuccessful: false`, so one file under one
  `--fail-on` passed as JSON or text and failed as SARIF. Truncation is now a
  warning notification (and a `Warning:` line on stderr), and the exit code
  follows `--fail-on` in every format.

- **A suppression without a reason no longer gets one invented.** JSON's
  `suppression_reason` and SARIF's `justification` were filled with
  `disabled in .compose-lint.yml` or `excluded for service '…' in …` when
  the config gave no reason, so a consumer checking that every suppression
  carries a written justification always passed. They are now present only
  when the config gave a reason, as ADR-015 and ADR-010 already specified.
  The text report keeps the descriptive wording.

### Fixed

- **CL-0016 no longer flags `/dev/disk`, `/dev/mapper` or `/dev/md` as whole
  directories, and CL-0005 no longer flags an empty long-syntax `host_ip`.**
  Docker's device directory walk skips symlinks, which is all these
  directories hold: measured, `devices: [/dev/disk]` is refused outright and
  `devices: [/dev/mapper]` maps only `control`, so neither grants a disk. A
  symlink named directly, such as `/dev/disk/by-id/...`, is still flagged, and so
  is `/dev` itself. An empty, null or non-string `host_ip:` is a file Compose
  refuses to start, so there is no publish to grade.

- **CL-0016 reads `device_cgroup_rules:`.** A rule like `b 8:* rwm` opens
  the same device-cgroup gate as `devices: [/dev/sda]`, and at Docker's
  defaults the container creates the node itself with `mknod` and reads the
  host disk (verified live, now a premise check). CL-0016 flags an `a` rule,
  or a `b` rule with `r` or `w` for any major, at CRITICAL, when the service
  keeps `MKNOD` or bind-mounts `/dev` or a path under it. A service that drops
  `MKNOD` and mounts nothing from `/dev` is not flagged, and neither is a rule
  granting only `m`. The finding's evidence is `b 8:*`, without the access
  letters.

- **A finding a service inherits through `extends:` points at the line that
  wrote it.** An append merge moves every index, so a child inheriting
  `cap_add: [SYS_ADMIN]` had its CL-0024 finding reported on its own harmless
  `- CHOWN` line, and an inherited key the child never wrote had no line at
  all. Both now name the base's line. With correct lines, `fix` refuses any
  edit outside the finding's own service, so an inherited value is fixed once
  where it is written, instead of editing the base once per child. CL-0009 also
  counts only the `security_opt` entries a service wrote itself, so it no
  longer deletes a child's only entry because the base contributes a
  legitimate one.

- **The text verdict says `⚠ ERROR` when a rule crashed or the config was
  refused.** Both exit 2, but the verdict line read `✓ PASS` (or `✗ FAIL`),
  so a CI log's last line contradicted the exit code, for example under
  `--strict-config` with an `exclude_services` name no file defines. The
  multi-file summary names them too.

- **A numeric service name can be excluded.** `exclude_services: [2048]`
  and `{2048: reason}` were refused as "not a service name string",
  though the parser keeps a service key like `2048`, `yes` or `0x10` as
  written, as Compose does, so such a service could not be excluded at all.
  The config now keeps those names as written too.

- **Every SARIF rule descriptor has a `helpUri`.** CL-0016 and CL-0017 cite
  only CIS prose, so their Code Scanning alerts had no "learn more" link;
  a rule with no URL reference now links its page on the docs site.

- **`fix` and `init` no longer write after a rule crashed, and `init -o`
  cannot overwrite its own input.** A rule that raised held `check` at exit 2,
  but `fix --apply` applied the other rules' fixes and `init` wrote a baseline
  missing that rule's findings, both exiting 0. Both now write nothing for
  that file and exit 2, as on a parse error. `init -o` refuses a path that is
  one of the files it read (the named file, an overlay, or an `include:` or
  `extends:` document), `--force` or not; `init compose.yml -o compose.yml
  --force` used to replace the Compose file with the baseline.

- **Documented where compose-lint and Compose disagree.** A tab before a
  comment, a multi-document file, and a bare `=` value are deployed by
  Compose but refused by compose-lint's YAML parser with exit 2. They are
  now listed as known limitations that fail closed. `docs/ASSURANCE.md` now
  describes the one subprocess (the `--explain` pager, whose argv comes only
  from `PAGER` or the built-in default), lists the environment as an input,
  and states what CI's Bandit run actually checks.

- **A referenced file's name can no longer forge report lines, and a broken
  stderr no longer costs the report.** The text report's `in:` line printed
  the name of an `extends:`/`include:` file raw, so a crafted name with a
  newline and an escape sequence could print a fake `✓ PASS` verdict. Losing
  stderr now drops only the notes: a closed stderr used to send them onto
  stdout after the closing brace of the JSON or SARIF document, and a stderr
  that failed on write exited 120 with nothing on stdout. The sanitizer also
  escapes the rest of Unicode's bidi controls (U+061C) and the invisible
  characters it missed (soft hyphen, U+180E, U+FFF9–FFFB, tag characters);
  code points past U+FFFF are shown as `\UXXXXXXXX`.

- **A small file can no longer build gigabytes before it is graded.** A YAML
  merge key copies its anchor into every mapping that uses it, and a bare
  alias makes a whole service from one token, so files far under the 8 MB
  read cap cost 1.1 GB (2,000 keys merged into 2,000 services, 122 KB) and
  1.6 GB plus 587 MB of JSON (90,000 aliased services). A document whose
  merge keys copy more than 65,536 pairs, or that declares more than 4,096
  services, directly or once its `include:` files are folded in, is now
  refused with the reason and exit 2, like an oversized file. The largest
  real files measured use 968 merged pairs and 64 services.

- **Brace matching, `.env` comments and names scan in linear time.** A value
  of unclosed `${` was rescanned to its end from every brace (27 s for a
  64 KB `.env` value, 0.43 s per capped document scalar), an unquoted value
  with a long whitespace run backtracked through the comment pattern (41 s),
  and every `$` copied the rest of the value to match a name. Each is now one
  pass, with identical results. A `.env` entry outside what the document
  references is no longer expanded at all, as ADR-026 already said.

- **Nested YAML aliases and repeated `include:` no longer blow up a run.** A
  792-byte file nesting aliases under `extends:` took 11 s and 1.5 GB, because
  the merge memo stopped at the top call; it now reaches every level, and 40
  levels take well under a second. A file listed many times in `include:` was
  parsed and merged once per listing (64 listings of a 100 KB file: 45 s); a
  repeat under the same project directory is now folded once, which is also
  what Compose ships.

- **`fix --apply` no longer writes a file Compose rejects for a wrapped port
  value or an anchor-shared list.** CL-0005 inserted `host_ip:` between a
  long-syntax entry's first value and its continuation line, and a `ports:`
  list shared by two services through an anchor was edited once per service
  at its one line (`127.0.0.1:127.0.0.1:8080:80`). Both passed the re-lint
  and `docker compose config` refused the result. CL-0005 and CL-0022 now
  refuse a `ports:`/`tmpfs:` key that is anchored or an alias, CL-0005
  refuses a wrapped first value, and two fixes inserting the same text at the
  same point are treated as a conflict. The apply-time structure check is now
  per key: a service that collected one fix was exempt wholesale, so an
  anchor edit reached a service whose finding on that list was excluded.

- **`fix` refuses interpolated deletions, and stops getting stuck.** CL-0014
  deleted a `logging:` block whose driver was `${LOG_DRIVER:-none}`, and
  CL-0009 deleted a `- ${SECCOMP_OPT:-seccomp:unconfined}` item. Each is a
  finding only under the default, so both are now refused. A full-line
  comment after a `security_opt` item no longer blocks the item's removal.
  On a merged run, the coordinated `security_opt` rewrite now edits this
  file's own items instead of bailing on the merged count, which left a file
  half-fixed and refusing on every later run. A list refused because it is
  shared through an anchor now says so. The setuid, setgid and sticky bits
  a fix drops are documented as dropped.

- **An `env_file:` in an included document is read from beside that
  document.** It was read from beside the including file, where it usually
  does not exist, so a credential Compose deploys from it was never graded.
  Each document now re-expresses its own `env_file:` paths against the
  project root once, when it is loaded, which also stops a path reached
  through two `extends:` hops being rebased twice.

- **A `.env` that is not UTF-8 or is over the read cap is reported.** It was
  treated as absent without a word, though Compose reads it as raw bytes with
  no cap and deploys its values. It is still not read; the run now says so on
  stderr and as an `unread_input` warning.

- **CL-0016 sees raw-disk grants in every spelling Compose accepts.** A
  long-syntax `devices:` entry (`source:`/`target:`/`permissions:`, the form
  `docker compose config` renders) was skipped outright. A directory source —
  `/dev:/dev`, or `/dev/mapper`, `/dev/disk`, `/dev/md` — maps every device
  node beneath it but matched no pattern, because every row was anchored one
  level below the directory. Both are now flagged CRITICAL, and the table
  gains the ZFS zvol (`/dev/zd*`, `/dev/zvol/*`), network block device
  (`/dev/nbd*`), MTD flash (`/dev/mtdblock*`) and legacy IDE (`/dev/hd*`)
  node families.

- **`security_opt`, numeric `user:` and namespace modes are graded as Docker
  applies them.** CL-0003 and CL-0009 checked whether an entry was present
  anywhere in `security_opt`. Docker applies the list in order, so CL-0003
  missed a service whose base set `no-new-privileges:true` and whose
  `extends:` child set it false, and CL-0009 flagged
  `[seccomp:unconfined, seccomp:builtin]`, which runs filtered. The last
  entry for `no-new-privileges`, `seccomp` and `apparmor` now decides;
  `label:disable` still counts wherever it appears, because label options
  accumulate. CL-0003 reads the value with Go's `ParseBool` spellings, so
  `no-new-privileges:1` is no longer flagged as unset. CL-0018 treats
  `"000"`, `"+0"` and `"-0"` as root, as runc does. CL-0010 compares `pid`
  and `ipc` case-sensitively, because Docker rejects `pid: HOST` outright.

- **`extends:` honours `!reset` and `!override`, and resolves an included
  service once.** A child that un-hardened itself (`cap_drop: !reset []`,
  `security_opt: !override [...]`) was graded as if it still inherited the
  hardening, and one that narrowed a grant (`cap_add: !override [CHOWN]`)
  was flagged for the base's `SYS_ADMIN`. Both the in-file and cross-file
  merges now apply the child's directives as overlays already did. A service
  that an included document declares with `extends:` is no longer resolved a
  second time against the including project's directory, which reported a
  false coverage gap or merged a like-named file Compose never reads. A
  volume or device mount now replaces the inherited one when their container
  paths differ only by a trailing `/`, `.` or `//`.

- **An in-file `extends:` that cannot be followed is a coverage gap.** A
  target the file does not declare, or a chain that loops, was silently
  ignored and the service graded on its own; Compose refuses both. It now
  exits 2 like the cross-file form, and `--allow-partial-coverage` accepts
  it.

- **CL-0005 reads ports with Docker's grammar, and CL-0026 reads memory
  with Compose's.** A short-syntax port is now split on its last two colons,
  as Docker's parser splits it, so an unbracketed IPv6 wildcard
  (`":::8080:80"`) and an ephemeral publish with a wildcard or empty address
  (`"0.0.0.0::80"`, `"::81"`, `":443:443"`) are flagged. A long-syntax
  `target:` with no `published:` is flagged like the bare port it is. The fix
  suggestion replaces a wildcard address instead of prefixing it, which
  suggested `127.0.0.1:0.0.0.0:8080:80`. CL-0026 accepts the IEC (`1GiB`,
  `512MiB`) and tera/peta (`1t`, `1p`) memory spellings, which were reported
  as no memory limit, and flags suffixes Compose refuses (`512Mi`).

- **A relative `secrets:` or `configs:` `file:` is resolved like a bind
  source.** Outside Swarm that entry is a read-only bind of the host file, and
  Compose resolves a relative `file:` against the compose file's directory, so
  `file: ../../../../etc/shadow` ships `/etc/shadow`. The path was only graded
  when written absolute or with `~`. A climbing one reached no rule, and CL-0013
  (or CL-0001 for a socket) now grades it. A project-relative `file:
  ./secrets/…` still resolves inside the project and is not flagged.

### Security

- **The sibling `.env` is read only from inside the project.** A `.env`
  committed as a symlink to a file outside the project was read, and the
  values it supplied were quoted in finding messages; linked to
  `/proc/self/environ`, that exposed the linter's environment. It is now
  refused, like every other file outside the project, and reported as an
  `unread_input` warning. An `include:` entry's `project_directory:` that
  resolves outside through a directory symlink is refused too, and a `.env`
  line containing a NUL byte is skipped. See GHSA-6wcv-rj3c-mhv3.

- **Text from a Compose file can no longer issue CI workflow commands.**
  The report prints service names, env keys and source lines, and the GitHub
  Actions runner acts on `##[...]` anywhere in a line and `::...::` at the
  start of one. Inside the Action, a Compose file could forge annotations,
  fold the verdict out of sight, or mask log text. The Action now brackets
  each compose-lint run with a random `stop-commands` token, and the text
  report escapes both openers (also covering Azure Pipelines). See
  GHSA-6f4g-xm8v-pgv6.

## [0.30.0] - 2026-09-25

### Added

- **The Action passes `--allow-partial-coverage` and `--strict-config`
  through.** Two boolean inputs, `allow-partial-coverage` and
  `strict-config`, both off by default, reach both linter invocations — the
  text run that sets the verdict and the SARIF re-run that writes the
  artifact. The [compatibility policy](docs/compatibility.md) names
  `--allow-partial-coverage` as the only way to clear a coverage gap, and the
  primary CI surface had no way to pass it; `--strict-config` is the flag the
  [configuration guide](docs/configuration.md) recommends for CI, where
  stderr is not read. Still one input per flag: there is no generic `args`
  pass-through, so the inputs table stays the whole of the action's contract.

- **`.compose-lint.yaml` is discovered.** A run with no `--config` looks for
  `.compose-lint.yml` first and then `.compose-lint.yaml` in the working
  directory. The pre-commit hook already excluded both spellings as config
  files, so a repository using the second one had its policy skipped by the
  hook and ignored by the linter at once, every suppression silently absent.
  When both exist, `.compose-lint.yml` is used and a warning says so, promoted
  to an error by `--strict-config`. The "no config found" note names both
  spellings; `compose-lint init` still writes `.compose-lint.yml`.

- **Every JSON and SARIF diagnostic says what kind it is, and an accepted
  coverage gap leaves a trace.** `errors[]` entries gain `kind`, one of
  `parse`, `coverage_gap`, `rule_crash` or `run`, so a pipeline that wants to
  fail on a gap but not on a parse error filters a field instead of matching
  message text. SARIF carries the same value as each notification's
  `descriptor.id`, resolved against a notification catalogue in the driver. A
  new `warnings[]` array, always present and shaped like `errors[]`, holds
  conditions reported without failing the run: today, a coverage gap accepted
  with `--allow-partial-coverage`, which used to leave JSON and SARIF exactly
  as if the whole stack had been read. SARIF reports it as a `level: warning`
  notification and keeps `executionSuccessful` true. This is also the channel
  the compatibility policy relies on to announce a new gap condition one
  release before it is enforced. Both fields are additive, so the envelope
  `version` is unchanged ([ADR-015](docs/adr/015-machine-readable-output-contract.md)).

### Changed

- **The environment variables the CLI reads are part of the stable surface.**
  `NO_COLOR`, `FORCE_COLOR`, `PAGER`, `NO_PAGER` and `TERM` were documented but
  not covered by the compatibility policy, so whether changing one was a PATCH
  or a MAJOR was open. From 1.0 they follow the same rules as flags, with the
  edge cases now written down: `FORCE_COLOR=0` or `false` turns color off and an
  empty `FORCE_COLOR` turns it on; a blank `PAGER` disables paging. The same
  amendment corrects the deprecation-warning prefix the policy quotes to the
  `Warning:` the tool prints, and records that the deprecated JSON `source_file`
  alias stays until 2.0
  ([ADR-037](docs/adr/037-environment-variables-are-cli-surface.md)). Docs only.

- **`init` baselines the document `check` grades.** `check` merges the
  sibling `compose.override.yml` ([ADR-025](docs/adr/025-lint-the-merged-configuration.md)),
  lets the `.env` select the documents ([ADR-026](docs/adr/026-read-the-sibling-env-file.md))
  and reads every `env_file:` ([ADR-027](docs/adr/027-grade-env-file-where-the-document-routes-it.md));
  `init` still read the single file raw. On any stack
  with an override the baseline it wrote missed the override's findings — a
  `pid: host` or a socket mount added in the overlay — and the very next
  `check --config .compose-lint.yml` stayed red, which is the one thing a
  baseline exists to prevent. `init` now plans and loads its `FILE` through
  the same path as `check`, so the suppressions it writes are the findings
  `check` will report, and it announces the merge on stderr the way `check`
  does. It also gained `--no-merge-overrides` and `--no-env`, with `check`'s
  meaning, so a gate that narrows its view can be baselined with the same
  flags. This is a MINOR change under the documented policy that reading more
  of the stack is not a break: `init` emits more entries than before on a
  stack with an override or an `env_file:`, and nothing it wrote before is
  written differently.

- **`--format` folds case**, as `--fail-on`, `--only` and `--explain` already
  did: `--format JSON` and `--format Sarif` are accepted. `--help` still lists
  the lowercase spellings, and an unknown format is still a usage error
  (exit 2).

- **`--strict-config` fails on two more inert configurations.** A `severity:`
  on a rule that also has `enabled: false` never took effect — a disabled
  rule's findings are all suppressed and a suppressed finding is not
  re-graded — and said nothing, unlike the lone `reason:` that 0.29.0 started
  reporting. It now warns the same way, naming the rule id. And the warning
  for an `exclude_services` name no linted file defines, which bypassed the
  strict promotion the other config diagnostics had, now goes through it:
  under `--strict-config` `check` exits 2, with the error in JSON `errors[]`
  and the SARIF notifications beside the findings it collected. Without the
  flag nothing changes but the new warning line (and a `config:` prefix on
  the existing one, matching its siblings). A strict CI pipeline can
  therefore newly go red on a disabled rule carrying a severity override or
  on a stale service name — that is what the flag is for, and it is why this
  is a MINOR bump and not a patch.

### Fixed

- **The pre-commit hook no longer hands the linter YAML files that merely
  start with "compose".** Its filename filter matched `compose` followed by
  anything, so `compose2.yml`, `composed.yml` or `composer.yml` reached the
  linter, which rejects a non-Compose file with exit 2 and failed the hook on
  every commit until the repository added an `exclude:`. A separator (`.`,
  `-` or `_`) is now required after `compose` or `docker-compose`, completing
  the narrowing started for
  [#465](https://github.com/tmatens/compose-lint/issues/465). Every real
  variant is still selected, nested ones included: `compose.prod.yml`,
  `compose-dev.yaml`, `compose_staging.yml`, `docker-compose.override.yml`.
  Coverage this drops: a Compose file named without a separator, such as
  `compose2.yml`, is no longer linted by the hook; rename it or list it in
  your hook's `files:`.

- **Several docs described flags and inputs differently from the tool.**
  `docs/cli.md` did not say `--version` works only at the top level, and said
  `--no-env` ignores only the sibling `.env`, not every `env_file:`; it now
  also states what `--explain` refuses and ignores, which CLI values are
  case-insensitive, and that `--` ends subcommand detection. The Action guide
  claimed empty `files` and `pattern` meant CLI discovery, which does not read
  `COMPOSE_FILE` from a `.env`; it now says so, along with `files` winning over
  `pattern` and booleans needing the exact string `"true"`. The configuration
  guide now documents the `x-` and `<<:` keys the loader has accepted since
  0.25.0, and its `init` sample matches what `init` writes. The README's
  one-rule `fix` example passed a directory, which exits 2.

- **`fix` exits 2, not 1 with a traceback, when it cannot run.** A missing
  or unreadable `--config`, a `--strict-config` violation, or no Compose file
  to find all crashed `fix` with an `AttributeError` and exit 1 — the
  "findings at threshold" code — from 0.25.0 to 0.29.0, because the pre-scan
  failure path that also emits `check`'s machine envelope read a `--format`
  that `fix` does not have. `fix --strict-config` was therefore unusable as
  a CI gate. `fix` now exits 2 with the `Error:` line on stderr and nothing
  on stdout, as ADR-006 and its own `--help` say.

- **Four Action inputs now behave the way their documentation says.**
  `files:` is a list of literal paths, but the unquoted expansion also ran
  bash's pathname expansion, so a `*` in the value silently became a second
  discovery mechanism; it no longer expands (`pattern` is the input for
  globs). `pattern:` is a `find -name` glob matched against the file *name*,
  so the documented example `'**/docker-compose*.yml'` could never match and
  failed the job as "No Compose files found"; the example is
  `'docker-compose*.yml'` now, and a pattern containing `/` is refused with an
  `::error` before the search runs. `quiet: true` with `verbose: true`
  surfaced as the CLI's bare usage error — exit 2 with no annotation, the same
  code as a coverage gap; the action refuses the pair by name before linting.
  And `sarif-file` pointing into a directory that did not exist yet exited 2
  even on a clean file; the directory is created now, after the
  workspace-containment check, which is unchanged.

- **`--` now ends subcommand detection.** The argv shim that decides whether
  the first positional is `check`, `fix` or `init` scanned past `--`, so
  `compose-lint -- init` routed to `init` and failed for want of a FILE, and
  `compose-lint -- check` linted the working directory — against the
  documented contract that everything after `--` is a file path. The shim
  also read an option's value as a candidate: `--config fix compose.yml`
  ran `fix`. Both are `check` now, on a file named `init`/`check` and with a
  config named `fix` respectively
  ([ADR-011](docs/adr/011-config-bootstrap-ux.md)).

- **The default `suppression_reason` names the config that was read.** Under
  `--config other/ci.yml`, JSON `suppression_reason` and SARIF
  `justification` said `disabled in .compose-lint.yml`, sending an auditor
  to a file the run never opened. Without `--config` the text is unchanged.

- **One file named two ways is graded once.** File identity did not collapse
  `..`, so `compose.yml ../dir1/compose.yml` from inside `dir1` produced
  every finding twice. Paths are normalised lexically; symlinks are still
  not followed, per ADR-023.

- **An accepted coverage gap no longer tells you to accept it.** With
  `--allow-partial-coverage` the gap is a warning, and its closing sentence
  still said "or pass `--allow-partial-coverage` to accept it". The warning
  keeps the merged-output route and drops the flag; the error without the
  flag is unchanged.

- **A run-level SARIF notification no longer names the working directory as
  its artifact.** "No Compose files found", a configuration error, and output
  truncation are not about any one file, but the empty path was resolved into
  the current directory's URI. Those notifications now carry no location, and
  JSON keeps `file: ""` for them, which is now documented.

- **A truncated SARIF document reports the truncation once.** The CLI and the
  formatter each added a notification for the same event, with different text.

- **The JSON contract documents `line` and `fix` as nullable.** Both have always
  been `null` in some cases, a `line` on a finding inherited through a
  same-file `extends:` for one, but ADR-015 typed them as always present
  values. Docs only; no output changed.

## [0.29.0] - 2026-09-12

### Added

- **`fix` now remediates CL-0022.** A tmpfs entry that re-enables `exec` or
  `suid` loses just those tokens — `/run:exec,size=64m` becomes
  `/run:size=64m`, `/tmp:exec` becomes `/tmp` — in either the list or the
  scalar `tmpfs:` spelling, with quoting and comments left as written. The
  rule's `noexec,nosuid` default is the same "revert a guardrail" shape as the
  CL-0009 and CL-0014 fixers, and the edit is labelled behavior-changing in
  the dry run: a workload that genuinely executes from the mount fails once
  the default is back, and that case wants a suppression with a reason. The
  fixer refuses anchored or merged services, flow-style lists, `${VAR}` in the
  entry, and any line that does not show the whole value
  ([ADR-014 amendment](docs/adr/014-fix-remediation.md)).

### Changed

- **The README is a fifth shorter, and what left it has a home.** It is the
  landing page for someone deciding whether to run the tool, and it had grown
  into a second copy of the docs: "What a run actually reads" was six
  paragraphs and four ADR citations placed before the first example of output;
  "Compose compatibility" answered "does this work on my file?" with a list of
  exceptions; the GitHub Actions section carried a SHA-pinning essay and a
  `permissions:` tutorial; `fix`, `init`, configuration and the agent section
  each restated their guide. Now: a short *Grades what actually deploys*
  section after Example Output with the one-line compatibility answer folded
  in; the Python requirement under Installation; *How it compares* moved down
  beside Versioning, table only; and every trimmed section keeps its link.
  Two docs pages are new — [What a run reads](docs/what-a-run-reads.md) holds
  the full account, ADR links and skipped-file shapes included, and
  [GitHub Action](docs/github-action.md) is the first user-facing page for the
  action: every input, the SHA-versus-`v1` reasoning, and the `permissions:`
  rationale, none of which had lived anywhere but the README. Docs only;
  nothing the tool does changed.

### Fixed

- **A per-rule `reason:` written without `enabled: false` now says so.** The
  key is the justification that goes with a suppression, and on its own it
  suppresses nothing — the rule stays on and keeps failing the build, which is
  exactly the shape of a config that silently fails to take effect. The
  unknown-per-rule-key check could not catch it, because `reason` is a
  recognized key; it is a diagnostic of its own now, naming the rule id, and
  `--strict-config` promotes it to a hard error like the others. On its own it
  does not change the exit code
  ([#723](https://github.com/tmatens/compose-lint/issues/723)).

  Thanks [@Shaisolaris](https://github.com/Shaisolaris) ([#826](https://github.com/tmatens/compose-lint/pull/826)).

- **`--explain` tells a malformed id, an unknown id, and a retired id apart.**
  A well-formed id with no rule behind it, such as `CL-0012`, used to get the
  format hint (`expected format: CL-XXXX`), which sent people hunting for a
  typo that was not there. The hint is now reserved for ids that are not
  `CL-XXXX` at all; an id retired under ADR-028 says it was retired and is
  not reused; a well-formed id with no rule is reported as unknown. Exit code
  2 is unchanged in every case
  ([#725](https://github.com/tmatens/compose-lint/issues/725)).

  Thanks [@Shaisolaris](https://github.com/Shaisolaris) ([#795](https://github.com/tmatens/compose-lint/pull/795)).
- **CL-0011's tier table sent `PERFMON` and `SYS_TIME` to the wrong rule at
  the wrong severity.** The table on that page is the one surface spanning
  the whole `cap_add` family — it is where a reader lands to learn why their
  entry was graded as it was — and it still said CL-0027 flags both at
  MEDIUM, from before they moved to CL-0028 at HIGH, while describing the
  family as three rules when there are six. The page now matches what the
  linter reports, and a test holds every cap rule's capability table and the
  tier table to the code, so the family cannot drift from its own docs again
  ([#835](https://github.com/tmatens/compose-lint/pull/835)). Docs and tests
  only; no finding changed.

## [0.28.0] - 2026-09-08

### Added

- **CI now grades the lines a pull request changes, not just the repo
  total.** The `coverage` job's repo-wide floor is what the OpenSSF Silver
  `test_statement_coverage80` criterion measures, and it cannot see a change
  that adds untested code: a few new uncovered lines do not move a whole-repo
  percentage, so the gate was green either way and "does this change bring
  tests?" rested on a self-ticked checkbox. `diff-cover` now reads the same
  `coverage.xml` and requires 90% of the lines a PR adds or changes to be
  covered, naming the uncovered ones in the job summary. The floor is
  unchanged — this is an extra condition, not a replacement — and a genuinely
  untestable line still has `# pragma: no cover`. A docs- or tests-only PR has
  nothing to measure and passes — and because a gate that has silently stopped
  measuring reports exactly the same thing, a companion check requires every
  file the coverage report names to exist in the repository, and fails the
  build rather than passing on a report that could never have matched
  ([#802](https://github.com/tmatens/compose-lint/issues/802)).

### Fixed

- **`fix` no longer refuses a whole file because one key was deleted with
  `!reset`.** A `!reset` removes the key from the configuration Compose runs,
  so an absence rule fires on it and its fixer wrote the key straight back into
  a document where the reset deletes it again. Two ways that showed, both
  fail-closed and both discarding every other fix in the file: the document did
  not hold the key, so the patch did not converge; or it still held it, so the
  insertion duplicated a mapping key and Compose rejected the result. Neither
  message named the `!reset` that caused it, so both read as an internal fixer
  bug. That finding is now deferred on its own, with a note naming the key and
  the file the `!reset` is written in, and every other fix in the file applies.
  A rule declares which service-level keys its fixer writes, so a report-only
  rule is unaffected and a new fixer cannot opt out silently. No second
  document is needed for any of this — a `!reset` in the only file there is
  behaves the same way
  ([#811](https://github.com/tmatens/compose-lint/issues/811)).

- **`fix` no longer refuses a whole file because another document's findings
  cannot be fixed in it.** The convergence check filters out findings belonging
  to another document, but the filter was gated on an overlay being merged.
  Since ADR-036 a document merges others through `include:` and a cross-file
  `extends:` with no overlay at all, and in those projects the filter was off:
  the convergence pass asked for the edits of findings written in another file,
  against this file's text, and reported a second pass that is never attempted.
  Every fix in the file was discarded with the refusal. The edit pass already
  decided this from the finding's own source file; the convergence pass now
  asks the same question
  ([#814](https://github.com/tmatens/compose-lint/issues/814)).

- **A finding written in an included file is no longer reported against the
  file that includes it.** Once `include:` or a cross-file `extends:` had
  folded another document in, merging an overlay beside it credited every
  folded line to the primary document: `file` and `line` are part of the JSON
  and SARIF contract, so a code-scanning annotation landed on the wrong file at
  a line that usually belongs to a different service. Two `Document`
  constructors — the one every `load_merged` document goes through, and the
  candidate `fix` re-parses to verify a patch — did not seed the per-path
  provenance the merge carries. `fix` read the same provenance to decide what
  it may edit here, so it also treated a foreign finding as local and used that
  file's line numbers as insertion points in this one; ADR-014's nets refused
  the result and wrote nothing, but the whole file's fixes were discarded with
  it. Reachable only with an overlay merged, which is why the `include:` and
  `extends:` suites never saw it
  ([#813](https://github.com/tmatens/compose-lint/issues/813)).

- **An object-form `include:` entry is now treated as one sub-project.** When
  an entry's `path:` is a list, the files in it are one project assembled from
  several documents, and every relative path written anywhere inside it
  resolves against that project's directory — the first path's directory, or
  `project_directory:` where the entry names one. Each file was resolving
  against its own directory instead, which moved bind sources, nested
  `include:` targets, `env_file:` targets and the sub-project's own `.env` to
  the wrong place: a host path the deployed container never mounts (graded by
  CL-0013, CL-0017 and CL-0025), and a nested reference reading a different
  document as if it were the right one. The list form is unaffected — two bare
  entries are two sub-projects, each rooted at its own file — and the
  containment boundary is unchanged, so a sub-project still cannot reach
  outside the including project
  ([#807](https://github.com/tmatens/compose-lint/issues/807)).

- **`!override` and `!reset` no longer coerce a quoted scalar to its plain
  type.** The tag's scalar was re-resolved through its quoting, so
  `user: !override "0"` became the int `0` — a value Compose refuses outright
  (`services.app.user must be a string`) — and `privileged: !override "yes"`
  became the boolean the quotes were written to prevent. Quoting decides the
  type; the tag decides the merge. Plain values are unchanged, so
  `!override 8080` is still an int and `!reset null` still deletes the key, and
  untagged values were never affected. No finding changes today: CL-0018
  already reads the int `0` as root and CL-0002 already accepts the YAML 1.1
  boolean spellings — the defect was in the type of the merged value
  ([#805](https://github.com/tmatens/compose-lint/issues/805)).

- **`extends:` now resolves after `include:` folds in, which is the order
  Compose uses.** A service extending one that an included file contributes to
  was inheriting the *unincluded* version of its base, so the configuration
  being graded was not the one Compose runs. The order is not symmetric —
  `include:` merges before `extends:` resolves, and a `-f` or
  `compose.override` document merges after it — and only the first half was
  wrong. It was silent in both directions: an absence rule (CL-0003, CL-0006,
  CL-0007, CL-0026) reported missing hardening the deployed container has,
  and a presence rule (CL-0002, CL-0009, CL-0010, CL-0018, CL-0020, CL-0027)
  missed configuration it has — `user: root` inherited through an included
  file went ungraded by CL-0018. Cross-file `extends:` inverted the same way,
  reporting the base's `user` where Compose ships the included file's
  ([#800](https://github.com/tmatens/compose-lint/issues/800)).

- **An empty-but-present config section is no longer a fatal error.** In YAML a
  key with no value is `null`, so `rules:` and `rules: {}` express the same
  intent — no rule overrides — but the first aborted the run at exit 2 while
  the second worked. The same split applied to a blank per-rule block and a
  blank `exclude_services:`. All three now read as the empty mapping, matching
  their `{}` form exactly, including under `--strict-config`. Every other wrong
  type is still a hard error: `rules: hello` and `exclude_services: 5` continue
  to exit 2 with their existing messages
  ([#724](https://github.com/tmatens/compose-lint/issues/724)).

  Thanks [@VedantMadane](https://github.com/VedantMadane) ([#726](https://github.com/tmatens/compose-lint/pull/726)).

- **Mixing the list and mapping spellings of a key/value field across two
  documents now merges the way Compose merges it.** `environment:`, `labels:`,
  `sysctls:` and `depends_on:` each accept a list of `K=V` strings or a
  mapping, and a base file may use one spelling while its overlay uses the
  other. The merge used to flatten the mapping side back into strings with
  Python's `str()`, which is not a spelling Compose has: a `depends_on: [db]`
  base under a `depends_on: {db: {condition: service_healthy}}` overlay
  produced the list entry `db={'condition': 'service_healthy'}`, and a typed
  value such as `environment: {DEBUG: true}` arrived as `DEBUG=True` rather
  than Compose's `DEBUG: "true"`. Both sides are now expanded to the mapping
  Compose resolves them to and merged by name, including `depends_on`'s short
  form standing for the whole long-form entry. Same-spelling documents are
  untouched, and no finding changes — the rules that read `environment:`
  already accept either form
  ([#797](https://github.com/tmatens/compose-lint/issues/797)).

## [0.27.0] - 2026-09-07

### Added

- **`py.typed` marker.** The package has been type-checked in strict mode
  since early on, but without the marker any downstream `import compose_lint`
  saw every symbol as `Any`. mypy and pyright now pick up the real
  signatures. CI also type-checks `tests/` now (relaxed, not strict); the
  handful of real errors it surfaced are fixed. Prompted by #775.

### Changed

- **Docs describing what a run reads are brought in line with what it does.**
  `docs/severity.md` and [ADR-020](docs/adr/020-severity-scoping-and-overrides.md)
  §3 said analysis reads "the compose file(s) named on the command line plus
  `.compose-lint.yml`", which had been incomplete since the sibling `.env`
  (ADR-026) and `env_file:` targets (ADR-027) and is more so now. Both state
  the boundary that actually holds instead: the documents the named file
  *routes to*, all of which must resolve inside its own directory — and still
  no registry, no daemon, no image contents. README's "What a run actually
  reads" and `docs/compatibility.md`'s coverage-gap section say the same.

- **`include:` is now followed when its targets stay inside the project, and an
  include-only file is lintable**
  ([ADR-036](docs/adr/036-resolve-references-that-stay-inside-the-project.md)).
  The same two-gate containment rule the previous entry applies to `extends:`,
  and the same residual gaps. A file whose only services come from `include:`
  was refused at parse time under every command, flag included; it is now
  linted when its references resolve. That is where the construct lives: nine
  include-only monorepo roots carry 245 of the 273 `include:` references in an
  11,111-file corpus. #516's rule is intact — a root whose references *all*
  fail still refuses, as a parse error rather than a downgradable gap, because
  nothing at all was read.

  **Three merge orderings, all measured against Compose 5.5.0, and they differ
  from each other.** The including document overrides everything it includes;
  an *earlier* `include:` entry overrides a later one, which is the reverse of
  `-f a -f b`; and within one object-form `path:` list *later* wins again,
  because that list is one project assembled from several files. The same two
  files under one entry and under two entries produce opposite answers. An
  included file's top-level `networks:` and `volumes:` reach the project too —
  it is a whole-document merge.

  **An included file's own `.env` is read, under the project's.** The project
  wins every name they both define; a name only the included file's supplies is
  still supplied. This corrects the design note that said an included file
  interpolates from its own directory, and it is *not* what `extends:` does — a
  base ignores a `.env` beside itself entirely. `--no-env` covers both.
  `env_file:` and `project_directory:` in the object form are read but not
  acted on, because neither redirected interpolation on the fixture that
  measured it.

  `coverage_gaps()` is gone from the parser's surface: with both constructs
  resolved per reference, nothing about a gap can be derived from the document
  alone any more. Corpus comparator over all 11,111 files: **zero of 158,076
  finding rows changed**, and the same 94 files report a coverage gap — the
  corpus has no sibling files, so nothing in it resolves either way. Refs #780.

- **A cross-file `extends: {file: ...}` that stays inside the project is now
  resolved and merged, instead of being refused as a coverage gap**
  ([ADR-036](docs/adr/036-resolve-references-that-stay-inside-the-project.md)).
  The base is graded by *where its path resolves*, under the same two-gate
  containment rule `env_file:` already uses: a lexical test that reads the same
  on every platform (ADR-023 §1), then a filesystem test at read time that
  refuses a symlink pointing out of the project, then a bounded read. 98.3% of
  the `extends:` references in an 11,111-file corpus resolve inside.

  Two directories, verified against Compose 5.5.0 on a fixture before being
  implemented: the base's own relative paths resolve against **the base file's
  directory** (`./cfg` in `shared/base.yml` mounts `shared/cfg`), while its
  `${VAR}` values come from **the project's `.env`** and never from one sitting
  beside the base. An inherited `env_file:` is re-spelled against the project
  root so it is read from where Compose reads it. Chains are followed as
  Compose follows them, bounded at 8 deep and 64 files, and a cycle ends as a
  gap rather than a hang.

  **Exit codes move only for references that now resolve**, identically under
  every command: `check` on a present, inside base goes from 2 to the ordinary
  0/1 findings verdict, and its JSON `errors[]` entry and SARIF
  `toolExecutionNotifications` record go away with `executionSuccessful: true`.
  A resolved base can surface a finding that was invisible before, so a file
  can go 0 to 1 — that is the new-findings class, and it is why this is the
  "retire a coverage-gap condition" row rather than a PATCH. A finding whose
  evidence is written in the base names that file, and `fix` still rewrites
  only the file it was pointed at, deferring the rest by name.

  Everything else stays a gap at today's exit code, and the message now says
  *which*: outside the project directory, not found, interpolated, unreadable,
  a cycle, a cap, or a base that declares no such service.

  Verified with a corpus comparator over all 11,111 files (in-process
  `load_compose` + `run_rules` on a worktree of `main` against this branch;
  control path `/etc` present in 1,845 of them): **zero of 158,076 finding rows
  changed**, and the same 94 files report a coverage gap before and after. That
  bounds the regression risk; it does not exercise the resolution path, because
  the corpus stores files individually with no sibling context, so every
  reference in it is a missing target either way. The resolution semantics are
  pinned by fixture tests measured against Compose 5.5.0 instead. Refs #780.

- **The bump policy now prices coverage-gap conditions**
  ([ADR-036](docs/adr/036-resolve-references-that-stay-inside-the-project.md)).
  A coverage gap is not a finding, so `--fail-on` cannot gate it — an
  unresolved `include:` or cross-file `extends:` exits 2 at every threshold —
  yet `docs/compatibility.md` offered only pinning and `--fail-on` as escape
  hatches. Post-1.0, *adding* an exit-2 coverage-gap condition is a MINOR with
  ADR-031's one-release runway (announce as a warning, enforce the next
  release) and *retiring* one is a plain MINOR; neither is a change to the
  exit-code contract. `--allow-partial-coverage` is now named in the
  compatibility promise as the third hatch. The same ADR decides that an
  `include:` or `extends:` reference resolving inside the project directory
  should be read rather than refused, using the containment rule already
  shipped for `env_file:`, and amends ADR-023's precedent list accordingly.
  Implementation follows; this release is policy only. Refs #780.

- **No agent skill ships as a distribution channel**
  ([ADR-035](docs/adr/035-defer-the-agent-skill-channel.md)). The agent-facing
  surface stays the [Automation and agent
  use](https://tmatens.github.io/compose-lint/cli/#automation-and-agent-use)
  section, the README pointer at it, and the pre-commit hook and Action that
  grade agent-authored Compose without needing the agent's cooperation. A
  published skill would reach only the human who could wire those gates
  instead, has no demand signal, and has no staging or signing analog for the
  channel contract. The ADR records what would reopen it. Closes #763.

### Fixed

- **`fix` no longer tells you to pass `--allow-partial-coverage`**, a flag
  only `check` accepts. The coverage-gap warning for an unresolved
  `include:` or cross-file `extends:` was one sentence shared by both
  commands, so `fix` named a remedy its own parser rejects. The flag is not
  added to `fix` — it never fails on a gap, so there is nothing to accept.
  Instead the remedy is scoped to the caller: `check` still names the flag
  and the merged-output route on every channel; `fix` says that what was
  not seen was not fixed, and names only the merged-output route. Closes
  #779.

## [0.26.0] - 2026-08-27

### Added

- **`--explain` now pages through a pager on an interactive terminal**
  ([ADR-034](docs/adr/034-explain-pages-on-a-tty.md)). Rule docs have grown
  past 100 lines, so a terminal dump scrolled the directive and rationale
  out of view instantly. On a TTY the doc now goes through `less -RFX`
  (`PAGER` overrides the command; `--no-pager`, `NO_PAGER`, or `TERM=dumb`
  disables it; a missing pager binary — e.g. the distroless image under
  `docker run -t` — falls back to the plain dump). Piped, redirected, and
  CI output is byte-identical to before: paging engages only when stdout
  is a TTY. The default pager labels its controls in the status line
  (`CL-XXXX · Space next · b back · q quit`) instead of less's bare `:`,
  and a pager that exits nonzero (busybox `less` rejecting the flags)
  falls back to the plain dump rather than swallowing the doc.

## [0.25.0] - 2026-08-26


### Added

- **CL-0025 now grades a writable bind of the host's module and library tree**
  ([ADR-033](docs/adr/033-library-tree-is-root-equivalent-by-containment.md),
  the disposition #737 deferred). `/lib/modules` and `/usr/lib/modules` are
  matched by descent — everything below is a file the host kernel loads by
  name, as root, on demand, so a replaced module is kernel-mode code on the
  host with no capability needed. `/usr/lib`, `/lib` and `/lib64` are matched
  exactly, the `/var/lib` mechanism: `systemd/system` and `ld.so` sit below
  them, but so do `python3`, `node_modules` and `jvm`. Measured on Docker
  29.7.2 at defaults, unprivileged: every path accepted a write through an rw
  bind and refused it through an ro bind, and module lookup works through
  `:ro`. New premise check `_cl0025_module_tree` plants a file in the running
  kernel's module directory, observes it from a second container and removes
  it; the kernel is never asked to load it. Same cell as `/etc`: Direct × Host,
  CRITICAL, no override.

  On the corpus this is **7 new CRITICAL findings, all WireGuard / strongSwan
  services** binding `/lib/modules` without `:ro`. They are true positives
  with a one-token fix — the container only reads module files — so the
  finding's fix text leads with `:ro` rather than "remove the mount", and the
  read-only form `/lib/modules:/lib/modules:ro` is clean under every rule (the
  tree is world-readable by design, so it is exempt from CL-0013 too, as the
  executable tree is). `/usr/lib/systemd` and the multiarch library
  directories are recorded as real grants with no corpus incidence, not
  matched by descent yet.

- **CL-0025 now grades a writable bind of the host's executable tree**
  ([#737](https://github.com/tmatens/compose-lint/issues/737)). `/usr/bin`,
  `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/bin` and `/sbin` are
  matched by descent — `/usr/bin/docker:/usr/bin/docker`, the corpus idiom for
  driving the host's CLI, counts — and bare `/usr` is matched exactly, the
  `/var/lib` mechanism: it is root-equivalent for what it *contains*, and by
  descent it would also have priced `/usr/src`, `/usr/share/zoneinfo` and
  site-packages as host root (6 of the 27 writable `/usr`-family binds in the
  corpus, 22%). Both spellings are listed because matching is lexical on what
  the document wrote, while Docker resolves the merged-`/usr` symlink at mount
  time. Measured on two hosts at Docker defaults, unprivileged: each member
  accepted a write through an rw bind and refused it through an ro bind, and a
  root-owned `755` file planted through `-v /usr` into `/usr/local/bin` — ahead
  of `/usr/bin` on root's `PATH`, so nothing need be overwritten — was on the
  host afterwards. New premise check `_cl0025_exec_tree` plants, observes from
  a second container, and removes it. Same cell as `/etc`: Direct × Host,
  CRITICAL, no override. On the corpus this is 20 new CRITICAL findings.

  Two boundaries recorded rather than guessed: a **read-only** bind of the
  executable tree is exempt from CL-0013 as well — every file in it is
  world-readable by design, so `:ro` discloses nothing (the timezone-file shape,
  one tier up); and the **library tree** (`/usr/lib`, `/lib/modules`) is
  deferred to an ADR, because by descent it would sweep `/usr/lib/python3` and
  the standard `/lib/modules` bind of every VPN workload, and the corpus holds
  nothing else to shape a narrower match on.
- **A host file handed over through `secrets:` or `configs:` `file:` is now a
  bind mount to every mount rule**
  ([#736](https://github.com/tmatens/compose-lint/issues/736)). Outside swarm,
  `secrets: dsock: file: /var/run/docker.sock` is a read-only bind of that host
  file at `/run/secrets/dsock` — measured on Docker 29.7.2 / Compose 5.4.0: the
  container saw the host inode, the daemon answered through the secret, and the
  write stayed refused even with `mode: 0666`. Neither channel was read by any
  mount rule, so a service could hand itself the Docker socket and pass
  CL-0001 clean. `iter_bind_mounts` now yields each referenced `file:` entry
  as a read-only bind (`BindMount.origin` names the channel), so the existing
  partition grades it without a new rule: a socket or socket directory is
  CL-0001 CRITICAL, a root-equivalent or credential path is CL-0013's read-only
  disclosure at HIGH, and CL-0025 never applies because the channel cannot be
  writable. A project-relative `file: ./secrets/…` — the CL-0020 remediation —
  is not a host path and is not graded, matching the line `volumes:` draws;
  `external: true` and `environment:`-sourced entries have no host path. New
  premise check `_cl0001_secret_socket` drives `docker compose` and asserts
  both `ro` and a live daemon through the secret. Corpus: 73 `file:` entries,
  none absolute, so no existing finding changes.

- **Three bump classes the judgment-call cheat sheet did not price**
  ([docs/RELEASING.md](docs/RELEASING.md#judgment-call-cheat-sheet)). The
  sharpest is a rule's **evidence** derivation: it never appears in text output
  so it reads as an implementation detail, but it is the input to the SARIF
  `partialFingerprints` digest — the *identity* of a Code Scanning alert
  ([ADR-024](docs/adr/024-finding-identity-is-not-prose.md)). Change one and
  every existing alert for that rule closes as "fixed" while the same findings
  reopen as new, with no field renamed and no shape moved. No document assigned
  it a bump class; it is a MINOR, announced under `Changed`, and
  `docs/compatibility.md` gains an *Alert identity* section saying so in
  user-facing terms. The other two: retiring a rule admitted on *judgment*
  (new in this release, and previously harder to remove than a grounded rule),
  and amending the policy itself — ADR-030's
  clarification/tightening/loosening ladder governs every other row in the
  table but was only findable in prose elsewhere.


- **A test gates the `Development Status` classifier against the major
  version.** `docs/RELEASING.md` says to flip `4 - Beta` to
  `5 - Production/Stable` in the same commit that sets `version = "1.0.0"`, but
  nothing enforced it — the classifier was referenced nowhere in `tests/`,
  `scripts/` or the workflows. PyPI metadata is immutable per version, so a
  missed flip would have published 1.0.0 permanently labelled Beta with 1.0.1
  as the only remedy.
- **`x-` prefixed top-level keys are accepted in `.compose-lint.yml`.** Compose's
  extension-field convention, already honoured in the documents compose-lint
  lints. It is the other half of merge-key support — a `<<:` needs an anchor to
  merge *from*, and the idiomatic place to hold one is a top-level `x-` block,
  which previously warned and, under `--strict-config`, failed the run. Because
  `x-` is a deliberate marker it costs no typo detection: a mistyped `rulez:`
  still warns.

### Changed

- **A rule admitted on judgment may be withdrawn on judgment**
  ([ADR-032](docs/adr/032-rule-retirement-is-minor-with-lifecycle.md)
  condition 1, widened). ADR-032 made retirement MINOR only where evidence
  refutes the rule's premise. CL-0014's premise *holds* — `docker logs` under
  `driver: none` really does fail — so that bar could never be met for it, and
  the thin part is its grounding, which is a different defect. The effect was
  that a rule the project itself declines to ground was *harder* to remove than
  one that is grounded and later refuted, which is backwards; dropping it would
  have cost a MAJOR. The exception reaches only rules
  [ADR-028](docs/adr/028-pre-1.0-rule-id-sweep.md) records as admitted on
  judgment — a set closed at the 1.0 sweep, currently `{CL-0014}` — so "evidence,
  not preference" is unchanged for every rule admitted on evidence. Withdrawal
  still needs its own ADR and still runs the full deprecation lifecycle. Landed
  before the tag because the direction only goes one way: admitting this ground
  later is a loosening and costs a MAJOR, while removing it later is a
  tightening and costs a MINOR.

- **JSON `file` and `line` now name the same document, and the envelope is
  schema `"2"`.** `file` had always named the document being *graded* while
  `line` indexed wherever the evidence actually came from, so on a merged run
  (default since [ADR-025](docs/adr/025-lint-the-merged-configuration.md)) or
  one reading an `env_file:` (default since
  [ADR-027](docs/adr/027-grade-env-file-where-the-document-routes-it.md)) the
  pair named a real line of the *wrong file* — an overlay's CL-0002 was
  reported at the base file's line 3, which is its `image:` key. SARIF was
  already corrected this way after the same mismatch made Code Scanning
  annotate an unrelated line of the base file; JSON was the last format
  emitting an incoherent pair. `file` now names the document the evidence is
  in, the graded document moved to the new conditional `graded_file`, and
  `source_file` stays as a deprecated alias for consumers written against
  schema 1. **This is a breaking change to a required field**, which is why it
  ships before the 1.0 freeze — after the tag the same correction would be a
  MAJOR. ADR-015 and `docs/configuration.md` now document the complete emitted
  field list, including `severity_overridden_from` and the closed `severity`
  set, neither of which the frozen contract had named.


### Fixed

- **`fix --only` now normalizes case and reports an id that names no rule.**
  `--only cl-0014` — the correct id, lower-cased — matched nothing, printed
  "nothing to fix" and exited 0, which is indistinguishable from a clean repo;
  so did `--only CL-9999` and `--only banana`. A CI remediation step pinned to a
  typo therefore went green forever. `--explain` already normalized case, so one
  CLI was answering the same input two different ways. An id that matches no
  rule is now a `Warning:` naming it, promoted to an error by `--strict-config`
  — the same treatment an unknown rule id in `.compose-lint.yml` already gets.

- **`fix --apply` on a read-only file is now exit 2, not exit 0.** The three
  sibling write refusals — a symlink target, a hard link, an unwritable
  directory — all report exit 2, as does `init --force` on the same predicate.
  Only this case reported success, so the documented Docker recipe
  (`docker run -v "$(pwd):/src" … fix --apply`, where the image runs as UID
  65532) wrote nothing and told a gate it had succeeded.
- **`compose-lint init` no longer writes a config `check` then refuses.** A
  service named `no`, `yes`, `on`, `123`, `1.5` or `null` was emitted unquoted:
  the plain-scalar pattern said the *characters* were safe, but YAML 1.1
  resolves those *tokens* to booleans, ints and None, and `config.py` requires
  `exclude_services` keys to be strings. `init` reported success and the next
  `check` in that directory exited 2 until someone hand-edited the file — the
  exact failure the emitter's own docstring says it exists to prevent, arriving
  through the token rather than the characters. A candidate is now emitted
  unquoted only if PyYAML reloads it as the same string.

- **A `<<:` merge key in `.compose-lint.yml` no longer aborts the run.** The
  config loader called `construct_object` on every key node and PyYAML has no
  constructor for the merge tag, so a config using YAML's own merge syntax died
  with `could not determine a constructor for the tag 'tag:yaml.org,2002:merge'`
  and named no fix. `parser.py` already skipped the tag for Compose documents,
  so `<<:` was legal in the file being linted and fatal in the config beside it.

- **`--format json` and `--format sarif` now emit a document for every exit-2
  path.** "No Compose files found" and a missing `--config` exited before any
  formatter ran, producing **zero bytes** on stdout — while a missing file, a
  parse error and a directory argument all produced a full envelope. A `jq`
  pipeline therefore broke or not depending on which kind of exit 2 it hit, and
  both silent cases are the commonest CI misconfigurations: the wrong working
  directory and a typo'd config path.


- **Four published claims corrected to match what the tool does.** Under
  [ADR-030](docs/adr/030-the-policy-is-part-of-the-contract.md) the policy is
  part of the frozen contract, so a claim that is wrong at the tag is expensive
  to walk back later. `docs/ASSURANCE.md` said compose-lint "does not modify
  its inputs" — `fix --apply` has rewritten files in place since 0.11.0 — and
  its CWE-22 row said "the tool only *reads* them" and "No path is constructed
  from untrusted YAML content", when `env_file:` targets and `COMPOSE_FILE`
  entries are exactly that (ADR-026, ADR-027); the row now describes both path
  classes and the two containment gates that guard the document-supplied one.
  `docs/compatibility.md` promised a config naming a retired rule ID "keeps
  working, `--strict-config` included"; it loads, but the override is reported
  as an unknown ID and `--strict-config` promotes that to an error, which the
  page now says. `docs/configuration.md` told users to pass a `--pattern` flag
  that does not exist — globbing is the GitHub Action's `pattern:` input, not a
  CLI flag.
- **A crashed rule now reports itself in JSON and SARIF, not only on stderr.**
  A rule that raises is isolated rather than aborting the run
  ([ADR-006](docs/adr/006-exit-codes.md)), and it already set exit 2 and printed
  to stderr — but `run_errors` omitted `rule_errors`, so the machine output said
  nothing. JSON reported `errors: []` and SARIF reported
  `executionSuccessful: true` while that rule's findings were silently absent
  from a document the GitHub Action uploads. For Code Scanning that is worse
  than an omission: a *declared* rule with zero results reads as "every alert
  for this rule is fixed", so a crash closed the alerts instead of reporting
  itself. Crashed rules now ride the same structured channel as parse errors and
  coverage gaps.
- **Contract tests for three frozen surfaces that no test pinned.** Found by
  mutation: each change below left the entire suite green before this release.
  Halving `_KNOWN_RULE_KEYS` to `{enabled, reason}` passed — `severity:` and
  `exclude_services:` would have started warning as unknown keys, and *erroring*
  under `--strict-config`. Regrading SARIF `security-severity` for HIGH
  (`7.5`→`3.0`) and MEDIUM (`5.5`→`0.5`) passed, and both drop a full tier in
  GitHub's bands — the formatter's own comment records that Code Scanning
  derives an alert's severity column from that number alone. And changing the
  evidence derivation in CL-0017, CL-0020, CL-0021, CL-0025, CL-0028 or CL-0030
  passed *whenever the values stayed distinct*: evidence is the SARIF
  fingerprint, so that silently re-keys every alert, and the existing collision
  test only catches the degenerate case where values collapse together. Each is
  now pinned, with a guard-the-guard companion. Separately, `ci.yml`'s path
  filter now includes `docs/`, `README.md` and `mkdocs.yml`, which are asserted
  against by tests and could previously break on a docs-only PR that merged
  green.

- **A failed stdout write is now exit 2, not an undocumented exit 120 or a
  false exit 1.** Every path that could raise mid-run had been hardened to the
  0/1/2 contract; the channel all of them write through had not. A full disk
  (`> /dev/full`), a reader that closed early (`compose-lint check f.yml |
  head`) or a descriptor closed at startup (`>&-`) let the error escape
  `main()`: CPython reported an unraisable error from its own final flush and
  exited **120** — a code [ADR-006](docs/adr/006-exit-codes.md) does not define
  and which `docs/compatibility.md` prices at a MAJOR to add — or, when the
  write failed earlier, exited **1**, which reads as "findings at or above the
  threshold" on a file that is clean. Piping a clean run into `head` was
  therefore a red merge gate. Writes now report
  `Error: could not write output: <reason>` and exit 2, which is what that code
  already means: compose-lint could not complete the run.
- **A tiny Compose file can no longer buy an unbounded amount of work.** Two
  vectors, both reachable from a pull request in the CI merge gate the tool
  ships as. `MAX_SCAN_LEN` bounds what a pass *scans*; nothing bounded what
  substitution *produces* — `${A}${A}` is four characters whose result is twice
  whatever `A` holds, so a ladder of definitions each referencing the one below
  doubles per rung, and thirty rungs is a **489-byte** `.env` whose expansion
  exhausts memory. The new `MAX_SUBSTITUTED_LEN` bounds the result as it is
  built, returning the same "unknowable" answer both call sites already return
  for a name they cannot resolve. Separately, `str()` on an alias-expanded
  nested list serializes the DAG as a tree: `security_opt: [*l26]` is **690
  bytes** on disk and took 35s. `compose_lint._scalar` exists to refuse exactly
  that and `_caps.iter_cap_add` already applied it to `cap_add`; the CL-0003 /
  CL-0009 `security_opt` normalizer and CL-0010's namespace comparison now do
  too — 35.85s to 90ms. A list is not a value any of those fields can hold, so
  the entry is skipped rather than compared.
- **A pull request can no longer choose its own lint scope through a quoted
  `.env` value.** godotenv — and therefore Compose — lets a quoted value span
  lines, so the physical lines after the opening quote are value *text*, not
  entries. `_scan` read them as entries, which handed an untrusted contributor
  the one thing [ADR-026](docs/adr/026-read-the-sibling-env-file.md) §4 forbids:
  a `COMPOSE_FILE` compose-lint honours and Compose never sees. Three committed
  files were enough — a `.env` whose value text carries
  `COMPOSE_FILE=compose.yml:scrub.yml`, and a `scrub.yml` that `!reset`s the
  dangerous keys — turning a privileged, socket-mounting service from two
  CRITICAL findings into `✓ PASS` and exit 0, including in the explicit-file
  form the GitHub Action and the pre-commit hook use. `docker compose config`
  was never fooled; only compose-lint was. The scanner is now value-aware for
  both quote styles, with double-quote escapes honoured, and an unterminated
  quote consumes the rest of the file exactly as Compose does. This is the same
  failure `_split_env_lines` already closed for `\r`, by the route left open
  for `\n`.
- **A committed symlink no longer walks through the project-containment
  guard.** The guards in `_selection` and `_service_env` are deliberately
  lexical — whether a path *says* it leaves the project is a fact about the
  document, identical on every platform
  ([ADR-023](docs/adr/023-deploy-host-independent-claims.md) §1) — and a
  symlink says nothing. `probe.env` is spelled like a project-relative file
  and passes every lexical test while the link beside it points at
  `/home/runner/.aws/credentials`: exactly the scenario
  [ADR-027](docs/adr/027-grade-env-file-where-the-document-routes-it.md) §7
  names and `README.md` promises to refuse. In a pull request that put
  out-of-project env-key names into CL-0020/CL-0021 findings, and a line of an
  arbitrary host file into the SARIF uploaded to Code Scanning. A second gate
  now asks the *filesystem* — after the lexical test, at the moment of
  resolution — for both `env_file:` targets and `COMPOSE_FILE` entries.
  Symlinks themselves are still followed; only ones resolving outside the
  project are refused, with the existing `outside-project` note. See
  GHSA-whr6-fgpq-fpv9.

- **A parse error no longer reproduces the line it failed on.** PyYAML renders
  a snippet of the document under a caret, which reached `errors[].message`,
  the SARIF `toolExecutionNotifications` uploaded to Code Scanning, and the job
  log. A syntax error on a line carrying a credential therefore republished the
  credential. The diagnosis and the line/column position are kept — they say
  what is wrong and exactly where — and only the quoted bytes are dropped.
  See GHSA-whr6-fgpq-fpv9.

## [0.24.0] - 2026-08-24

### Changed

- **Python 3.11 is now the minimum supported version** (issue #643). Python
  3.10 reaches upstream end-of-life in October 2026, and dropping a version is
  a MINOR pre-1.0 but a MAJOR after — so the drop lands before the 1.0 freeze
  rather than letting a routine EOL force a 2.0. The deprecation was announced
  in 0.22.0, which also added the stderr warning, because the drop itself is
  silent: `requires-python` does not fail an install — pip resolves a 3.10
  interpreter to the last release that allowed it, so `pip install -U
  compose-lint` on 3.10 now stays on 0.23.0 with nothing printed. Pin
  `compose-lint==0.23.0` to be explicit about staying there. The CI matrix is
  now 3.11–3.14, and the lockfiles are regenerated at the new floor (the only
  change is that 3.10-only backport dependencies drop out; no version moves).

- **A scheduled Python-EOL drop is now MINOR, post-1.0 included**
  ([ADR-029](docs/adr/029-scheduled-python-drops-are-minor.md)). MAJOR
  signals surprise; a drop whose date CPython published years ahead, that
  warned on stderr for at least 180 days and one MINOR of grace, and that
  ships no earlier than upstream EOL, surprises nobody — and
  `requires-python` cannot break an existing environment (pip resolves an
  affected interpreter to the last release that allowed it). An
  off-schedule drop stays MAJOR. This closes the trap #643 had to
  outrun, permanently: 3.11's October 2027 EOL will be a routine MINOR,
  not a forced 2.0.

- **The compatibility policy is now part of the contract**
  ([ADR-030](docs/adr/030-the-policy-is-part-of-the-contract.md)). Amending
  it requires an ADR; clarifications ship in any release, tightenings are a
  MINOR, and loosenings are a MAJOR and never retroactive — the promise can
  no longer be weakened by a docs-only patch. Alongside it, the PATCH
  definition is clarified (a false-positive fix removes *incorrect* findings
  and stays a PATCH) and the severity-upgrade rule records its sanctioned
  MINOR alternative, the ADR-028 split pattern.

- **A post-1.0 severity upgrade is a MINOR with a one-release runway, not a
  MAJOR** ([ADR-031](docs/adr/031-severity-upgrades-are-minor-with-runway.md)).
  The release before the move announces it; the next MINOR applies it; the
  two-axis derivation model must produce the new number either way. A new
  HIGH rule already fails a threshold-gated pipeline as a MINOR, so
  upgrades-as-MAJOR guarded a door the contract holds open elsewhere —
  while making it impossible to correct an under-graded risk signal without
  a 2.0. Deliberately the watch-and-see position: under ADR-030, tightening
  to MAJOR later is cheap, and the reverse would not have been.

- **Retiring a refuted rule is a MINOR post-1.0, through the deprecation
  lifecycle** ([ADR-032](docs/adr/032-rule-retirement-is-minor-with-lifecycle.md)).
  A rule leaves the registry only when live evidence refutes its premise —
  the bar that removed CL-0012/0015/0023 pre-1.0 — and pricing that removal
  at a 2.0 would force the tool to keep emitting findings it knows are
  false. Announce, one MINOR of grace, then remove; the ID stays fallow
  forever, the doc page stays as a tombstone, and a config referencing the
  retired ID keeps working, `--strict-config` included (a precondition the
  config layer gains before the first such retirement). "Noisy" remains a
  non-reason (ADR-028).
- **`rule_id` / `ruleId` in machine output is declared opaque.** Every value
  today matches `CL-\d{4}`, but the pattern was never promised and is now
  explicitly excluded from the 1.0 contract: match exact ids, not the
  prefix. Declared before the freeze, while it is still a clarification
  rather than a contract change; it keeps a future rule source with
  differently-shaped ids (e.g. shellcheck's `SC` codes, ADR-007) additive.

### Removed

- **The Python 3.10 deprecation warning** added in 0.22.0. It existed to reach
  3.10 users while a release could still reach them; from this release pip no
  longer installs compose-lint on 3.10, so there is no interpreter left for the
  warning to run on.

- **CL-0022 no longer flags the `dev` tmpfs option.** The pre-1.0 rule-ID sweep
  ([#645](https://github.com/tmatens/compose-lint/issues/645),
  [ADR-028](docs/adr/028-pre-1.0-rule-id-sweep.md)) measured each of the rule's
  three tokens on rootful Docker at defaults. `exec` and `suid` remove a real
  default and stay. `dev` removes `nodev` and changes nothing a container can
  do: a block node created on a `tmpfs:dev` is refused by the **device cgroup**
  (`Operation not permitted`) exactly as it is on the rootfs and in `/dev`,
  neither of which carries `nodev` either; where the cgroup is off
  (`privileged`), `/dev` already permits the node. A finding on `dev` described
  a configuration that changed nothing — the failure mode that removed
  CL-0023 — so the token is gone, with a premise check (`_cl0022_dev_inert`)
  that re-proves the cgroup refusal on every CI run. A file whose only CL-0022
  finding was `:dev` now passes; `exec` and `suid` findings are unchanged. The
  rule's name is now "tmpfs mount re-enables exec/suid".

  The rule doc is corrected at the same time: OWASP Rule #8 recommends the
  `read_only` + `tmpfs` pattern and says nothing about mount options, so it is
  now cited for the pattern the rule protects, with the option semantics
  grounded by the live checks. The doc also states what `noexec` does not
  stop — `memfd_create`, interpreters, and a root workload's writable `/dev` —
  which is why the rule is LOW.

- **The pre-1.0 rule-ID reclamation window is closed.** ADR-028 records a
  disposition for every one of the 27 rules against the four questions #645
  set — would we ship it today, is its grounding container-context, is it
  false-positive-prone beyond what the premise check sees, is the ID right —
  with corpus prevalence and the live measurements behind each. All 27 are
  kept; no ID is reclaimed; CL-0012, CL-0015 and CL-0023 stay fallow
  permanently (already enforced by `tests/test_rule_surfaces.py`). One rule,
  CL-0014, is recorded as retained on maintainer judgment rather than on the
  grounding bar, so the divergence is visible rather than folklore.

## [0.23.0] - 2026-08-23

### Added

- **CL-0020 and CL-0021 now read the `env_file:` targets a service names**, and
  fire on a credential written in one. Compose merges those files into the
  container's process environment, so moving a line out of `environment:` and
  into an `env_file:` silenced both rules without changing what deploys — the
  silent false negative
  ([#665](https://github.com/tmatens/compose-lint/issues/665)) opened on. The
  decision and its grounding are
  [ADR-027](docs/adr/027-grade-env-file-where-the-document-routes-it.md): a
  value is graded where the document routes it, and an `env_file:` is a
  declaration that every key in the named file becomes a literal in that
  service's process environment.

  Files clean on 0.22.0 may report new HIGH findings. This is the documented
  MINOR behaviour, with the documented escape hatches: pin the version, or gate
  on `--fail-on`. 414 of the 5,417-file corpus (7.64%) name an `env_file:`, and
  496 of the 924 references name the sibling `.env` itself.

  Measured by rebuilding real projects — fetching the targets their repositories
  commit and running the rules with and without them — **55% of projects whose
  env file could be read gained at least one finding**: 538 findings across 90 of
  163 projects, 491 CL-0020 and 47 CL-0021. That is a floor on a biased sample:
  only 44% of named targets are committed at all, and the gitignored remainder is
  where credentials concentrate. If your compose file names an `env_file:` and
  that file is present when compose-lint runs, expect roughly a coin-flip chance
  of a new HIGH finding.

  **No credential value reaches any output surface.** `evidence` is the key
  name, as it always was, and the message names the key and the file. The text
  formatter no longer reads — let alone excerpts — a file that is not a Compose
  document, so the line a key was written on is never printed.

  Paths resolving outside the project directory are refused rather than read,
  and say so on stderr. Compose reads them; an `env_file:` naming a lint-host
  path in a pull request would otherwise put that host's key names into a
  report.

- A note when an `env_file:` target contributed nothing, naming which one and
  why: absent, unreadable, outside the project directory, or a path still
  carrying an unresolved `${VAR}`. A malformed line is noted too, with its line
  number: Compose refuses a whole env file over one, while compose-lint keeps
  the well-formed entries — refusing the file would drop real findings for every
  other key, which is the silent false negative this work exists to remove. A *required* target's absence says Compose
  refuses to start such a project, so the credential rules went unevaluated; an
  optional one's absence says Compose ships the service without it, which is the
  configuration that was graded. This replaces the blanket note added earlier in
  this release cycle, which told every service naming an `env_file:` that the
  rules had not been evaluated — true when nothing was opened, misleading beside
  the findings that now fire. Stderr only, and it never touches the exit code.

### Changed

- `--no-env` now covers both env files beside the Compose file: the sibling
  `.env` and every `env_file:` a service names. The flag's promise is that it
  reproduces the previous release's behaviour, and after this change that
  behaviour includes the `env_file:` read.

### Fixed

- **A v1-shaped or compose-lint-config overlay is now an error instead of a
  silent pass.** Either one in a merge set made compose-lint skip the whole
  project and report `PASS` at exit 0, dropping every finding in the base file.
  Docker Compose *refuses* a project that includes either, so unlike the
  fragment case (#671) there is no configuration to grade and merging is not
  the answer: the run now exits 2 and names the file that caused it. The
  own-config half mattered most — a file whose entire purpose is to disable
  rules could, if named in `COMPOSE_FILE`, silence the linter completely
  rather than disabling one rule
  ([#673](https://github.com/tmatens/compose-lint/issues/673)).

  This also settles the second defect in #671: the skip handler attributed the
  message to the primary path, so a valid v2 base was reported as the
  unlintable file. The error now names the overlay.

  A file linted **on its own** is unchanged — a bare v1 file or a stray
  `.compose-lint.yml` in a sweep still skips quietly at exit 0, which is
  ADR-013 and the reason that policy exists. Only the merge-set case moves.
  Projects that were passing on an overlay Compose would reject will start
  failing, which is the point: they were never graded.

- A fragment overlay carrying only top-level structural keys such as
  `volumes:` or `networks:`, or just `{}`, now merges into the linted
  configuration instead of skipping the whole project. Compose folds it
  into its base and deploys the result, but compose-lint let the
  fragment raise out of the merge and reported `PASS` at exit 0 without
  grading anything in the base file: a two-byte overlay could silence
  every finding, CRITICAL ones included
  ([#671](https://github.com/tmatens/compose-lint/issues/671)).

  Findings only move toward coverage here, the same shape that #648,
  #657 and #668 shipped under: affected projects see previously
  withheld findings. The merge direction does not care which half
  holds the `services:` — a fragment *base* beside an overlay that
  carries them now lints too, where it previously skipped whole. A
  merge set where every selected file is a
  fragment still skips at exit 0, files linted on their own are
  unchanged, and v1-shaped or own-config overlays keep their current
  behavior until their separate error path lands (#673).

  Thanks [@krishna3554](https://github.com/krishna3554) ([#675](https://github.com/tmatens/compose-lint/pull/675)).

- A parse error in an automatically merged `compose.override.yml` is now
  reported against the file that actually failed in text, JSON, and SARIF. It
  previously named the base file at a line number that did not exist there
  ([#666](https://github.com/tmatens/compose-lint/issues/666)).

  Thanks [@nightcityblade](https://github.com/nightcityblade) ([#670](https://github.com/tmatens/compose-lint/pull/670)).

- Every Compose substitution operator now resolves against a sibling `.env`,
  not just `${VAR:-default}` and `${VAR-default}`. `${VAR:?err}`, `${VAR?err}`,
  `${VAR:+alt}` and `${VAR+alt}` fetched the `.env` value and then discarded it,
  so a `${BIND:?required}` that Compose resolves to `0.0.0.0` reached the rules
  as source text and CL-0005 could not fire. The same function also shipped the
  empty string for `${VAR:-default}` where `.env` sets `VAR=` and Compose ships
  the default — a `:`-prefixed operator treats an empty value as unset. All
  eighteen operator/state combinations are now pinned by a differential test
  against the Compose binary
  ([#664](https://github.com/tmatens/compose-lint/issues/664)).

  Findings only change for a project that ships a `.env`: with none, every
  operator was and remains unresolved. The 5,417-file corpus produces a byte-
  identical result set.

- CL-0020 now exempts additional credential-shaped quantity knobs, including
  work factors, retry counters, lengths, strength values, and cost knobs when
  their values are bare quantities ([#681](https://github.com/tmatens/compose-lint/issues/681)).

  Thanks [@AdhravRai](https://github.com/AdhravRai) ([#685](https://github.com/tmatens/compose-lint/pull/685)).

## [0.22.0] - 2026-08-22

### Upgrading

**A `.env` beside a Compose file now chooses which documents are linted.**
Compose reads a sibling `.env` for `COMPOSE_FILE`, which replaces its file
discovery *and* suppresses the automatic `compose.override.yml` merge. compose-
lint read neither, so a project configured that way had its real documents
ungraded while an override Compose never loads contributed findings — under a
warning stating that Compose merges it automatically, which was false there.

Values are resolved from it too, so a `${VAR}` a rule consumes now grades as
what deploys rather than as unknowable. Expect new findings on such projects,
including CRITICAL ones, and some existing findings to disappear where the
`.env` supplies a value that clears them (a pinned image tag, for instance) —
the documented MINOR behaviour for tightened coverage.

Expect the reported file list to change on such projects, in both directions.
`--no-env` restores the previous selection exactly, including that false merge.
A `.env` can only *add* documents to a file you named on the command line, never
remove it, so nothing you asked for is skipped ([ADR-026](docs/adr/026-read-the-sibling-env-file.md)).


**Files with a `compose.override.yml` beside them are now graded as the
configuration Compose runs.** `docker compose up` merges that overlay with no
flag and no opt-in, and compose-lint read only the base — so a control-socket
mount added by an overlay was never reported, and the base's own findings were
graded against a document nobody deploys.

Expect new findings on such projects, including CRITICAL ones. That is the
documented MINOR behaviour for tightened coverage; pin the version or gate on
`--fail-on` if a pipeline needs determinism. `--no-merge-overrides` restores
the previous single-file grading exactly.

### Added
- `check` and `fix` read `COMPOSE_FILE` and `COMPOSE_PATH_SEPARATOR` from a
  `.env` in the Compose file's own directory, select the documents it names, and
  merge them in its order. The run states what it selected and why on stderr,
  and the header names every document read. The ambient shell environment stays
  out of scope: a `COMPOSE_FILE` exported in a session and never written down is
  host state, and honouring it would make the same checkout lint differently
  depending on who ran the command. The separator defaults to `:` on every
  platform rather than to the host's, because a `.env` naming two documents
  describes the project wherever it is linted from; Compose's own default is
  the host's path separator, so this deliberately differs on a Windows lint
  host, in the same direction ADR-023 already took for path semantics.
- `--no-env` ignores a sibling `.env` entirely, reproducing the previous file
  selection. A run that skips one says so, because an escape hatch that
  silently changes what is graded is the failure the hatch exists to prevent.
- A note when a bind source is *only* unresolved references (`"${MOUNT}:/data"`
  with nothing supplying `MOUNT`). Compose refuses to start a project with an
  empty bind source, so the document being graded is not one that deploys and
  the mount rules were never evaluated for it. Deliberately narrow — 3.3% of a
  5,417-file corpus, against the 22% that carry *some* defaultless `${VAR}` —
  and it is a note on stderr, so the exit code is unchanged.

- Contract tests pin the JSON envelope and the SARIF log shape, the two
  surfaces `docs/compatibility.md` freezes at 1.0 that nothing enforced.
  `SCHEMA_VERSION` is pinned to its literal value, so a silent bump fails;
  additive keys stay allowed, renames and removals now require editing the
  contract on purpose.
- `check` and `fix` merge a sibling `compose.override.yml` and lint the
  effective configuration (ADR-025). The run header names both documents, and
  a note on stderr states what was merged; the exit code is unchanged, because
  merging is coverage achieved rather than a coverage gap.
- `--no-merge-overrides` on `check` and `fix` opts out.
- Findings carry the document their evidence is written in. Text excerpts are
  read from that file, SARIF points `artifactLocation` there, and JSON gains a
  conditional `source_file` key — additive, so `SCHEMA_VERSION` is unchanged.

### Changed

- `fix` edits only findings written in the file it is fixing when an overlay is
  merged; findings from the overlay are reported for manual review, and the
  overlay is never a write target.

### Deprecated

- **Python 3.10 is deprecated.** It reaches upstream end-of-life in October
  2026, and compose-lint will require 3.11 or newer before its 1.0 release.
  Running on 3.10 now prints a one-line warning to stderr naming the version
  you are on and the version to pin if you need to stay there. Nothing else
  changes yet: 3.10 remains in the test matrix and fully supported until the
  drop lands.

  The warning exists because the drop itself is silent. `requires-python` does
  not fail an install on an unsupported interpreter — pip resolves to the last
  release that allowed it, so after the floor moves `pip install -U
  compose-lint` leaves a 3.10 user on a frozen version with nothing printed in
  either direction. This is the last chance to say so.

### Fixed
- Credential rules are unaffected by a `.env`. A value there is never
  substituted into an `environment:` value, so `POSTGRES_PASSWORD: "${PW}"`
  stays clean however `PW` is set — otherwise CL-0021 would flag the exact
  pattern its own fix text recommends. A written default is still graded:
  `${PW:-changeme}` ships to every clone and keeps firing. Names referenced only
  from `environment:` are not read out of the `.env` at all.
- An overlay is no longer merged into a project whose `.env` sets
  `COMPOSE_FILE`. Compose does not load `compose.override.yml` when
  `COMPOSE_FILE` is set, so those findings described a document that never runs,
  and the accompanying warning asserted the opposite.

- CL-0005 includes a non-default protocol in a long-syntax port's evidence.
  Two publishings of one container port that differ only by protocol — the
  standard shape for a DNS service — derived the same evidence, so SARIF gave
  them one `partialFingerprints` digest and Code Scanning displayed one alert
  instead of two. `tcp` is still not spelled out, so no existing alert is
  re-keyed. Text and JSON always reported both findings.
- `extends:` no longer concatenates every sequence. Compose merges `volumes`
  and `devices` by container path, replaces `command`/`entrypoint`, and
  deduplicates the append-style sequences; concatenating reported a CRITICAL
  socket mount against a service that had replaced that mount at the same
  container path, pointing at the line that replaced it.

## [0.21.0] - 2026-08-20

### Upgrading from 0.20.x

**SARIF consumers: your Code Scanning alerts will be re-keyed once.** The
`partialFingerprints` key moves from `composeLintFinding/v1` to `/v2`, and
the digest no longer includes the finding's message. On the first upload
after upgrading, GitHub closes every existing compose-lint alert and opens a
replacement — dismissal state on those alerts is lost. This happens once.

The reason is that v1 made prose part of the alert's identity: rewording any
rule message silently closed and reopened every matching alert in every
consuming repository, so improving a message was a breaking change with no
warning. Identity is now structured data (file, rule, service, and the
specific offending value), and message text is free to change (ADR-024).

Nothing to do beyond expecting the one-time churn. If you dismiss alerts,
re-dismiss after the first post-upgrade scan.

### Added

- **SARIF results now name the service.** A finding carries the service as a
  `logicalLocation` (`services.<name>`) and names it in the alert title.
  Previously SARIF results carried only rule, file and line, so a Code
  Scanning user disambiguated a multi-service file by line number while a
  terminal user was told the service outright — even though the service was
  already part of the alert's fingerprint.

- **`check` and `fix` now say when no config was in effect.** A run that
  reports findings — or a `fix` that has changes to make — with no
  `.compose-lint.yml` found and none passed via `--config` prints a one-line
  note on stderr naming the directory it looked in. This is aimed at the
  Docker case: the image's working directory is `/src`, so a run that mounts
  only the compose file leaves the config outside the container and silently
  drops every suppression. Passing runs, and runs that found a config, stay
  quiet.

### Changed

- **SARIF alert identity no longer includes the finding's message.** The
  `partialFingerprints` key moves from `composeLintFinding/v1` to `/v2`, and
  the digest is now `[uri, rule_id, service, evidence]` rather than
  `[uri, rule_id, service, message]`. `evidence` is a new internal field
  holding the specific offending value in normalized form, so a rule that
  fires more than once for one service still distinguishes its hits without
  making prose part of the alert's identity (ADR-024). See Upgrading above
  for the one-time re-key.

- **The published image moves to a newer distroless base.**
  `gcr.io/distroless/python3-debian13:nonroot` is repinned from
  `sha256:eff0a605…` to `sha256:4376456c…`, picking up the base image's own
  updates. This landed after `release-prep` snapshotted the changelog but
  before the tag, so it shipped in the 0.21.0 image without being recorded
  here at the time.

### Fixed

- **CL-0005 now flags `::ffff:0.0.0.0` on every supported interpreter.** The
  IPv4-mapped spelling of the unspecified address was classified by
  `ipaddress.is_unspecified`, whose handling of IPv4-mapped addresses varies
  with the CPython build — so a port published on all interfaces was reported
  on some hosts and missed on others, with no way for a user to tell which
  they had. The mapping is now unwrapped explicitly. A compose file binding
  `[::ffff:0.0.0.0]` that previously passed on macOS or Windows will now
  correctly report CL-0005.
- **GitHub Action: installing a just-released version no longer fails on
  PyPI index lag.** PyPI's JSON API sees a release within seconds of the
  publish, but the `/simple/` index pip resolves against can lag it by
  minutes — so `uses: tmatens/compose-lint@<sha>` pinned to a version
  released moments earlier could fail with "No matching distribution
  found". The action's install now retries with backoff for ~100s, and
  says so if it gives up instead of leaving a bare non-zero exit.

## [0.20.0] - 2026-08-18

### Upgrading from 0.19.x

**On Windows lint hosts, files that passed may now fail.** Bind-source
resolution is now lexical segment math in POSIX notation on every platform
(ADR-023), so the whole-root (CL-0001) and root-equivalent (CL-0025) claims
now fire on a `..`-climb source that Windows path semantics previously left
unmatched. This closes a platform gap rather than adding a new claim: the
same file already failed on Linux and macOS, and the miss shipped as a known
limitation in 0.19.0 ([#588](https://github.com/tmatens/compose-lint/issues/588)).

Two Windows-only spelling changes come with it. A resolved relative source is
now reported `/`-rooted instead of with the lint host's separators and drive
letter, and a `~` source is left as written rather than expanded against a
Windows home directory — which is no proxy for the POSIX home of the host the
compose file actually deploys to. Anything that pattern-matches compose-lint's
reported source paths on Windows needs updating.

**On Linux and macOS, nothing changes** — verified across the 5,417-file
corpus: zero findings changed.

`fix` also now preserves a CRLF file's line endings, so re-running it on a
file it previously touched can produce a different, correct diff. No action
needed.

### Changed

- Bind-source resolution is now lexical segment math in POSIX notation on
  every platform (ADR-023): findings assert facts about the document that
  hold on any plausible deploy host, instead of borrowing the linting
  machine's path semantics. On Linux/macOS behavior is unchanged (verified:
  zero findings changed across the 5,417-file corpus). On Windows lint
  hosts, resolved relative sources are now spelled `/`-rooted, and `~`
  sources are left as written rather than expanded against a Windows home
  that is no proxy for a POSIX deploy home.

### Fixed

- **`fix` now respects a CRLF file's line endings end to end.** The
  line-inserting fixers spliced bare-LF lines into CRLF files, shipping a
  mixed-endings result that editors and VCS `autocrlf` flag on every line;
  inserted text now adopts the file's dominant ending. And the dry-run diff
  no longer renders every line of a CRLF file with a trailing `\u000d`
  escape — a CR that is part of the line-ending convention is not content,
  while a *lone* CR (the smuggling shape the output sanitizer exists for)
  still surfaces escaped.
- **Windows lint hosts no longer miss climb-to-root bind mounts.** A
  `..`-climb source resolved with Windows path semantics never matched the
  whole-root (CL-0001) and root-equivalent (CL-0025) claims — the known
  limitation shipped in 0.19.0's notes (#588). Climbs now saturate at the
  root of whatever filesystem contains the compose file and are claimed on
  every platform.

## [0.19.0] - 2026-08-18

### Added

- GitHub Action: `upload-sarif` input (default `"true"`). Set to `"false"` to
  write the file requested via `sarif-file` without uploading it to GitHub
  Code Scanning — for runners without Code Scanning (Forgejo) or jobs that
  lack the `security-events: write` permission the upload needs.
- GitHub Action: `sarif-written` output — `"true"` when the SARIF file was
  written and non-empty, empty otherwise.

### Fixed

- **Windows: every invocation crashed with `AttributeError: module 'os' has
  no attribute 'O_NONBLOCK'` in 0.18.0.** The bounded-read hardening opened
  files with the POSIX-only `O_NONBLOCK` flag (its FIFO-open-blocking rationale
  does not exist on Windows). File opens now apply `O_NONBLOCK` only where the
  platform has it, and add Windows' `O_BINARY` so CRT newline translation
  cannot corrupt reads that ask for the file's real bytes. Found by the new
  macOS/Windows CI smoke on its first run.
- **Windows: any run with findings crashed with `UnicodeEncodeError`.**
  Windows pipes and redirected files inherit the locale code page (usually
  cp1252), which cannot encode the report's ⚠/·/│ characters. The CLI now
  reconfigures stdout/stderr to UTF-8 when they aren't already — a no-op on
  every other platform and on interactive Windows consoles — so piped and
  redirected output is UTF-8 everywhere. Also found by the macOS/Windows
  smoke.

### Known limitations

- **On Windows hosts, bind-source path resolution uses the host's path
  semantics**, so the climb-to-root detections (CL-0001, CL-0025) can miss
  findings that the same file produces on Linux/macOS, and a bind source
  containing `${VAR:?err}` can surface an OS error. Tracked in
  [#588](https://github.com/tmatens/compose-lint/issues/588). Linting the
  same files on Linux CI is unaffected.

## [0.18.0] - 2026-08-14

### Upgrading

**A file compose-lint cannot fully see is now an error (exit 2), not a pass.**
`include:` and cross-file `extends: {file: ...}` reference services in other
files, and compose-lint reads single files without following them — so those
services were never linted. The gap was reported on stderr for `include:` and
not at all for `extends:`, while the verdict, exit code, JSON `errors` and SARIF
`executionSuccessful` all said the run was clean. A base carrying
`privileged: true` and `network_mode: host` could sit unlinted behind a green
check.

Measured over the 5,417-file corpus: **31 files (0.6%) change exit code — 20
from pass to error, 11 from fail to error.** Findings for the local services are
still reported; the file is graded on what could be seen *and* the gap is
recorded.

```bash
# Cover everything by linting the merged output (compose-lint reads files,
# not stdin, so write it out first):
docker compose config > merged.yml && compose-lint merged.yml

# Or accept the gap and grade only what is visible:
compose-lint --allow-partial-coverage docker-compose.yml
```

`fix` reports gaps but never fails on them — it is not the merge gate.

**Rules now grade `${VAR:-default}` as the value it deploys, so files that
passed may now fail.** With no `.env` and the variable unset, Compose ships the
default — `privileged: ${P:-true}` deploys `privileged: true` — but only bind
sources were being resolved, so every other rule compared its dangerous-value
set against the literal text `"${P:-true}"` and found no match. Writing a
dangerous value in interpolated form was a general-purpose bypass of twelve
rules.

Measured over the 5,417-file corpus: **286 files (5.3%) change findings, and
100 (1.8%) go from pass to fail at the default `--fail-on high`.** One file
goes the other way.

| Trigger | before | after |
|---|---|---|
| `POSTGRES_PASSWORD: ${PW:-hunter2}` | *none* | **CL-0020** high |
| `DATABASE_URL: postgres://${U:-u}:${P:-p}@db` | *none* | **CL-0021** high |
| `image: nginx:${TAG:-latest}` | CL-0019 medium | **CL-0004** medium |
| `ports: ["${BIND:-0.0.0.0}:80:80"]` | *none* | **CL-0005** medium |
| `user: "${UID:-0}:${GID:-0}"` | *none* | **CL-0018** medium |
| `mem_limit: "${MEM:-0}m"` | *none* | **CL-0026** medium |
| `privileged: ${P:-true}` | *none* | **CL-0002** critical |

The `image:` row is a reclassification, not a new failure: CL-0004 replaces
CL-0019 at the same location and severity, because the tag resolves to the
mutable `latest` rather than to an opaque `${TAG}`.

Two changes go the other way and **remove** findings, both fixing false
positives: a port whose default binds loopback (`"${PORT:-127.0.0.1:80}:80"`)
no longer trips CL-0005, and an empty placeholder in a list-form entry
(`- API_KEY=""`) no longer trips CL-0020 — the mapping form `API_KEY: ""` was
already exempt.

If a finding is genuinely parameterized in your deployment, that is what
`.compose-lint.yml` suppressions are for. Writing the reference without a
default (`${PW}` rather than `${PW:-hunter2}`) also stays exempt, because
Compose then ships nothing.

### Changed

- **Coverage gaps are reported on every channel a consumer reads.** An
  unresolved `include:` or cross-file `extends: {file: ...}` now produces a JSON
  `errors[]` entry, a SARIF `toolExecutionNotifications` record with
  `executionSuccessful: false`, and exit 2 — previously a stderr warning for
  `include:` and complete silence for `extends:`. `parser.coverage_gaps(data)`
  exposes the same list to library callers. The text verdict counts them
  separately from parse failures, because those files parsed fine and saying
  otherwise would misdescribe the run. See **Upgrading** above.
- **New `--allow-partial-coverage` flag on `check`** to accept a coverage gap
  and grade what is visible. It waives the gap, not the findings: a local
  CRITICAL still fails the gate.
- **`${VAR:-default}` is resolved document-wide before rules run.** The parser
  normalizes every string leaf to the value Compose ships when the variable is
  unset, so a rule classifies the deployed configuration instead of the source
  text. Substitution had been wired into one call site (bind sources), leaving
  CL-0002, CL-0004, CL-0005, CL-0008, CL-0009, CL-0010, CL-0011, CL-0014,
  CL-0016, CL-0018, CL-0020, CL-0021, CL-0022, CL-0024, CL-0026 and the
  capability rules grading a string that is never deployed. Doing it once in the
  parser is what keeps it from being re-litigated per rule: a rule that adds a
  dangerous literal to its set gets the interpolated spellings for free. See
  **Upgrading** above for the measured impact. A reference with no default is
  still left as written — Compose ships nothing for it, so there is nothing to
  grade.
- **The credential rules' interpolation exemption is stated as what Compose
  does.** CL-0020 and CL-0021 previously skipped any value *containing* a
  reference, so appending one character to a literal (`hunter2$X`) silenced
  them, while Compose ships `hunter2`. The exemption is now "Compose resolves
  this value to nothing", which also correctly exempts a quoted reference in a
  list-form entry (`- SECRET_KEY="${KEY}"`, where the quotes are literal
  characters) that a stricter shape test would have flagged.
- **CL-0021's rule description** now says the password half is skipped when
  Compose resolves it to nothing, and that a defaulted password still fires.
  Visible in `--explain CL-0021`, the docs site and SARIF rule metadata.
- **CL-0026 no longer treats an unparseable dollar-bearing value as a limit.**
  `mem_limit: "${MEM:-0}m"` resolves to `0m`, which Docker reads as unlimited,
  and now fires; a bare `${MEM_LIMIT}` stays exempt as genuinely unknowable.
- Scalars longer than 8 KB are no longer scanned for interpolation. The two
  substitution regexes are quadratic (measured 80 KB → 0.49 s, 160 KB →
  1.94 s), and the pass above runs them over every string rather than bind
  sources alone; past the cap the conservative answer is returned unscanned.
- **A Compose file containing an ambiguous line break is now refused** (exit 2,
  reported per file, with a SARIF `toolExecutionNotifications` entry) instead of
  being linted with line numbers nothing else agrees with. A lone `\r`, U+0085,
  U+2028 or U+2029 is a line break to the YAML parser but not to editors, SARIF
  viewers or CI annotations, so on such a document *any* reported line number is
  wrong for one side or the other — and the fix engine would splice at a line
  the user is not looking at. There is no line numbering to fall back on, so the
  file is refused rather than mislabeled. None of the 5,417 files in the corpus
  contains one, and CRLF and LF are unaffected.
- **The parser now reads files without universal-newline translation**, so
  `check` and `fix` parse the same bytes for the same file. `fix` has always
  read with `newline=""` to preserve line endings, while the parser rewrote a
  lone `\r` to `\n` — a second, quieter version of the same disagreement.
  Verified no behavior change: LF and CRLF documents produce byte-identical
  findings and line numbers, and a full corpus run is unchanged.

### Fixed

- **CL-0021 no longer reports a connection string whose credential is entirely
  a variable reference.** The `user:password@` split ran on the first `:`,
  which for `postgresql://${DB_USER:?error}:${DB_PASSWORD:?error}@db/x` lands
  inside the substitution — leaving a "password" of `?error}:${DB_PASSWORD:?error}`,
  which is not wholly a reference and so read as a shipped literal. The split
  now happens at substitution depth zero, the same thing `parser` already did
  for short-syntax volumes, and each half is length-bounded rather than
  relying on a regex quantifier to bound it.

- **CL-0020 no longer reads a token's *lifetime* as the token.**
  `JWT_ACCESS_TOKEN_EXPIRE_MINUTES: 30` matched on the `TOKEN` substring and
  fired at `high` — a finding with no fix, since the value is a duration.
  A key naming a quantity about the credential (`TTL`, `EXPIRE`, `EXPIRY`,
  `VALIDITY`, `ROTATION`, `INTERVAL`, `RETENTION`, `_MINUTES`/`_DAYS`,
  `MIN_LENGTH`, `MIN_CHAR`, `_LIMIT`, `_SIZE`, `POLICY`, plural `TOKENS`,
  `_PORT`) is now exempt **when its value is also a bare quantity** (`30`,
  `900s`, `30m`).

  Both halves are required, and deliberately so. Exempting on the value alone
  — the shape a bare integer suggests — would have reverted the numeric-secret
  fix: `POSTGRES_PASSWORD: 1234` is a weak credential and must keep firing.
  Exempting on the key alone would skip `AUTH_TOKENS: your_token_here`.

  Measured over the 5,417-file corpus: **30 findings removed across 18 files,
  every one a knob; all 40 numeric-valued credentials kept; no other rule's
  output changes.** Three files stop failing at the default `--fail-on high`,
  having failed only on this. This class grew with the interpolation change
  above — `TOKEN_TTL: ${TTL:-60}` resolves to `60` and began firing where the
  unresolved reference had not.

  Four knob keys holding non-quantity values still fire (a banned-password
  *list filename*, a `5/hour` rate, an arithmetic expression, a placeholder
  token); judging those needs the content scanner this rule declines to be.

- **Nested interpolation defaults resolve the way Compose resolves them.**
  `${A:-x${B:-y}z}` was rewritten by a single regex pass whose default group
  stopped at the *first* `}` — the inner one — so
  `${DB_URL:-postgres://u:${PW:-s3cret}@db/x}` normalized to
  `postgres://u:${PW:-s3cret@db/x}`, a string Compose never ships, with the
  userinfo boundary moved and the brace relocated past the host. Every rule
  reads the normalized document, so the corruption reached bind sources
  (`${GOPATH:-${HOME}/go}/pkg/mod/cache`) as well as the credential rules. 98
  values across 34 corpus files are written this way. Resolution is now
  innermost-first with balanced brace counting, checked against
  `docker compose config` on Compose 5.4.0 with no `.env`:

  | written | shipped | before |
  |---|---|---|
  | `${A:-front-${B:-back}-tail}` | `front-back-tail` | `front-${B:-back-tail}` |
  | `${OUTER:-postgres://u:${IN:-pw}@db/x}` | `postgres://u:pw@db/x` | `postgres://u:${IN:-pw@db/x}` |
  | `${CONF:-{"a":1}}` | `{"a":1}` | `{"a":1}` |

  Nesting is bounded at 32 levels, deeper values being left as written: because
  resolution recurses per level, `${A:-` repeated 1,200 times — 7 KB, under
  `MAX_SCAN_LEN` — otherwise exhausted the interpreter stack and the parser
  reported that as a usage error, so a 7 KB scalar turned a clean lint into
  exit 2.

  Measured over the 5,417-file corpus: **5 files (0.09%) change findings and
  none go from pass to fail.** Two stop failing at the default `--fail-on high`,
  each losing a single CL-0021 false positive; one drops a CL-0020 on
  `MINIO_ROOT_PASSWORD: ${S3_SECRET_ACCESS_KEY:-${S3_SECRET_KEY:-}}`, which
  Compose ships empty; and one file's five `${IMG:-repo/app:${TAG:-latest}}`
  images move from CL-0019 to CL-0004 at the same MEDIUM severity, because the
  tag now resolves to the mutable `latest` rather than to an opaque reference.

- **`init` no longer writes a config that does not parse.** A service name
  carrying a newline produced a `.compose-lint.yml` with a bare line break
  inside a mapping key — and `init` reported success writing it, so every later
  run in that directory failed with `Invalid YAML in config file` at exit 2
  until someone found the file by hand. Durable corruption from one lint of one
  hostile file. Quoting is now delegated to PyYAML rather than hand-rolled
  (the previous version escaped `\` and `"` and nothing else), and the
  plain-scalar test is anchored with `\Z` rather than `$` — in Python `$` also
  matches *before* a trailing newline, so `"web\n"` was emitted unquoted.
  Ordinary names are still emitted unquoted.

- **`init --force` no longer overwrites a read-only config.** A 0444
  `.compose-lint.yml` is an explicit "do not modify" on the file that decides
  which security rules are suppressed, and `os.replace` would swap it out
  through the writable parent directory regardless. `fix --apply` had honoured
  that mode all along; the init path did not. The guard is now one shared
  helper called by both, with a test that fails if either loses it.

- **A small file can no longer buy a large amount of work.** Nine defects
  shared that shape: input that parses in milliseconds and then costs seconds
  or gigabytes downstream, while producing no finding and exiting 0 — so
  nothing in the output signalled it. Measured at 800 services, `fix` went from
  2.67 s to 0.65 s and SARIF from 2.37 s to 0.36 s, and both are now linear in
  service count rather than approaching quadratic.

  - **Reading a path that is not a bounded regular file.** `.exists()` is true
    of a FIFO and of `/dev/zero`, and a repository can commit a *symlink* to
    either — it survives clone and checkout, and the runner resolves it.
    Reading one hung the job forever; the other allocated until the runner
    died. Both the Compose loader and the config loader now check the resolved
    file's shape before reading a byte, with the descriptor opened
    `O_NONBLOCK` — a plain `open()` on a FIFO blocks *before* any check can
    run — and the read bounded at 8 MB.
  - **`str()` on a YAML container.** Aliases share nodes by reference, so a
    22-level doubling chain is under 1 KB on disk and 22 nodes in memory, but
    `str()` serializes it as a *tree*: 4M elements from one call. Eleven rule
    sinks and three config fields did that to whatever the document handed
    them. They now refuse a container rather than render it — a list is not a
    capability, a port, a mount spec, or a suppression reason.
  - **Repeated work over one document.** `split_lines` was called once per
    fixer and re-split the whole file each time (2.24 s of a 2.58 s run at 800
    services); `extends_targets` walked every service once per *finding*; and
    `_merge_extends` re-walked a shared alias subtree once per path through the
    DAG (805 B → 5.4 s). All three are now memoized per document, and
    `split_lines` takes a C-speed path when the text contains none of the five
    characters `str.splitlines()` breaks on and PyYAML does not.
  - **Quadratic scanning of a long scalar.** CL-0021's userinfo pattern
    retried from every offset (20 KB → 1.1 s, 40 KB → 4.1 s). Its quantifiers
    are now bounded and the scalar is capped before scanning.
  - **The edit-conflict check** compared every pair of fix units. It now sweeps
    spans sorted by offset and stops as soon as a later span begins past the
    current one's end.
  - **SARIF output that a consumer would reject.** 1,500 aliased services in
    29 KB produced a document over GitHub Code Scanning's 10 MB ceiling — and
    an artifact that large is *rejected*, so the run showed no alerts at all.
    Output is capped at 5,000 results, the omission is stated in
    `toolExecutionNotifications`, `executionSuccessful` is false, and the run
    exits 2 so a gate cannot read success from a knowingly incomplete artifact.
    Use `--format json` for the complete set.

- **Malformed input is a per-file failure, never a traceback.** Four paths let
  an exception escape the fail-loud boundary: the CLI printed a Python
  traceback, exited **1** — which reads as "I linted it and it failed" rather
  than "I could not lint it" — and abandoned every remaining file in the batch.
  All four now surface as a clean error at exit 2 with the rest of the run
  intact. Each had a correct sibling already in the repo.

  - **Deep recursion in the post-parse passes.** The loader's
    `RecursionError` guard covered the *parse* only, so a 2000-deep `extends:`
    chain or a self-referential `${A:-${A:-…}}` in a bind source blew the stack
    after the loader returned. The boundary now covers every pass that walks
    the document.
  - **`ReaderError` from the loader constructor.** `Reader.__init__` runs the
    printable-character check, so a document carrying a C0 byte raises at
    construction — which happened *outside* the `try`. The constructor is now
    inside it.
  - **`RecursionError` in the config loader.** `except yaml.YAMLError` does not
    catch it, since it is a `RuntimeError`. The Compose loader already
    translated this; the config loader did not.
  - **Write failures from `fix --apply` / `init`.** An unwrapped `OSError` — a
    read-only directory, a full disk — aborted the batch and printed the
    absolute workspace path in a traceback. Failures are now attributed to the
    file they belong to, and later files still lint. The message reports the
    condition (`Permission denied`) rather than the errno decoration and the
    internal temp filename the caller never chose.
  - A write target that exists but is **not a regular file** is now named as
    such. A directory has `st_nlink >= 2`, so it was previously reported as a
    hard link, which is not what is wrong with it.

- **`fix --apply` could edit the wrong line and silently delete config.** The
  fix engine's offset table counted only `\n`, while the line numbers it
  converted come from PyYAML, which also breaks on a lone `\r`, U+0085,
  U+2028 and U+2029. One such codepoint inside a quoted scalar shifted every
  later splice a line, so a fix could remove a line the user never selected —
  and because the result was still valid Compose, every safety net passed and
  the run exited 0. `compose_lint._lines` now owns a single definition of a
  line break, with `split_lines` and `line_starts` derived from one scan so
  they cannot disagree; the fixers, the fix engine and the text formatter's
  source excerpt all use it. A CI guard fails the build on a bare
  `str.splitlines()` in `src/`. Documents free of those four codepoints —
  effectively all real Compose files — are unaffected: a 5,417-file corpus run
  shows zero change in findings, exit codes or errors. See
  GHSA-65v8-q222-64xx.
- **A file whose fixes could not be computed no longer destroys the batch.**
  The same desync could push a line number past the offset table and raise a
  bare `IndexError`, which aborted the whole run: `check --format sarif` then
  emitted a 0-byte document, discarding the findings of every other file
  scanned alongside it. Out-of-range positions now raise a
  `LineOutOfRangeError` that the CLI reports as a per-file failure (exit 2,
  the usage-error code) while the rest of the batch still lints and still
  ships its findings.

### Security

- **The release layer no longer has a weaker path than its main one.**

  - **One tag gate, called by both publish paths.** `publish.yml` verified
    three things about a release tag: annotated, reachable from `main`, and
    signed by a key in `.github/allowed_signers`. `publish-channel.yml` — the
    manual escape hatch, which ships with the same credentials — carried its
    own copy that did the first two and omitted the third, so a tag signed by
    nobody could reach the publishing jobs. The signature check is the
    cryptographic root of the Sigstore provenance chain. It now lives once, in
    a reusable `verify-tag.yml` that both paths call, and every
    credential-bearing job depends on it. A test walks the `needs:` graph and
    fails if any job touching a publishing credential does not reach the gate.
  - **The release smoke no longer resolves dependencies from TestPyPI.** `-i`
    makes an index *primary*, and pip then prefers the highest version across
    all configured indexes — so with TestPyPI primary, anyone who claims a
    dependency name in that open namespace at a higher version supplies code
    into the release. The closure is now installed from the hash-pinned lock
    first, and TestPyPI is used only with `--no-deps` for the one artifact
    under test. Verified against a local squat: PyYAML resolves from the lock,
    not the planted 99.0.0. A test fails any workflow `pip install` that reads
    from a non-default index without `--no-deps`.
  - **The manual Docker Hub description sync runs default-branch code.**
    `workflow_dispatch` can name any ref and `uses: ./…` runs whatever is in
    the workspace, so the dispatcher chose the code that reads a
    Read+Write+Delete token. The checkout is pinned to the default branch: a
    dispatch now chooses when it runs, not what runs.
  - **The corpus report escapes third-party repository and path strings.**
    They come from code-search results over arbitrary public repositories, and
    only a path's *basename* is filtered when fetching — so a directory
    component could contain `|`, backticks and HTML, forge extra columns, and
    write rows that looked like compose-lint's own findings. Backticks are
    replaced rather than escaped, because Markdown does not honour backslash
    escapes inside a code span.

  Two related items need repository and Docker Hub settings rather than code,
  and are written up in `docs/RELEASING.md`: moving the Docker Hub secrets into
  a default-branch-scoped environment, and splitting the single
  Read+Write+Delete PAT into read, write and admin tokens.

- **Four places where the tool reported a state that was not true.**

  - **`fix --apply` no longer claims to have fixed a file it did not touch.**
    `os.replace` swaps the directory entry, not the inode behind it, so on a
    **symlink** it dropped a regular file over the link and left the file the
    stack actually deploys unchanged — while the run reported the fix applied.
    On a **hard link** it broke the link and let the two names diverge in
    silence. Both are now refused with an error naming the reason; the rest of
    the batch continues. `setuid`/`setgid`/sticky bits are no longer carried
    onto the replacement inode.
  - **A `severity:` override leaves an audit record.** It was the one
    suppression channel with none: `enabled: false` and `exclude_services` both
    mark findings SUPPRESSED with a reason, but a re-graded finding was
    indistinguishable from one the rule declared at that level — so three lines
    in a policy file could take a CRITICAL below the default gate invisibly.
    Now reported as `(severity overridden from critical)` in text,
    `severity_overridden_from` in JSON, and `properties.severityOverriddenFrom`
    in SARIF. Re-stating a rule's own severity records nothing, because nothing
    changed.
  - **Duplicate keys in `.compose-lint.yml` are a config error.** YAML resolves
    them last-wins in silence, so a policy that disables a rule with a reason
    and re-enables it further down read, to a human, as the first entry and
    behaved as the second. The Compose parser already refuses duplicates for
    this reason; the config loader was the door left open.
  - **A line lookup never returns a line belonging to a different node.**
    Joining path segments with `.` is lossy when a segment contains one: a
    service named `web.logging` and service `web`'s `logging:` child both spell
    `services.web.logging`, and last-write-wins handed one of them the other's
    line — so a fixer evaluated its anchor/merge-key refusal against a
    different service and applied an edit every fixer is required to refuse.
    Colliding paths are now dropped from the map, so the lookup returns `None`
    and the fixer fails closed. 17 corpus files use dotted service names
    (`llama.cpp`, `smartwardrobe.api`); none of them collides, so nothing real
    loses its line numbers.

- **Everything compose-lint prints about a file is now sanitized at the sink.**
  Escaping lived in a private helper inside the text formatter, so it covered
  that formatter's own fields and nothing else: 26 other print sites emitted
  attacker-derived text raw — service names, file paths, and parse-error text
  that quotes the document — and a terminal or CI log renders control sequences.
  The full CSI repertoire reaching stderr means the file being linted can erase
  findings already on screen.

  Escaping now lives in `compose_lint._output` and **every** stderr write goes
  through `emit()`, so it is the default rather than something each new call
  site must remember; a test fails the build on a raw
  `print(..., file=sys.stderr)` anywhere in `src/`.

  - **A newline can no longer forge a report line.** `_sanitize` passed `\n`
    through "so excerpt layout survives", but the sink is a newline-delimited
    report — a service name carrying one put attacker text in the report's own
    left margin, indistinguishable from a line compose-lint wrote. Values
    rendered as a single record are now escaped with `sanitize_line`, and
    multi-line diagnostics indent their continuation lines so nothing after an
    embedded newline can occupy column zero.
  - **The `fix` dry-run diff is sanitized.** It is the surface a human reads to
    authorise a destructive write, and it printed file content verbatim —
    bidi and zero-width codepoints are YAML-printable, so they survive the
    parser's own check and could display a line in an order the file does not
    have. Sanitizing happens in `render_file_diff`, so all three emit sites are
    covered at once. Display only: `fix --apply` still writes the original
    bytes.
  - **`format_header` sanitizes the config path**, the one unsanitized *stdout*
    site — it sat immediately beside a correctly sanitized `files` argument.

  Measured over the corpus: no findings, exit codes or errors change. Text
  output is byte-identical on 299 of 300 sampled files; the exception is
  PyYAML's parse-error context, whose continuation lines gain two spaces of
  indent. Of the 16 corpus files containing a sanitizable codepoint (all
  zero-width space or BOM), the only visible change is that a leading BOM now
  shows as `\ufeff` in a `fix` diff instead of being invisible — which is the
  point of the fix.

- **The GitHub Action no longer passes where the CLI would fail.** Six defects
  shared that shape, and `action.yml` is fixed as one block.

  - **"No Compose files found" is an error, not a green check.** The lint step
    was gated on `if: steps.find-files.outputs.files != ''`, so a `pattern:`
    that matched nothing skipped the step entirely and the job reported
    success — while the CLI exits 2 for exactly that input. The decision now
    lives inside the script, where it can fail. New `allow-no-files: true`
    input for the case where an empty result is expected.
  - **A SARIF artifact is never uploaded unless it was written.** The re-run
    redirected straight at the target — truncating it before the command ran —
    and `|| true` reported failure as success, so `always()` uploaded a 0-byte
    document and Code Scanning showed no alerts. Output now goes to a
    temporary file that is moved into place only once it holds a complete
    document; a run that produces nothing fails the step, and the upload is
    gated on the file having been written rather than on `always()`.
  - **`sarif-file` is validated to stay inside the workspace.** `>` truncates
    before the command runs, so an unvalidated path let a caller-supplied
    value destroy a file anywhere the runner could write.
  - **The install is pinned by default.** A consumer who SHA-pins `uses:` is
    asking for a reproducible check, but the action installed whatever PyPI
    served at that moment. It now installs the version it was released with;
    `version: latest` opts back in to tracking PyPI.
    `scripts/bump-version.sh` keeps the pin in step and
    `tests/test_action_contract.py` fails if it drifts.
  - **No attacker-controlled text reaches `$GITHUB_OUTPUT`.** Discovered paths
    are written NUL-separated to a file under `RUNNER_TEMP` and only that
    file's path crosses the step boundary, so a filename containing a newline
    can no longer forge output records. Discovery uses `find -print0`, so
    paths containing spaces survive too.
  - **The documented consumer workflow ships a `permissions:` block** —
    workflow-level deny-all plus the two scopes the job actually uses.

- **Five rules now classify the normalized value instead of the spelling.**
  Each decided what a value *was* by matching the raw token, so an equivalent
  spelling walked past it. All five were verified against
  `docker compose config`, and none of the 5,417 files in the corpus uses any
  of them — these are evasion spellings, not things people write by accident,
  so the added coverage costs no false positives.

  | Spelling | before | after |
  |---|---|---|
  | `o: rbind` in `driver_opts` | *silent* | **CL-0001** critical (also CL-0013, CL-0025) |
  | `//dev/sda`, `/dev/./sda` | *silent* | **CL-0016** critical |
  | `privileged: y` / `Y` | *silent* | **CL-0002** critical |
  | `[::0]`, `[0:0:0:0:0:0:0:0]`, `[::ffff:0.0.0.0]` | *silent* | **CL-0005** medium |
  | `read_only: !reset true` | credited as hardened | **CL-0003/0006/0007** |

  - **`o: rbind`** is a recursive bind of the same host path. Bind detection now
    keys off the shape the kernel acts on — `type: none` with an absolute
    `device` under the local driver — rather than the `o:` string being exactly
    `bind`. `type: nfs` and `type: tmpfs` are still not claimed as host paths.
  - **Device paths** run through `normalize_host_path` before the sixteen
    `^/dev/`-anchored patterns see them.
  - **`_TRUE`/`_FALSE`** cover YAML 1.1's single-letter forms. `privileged: y`
    is emitted as `privileged: true` by `docker compose config`, so one
    character hid the tool's highest-severity finding. `n`/`N` are added for
    symmetry; they failed safe.
  - **Bind addresses** are parsed, not matched against a literal set. Every
    spelling of the unspecified address is now recognized in both families; a
    value that is not an address (a hostname) is still not a wildcard.
  - **`!reset` deletes the key it is attached to**, which is what Compose does:
    a file carrying `read_only: !reset true`, `cap_drop: !reset [ALL]` and
    `security_opt: !reset [...]` deploys a service with none of them. Keeping
    the underlying value credited the service with hardening Docker removes, so
    the absence rules stayed silent on an unhardened container. `!override`
    still keeps its value — it changes how a value merges, not what it is.

- **The shipped harnesses now terminate the option namespace with `--`.** A
  repository can contain a directory named `--config=cfgdir` holding a
  `compose.yml`; the resulting path `--config=cfgdir/compose.yml` matches the
  pre-commit hook's `files:` pattern and the Action's discovery, so a harness
  that globbed repo paths straight into argv handed argparse something it read
  as an option. The crafted file left the lint set *and* an attacker-authored
  policy disabling every rule was installed for the run — the gate went green
  over a `privileged` stack mounting `/var/run/docker.sock`. Confirmed
  end-to-end: the pre-commit hook reported `Passed` before this change and
  `Failed` after, on the same repository.

  The pre-commit hook ships `args: [--]` and the Action passes `--` before the
  file list in both invocations (the text run and the SARIF re-run). Setting
  `args:` in your `.pre-commit-config.yaml` replaces the default, so keep `--`
  last if you pass flags — see README.

  The separator is deliberately **not** inserted by the CLI's argv shim: it
  cannot tell a genuine `--config=x` from a file named that, and terminating
  before the first positional would break the documented
  `compose-lint init docker-compose.yml -o ci.yml` form.

## [0.17.0] - 2026-08-12

### Upgrading from 0.16.x

**Four capabilities that passed on 0.16.0 now fail; nothing else moved.**
`SYS_NICE`, `IPC_LOCK` and `LEASE` are flagged by the new CL-0029, and
`SYSLOG` by the new CL-0030 — all four at HIGH, and all four ungraded on
0.16.0, where no rule covered them.

| Trigger | 0.16.0 | 0.17.0 |
|---|---|---|
| `cap_add: SYS_NICE` / `IPC_LOCK` / `LEASE` | *none* | **CL-0029** HIGH |
| `cap_add: SYSLOG` | *none* | **CL-0030** HIGH |

Unlike 0.15.x → 0.16.0, no existing finding changes rule or severity, so a
waiver written against 0.16.0 still covers what it named. The only new
suppressions you may need are for the four capabilities above.

### Added

- **CL-0029 — host-availability capability added** (HIGH): flags `cap_add`
  of `SYS_NICE`, `IPC_LOCK` or `LEASE`. Each reaches the host with nothing
  else in the file and costs availability alone — `SYS_NICE` puts the
  container's threads above every ordinary host process on a scheduler that
  is not namespaced, `IPC_LOCK` pins host RAM past `RLIMIT_MEMLOCK` that
  cannot be reclaimed or swapped, and `LEASE` stalls the host's own `open()`
  on any bind-mounted path for the kernel's lease-break timeout. Each member
  was measured on Docker 29.4.3 holding only that capability under
  `--cap-drop ALL`. The fix text points at `deploy.resources` and at bounding
  a workload that keeps the capability, since SPDK and DPDK ask for
  `SYS_NICE` and `IPC_LOCK` together.
- **CL-0030 — host-disclosure capability added** (HIGH): flags
  `cap_add: SYSLOG`, which reads the host kernel ring buffer — `dmesg` is not
  namespaced, so the container sees the host's boot, hardware and driver log,
  including kernel pointers where `kptr_restrict` allows them. Independence
  from the host's `kernel.dmesg_restrict` was measured rather than assumed:
  with that sysctl at 0, a capless container still read 0 lines against 2,028
  with the capability, because Docker's default seccomp profile admits
  `syslog(2)` only for `CAP_SYSLOG`. The gate is the capability, on any host.

  With SYSLOG graded, every Linux capability now carries a rule or a recorded
  reason it needs none — `test_rule_membership.py`'s ungraded set is empty.

### Changed

- CL-0013's remedy for `/dev/shm` and `/dev/hugepages` is now something the
  reader can actually follow. Both kept firing correctly — a host bind of
  either exposes segments belonging to the host and every other container —
  but the guidance said to drop the mount and "use a named volume", which
  provides neither facility. It now names the real alternatives, each
  verified against Docker 29.4.3 rather than taken from documentation:
  `shm_size:` for a larger segment, `ipc: shareable` plus `ipc: service:` for
  two services that must share one, and a `hugetlbfs` volume for huge pages
  (bounded with `deploy.resources.limits`, since the pool stays host-wide). A
  workload that genuinely needs the host's own huge-page files is told to
  suppress with a reason rather than pretend the mount is safe. Over the
  archived 5,417-file corpus this changed 39 fix texts and zero findings.
- CL-0024's doc now states what the `SYS_ADMIN` judgment call actually
  decides, rather than implying a broader choice than the rule makes.
- `docs/state-of-compose.md` and its four charts are regenerated on a 0.16.0
  baseline, so the published corpus figures reflect the current severity
  model rather than 0.15.x pricing.
- The examples library is refreshed against 0.16.0 — each worked example
  re-linted so its quoted findings, ids and severities match what the release
  actually emits.
- The demo GIFs are re-rendered on 0.16.0.
- Rule counts stated in prose are now held to the registry by
  `tests/test_rule_surfaces.py`. Four surfaces had gone on claiming 25 rules
  after CL-0029 and CL-0030 landed — the mkdocs `site_description` search
  engines index, the Docker Hub overview that syncs on every default-branch
  push, `SECURITY-EXPECTATIONS.md`, and the roadmap inventory — because such
  counts go stale when a rule lands, not when a version ships, so neither the
  release checklist nor CI's version-pin check reached them.

## [0.16.0] - 2026-08-11

### Upgrading from 0.15.x

**Your CI verdict may change in both directions, on files you have not
touched.** This release re-derived every severity and moved findings between
rules, so a gate that passed may fail and a gate that failed may pass. Nothing
here is a parser change: the same file is being read the same way and priced
differently.

**The hazard worth reading twice: a waiver can still parse and no longer
cover anything.** A retired rule id warns on load —
`config: unknown rule id 'CL-0012'; the override has no effect` — and
`--strict-config` turns that into an error. But a waiver naming a rule that
still *exists* is silent, even when the finding it was written for has moved:

```yaml
rules:
  CL-0011:
    reason: "we need SYS_ADMIN for the FUSE mount"   # no longer covers it
```

`SYS_ADMIN` is CL-0024 now. The config is valid, nothing warns, and the finding
comes back at CRITICAL. Check every waiver against the table below.

#### Where findings moved

Generated by linting one trigger per row under both versions.

| Trigger | 0.15.2 | 0.16.0 |
|---|---|---|
| `cap_add: ALL` | CL-0011 CRITICAL | **CL-0024** CRITICAL |
| `cap_add: SYS_ADMIN` / `SYS_MODULE` / `SYS_RAWIO` | CL-0011 HIGH | **CL-0024 CRITICAL** |
| `cap_add: PERFMON` / `SYS_TIME` | CL-0011 HIGH | **CL-0028** HIGH |
| `cap_add: SYS_PTRACE` / `DAC_READ_SEARCH` | CL-0011 HIGH | **CL-0027 MEDIUM** |
| `cap_add: NET_ADMIN` / `BPF` / `SYS_BOOT` | CL-0011 HIGH | CL-0011 HIGH *(unchanged)* |
| `cap_add: DAC_OVERRIDE` | CL-0011 HIGH | *none — Docker default* |
| whole-root mount `/`, either mode | CL-0013 CRITICAL | **CL-0001** CRITICAL |
| writable `/etc`, `/root`, `/boot`, `/proc` | CL-0013 HIGH | **CL-0025 CRITICAL** |
| read-only `/etc` and friends | CL-0013 HIGH | CL-0013 HIGH *(unchanged)* |
| `devices: /dev/sda` and other host disks | CL-0016 HIGH | CL-0016 **CRITICAL** |
| `devices: /dev/fuse` | CL-0016 HIGH | *none — needs `SYS_ADMIN`, which CL-0024 flags* |
| `userns_mode: host` | CL-0010 HIGH | *none — a no-op at Docker's default posture* |

#### Newly flagged — a passing file can now fail

| Trigger | 0.16.0 |
|---|---|
| writable `/var/lib` or `/var/lib/containerd` | CL-0025 CRITICAL |
| `/run` or `/var/run` mounted whole | CL-0001 CRITICAL |
| a path below them — `/run/udev`, `/var/run/libvirt/libvirt-sock` | CL-0013 HIGH |
| `~/.ssh`, `~/.aws`, `~/.docker`, `~/.kube`, `~/.gnupg` | CL-0013 HIGH |
| a relative source that climbs out — `../../../..` | CL-0001 CRITICAL |
| a bind-backed named volume (`driver_opts: {device: …, o: bind}`) | CL-0001 CRITICAL |
| `devices: /dev/md0`, `/dev/vd*`, `/dev/xvd*`, `/dev/mmcblk*` | CL-0016 CRITICAL |

#### No longer flagged — a failing file can now pass

`cap_add: DAC_OVERRIDE` · `userns_mode: host` · `devices: /dev/fuse` ·
`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom` ·
a project directory under a home dir (`/home/alice/proj/data`) ·
`/var/lib/mysql`, `/var/lib/postgresql/data` and other service state dirs ·
anything that was CL-0012, CL-0015 or CL-0023.

#### Check your own files rather than reasoning about this list

```bash
compose-lint check --format json . > before.json   # on 0.15.x
pip install --upgrade compose-lint
compose-lint check --strict-config .               # dead rule ids become errors
compose-lint check --format json . > after.json
diff <(jq -S '[.findings[]|{rule_id,line,service}]' before.json) \
     <(jq -S '[.findings[]|{rule_id,line,service}]' after.json)
```

The diff catches the moved-waiver case, which no warning can reach.

### Added

- **CL-0026 — no memory or CPU resource limits** (MEDIUM). Docker imposes
  neither by default: a container's `memory.max` is `max` and its `cpu.max` is
  `max 100000` unless a limit is set. Fires when a service declares no memory
  limit, no CPU limit, or neither, and names which is missing. Reservations
  (`mem_reservation`, `cpu_shares`) express priority under contention and do not
  satisfy it; `cpu_quota` does. Covers both halves of ATT&CK T1496 Resource
  Hijacking — the memory-exhaustion denial of service and the CPU-bound
  cryptomining that a memory limit does not bound at all.
- Every rule page carries a derivation block — baseline, precondition, impact,
  qualifier, derived, shipped, and an **Evidence** line naming a premise check
  or a captured observation. A test asserts the page and the severity table
  state the same derivation.
- `scripts/validate_rule_premises.py` asserts the daemon under test is at
  Docker's defaults before measuring anything, and aborts if it is not — a
  premise measured against a hardened or loosened daemon returns a confidently
  wrong answer. Five new premise checks: a `:ro` socket is still a working API
  endpoint, a raw host-disk read at default capabilities, the `/dev`-bind
  negative control for it, `core_pattern` writable through an rw `/proc` bind,
  and memory/CPU unbounded by default.
- CI smoke-tests `.pre-commit-hooks.yaml` with the real tool
  (`precommit-smoke`). `action.yml`, the image and the wheel each had an
  end-to-end smoke job; the pre-commit hook had none, which is how issue #465 —
  a `files` pattern that made the hook unable to pass — reached a user.
  `pre-commit try-repo` runs the manifest from the working tree, so `entry`,
  `language` and hook installation are exercised on the PR that changes them.
  `.pre-commit-hooks.yaml` was also missing from the `code` path filter, so a
  manifest-only edit previously skipped the jobs that check it.

### Changed

- **BREAKING — the severity model was rebuilt, and rule ids moved with it.**
  Severities are now *derived* from a documented two-axis matrix under a stated
  attacker baseline and a stated Docker posture, and any rule shipping a
  different value declares an override from a closed reason list. See
  `docs/severity.md`, [ADR-020](docs/adr/020-severity-scoping-and-overrides.md),
  [ADR-021](docs/adr/021-critical-tier-posture.md) and
  [ADR-022](docs/adr/022-threat-model-grounding.md).

  **Severity changes:** CL-0016 HIGH → CRITICAL; CL-0005 HIGH → MEDIUM;
  CL-0007, CL-0014 and CL-0017 MEDIUM → LOW. Only CL-0005 crosses the default
  `--fail-on high` gate: a file whose only finding at or above HIGH was an
  all-interfaces port bind now passes. That is deliberate — CI stops failing on
  intended-public exposure. Use `--fail-on medium`, or override CL-0005 back to
  HIGH in `.compose-lint.yml`, to keep the old behaviour.

  **Rules split.** `cap_add` is now four rules by what the capability grants:
  CL-0024 (CRITICAL: `ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`), CL-0011
  (HIGH, unchanged id: `NET_ADMIN`, `BPF`, `SYS_BOOT`), **CL-0028** (HIGH:
  `PERFMON`, `SYS_TIME`) and CL-0027 (MEDIUM: `SYS_PTRACE`, `DAC_READ_SEARCH`).
  CL-0028 is new: both its members reach the host with no other key in the file
  and nothing from the image — `SYS_TIME` writes the host's wall clock, because
  Docker does not namespace `CLOCK_REALTIME`, and `PERFMON` opens a host-wide
  `perf_event_open` at the upstream kernel default. A service adding either now
  crosses the default gate where it previously reported MEDIUM. The severity
  model gains an `integrity-only` qualifier (one tier down) alongside
  `read-only` and `availability-only`, which is what the impact axis was missing
  for a host effect that corrupts without disclosing or granting control.

  Host paths are two rules: CL-0025 (CRITICAL) for writable mounts of `/etc`,
  `/root`, `/boot`, `/proc`, `/var/lib/docker`, `/var/lib/containerd` and
  `/var/lib`, and CL-0013 (HIGH, unchanged id) for `/sys`, `/dev`, the home tree
  and read-only mounts of CL-0025's paths. A whole-root mount (`/`) is CL-0001's
  in either mode, because it contains the daemon control socket. Neither rule
  branches severity any more, which fixes the SARIF descriptor/finding mismatch
  in #503.

  **Suppression migration.** A `CL-0011` waiver now covers only `NET_ADMIN`,
  `BPF` and `SYS_BOOT`; the other capabilities move to CL-0024, CL-0027 and
  CL-0028 and are no longer covered by it. A `CL-0027` waiver does not cover
  `PERFMON` or `SYS_TIME` — re-waive as CL-0028. A `CL-0013` waiver no longer
  covers a writable root-equivalent path (CL-0025) or a `/run`-family mount
  (CL-0001), and a waiver of a whole-root mount moves to CL-0001 (from CL-0025
  when writable, or from CL-0013 when read-only). Waivers for CL-0012, CL-0015
  and `/var/lib/kubelet` are dead and can be deleted.

- **CL-0013 matches the home tree by depth, not by subtree.** `/home` and a
  single user's home directory (`/home/alice`) are still flagged in either mode,
  and so are the credential directories `~/.ssh`, `~/.docker`, `~/.aws`,
  `~/.kube` and `~/.gnupg` together with everything below them. A deeper project
  path — `/home/alice/projects/app/data` — is the application's own directory
  and is no longer flagged. **Fewer findings** on absolute
  `/home/<user>/<project>/…` mounts, **new findings** on `~/.ssh`-style
  credential mounts. This pairs with relative-source resolution below: `./data`
  resolves to an absolute path under wherever the compose file sits, which for
  most projects is under `/home`, so a subtree match would have flagged the
  commonest bind idiom in Compose.

- CL-0016's device list is reconciled with what a device actually grants. It
  **gains** `/dev/vd*`, `/dev/xvd*`, `/dev/mmcblk*` and `/dev/md*` — the host
  root disks of KVM and Proxmox guests, EC2 instances, Raspberry Pis and mdraid
  arrays, which needed no capability and were not flagged at all. It **drops**
  `/dev/mem`, `/dev/port` and `/dev/fuse`, each live only alongside a capability
  CL-0024 or CL-0009 already flags, and `/dev/kmem` and `/dev/raw`, for which
  Docker refuses to create the container. Suppressions for the dropped devices
  are dead and can be deleted.

- CL-0001 flags any mount that exposes a host control socket, including a
  directory that merely contains one — `/run`, `/var/run`, `/run/containerd`,
  `/run/systemd`, or the whole root `/` — and is mode-independent, because `:ro`
  applies to the socket file rather than to the read-write API behind it. A
  read-only `/` used to be graded CL-0013 HIGH, a tier below the socket it
  exposes. It also matches a socket name on the **host** side of a mount only:
  `- /tmp/fake:/var/run/docker.sock` is no longer reported as a socket mount,
  since the container path is where a socket would land, not where it comes from.

- Host paths are normalised before the mount rules match them, so `.` and `..`
  segments no longer hide a mount. `- /.:/host`, `- /..:/host` and `- /./:/host`
  are whole-root mounts and now report CL-0001 CRITICAL instead of passing
  clean; `/run/.` is matched like `/run`, and `/etc/..` is treated as root
  rather than as CL-0013's HIGH.

- CL-0026 no longer accepts a non-positive value hidden in an interpolation
  default. `mem_limit: ${MEM:-0}` and `cpus: ${CPUS:-0}` describe an unbounded
  container and are now flagged; a bare `${MEM}` still counts as a limit,
  because its value is genuinely unknowable from the file.

- CL-0006 and the `cap_add` rules share one capability normaliser, so
  `cap_drop: [CAP_ALL]` and `cap_drop: ["  ALL  "]` are read the same way
  `cap_add` reads them. `cap_add: [CAP_ALL]` is no longer flagged at all:
  Docker rejects that spelling outright, so the file could never start.

### Removed

- **CL-0012 (PIDs cgroup limit disabled)** — the premise does not hold. On the
  grounded target, `pids_limit: -1`, `pids_limit: 0` and omitting the key all
  produce the same `pids.max` (systemd's `DefaultTasksMax`), so the explicit
  opt-out the rule flagged does not leave the process count unbounded.
- **CL-0015 (healthcheck disabled)** — no runtime delta, and its citations
  mandate the case it declines to flag.
- **`uts: host` and `userns_mode: host`** from CL-0010. Both are no-ops under
  the grounded posture: `sethostname()` needs `CAP_SYS_ADMIN`, which is not in
  Docker's default set, and `userns_mode` only means anything against a
  `--userns-remap` daemon.
- **`/var/lib/kubelet`** from CL-0013 — its danger is entirely conditional on
  Kubernetes being present, so it cannot be premise-checked on the grounded
  target.

  The ids CL-0012, CL-0015 and CL-0023 stay fallow and will not be reused.

### Fixed

- **The mount rules see host paths they were missing.** Each of these mounted a
  real host path and reported clean:
  - **A relative or `~` source.** Compose resolves a relative mount source
    against the compose file's directory and expands a leading `~`; the source
    was matched as written, so `- ../../../../../..:/host` mounted the host root
    filesystem and reported nothing. `./data:/data` and other in-project mounts
    are unaffected.
  - **An interpolated default.** With no `.env` and no exported variable,
    Compose substitutes the default, so `${DOCKER_SOCKET_PATH:-/var/run/docker.sock}`
    mounts the live control socket. A reference with **no** default (`${VAR}`,
    `${VAR:?err}`, `$VAR`) is still left alone — the host path is not knowable
    from the file, and guessing one would invent a finding.
  - **A bind-backed named volume.** `driver_opts: {type: none, device: <host
    path>, o: bind}` is the standard way to pin a bind mount's options, and the
    host path lives in the top-level `volumes:` block, which the mount rules
    never read. `external: true` volumes are left alone, since their host path
    is not in the file.
  - **A writable `/var/lib`** (CL-0025 CRITICAL; read-only, CL-0013 HIGH). It
    contains the container store, so a mount of it grants what `/var/lib/docker`
    does — verified on Docker 29.4.3, a container given only `-v /var/lib` read
    and modified a second container's files. It is matched **exactly**, because
    its grant comes from what it contains rather than from what lies below it:
    `-v /var/lib/mysql`, `/var/lib/postgresql/data` and other service data
    directories are *not* flagged. `/var/lib/containerd` is a member in its own
    right and is matched by descent.
  - **A path below `/run` or `/var/run`** (CL-0013 HIGH) — `/var/run/dbus`,
    which reaches systemd and PolicyKit; `/var/run/libvirt/libvirt-sock`, which
    is VM control; `/run/udev`, `/var/run/utmp`, `/run/systemd/journal`. CL-0001
    owns those directories and their ancestors, because those hold the control
    socket; what sits strictly below holds host service state instead. A
    descendant that *is* a socket stays CL-0001's at CRITICAL.
  - **`/dev/md/<name>`** (CL-0016). mdadm creates a named symlink per array
    alongside the numeric node, and `^/dev/md\d` cannot match it — the character
    after `md` is `/`, not a digit — so a named array passed clean while
    `/dev/md0` beside it was CRITICAL. Added as a second pattern rather than by
    loosening the first, which is what keeps `/dev/mdadm` out.

- **`/dev/null` and the other inert character devices are no longer flagged**
  (CL-0013). `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` and
  `/dev/urandom` disclose no host state and grant no access — mounting
  `/dev/null` over a config file the image expects is a near-universal idiom,
  and the `/dev` descent match priced it HIGH. The rest of `/dev`, including
  `/dev/shm`, is unchanged.

- CL-0011 no longer flags `DAC_OVERRIDE`, which inverted the default gate
  (issue #492). `DAC_OVERRIDE` is one of Docker's 14 default capabilities, so a
  container holds it whether or not the file names it — flagging it on `cap_add`
  scored the declaration rather than the runtime state. The effect was that
  hardening a service made it fail: `cap_drop: [ALL]` plus
  `cap_add: [DAC_OVERRIDE]` — one capability — exited 1 at the default
  `--fail-on high`, while the same service with no `cap_drop` at all — fourteen
  capabilities, `DAC_OVERRIDE` among them — exited 0. The fastest way back to
  green was to delete the hardening. CL-0011 already excluded `MKNOD` and
  `SYS_CHROOT` for exactly this reason; `DAC_OVERRIDE` was the one default
  capability the list still carried. CL-0006 now names it among the retained
  defaults, so both rules describe the same capability the same way.

- CL-0020 and CL-0021 no longer skip credentials containing `$$`, Compose's
  escape for a literal dollar (issue #502). CL-0020's variable-reference regex
  read the second dollar of `pa$$w0rd` as starting a `$w0rd` substitution, and
  CL-0021 exempted any value containing `$` at all — so exactly the passwords a
  careful user escaped correctly went unchecked, and the two rules disagreed on
  values like `hunter2$`. Both now share one classifier that consumes `$$`
  escapes left-to-right, as Compose does, before testing for a reference.

- Handing compose-lint its own config file no longer fails the run (issue #499).
  `.compose-lint.yml` parses as YAML but has no `services:` key, and its shape
  matched neither of ADR-013's not-applicable buckets, so it fell through to
  `Not a valid Compose file` and exit 2. It is now recognised as a third
  not-applicable shape and skipped with exit 0, like fragments and Compose v1
  files. This is the root cause behind issue #465: `compose-lint init` followed
  by a pre-commit sweep could never pass. Genuinely malformed Compose files
  still exit 2; the check requires *every* non-meta top-level key to be a config
  key, so it cannot swallow a broken file.

- Fourteen false claims across the rule docs, each re-verified against a live
  daemon. The worst was CL-0006's documented `## Fix`, which crash-looped:
  `cap_drop: [ALL]` plus `cap_add: [NET_BIND_SERVICE]` exits with
  `chown("/var/cache/nginx/client_temp") failed (Operation not permitted)`. Also
  corrected: seccomp and AppArmor *do* survive `execve` of a setuid binary;
  `bpf` and `init_module` are capability-gated rather than blocked outright;
  `SYS_BOOT` does not load a kernel via kexec; `pid: host` does not expose
  `/proc/[pid]/environ` at default capabilities; `uts: host` cannot change the
  hostname; a `/dev` bind is not equivalent to `devices:`; `read_only` does not
  prevent persistence through a volume; and `user: root` does not undo a
  gosu/su-exec image's privilege drop.

- CL-0019 was ungrounded — its only citation contained no digest guidance at
  all. It now cites Docker's pull-by-digest documentation and CIS 5.28.

## [0.15.2] - 2026-08-08

### Changed

- Rule-doc headings are now phrased for the queries users actually search
  (issue #471): every `docs/rules/` H1 leads with the rule id then names the
  directive and the symptom it produces (e.g. "CL-0007: read_only — fixing
  'Read-only file system' errors"), and the docs-site nav labels — which set
  each page's `<title>` — are synced to match. Affects the site, the GitHub
  view, and `--explain` output; rule ids and content are unchanged.

### Fixed

- CL-0003's compatibility guidance claimed root-dropping entrypoints
  (`gosu`/`su-exec`: postgres, redis, mysql, …) crash-loop under
  `no-new-privileges` — **live-verified false**: nnp blocks privilege *gain*
  at `execve` (sudo, setuid bits, file capabilities), not a root process's
  downward `setuid()`, and a su-exec image (valkey) runs healthy under the
  flag. The doc and fix text are rewritten around the verified semantics,
  and a CI premise check now pins the drop-unaffected fact so the wrong
  claim cannot silently return.
- Fixed file matching in `.pre-commit-hooks.yaml` that was incorrectly including
  `.compose-lint.yml` if present in the commits. This generated errors
  meaning pre-commit will always fail (issue #465). The hook now matches only
  names beginning `compose` or `docker-compose`, and an `exclude` pattern skips
  compose-lint's own config in either spelling — `.compose-lint.yml` and the
  dotless `compose-lint.yml` that `init -o` can write — with either extension.
  **Note** environment specific files, e.g. `compose-dev.yml`, still match, but
  files with prefixes, e.g. `dev-compose.yml`, no longer do.

  Thanks [@jhomer-hscl](https://github.com/jhomer-hscl) ([#495](https://github.com/tmatens/compose-lint/pull/495)).

### Changed

- CL-0003 gains the "Reading the failure" treatment (the last rule from the
  symptom-table survey): sudo's explicit nnp message (captured live), the
  silent case — a setuid `execve` under nnp *succeeds* with privileges
  unchanged (CI-proven: exit 0, euid intact), so failures surface later as
  ordinary permission errors — the `NoNewPrivs` `/proc` confirmation step,
  and an explicit warning not to confuse the crash-looping `cap_drop`
  symptom (CL-0006's `SETUID` row) with this setting.

### Changed

- CL-0012, CL-0018, and CL-0022 get the symptom → remedy treatment
  (issue #479, same pattern as CL-0006/CL-0007): each rule doc gains a
  "Reading the failure" table quoting verbatim, live-captured error messages.
  CL-0012 maps the fork-failure wordings (chronically misattributed to
  `ulimit -u`) to the pids cgroup with a `pids.max`/`pids.current`
  confirmation step; CL-0018 maps non-root `Permission denied` writes by
  mount type, backed by two CI-proven facts — a tmpfs over an existing image
  directory inherits its root ownership (use `uid=`/`gid=`), and named-volume
  initial ownership follows Docker's copy-up rules; CL-0022 frames the
  `noexec` exec failure as relocate-first, `:exec`-with-documented-reason
  last, since the naive fix is the finding. Six new CI premise checks prove
  the busybox rows live. CL-0002's fix text now points at CL-0006's
  capability-determination guide instead of stopping at `<SPECIFIC_CAP>`.

## [0.15.1] - 2026-08-08

### Added

- Documentation site at <https://tmatens.github.io/compose-lint/> (issue
  #470) — the rule docs, configuration guide, severity model, hardening
  walkthrough, and State of Compose report, built by mkdocs from the same
  `docs/` markdown that `--explain` prints (single source, no duplicated
  pages) and deployed to GitHub Pages by the new `docs` workflow on every
  push to `main`. The docs toolchain is hash-pinned in
  `requirements-docs.lock` (new `docs` extra).

### Fixed

- The README's *State of Compose* report link was relative, so it 404'd in
  the PyPI rendering of the project description; it now points at the docs
  site, as do the rule-table and hardening-guide links (previously GitHub
  blob URLs).

### Changed

- CL-0007's guidance gets the same symptom → remedy treatment as CL-0006
  (issue #474): the rule doc gains a "Reading the failure" table mapping
  verbatim `Read-only file system` errors to remedies **by path type** —
  ephemeral paths to `tmpfs:`, persistent data to a named volume (never
  `tmpfs`, which silently erases it on restart), plus the masked
  `No such file or directory` symptom when the image lacks the directory.
  The finding's `fix` text carries the path-type rule and points at
  `--explain CL-0007`. Four new CI premise checks prove the busybox rows
  live, including that named volumes stay writable under `read_only`.

- The CL-0006 symptom → capability table now covers 11 mappings — added
  `NET_ADMIN`, `SYS_NICE`, `SYS_TIME`, `FOWNER`, `KILL`, and `IPC_LOCK` — and
  quotes the verbatim error messages real tools emit, captured from live
  container runs (issue #468). Every mapping is re-proven on each CI run by
  new checks in `scripts/validate_rule_premises.py` — the operation must fail
  under `cap_drop: [ALL]` (busybox wordings asserted verbatim; coreutils
  variants captured live but not CI-asserted) and succeed with only the
  mapped capability added — so an engine default change that invalidates a
  row (as Docker 20.10's `ip_unprivileged_port_start=0` did for the old
  "low ports need `NET_BIND_SERVICE`" folklore) fails CI instead of aging
  silently in the docs.

- CL-0006's fix guidance now teaches how to *determine* an image's required
  capability set instead of stopping at a `<SPECIFIC_CAP>` placeholder
  (issue #4). The finding's `fix` text gains the drop-and-observe method and
  the common `Operation not permitted` → capability mappings, and
  `docs/rules/CL-0006.md` (also served by `--explain CL-0006`) gains a full
  "Determining required capabilities" section covering the symptom→capability
  table, the `capable` BPF tool, `docker diff`, and entrypoint inspection.
  Both stress verifying *function*, not just startup: capability failures are
  often non-fatal, silently degrading a feature (e.g. DHCP device discovery
  under a dropped `NET_RAW`) while the container stays "healthy" — so review
  logs and exercise background behaviors after every change.
  Guidance-only per [ADR-019](docs/adr/019-withdraw-security-profile-catalog.md):
  no per-image capability data is bundled.

## [0.15.0] - 2026-08-07

### Removed

- **Profile enrichment has been withdrawn** ([ADR-019](docs/adr/019-withdraw-security-profile-catalog.md),
  superseding ADR-017 and ADR-018). The `compose_lint.profiles` package, the
  `scripts/validate_profiles.py` validator, the `profile-validate` CI gate, the
  `profiles` config block, and `run_rules`' `profile_lookup` parameter are all
  gone — roughly 2,200 lines across source, tests and docs.

  The feature matched a service's `image:` against a catalog of csd-derived
  security profiles and appended an image-specific hint to a finding's `fix`
  text. It shipped as an opt-in experimental preview, and the automation that
  ADR-017 §7 requires before any profile may be endorsed as `validated` (issue
  #360) was never built — it depends on csd emitting the catalog schema and on a
  BPF-capable runner. compose-lint was therefore carrying a complete consumer of
  a catalog that does not exist, behind a flag whose only honest setting was off.

  **Upgrade impact is limited to configuration.** A leftover `profiles:` block in
  `.compose-lint.yml` is now simply an unrecognized top-level key: it takes the
  standard warn-and-continue path, printing a stderr warning and leaving the exit
  code unchanged, so ordinary runs keep working. Under `--strict-config` it is a
  hard error (exit 2), as any unrecognized key is. No finding, severity, exit
  code, or output format changes — enrichment was additive-only, so nothing that
  was reported before is reported differently now.

  `CL-0009` ("Security profile disabled") is **unaffected**: it covers seccomp
  and AppArmor `security_opt` settings and is unrelated to this catalog.

### Fixed

- The GitHub Action snippet in `README.md` now pins the current release.
  `publish.yml`'s `bump-marketplace-smoke-pin` job rewrote the
  `tmatens/compose-lint@<sha> # vX.Y.Z` pin only in
  `.github/workflows/marketplace-smoke.yml`, so the copy-paste snippet users
  actually take from the README stayed a release behind every time — it was
  still on v0.14.0 after v0.14.1 shipped. The job now rewrites both files,
  and the stale pin is corrected.
- `release-prep.yml` now bumps the self-referencing version pins in
  `README.md` and `docs/` as part of the version-bump commit. The
  `version-consistency` job has required those pins to match
  `pyproject.toml` since #443, but release-prep only touched
  `pyproject.toml`, `__init__.py`, and `CHANGELOG.md` — so the release PR it
  opened failed its own required check on every release and needed a
  hand-pushed fixup commit.
- The sdist no longer ships whatever happens to sit in the maintainer's
  working tree. `[tool.hatch.build.targets.sdist]` was a denylist of nine
  known paths, but hatchling ships everything the *root* `.gitignore` does
  not exclude and does not read nested `.gitignore` files — so a local
  virtualenv, which writes its own `.gitignore: *` and is therefore
  invisible to `git status`, was swept in: 158 of 445 entries, 35% of a
  3.5 MB archive, including `bin/python` as an absolute symlink into the
  build machine's filesystem. Such an archive is not merely untidy but
  unusable — uv rejects it as an invalid tar — and nothing caught it:
  `twine check` validates metadata, not contents, and `publish.yml`'s
  content guard inspects the wheel alone. The sdist target is now a
  root-anchored allowlist, and `publish.yml` gates the sdist on symlinks
  and virtualenv markers. Published artifacts were never affected: release
  builds run from a clean checkout, and the wheel packages `src/` only.

### Changed

- Documentation no longer describes auto-fixable findings as "safe". `README.md`,
  `docs/dockerhub-overview.md`, and `docs/SECURITY-EXPECTATIONS.md` said `fix`
  applies "safe, mechanical edits", which invites the reading that applying them
  is harmless. Per ADR-014 the guarantee is a property of the *edit* — one
  unambiguous value, no collateral change, still-valid YAML — not of the
  outcome: `read_only: true` and the `127.0.0.1` port rebind both change runtime
  behavior by design, and are surfaced with a `⚠ behavior-changing` caveat
  rather than withheld. The docs now say "mechanically unambiguous", state the
  edit/outcome distinction explicitly, and show the caveat line a user will see.

## [0.14.1] - 2026-07-31

### Fixed

- `fix --apply` now prints the `⚠ behavior-changing` caveats for the fixes it
  applied, in the same form the dry-run diff uses. Previously the caveats were
  rendered only on the dry-run path, so a one-shot `compose-lint fix --apply`
  (the CI and script-pipeline case) wrote behavior-changing edits and printed
  only `applied N fix(es)` — the warning never reached the user at the moment
  it mattered. Runs whose edits all carry no caveat print no banner; stdout
  stays data-clean. Reported from the r/selfhosted feedback thread (#425,
  #428).

## [0.14.0] - 2026-07-29

### Added

- **Profile schema 1.6: optional per-dimension `derivation.features` — the
  feature ledger.** A drop-test proves the minimum only for what its correctness
  check exercises; the ledger records, as structured data instead of criteria-doc
  prose, which of the image's *privilege-relevant* features the workload did
  (`driven: true` + evidence) and did not (`driven: false` + the honest reason)
  drive. Human-authored, bounded by asking "what is each requested privilege
  FOR?" (1–3 entries per image in practice). Opt-in evidence, not a tax: with no
  ledger a profile's workload-coverage claim simply stays `partial` (ADR-018).
  Optional and additive — all 1.0–1.5 documents remain valid. See ADR-017 §13.
- **Profile schema 1.5: optional top-level `reference_url`.** An HTTPS link to the
  profile's rendered, human-readable page — the full derivation context (evidence
  table, invocation, criteria prose, provenance) that a one-line enrichment hint
  cannot carry. When present, enrichment surfaces it on the enriched finding's
  `references` (first, so the text formatter's `ref:` line shows the image-specific
  page rather than the rule's generic citation; JSON carries all references). The
  reference catalog publishes these pages at
  [tmatens.github.io/container-security-profiles](https://tmatens.github.io/container-security-profiles/).
  Optional and additive — all 1.0–1.4 documents remain valid. See ADR-017 §12.

- **Profile schema 1.4: optional `derivation.run_config.sysctls`.** Records the
  kernel sysctl posture a *posture-dependent* capability minimum was derived under.
  The canonical case is `net.ipv4.ip_unprivileged_port_start`: Docker defaults it
  to 0 (all ports unprivileged, so a low-port bind needs no cap and NET_BIND_SERVICE
  reads falsely-removable), while the kernel default of 1024 makes the cap required —
  the "works on my Docker, breaks in k8s" divergence. csd already pins the hardened
  posture and emits the `sysctls` list; this field lets the published profile state
  which posture its minimum assumes, so a consumer can reconcile against their own
  runtime instead of guessing. Optional and additive — all 1.0–1.3 documents remain
  valid; absent/empty means no sysctl was pinned. See ADR-017 §11.
- **`check --strict-config` / `fix --strict-config`.** Opt-in strict mode that
  turns config diagnostics that are normally stderr warnings — an unknown or
  typo'd rule id (`CL-001` vs `CL-0001`), an unknown top-level or per-rule key,
  an unknown `profiles` key — into hard errors (exit 2). Without it, a malformed
  config's warning can be lost in a redirect and silently disable the wrong rule;
  strict mode fails the run loudly instead. Default behavior is unchanged.

### Fixed

- **`check --format sarif` and `fix` no longer abort a batch when a file becomes
  unreadable mid-run.** Both re-read the source after parsing (for SARIF fix
  edits / to apply fixes); if the file was deleted, unmounted, or had its
  permissions changed between the parse and that second read, the `OSError` is
  now recorded per-file and the scan continues to the remaining files instead of
  crashing the whole run.

## [0.13.0] - 2026-07-05

### Added

- **Validated profiles must declare immutable version tags.** The profile ci-smoke
  gate (`scripts/validate_profiles.py`) now rejects a `status: validated` profile
  whose `applies_to.tags` includes a mutable rolling tag (`latest`, `stable`,
  `edge`, `main`, `nightly`, …): such a tag points to a different image over time,
  so a derivation done against it cannot be trusted to still apply to the image a
  consumer later pulls. Exploratory profiles are unaffected, and no existing catalog
  profile uses a mutable tag, so this guards against a future mistake without
  changing current data.
- **Profile schema 1.3: `app_tier_verified`.** An optional top-level block on a
  profile recording that the whole hardening was verified at the **service** level
  — the multi-container stack brought up with every dimension applied and a real
  service-level check passed — a stronger signal than the per-dimension workload,
  which exercises only one container. Fields: `service`, `service_version`,
  `method`, `check`, `verified_date`, `result`, and an optional `over_hardening`
  (`applied` + `result`) that proves the check catches a too-tight config (not a
  rubber stamp). Requires `status: validated` (schema) and `result: pass`
  (ci-smoke gate). Optional and additive — all 1.0–1.2 documents remain valid, and
  it never substitutes for the per-dimension `validated_via` evidence. ADR-017 §10.

### Fixed

- **Profile-enrichment hints no longer collapse across services in text output.**
  The fix-block dedup keyed on `rule_id` alone, so when two services were flagged
  by the same rule but enrichment gave them **different** image-specific guidance
  (e.g. postgres → `cap_add: [CHOWN, DAC_OVERRIDE, SETGID, SETUID]`, caddy →
  `cap_add: [NET_BIND_SERVICE]`), the second service was rendered
  `(see fix above)` — pointing at the *first* service's wrong-image recommendation.
  The dedup now keys on `(rule_id, fix, references)`, so distinct hints each print
  in full while identical fixes still collapse.

### Changed

- **Profile enrichment is now labeled experimental.** The feature is already
  opt-in and off by default (`profiles.enabled`); this makes its provisional
  status explicit. When enrichment is active, compose-lint prints a one-line
  stderr reminder that fix recommendations are advisory, derived for a specific
  invocation, and not validated against your runtime — and the config docs mark
  the section experimental. No behavior change to the findings themselves.
- **Clearer profile-enrichment caveat.** The provenance tail `not independently
  verified here` is replaced with `compose-lint can't see your runtime, confirm
  it fits your setup` — it names the actual limit (a static linter reads the
  compose text, not the running container, and can't confirm the recommendation
  matches your invocation) rather than a vague disclaimer.

### Added

- Profile schema **1.2** (ADR-017 §9): an optional `derivation.run_config` block
  recording the invocation a minimum was derived under — `user`, `command`,
  `entrypoint`, `network`, `pid`, `devices`, `security_opt`, `mounts`, and `env`
  (keys only, never values). A derived minimum is only valid for its invocation
  (postgres run with `user:` set skips the root→user drop and needs none of the
  startup caps a default-invocation profile lists), so a consumer can diff a
  target service against it and downgrade to a hint on divergence. Emitted by
  csd's drop-test producer, not hand-authored. Additive — all 1.0/1.1 documents
  remain valid.
- Opt-in profile enrichment (ADR-017). Set `profiles.enabled: true` and point
  `profiles.path` at a catalog of container-sec-derive (csd) profiles you trust;
  findings from CL-0006/0007/0002/0011/0016 then gain image-specific fix guidance
  — e.g. the observed minimum `cap_add` for that image. Enrichment is advisory
  and additive only (it never creates, drops, or reclassifies a finding) and the
  hint is attributed and marked unverified. Off by default. Per ADR-017 §7,
  compose-lint ships **no catalog of its own** — the catalog is a user-configured
  external source, so the linter neither grows nor endorses profile data.
- Profile contribution path (ADR-017): `scripts/validate_profiles.py` (the
  ci-smoke gate — schema, validated/exploratory invariants, and workload-hash
  verification), a `profile-validate` CI job that runs it on catalog changes, and
  a contributor guide (`docs/profiles.md`).

## [0.12.2] - 2026-06-13

### Security

- CL-0021 no longer exhibits quadratic (ReDoS) behavior on crafted env values.
  A value shaped like `scheme://<many chars>:<many chars>` with no terminating
  `@` made the connection-string regex rescan the tail from every offset —
  O(n^2) on attacker-controlled input, a cheap DoS when sweeping untrusted
  Compose files. The rule now bails before scanning when the value contains no
  `@` (the pattern requires one, so this changes no findings).
- The text formatter now escapes terminal-unsafe code points — C0/C1 controls
  (ANSI/escape-sequence injection), DEL, and bidirectional/zero-width formatting
  characters — in every string derived from an untrusted Compose file (finding
  messages, fix text, service names, paths, and the on-disk source excerpt). A
  crafted image or service name could previously smuggle a U+202E override (to
  make a malicious tag render as a benign one) or, via the source excerpt that
  is read straight off disk and bypasses the parser's printable-character check,
  a raw ANSI escape into a terminal or CI log. They now render as visible
  `\uXXXX` escapes. JSON and SARIF output were already safe (`ensure_ascii`).
- The corpus fetcher (`scripts/corpus/`, development tooling) now pins the
  download host and refuses redirects. It rewrites `github.com` blob URLs to
  `raw.githubusercontent.com`, but a candidate whose prefix didn't match was
  left intact and fetched verbatim, and `urlopen` follows redirects by default —
  so a malformed or hostile candidate URL could have turned a download into a
  request against an internal or attacker-chosen host (SSRF). The fetcher now
  rejects any non-`https://raw.githubusercontent.com/` URL before opening it and
  uses an opener that does not follow redirects. Candidate URLs come from the
  GitHub API, so this is defense-in-depth.

### Added

- ADR-016 records the runtime rule-premise validation bar — the second,
  `docker run`-based arm of rule grounding that `scripts/validate_rule_premises.py`
  and the `rule-premises` CI job already enforce. It captures *why* the policy
  exists (the CL-0022 rework and CL-0023 removal), which previously lived only in
  the CHANGELOG and the script's docstring, and extends ADR-002.
- A registry-wide consistency test (`tests/test_rule_consistency.py`) that fails
  if any rule's emitted `Finding.rule_id`/`severity` drift from its
  `metadata.id`/`severity`. Each rule states these twice and nothing else tied
  them together, so a typo could desynchronise the SARIF rule descriptor's
  `security-severity` from a result's `level`. Deliberate per-finding escalation
  (CL-0011, CL-0013) is declared in an allow-list; adding it elsewhere is a test
  failure by design.

## [0.12.1] - 2026-05-25

### Changed

- CL-0022 is reworked. As shipped in 0.12.0 it flagged tmpfs entries *missing*
  `noexec`/`nosuid`/`nodev` — but Docker mounts every tmpfs with all three by
  default (verified across the short, list, and long forms, and with `size=`
  set), so the old rule fired on already-secure configs and missed the real
  weakening. It now flags the *presence* of `exec`, `suid`, or `dev`, which
  explicitly remove those defaults, at LOW (was MEDIUM). A plain `tmpfs: [/tmp]`
  is no longer flagged; `tmpfs: [/tmp:exec]` is. The auto-fix is dropped — the
  option is set deliberately, so reverting is left to manual review.

- CL-0012's message no longer asserts a container can "create unlimited
  processes" and fork-bomb the host. A container's `pids.max` is bounded by the
  cgroup hierarchy (often a high parent cap, occasionally unbounded), so the
  finding now says the limit is left to whatever that hierarchy allows. The rule
  is unchanged — it still flags an explicit `pids_limit` of 0 or negative.

### Removed

- CL-0023 (dangerous network sysctls), shipped in 0.12.0, is removed. Verified
  against real Docker, its premise did not hold: `net.ipv4.ip_forward` and
  `net.ipv4.conf.all.send_redirects` are already `1` by default in every
  container (so flagging them flagged the platform default), and Docker rejects
  `net.*` sysctls under host networking — so the rule's "acute under host
  networking" case is a configuration Docker refuses to start. Hit rate was 0%
  across the corpus. Pre-1.0, the `CL-0023` id is freed and may be reassigned to
  a future rule. The remaining net.* deviations (`accept_source_route`,
  `accept_redirects`, IPv6 forwarding) are too niche and weakly grounded to
  carry a rule on their own.

## [0.12.0] - 2026-05-25

### Added

- The `init` subcommand generates a starter `.compose-lint.yml` from a Compose
  file's findings (ADR-011). Each finding becomes a per-service
  `exclude_services` entry with a placeholder reason for triage — never a global
  `enabled: false`, so a service added later still trips the rule. All
  severities are emitted and annotated; it writes `.compose-lint.yml` in the
  current directory by default (`-o PATH` to override), refuses to overwrite an
  existing config without `--force`, writes nothing for a clean file, and sends
  status to stderr. Takes a single `FILE`. Bare `compose-lint <file>` and
  `compose-lint check` are unaffected.

- CL-0022 flags `tmpfs:` mounts that omit `noexec`, `nosuid`, or `nodev`
  (MEDIUM). A writable, executable in-memory mount is a payload-staging surface,
  especially under `read_only: true` where tmpfs is often the only writable
  path. Covers the short string/list `tmpfs:` form (the long `volumes:` form
  can't express these flags through Compose); the message names the missing
  flags. `compose-lint fix` appends them in place, preserving existing options
  like `size=`, with a caveat that `noexec` is behavior-changing.

- CL-0023 flags services that enable an escape-adjacent `net.*` sysctl —
  `ip_forward`, IPv6 `forwarding`, `accept_source_route`, and ICMP
  `accept_redirects`/`send_redirects` (MEDIUM). Enabling these turns the
  container into a network pivot, most acutely with host networking (CL-0008)
  or multiple networks. Handles the map and list `sysctls:` forms; a value of
  `0` and unlisted sysctls are not flagged. No auto-fix — the parameter is set
  deliberately when present, so removal is left to manual review.

### Changed

- CL-0011 now flags the `PERFMON` capability (HIGH), completing the pair split
  out of `SYS_ADMIN` in Linux 5.8 (`BPF` shipped in 0.10.0). A service with
  `cap_add: [PERFMON]` that previously passed will now report a finding.

## [0.11.0] - 2026-05-25

### Added

- The `fix` subcommand is promoted out of experimental and onto the documented,
  SemVer-covered surface (ADR-014, Phase 3). It now lists in `compose-lint
  --help` and has a README section. Behavior is unchanged: dry-run by default
  (prints a unified diff, writes nothing), `--apply` writes fixes in place via
  an atomic swap, `--only CL-XXXX` scopes to named rules, suppressed findings
  are never touched, and every apply is guarded by a re-parse plus a
  verify-apply pass that refuses to write anything that wouldn't re-lint clean.
  Promotion follows a full-corpus soak over ~6.4k real Compose files with zero
  re-parse failures, zero non-idempotent fixes, and zero new findings
  introduced.

### Changed

- Structured SARIF `fixes[]` (machine-applicable `artifactChanges`, which GitHub
  Code Scanning renders as suggested changes) now ship unconditionally in
  `check --format sarif`. They were previously gated behind
  `COMPOSE_LINT_EXPERIMENTAL=1`; that environment variable is now a no-op.
- `fix` no longer prints a per-invocation "experimental" warning to stderr — it
  is part of the stability contract from this release.

## [0.10.0] - 2026-05-25

### Added

- SARIF results now carry a stable `partialFingerprints` value
  (`composeLintFinding/v1`). GitHub Code Scanning uses it to deduplicate
  uploads and track an alert across commits; without it, direct SARIF uploads
  produced duplicate alerts and lost continuity when code moved. The digest is
  derived from the finding's logical identity (file, rule, service, message) and
  deliberately excludes the line number, so an alert survives unrelated line
  shifts. Additive to the SARIF contract (ADR-015). (#278)

### Security

- ClusterFuzzLite hygiene (issue #279). The `cflite-pr` and `cflite-batch`
  workflow checkouts now set `persist-credentials: false` like every other
  workflow, so the `GITHUB_TOKEN` is not left in `.git/config` while PR-author
  code runs during fuzzing. The fuzz image's `COPY .` no longer ingests
  `CLAUDE.md` / `AGENTS.md` — they are added to `.dockerignore`. (#279)

### Fixed

- Parser line-map robustness (issue #279 E2/E3). A service (or any key) named
  `__lines__` is no longer silently dropped: the loader's line map now hangs off
  a private non-string sentinel key instead of the literal string `"__lines__"`,
  so it can't collide with user data — a security linter must not skip a service.
  And a service that both defines a YAML anchor and is aliased elsewhere now
  resolves its own line: previously the alias and the anchor-definer shared one
  dict, and only whichever the traversal reached first got its keys recorded, so
  the other (often the definer — the most obvious location) reported `line=None`.
  Line numbers are now recorded per reachable path while the subtree is still
  walked once, so the chained-alias DoS guard (issue #154) is preserved. (#279)

- Documentation and grounding drift corrected (issue #279 D1–D6). OWASP
  renumbered the Docker Security Cheat Sheet and switched its anchors to a
  single-dash slug, so every citation was either pointing at the wrong rule or
  landing at page top. All OWASP deep links (rule docs, the README table, and
  the embedded `references=` URLs in code) now use the live single-dash anchors,
  and four drifted citations are corrected: CL-0002 and CL-0011 → Rule #3 (Limit
  capabilities, where `--privileged` is discussed), CL-0003 → Rule #4 (Prevent
  in-container privilege escalation), CL-0018 → Rule #2 (Set a user), CL-0020 and
  CL-0021 → Rule #12 (Utilize Docker Secrets). CL-0002's finding message no
  longer overclaims "functionally equivalent to host root" — it now matches the
  doc's "trivially escapable to host root." The CL-0018 doc now reflects that
  the rule fires on any root *user portion* regardless of group (`root:1000`),
  and the CL-0015 doc now documents the `test: ["NONE"]` branch the code already
  implements. (#279)

- Rule coverage gaps closed (issue #279 R3/R4/R5). CL-0001 now flags any
  container-runtime control socket — `containerd.sock`, `crio.sock`, and
  `podman.sock` in addition to `docker.sock` (podman/crio were caught by no
  rule before); the rule is retitled "Container runtime socket mounted" and its
  message names the runtime. CL-0020 adds `PASSPHRASE` and `ENCRYPTION_KEY` to
  the credential-key list (a generic `_KEY` suffix is deliberately not matched
  — it false-positives on `LICENSE_KEY` etc.). CL-0011 adds the `SYS_BOOT`,
  `DAC_OVERRIDE`, and `BPF` capabilities; CL-0016 adds the `/dev/fuse` and
  `/dev/kmsg` devices. (#279)

- SARIF rule descriptors are now correct in three ways. `helpUri` is set only
  to a reference that is actually a URI — rules grounded in a CIS benchmark
  (CL-0012, CL-0015, CL-0016, CL-0017) emitted the benchmark *prose* as
  `helpUri`, which SARIF 2.1.0 declares `"format": "uri"` and strict validators
  / GitHub Code Scanning reject; the prose still appears in `help.text`. A
  config `severity:` override now reaches `defaultConfiguration.level` and
  `properties.security-severity` on the rule descriptor, not just the per-result
  `level` — GitHub derives an alert's severity column from the rule, so an
  override to e.g. `critical` no longer showed Medium while JSON and SARIF
  disagreed. And a finding's structured `fixes[]` are matched to the finding by
  logical identity (rule, line, service, message) rather than `id()`, so a
  future refactor that copies findings can't silently drop every fix. (#279)

- A rule that raises no longer aborts the entire run. Previously an uncaught
  exception from any rule escaped as a traceback and exited 1 —
  indistinguishable from a normal "findings at/above threshold" result, and in a
  directory sweep every remaining file was lost. The engine now isolates each
  rule per service: a failure is reported to stderr and the run continues, and
  the CLI maps it to exit 2 ("compose-lint itself couldn't run", ADR-006) so a
  crash is never mistaken for a clean lint failure. (#279)

- CL-0005 now flags a bare short-syntax port with no colon (`"3000"`, `3001`, a
  `"3000-3005"` range). Docker still publishes it — `docker compose up` assigns a
  random (ephemeral) host port bound to all interfaces (`0.0.0.0` and `[::]`) —
  so it is the same exposure class the rule targets, and it is the most common
  port form in real homelab files. The finding notes the host port is ephemeral
  and the guidance binds it to localhost with `127.0.0.1::<port>`. The in-scalar
  autofixer refuses this form (it can't synthesize the empty-host-port syntax).
  (#279)

- CL-0021 now flags a password-only userinfo (`scheme://:password@host`). The
  regex required a non-empty username, but RFC 3986 §3.2.1 permits an empty one
  and `redis://:password@host` is the standard Redis URL form. The
  password-is-a-`$VAR` skip is unchanged. (#279)

- `.compose-lint.yml` no longer silently ignores misconfiguration that would
  leave a security control at its default. An unknown rule id (a typo'd
  `CL-001` or a retired `CL-9999`), an unrecognized top-level key (a misplaced
  `fail_on:`), or an unknown per-rule key (`severty:`) now prints a stderr
  warning instead of being dropped — mirroring the existing unknown-service
  warning. And `enabled` must be a real boolean: a quoted `'false'` or a `0` is
  now a hard error (exit 2) rather than a silent no-op that left the rule
  running while the user believed it off. (YAML's bare `false`/`no`/`off` still
  parse to a real boolean and work.) (#279)

- Text output: the `SUPPRESSED` marker no longer pushes a suppressed finding's
  rule and message columns out of alignment — the severity column is padded to
  fit the marker so every row lines up. CL-0020 and CL-0021 (credential-shaped
  env keys and inline connection-string credentials) now render the source
  excerpt and underline like the other value-naming rules; they had been left
  out of the presence-rule set. `FORCE_COLOR=0`/`false` (case-insensitive) now
  disables color and any other set value — including the empty string — enables
  it, matching the chalk/supports-color convention (previously `FORCE_COLOR=false`
  turned color *on*). The excerpt underline now matches the value at a token
  boundary and measures display width (East-Asian wide and combining characters),
  so it no longer mis-points on a value that is a substring of a longer token or
  contains CJK/accented characters. (#278)

- SARIF no longer emits a misleading `ruleIndex` for an unregistered rule.
  `ruleIndex` defaulted to `0`, so a result whose rule was absent from the
  registry pointed at the first rule (CL-0001) while `ruleId` named the real one
  — a SARIF §3.52.5 contradiction. It is now emitted only when the rule is in
  the registry. A result with an unknown or non-positive line likewise omits its
  `region` instead of fabricating `startLine: 1`, which had mislocated the alert
  at the top of the file. (#278)
- SARIF `$schema` now points at the canonical, immutable OASIS errata01 URL
  (`docs.oasis-open.org/.../sarif-schema-2.1.0.json`) instead of a
  `raw.githubusercontent.com` `main`-branch link — the schema's own `$id`, and
  no longer a mutable ref. (#278)

- SARIF `artifactLocation.uri` is now a conformant, GitHub-resolvable URI
  reference. Paths were emitted verbatim, so an absolute path would not resolve
  on GitHub Code Scanning and a space or non-ASCII byte
  (`/tmp/my dir/café.yml`) was not a legal RFC-3986 URI reference at all. Files
  under the working directory are now emitted as percent-encoded repo-relative
  paths tagged with a `SRCROOT` `uriBaseId`, declared once per run in
  `originalUriBaseIds` alongside `invocations[].workingDirectory`; out-of-tree
  paths fall back to an absolute, percent-encoded `file:` URI. (#278)

- JSON output now emits `service` as a string and never emits bare `NaN`/
  `Infinity`. A service name is a YAML mapping key, so a key like `true`, a bare
  number, or `.nan` resolved to a non-string scalar: `.nan` produced invalid
  JSON (`"service": NaN`, which RFC 8259 forbids) while `true`/`123` produced a
  wrongly-typed `service` field (ADR-015 contracts it as a string). The formatter
  now coerces `service` to `str`, and both the JSON and SARIF dumps use
  `allow_nan=False` so a stray non-finite float raises instead of writing invalid
  JSON. (#278)

- Duplicate mapping keys are now rejected with a parse error, matching Docker
  (which refuses them). Previously PyYAML silently let the last value win, so a
  service with `privileged: true` followed by `privileged: false` — a file
  Docker will not load — reported clean, and the line map pointed at the wrong
  occurrence. Detection runs before merge-key (`<<`) flattening, so an
  `extends`/anchor merge that overrides an inherited key is not misreported as a
  duplicate. (#277)

- CL-0011 now flags `CAP_`-prefixed capabilities (`CAP_SYS_ADMIN`, `CAP_ALL`,
  ...). Docker treats the `CAP_` prefix as optional, but the rule keyed on the
  bare name and missed the prefixed form entirely. (#277)
- CL-0017 now flags `rshared` mount propagation in both short and long syntax,
  not just `shared`. `rshared` is the recursive — and more common — form that
  still propagates container mounts to the host. (#277)
- CL-0005 now evaluates the bind-address slot when the host port is a `${VAR}`
  substitution (`${HOSTPORT}:80`). Previously a var-valued host port failed the
  port pattern and the whole entry was skipped, hiding a wildcard publish. (#277)
- CL-0021 now flags an inline connection-string credential when the username is
  a `${VAR}` but the password is a literal (`postgres://${DB_USER}:secret@db`).
  Only a var-valued *password* means the secret is parameterized. (#277)
- CL-0020 now flags an unquoted numeric credential value (`DB_PASSWORD:
  12345678`). The value decodes to an int and was skipped; it is coerced to its
  string form before the checks, while YAML boolean toggles stay exempt. (#277)

- `security_opt` directives are now matched with their `=` separator treated as
  equivalent to `:`, the way Docker accepts them. CL-0009 was missing an
  `=`-form profile disable (`seccomp=unconfined`, `label=disable`) and CL-0003
  was firing on a service already hardened with `no-new-privileges=true`. A
  shared `normalize_security_opt` helper canonicalizes the separator (and case)
  before every membership/prefix check across the rules and the fix engine.
  (#277)
- CL-0005 no longer misses short-syntax ports whose host and container sides are
  both `<= 59` (`22:22`, `25:25`, `53:53`, ...). PyYAML's YAML 1.1 resolvers
  parsed these as a single base-60 integer (`22:22` → `1342`), so the rule's
  `str(port)` saw no colon and reported the file clean. `LineLoader` now drops
  the sexagesimal `int`/`float` resolver alternatives and the `timestamp`
  resolver (a bare date like `2024-01-01` was becoming a non-JSON-serializable
  `datetime.date`), while keeping YAML 1.1 booleans — Docker coerces
  `yes`/`no`/`on`/`off` to booleans for boolean-typed fields, so keeping them
  preserves CL-0002/CL-0007 parity with `docker compose config`. (#277)
- Compose override-file tags `!reset` and `!override` no longer make a valid
  file fail to parse (exit 2). `LineLoader` (a `SafeLoader` subclass) had no
  constructor for them, so it raised a `ConstructorError`; it now constructs the
  underlying value and ignores the merge directive, which is all the linter
  needs. (#277)
- A non-UTF-8 (e.g. latin-1) file now raises a per-file `ComposeError` instead
  of an uncaught `UnicodeDecodeError`. Previously one bad-encoding file aborted
  an entire directory sweep. (#277)
- The `fix` engine no longer adds `no-new-privileges:true` to either side of an
  `extends` relationship. Docker concatenates list fields like `security_opt`
  across an `extends` merge, so adding the entry to a service that `extends:`
  another — or to a base another service extends — could produce a duplicated
  item that `docker compose config` rejects. The duplicate only exists after
  Docker's merge (our parser does not resolve `extends`), so the post-apply
  reparse guard could not catch it. Both the per-finding CL-0003 fixer and the
  CL-0003/CL-0009 coordination pass now refuse both sides and leave the chain
  for manual review. (#276, #277)

## [0.9.0] - 2026-05-24

### Added

- **Experimental `fix` subcommand** (ADR-014) that auto-remediates the
  mechanically-safe findings — CL-0003, CL-0005, CL-0007, CL-0009,
  CL-0014, and CL-0015. Dry-run by default (prints a unified diff and
  flags behavior-changing edits); `--apply` writes fixes in place;
  `--only` restricts to named rules; `.compose-lint.yml` suppressions are
  honored; and SARIF output can carry the edits as `fixes[]`. It is
  reachable without `COMPOSE_LINT_EXPERIMENTAL` but stays hidden from
  `--help`, prints an experimental warning on every run, and is excluded
  from the SemVer contract until promoted.
  (#246, #247, #250, #251, #253, #255, #260, #263, #264, #265, #266,
  #267, #268, #269, #270)
- `check` as an explicit subcommand, with the CLI routed through argparse
  subcommands; bare `compose-lint <file>` still works as an implicit
  `check`, and `--explain CL-XXXX` prints a rule's documentation
  (ADR-011). (#248)
- `skip-suppressed`, `quiet`, and `verbose` inputs on the GitHub Action,
  mirroring the CLI flags. (#258)
- A published compatibility and stability policy
  (`docs/compatibility.md`) documenting what SemVer does and does not
  cover, including the JSON `version` field. (#254)

### Changed

- **Breaking (JSON consumers):** `--format json` is now a versioned
  envelope — an object with `version`, `tool`, `findings`, and `errors`
  — instead of a bare findings array. Read findings from `.findings`, and
  `.version` for the schema (ADR-015). (#252)
- `--explain` is rejected when combined with `--format json` or
  `--format sarif`, which produced meaningless output. (#257)
- CIS Docker Benchmark rule citations re-grounded to v1.7.0 and
  corrected — e.g. CL-0015 now cites 5.26 (was 5.27) and CL-0019 drops a
  miscited 5.27. (#249, #256)

## [0.8.0] - 2026-05-23

### Added

- Full *State of Docker Compose Security* report content in
  `docs/state-of-compose.md` — an empirical study of security
  misconfigurations across a 6,444-file corpus of public Compose files,
  with per-tier SVG charts in `docs/assets/` generated by
  `scripts/corpus/charts.py` (new maintainer-only `[corpus]` extra). The
  README hero stat now cites the corpus headline and links to the report.
- A recorded terminal demo (GIF) in the README hero, regenerated
  deterministically from `scripts/demo/`. (#235)
- `-q` / `--quiet` text mode: one line per finding, dropping the fix
  block, reference URL, source excerpt, and suppression reason. The
  inverse of `-v`, and mutually exclusive with it. (#239)
- `NO_COLOR` and `FORCE_COLOR` are honored: `NO_COLOR` disables color
  even on a terminal, `FORCE_COLOR` forces it through a pipe (e.g. into a
  pager or an ANSI-rendering CI log). (#239)
- `--help` now lists the valid `--fail-on` values
  (`{low,medium,high,critical}`) instead of a bare `FAIL_ON`. (#239)

### Changed

- Text output readability (no change to JSON or SARIF): findings now
  render highest-severity first within each service; a column header
  labels the `line / severity / rule / message` columns; the offending
  value is marked with a severity-colored box-drawing underline instead
  of a red caret; parse failures (exit 2) show a distinct `⚠ ERROR`
  verdict rather than the `✗ FAIL` used for threshold breaches (exit 1);
  and a passing run names its sub-threshold findings
  (`✓ PASS · threshold: critical · below: 1 high, 15 medium`). (#239)

### Fixed

- Text-mode stdout is flushed so the header and findings can no longer
  appear after stderr when both streams are captured together (`2>&1`),
  which scrambled combined CI logs. (#239)
- The aggregate summary pluralizes correctly: `1 file scanned`, not
  `1 files scanned`. (#239)

## [0.7.1] - 2026-05-21

### Added

- `GOVERNANCE.md`, `MAINTAINERS.md`, `docs/ASSURANCE.md`,
  `docs/SECURITY-EXPECTATIONS.md`, and `docs/CONTINUITY.md` documenting
  the project's governance model, single-page assurance case (threat
  model, trust boundaries, mitigations), user-facing security promises,
  and continuity-of-access plan. Closes the OpenSSF Silver
  `governance`, `roles_responsibilities`, `documentation_security`,
  `assurance_case`, and `access_continuity` criteria. (#202)
- Statement coverage gate at >=80% (new `coverage` CI job; thresholds
  configured in `pyproject.toml [tool.coverage.report]` and duplicated
  at the workflow level). Closes the OpenSSF Silver
  `test_statement_coverage80` criterion. (#202)
- `docs/state-of-compose.md` canonical landing page for the forthcoming
  State of Compose security report. README and corpus tooling already
  reference this path. (#210)

### Changed

- Corpus pipeline scripts (`fetch`, `retier`, `enrich`, `run`, and the
  per-tier fetchers) now live in-repo under `scripts/corpus/` so the
  State of Compose numbers are reproducible from a clean checkout. The
  corpus cache stays at `~/.cache/compose-lint-corpus/` and remains
  outside git — the repo never accumulates third-party Compose files.
  (#206)
- Corpus pipeline now classifies parse-error stderr into stable buckets
  (`missing-services-key`, `services-not-mapping`, `service-not-mapping`,
  `top-level-not-mapping`, `empty-file`, `invalid-yaml`, `other`) and
  emits a per-tier × class matrix alongside the existing rule tables.
  `scripts/corpus/README.md` documents the longtail sampling design and
  its four known biases (GH-search ranking, single-source, filename-
  pinned, public-only). (#209)

### Security

- Release tags must now cryptographically verify against
  `.github/allowed_signers` before any publish step runs. The new third
  check in `publish.yml`'s `verify-tag` job runs `git verify-tag` with
  the maintainer's authorized SSH signing key; an attacker who pushed
  a tag from a stolen GitHub credential can no longer trigger a
  release. Closes the OpenSSF Silver `version_tags_signed` criterion.
  (#202)
- Dropped `--ignore-vuln CVE-2026-3219` from CI `pip-audit`. pip 26.1.1
  fixes both CVE-2026-3219 and CVE-2026-6357; `pip-audit --skip-editable`
  against the regenerated `requirements-dev.lock` reports no known
  vulnerabilities. pip is dev-only here (transitive of `pip-audit`) and
  is stripped from the runtime container image; the OpenVEX statements
  for the published image are unaffected. (#208)
- Dockerfile build stage now upgrades the venv-seeded pip to the latest
  release before stripping pip's code from the runtime image. The
  retained `.dist-info` metadata now reports a patched version, so
  Docker Scout reports genuine remediation (not just `not_affected`)
  for CVE-2025-8869, CVE-2026-1703, and CVE-2026-6357. CVE-2026-3219
  has no upstream fix and stays VEX-covered. (#217)
- OpenVEX document (v4) adds a fourth `not_affected` statement covering
  CVE-2026-6357 with the same `vulnerable_code_not_present`
  justification used for the other pip CVEs, and drops the `@25.1.1`
  pin from every pip subcomponent PURL. The mitigation is
  version-independent — pip's executable code is removed at build time
  regardless of which pip the build seeds — so the statements continue
  matching after the bundled-pip upgrade in #217. (#216)
- urllib3 bumped to 2.7.0 in `requirements-dev.lock` for CVE-2026-44431
  and CVE-2026-44432. urllib3 is a transitive dev/publish dependency
  only (via `id`, `requests`, `tuf`, `twine`); the runtime package
  depends only on PyYAML, so published-package users are unaffected.
  (#214)
- idna bumped to 3.15 in `requirements-dev.lock` for CVE-2026-45409,
  and `pip-audit` now ignores the disputed `PYSEC-2025-183` advisory
  against pyjwt 2.12.1 (the pyjwt maintainers dispute it because JWT
  signing key length is chosen by the consuming application, not the
  library; no fix version exists). Both packages are dev/publish
  transitives; the runtime image is unaffected. (#224)

## [0.7.0] - 2026-05-01

### Added

- New rule **CL-0020** — credential-shaped env keys with literal values.
  Flags `environment:` entries whose key matches a credential convention
  (`PASSWORD`, `TOKEN`, `SECRET`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`,
  `CREDENTIAL`, plus suffix-anchored `_PASS`, `_PWD`, `PASSWD`, `_SALT`,
  `_DSN`) and whose value is a non-empty literal string. Exempts the
  `*_FILE` secrets-mount convention, `ALLOW_EMPTY_*` / `RANDOM_*`
  boolean toggles, and bool/numeric values. Skips `${VAR}` substitutions.
  Severity HIGH. Fires on 17.9% of real-world Compose files in the
  corpus. See [docs/rules/CL-0020.md](docs/rules/CL-0020.md). (#190)
- New rule **CL-0021** — credentials embedded in connection-string env
  values. Flags `environment:` values containing a literal
  `scheme://user:password@host` userinfo regardless of the key name.
  Skips when either userinfo half is a `${VAR}` substitution. Catches
  inline credentials in `DATABASE_URL`, `MONGO_URL`,
  `AIRFLOW__DATABASE__SQL_ALCHEMY_CONN`, etc. — the largest detection
  class CL-0020's key-pattern matching misses. Severity HIGH. See
  [docs/rules/CL-0021.md](docs/rules/CL-0021.md). (#193)
- Mutation testing via `mutmut` configured in `pyproject.toml` against
  `src/compose_lint/rules/` and `src/compose_lint/_image.py`. Baseline
  documented in `docs/mutation-testing.md`. New `tests/test_rule_loader.py`
  exercises rule auto-discovery so loader-logic mutants are caught. (#172)
- Corpus regression snapshot at `tests/corpus_snapshot.json.gz` plus
  `scripts/snapshot.py` (`generate` / `diff` / `verify` subcommands) that
  digests compose-lint output across a real-world Compose corpus into a
  `(rule_id, service, line)` fingerprint per file. A CI-gated schema test
  prevents the digest from accidentally carrying third-party content; an
  opt-in pytest entry (`COMPOSE_LINT_CORPUS=<cache-root>`) verifies the
  snapshot against the latest local run. See `LICENSE-corpus.md` for the
  licensing posture and `CONTRIBUTING.md` for the regen workflow. (#173)
- Negative-coverage fixtures (`tests/compose_files/safe_*.yml`) asserting that
  hardened-but-unusual Compose patterns do not trigger false positives:
  `cap_drop: [ALL]` + targeted `cap_add` for CL-0006/CL-0011, the short-form
  `no-new-privileges` security option for CL-0003, `CMD-SHELL` healthchecks
  for CL-0015, and named-volume mounts for CL-0017. (#174)

### Changed

- `CL-0005 _is_wildcard_ip` no longer carries an unreachable defensive
  branch for `[0.0.0.0]` / `[*]` — Docker doesn't accept those forms and
  no test exercised them. `[::]` continues to match via the wildcard set.
  (#172)
- Release docker-smoke jobs (`publish.yml`, `publish-channel.yml`) now
  exercise the image with the full hardening flag set documented in the
  README (`--read-only`, `--cap-drop ALL`, `--security-opt
  no-new-privileges:true`, `--network none`, `--user 65532:65532`,
  `--pids-limit 256`, plus `:ro` on bind mounts). A copy-paste regression
  in the documented recipe will now fail the release gate. (#196)
- README "Running with full hardening" snippet now uses
  `composelint/compose-lint:0.6.0` instead of the
  `composelint/compose-lint@sha256:<digest>` placeholder, so the recipe
  is copy-paste runnable. A new note points users at Docker Hub or
  `docker buildx imagetools inspect` if they want to substitute a digest
  pin for full CL-0004 / CL-0019 satisfaction. The new tag form is
  tracked as a fourth version sync point in `docs/RELEASING.md`.

## [0.6.0] - 2026-04-26

### Added

- `-v` / `--verbose` flag for the text formatter. Default text output now
  prints the fix block and reference URL only on the first occurrence of
  each rule id within a file; subsequent occurrences carry
  `(see fix above)` instead. `-v` restores today's per-finding fix
  repetition for IDE tooling or local fix-it-now workflows. JSON and
  SARIF output are unaffected. (#156)

### Changed

- Text formatter groups findings by service under a per-file header.
  Presence rules (e.g. CL-0001, CL-0002, CL-0005, CL-0019) render a
  one-line source excerpt under the finding so the offending value is
  visible inline. Pure-absence rules (CL-0003/4/6/7) skip the excerpt —
  the violation is the absence — and rely on the fix block to show the
  remediation. (#156)
- `docs/severity.md` now distinguishes "absence" rules (fire when a
  hardening directive is missing — high real-world hit rate) from
  "explicit-disable" rules (fire only when a service opts into a
  dangerous configuration — deliberately low hit rate by design). A
  zero-hit run on an explicit-disable rule is expected, not a bug. (#159)
- Multi-file invocations no longer fail-fast on the first parse error.
  The CLI now records the failure, continues scanning the remaining
  files, and exits 2 only after every input has been attempted. Per-file
  error messages include the filepath; the text-mode aggregate footer
  and verdict report how many files were skipped; SARIF output surfaces
  parse failures via `runs[].invocations[].toolExecutionNotifications`
  and sets `executionSuccessful: false`. A single-file invocation that
  fails to parse still exits 2 with the same `Error:` line. (#158)
- Compose v1 files (services declared at the top level) and structural
  fragments (files with only `volumes:` / `networks:` / `configs:` /
  `secrets:` / `x-*` keys) are now skipped with exit 0 and a per-file
  stderr note rather than hard-failing the whole invocation. The v1
  format was retired by Docker in 2023; fragments are typically merged
  with `-f overlay.yml` and not meaningful to lint in isolation.
  Genuinely unrecognised shapes still exit 2. Combined with the
  multi-file change above, `compose-lint **/*.yml` over a monorepo no
  longer dies on the first v1 file or overlay it encounters. See
  [ADR-013](docs/adr/013-missing-services-key.md). (#163)
- SARIF `result.fixes[]` removed in favor of `result.properties.fix`.
  SARIF 2.1.0 § 3.55 requires `artifactChanges` on every fix object,
  and compose-lint's `Finding.fix` is human-readable prose, not a
  machine-applicable patch — emitting `fixes[]` without `artifactChanges`
  produced documents that strict validators (`check-jsonschema`
  against the canonical OASIS schema) rejected. Lenient consumers
  reading `result.fixes[0].description.text` should switch to
  `result.properties.fix`. GitHub Code Scanning, Sonar, and other
  major consumers tolerated the missing field but the document was
  schema-invalid. (#168, fixes #166)

### Fixed

- Findings on YAML sequence items (e.g. one entry in `ports:`,
  `volumes:`, `cap_add:`, `devices:`, `security_opt:`) now report the
  line of the offending item, not the line of the parent mapping key.
  Previously every finding on a sequence item attributed to the parent
  key — three unbound ports all showed the `ports:` line, sensitive
  mounts pointed at `volumes:` instead of the mount itself. The parser
  now records per-item line numbers in `LineLoader` (sidecar keyed on
  `id(list)` on the loader instance, kept off the list itself to avoid
  changing list semantics), and `_collect_lines` emits `...[N]`
  entries. CL-0009, CL-0011, CL-0013, CL-0016, and CL-0017 were
  updated to consult the per-item entry with parent-key fallback;
  CL-0001 and CL-0005 already used this pattern and now resolve
  correctly. Fixes #157.
- `_collect_lines` no longer fans out `O(branching^depth)` across YAML
  alias graphs. Chained anchors (`b: {p: *a, q: *a, ...}; c: {p: *b,
  ...}; ...`) previously revisited the same container along every alias
  path; ClusterFuzzLite hit this with a sub-4KB input that grew RSS
  past 3 GB and OOMed the linter. Mirrors the `id()`-keyed visited-set
  pattern already in `_strip_lines`. The same input now completes in
  &lt;1 ms / 13 MB. (#161, fixes #154)

## [0.5.2] - 2026-04-25

### Fixed

- **CL-0009** now detects SELinux disabled via `security_opt:
  [label:disable]`. The rule's description and references promised
  SELinux coverage but the implementation only checked seccomp and
  AppArmor — `label:disable` turns off SELinux type enforcement for
  the container and was silently ignored. Description updated to
  reflect actual coverage; messages now read "SELinux" rather than
  "label profile". `label:user:...`, `label:type:...`, `label:role:...`
  and `label:level:...` overrides remain unflagged since they
  reconfigure rather than disable confinement.
- **CL-0004** and **CL-0019** now parse OCI image references via a
  shared `split_image_ref` helper that recognizes `registry:port/name`
  prefixes. The previous naive `image.rsplit(":", 1)` mistook the
  registry port for a tag separator, causing two related bugs:
  (a) `localhost:5000/foo` was treated as tag-pinned by CL-0004, so
  the "no tag, defaults to :latest" finding never fired; and
  (b) CL-0019 fired on the same input with a misleading message
  ("pinned to a tag but not a digest") for an image that had no tag at
  all. Verified for `localhost:5000/foo`, `localhost:5000/foo:latest`,
  `localhost:5000/foo:v1`, and digest variants of each.
- **CL-0005** now detects IPv6 wildcard binds in short syntax
  (`"[::]:8080:80"`) — the previous regex's IP capture group rejected
  any colon-containing prefix, causing the rule to silently skip the
  port. Bracketed IPv6 prefixes are now stripped before the main pattern
  runs.
- **CL-0005** now detects explicit wildcard `host_ip` values in long
  syntax (`host_ip: "0.0.0.0"`, `host_ip: "::"`). The previous
  implementation treated *any* non-empty `host_ip` as a real bind, so
  operators who explicitly wildcarded their long-syntax bind got no
  warning. Loopback (`127.0.0.1`, `::1`) and specific addresses still
  suppress the finding.
- **CL-0005** also detects IPv4 wildcard short syntax (`"0.0.0.0:8080:80"`)
  — incidental fix; the previous `_is_ip_address` helper accepted
  `0.0.0.0` as a "real" IP and suppressed the finding.
- **CL-0013** now detects mounting the entire host root filesystem
  (`"/:/host"`, `"/:/host:ro"`) at CRITICAL severity — previously the
  short-syntax regex required at least one non-colon character after `/`
  and silently skipped the most dangerous bind possible.
- **CL-0013** now detects long-syntax binds where `source:` is an absolute
  path even when `type: bind` is omitted. Compose infers bind mounts from
  absolute-path sources, but the rule previously gated on `type` and missed
  this realistic configuration.
- **CL-0013** sensitive-paths list extended with `/var/lib/docker`,
  `/var/run`, and `/home`. The existing `/root` entry already covered
  `/root/.ssh` and `/root/.aws` via subpath matching.
- **CL-0011** now flags `cap_add: [ALL]` (and lowercase `[all]`) at
  CRITICAL severity. Granting all Linux capabilities is functionally
  equivalent to `--privileged` for capability isolation, but the rule
  previously only knew the seven named caps and silently ignored the
  catch-all. Named caps (`SYS_ADMIN`, `NET_ADMIN`, etc.) continue to
  fire at HIGH; the rule now emits per-finding severity so `--fail-on`
  thresholds against the named caps are unchanged.
- **CL-0015** now flags `test: ["NONE"]` and the string form
  `test: NONE`, the idiomatic way to disable a healthcheck inherited
  from a base image. Lowercase `["none"]` deliberately does not fire
  — Docker's runtime treats only uppercase `NONE` as the disable
  sentinel; lowercase is executed as a command and is a different
  problem (a broken healthcheck, not a disabled one). Severity stays
  at LOW.
- **CL-0018** now detects the cross-spec root forms `root:0`, `0:root`,
  `root:1000`, and `0:1000` by parsing `user:` rather than matching a
  fixed allowlist. The previous `{"root", "0", "root:root", "0:0"}`
  set silently passed any value where a non-root group was paired with
  a root user, even though the container still runs as UID 0. The
  inverse (`user: "1000:0"` — non-root UID with root group) correctly
  does not fire.
- OpenVEX product identifier in `.vex/compose-lint.openvex.json` now uses
  `repository_url=index.docker.io/composelint/compose-lint`. The previous
  `docker.io/...` form loaded successfully but matched zero scanned
  images: Trivy, Grype (per anchore/grype#2818), and Scout all canonicalise
  Docker Hub to `index.docker.io` for VEX product matching. Confirmed
  locally with Trivy 0.70.0 against the published image.
- Every VEX statement now ships two `products[]` entries —
  `pkg:oci/compose-lint?repository_url=index.docker.io/composelint/compose-lint`
  for Trivy and Grype, plus a bare `pkg:docker/composelint/compose-lint`
  for Docker Scout, whose own "Create exceptions" docs example uses the
  `pkg:docker/` form. Trivy honoured the single-PURL form from PR #143
  but Scout did not — verified empirically on commit `5abd036`'s
  `scout-scan.yml` dispatch where `Loaded 1 VEX document` was followed
  by all three pip CVEs still flagged. OpenVEX explicitly invites
  multi-identifier products for exactly this scanner-disagreement case.
- Every `docker/scout-action` step that passes `vex-location` now passes
  `vex-author: .*`. Scout's default `--vex-author` allowlist is
  `<.*@docker.com>` and silently drops statements signed outside that
  pattern. PR #143's first override (`<.*@gmail\.com>`) was also
  silently dropped — Scout appears to use full-string regex match on
  the author field rather than substring, so the bracket-anchored shape
  did not match the full author string `Todd Matens <tmatens@gmail.com>`.
  `.*` accepts any author and is safe because the document is also
  cosign-attested to the image manifest. Applied to both `scout-scan.yml`
  steps and the `docker-smoke` Scout step in `publish.yml`.

### Added

- VEX statement covering CVE-2026-3219 (pip 25.1.1 — incorrect file
  installation due to improper archive handling). Same
  `vulnerable_code_not_present` mitigation as the existing pip CVEs:
  pip's runtime code is removed from the container image during build,
  only `.dist-info` metadata remains for SCA scanner identification.

### Changed

- VEX document `version` bumped to 3 and `timestamp` refreshed. See
  ADR-012 (`docs/adr/012-vex-product-identifier.md`) for the full
  rationale on the product-identifier and author-allowlist decisions,
  including the empirical evidence from PR #143's first attempt.

### Security

- CI `pip-audit` step ignores `CVE-2026-3219` (pip 26.0.1) until pip
  26.0.2+ ships on PyPI and the dev lockfile is regenerated. pip is a
  dev-only transitive of `pip-audit` here — it is not in
  `requirements.lock` and is stripped from the runtime container image
  (only `.dist-info` metadata is kept for SCA attribution). The same
  CVE is declared `not_affected` against the published image via the
  OpenVEX document on the same `vulnerable_code_not_present` grounds
  as the existing pip CVEs.

## [0.5.1] - 2026-04-24

### Changed

- Container image strips the `pip` package code and `pip` CLI binaries
  from the runtime venv but keeps pip's `.dist-info` metadata. 0.4.1
  stripped all of it to silence Docker Scout alerts on unreachable pip
  CVEs, but deleting the `.dist-info` also removed the signal SCA
  scanners use to identify pip — making the image appear vuln-free by
  metadata deletion rather than by code removal. Keeping the metadata
  while dropping the code gives honest reporting: scanners still see
  pip and flag CVE-2025-8869 / CVE-2026-1703, and the code that would
  host those CVEs is gone from the runtime layer. The CVEs also remain
  unreachable by execution path — distroless base, no shell, entrypoint
  is `/venv/bin/compose-lint`. The `activate*` shell-script stripping
  from 0.4.1 stays.

### Added

- OpenVEX document (`.vex/compose-lint.openvex.json`) published as a
  release asset alongside the SBOM, Sigstore bundles, and SLSA
  provenance, **and** attached to the container image manifest as a
  cosign in-toto attestation (predicate type `openvex`). Declares the
  known pip CVEs (CVE-2025-8869, CVE-2026-1703) as `not_affected`
  against the container image with justification
  `vulnerable_code_not_present`. Scanners invoked with `--vex` on the
  release asset, or attestation-aware scanners (Docker Scout; Trivy /
  Grype in attestation-discovery modes), render those CVEs as
  non-exploitable rather than either hiding pip or flagging reachable
  risk. New pip CVEs get added to the VEX when verified as covered by
  the same mitigation; CVEs in any actually-reachable code path do
  not.

## [0.5.0] - 2026-04-23

### Added

- `--explain CL-XXXX` prints the per-rule prose documentation
  (`docs/rules/CL-XXXX.md`) to stdout so reviewers can read the full
  rationale, references, and fix guidance without context-switching to
  the browser. Accepts any case, exits 2 on unknown or malformed rule
  ids, and refuses to run alongside FILE arguments. The rule-doc
  markdown ships inside the wheel under `compose_lint/rule_docs/`.

## [0.4.1] - 2026-04-23

### Security

- Container image no longer ships `pip` or its `dist-info`. `pip` was
  only used at build time against `--require-hashes` lockfiles and was
  unreachable at runtime (distroless, no shell, nonroot entrypoint),
  but its presence in the runtime layer surfaced ongoing Docker Scout
  alerts (CVE-2025-8869, CVE-2026-1703 against pip 25.1.1) and would
  have generated more on every future pip CVE. The runtime venv now
  contains only PyYAML, compose_lint, and the Python interpreter
  symlinks; image drops ~17 MB. (#116)

### Fixed

- `parser.load_compose` now wraps `RecursionError` as `ComposeError`.
  PyYAML's composer is recursive; deeply-nested flow input like
  `[[[[...]]]]` exhausted the interpreter stack from inside `yaml.load`
  and raised `RecursionError` — a `RuntimeError`, not a `YAMLError` —
  bypassing the existing wrapper and crashing the CLI with an unhandled
  exception instead of returning exit code 2. Surfaced by ClusterFuzzLite
  (#114). (#115)

### Added

- SLSA build provenance attestations on PyPI sdist + wheel and the
  Docker image, providing verifiable supply-chain proof that release
  artifacts were built from this repository's tagged source. (#107)

## [0.4.0] - 2026-04-19

### Added

- Per-service rule exclusions in `.compose-lint.yml`. A rule's
  `exclude_services` key accepts either a mapping (service name →
  reason) or a list of service names. Excluded services still produce
  findings marked suppressed, with the per-service reason flowing to
  `suppression_reason` (JSON), SARIF `justification`, and the text
  formatter's `SUPPRESSED` trailer. Global `enabled: false` takes
  precedence over per-service exclusions. Unknown service names in
  `exclude_services` warn on stderr rather than erroring. Closes #5.
  See [ADR-010](docs/adr/010-per-service-rule-overrides.md).

### Changed

- v0.4 roadmap repointed from Linux package distribution to
  configuration depth and a Homebrew tap. ADR-008 deferred: no
  demand signal, and GitHub-Releases-hosted `.deb`/`.rpm` have
  strictly worse upgrade UX than pip/Docker without hosted-repo
  infrastructure.

## [0.3.7] - 2026-04-18

### Changed

- CL-0003 fix guidance now warns that `no-new-privileges` breaks
  images whose entrypoint switches users via `gosu`/`su-exec` (e.g.
  official `postgres`, `redis`, `minecraft-server`). The finding's
  `fix` field gains a one-line caveat; full compatibility notes and
  a testing workflow live in `docs/rules/CL-0003.md`. Closes #2.
- CL-0007 fix guidance now describes the writable-path discovery
  workflow (`docker diff`) and the chown-on-startup pitfall seen on
  `netdata` and `valkey`. The finding's `fix` field gains a one-line
  caveat; details live in `docs/rules/CL-0007.md`. Closes #3.

No rule logic, severity, or finding-shape changes. A compose file
that passed on 0.3.6 passes identically on this revision; only the
`fix` field text and rule docs changed.

## [0.3.6] - 2026-04-18

### Fixed

- Dockerfile `FROM` lines now pin the multi-arch OCI image index
  (manifest list) digest instead of the per-arch amd64 manifest
  digest. The 0.3.5 per-arch pins resolved correctly during the
  single-arch `docker-smoke` but failed in `docker-publish`'s arm64
  leg because the pinned digest referenced an amd64-only manifest.

### Changed

- `docker-smoke` in `publish.yml` now runs as a native-runner matrix
  across `linux/amd64` (`ubuntu-latest`) and `linux/arm64`
  (`ubuntu-24.04-arm`). Each leg builds the image without QEMU
  emulation and runs the full fixture battery (version check, clean,
  insecure, SARIF). Multi-arch regressions — per-arch digest pins,
  native-wheel mismatches, future base-image surprises — now fail
  the release-gate instead of surfacing mid-release during the
  production Docker Hub push.
- New `ci.yml` job `dockerfile-digests` runs
  `scripts/verify-dockerfile-digests.sh` on every PR. The script
  HEADs each `FROM ...@sha256:` in the Dockerfile and fails if the
  `Content-Type` is not an OCI image index or Docker manifest list
  — catching the per-arch-pin mistake at review time rather than
  release time. No image pulls; ~1s total.

No CLI, config, or finding-shape changes. Exit codes (0/1/2) are
preserved. A Compose file that passed on 0.3.5 passes identically on
0.3.6.

## [0.3.5] - 2026-04-17

### Changed

- Runtime Docker image switched from `python:3.13-alpine` to
  `gcr.io/distroless/python3-debian13:nonroot`. The image no longer
  ships `/bin/sh`, `apk`, or busybox — only the Python interpreter,
  stdlib, libc, and the project venv. Attack surface in the event of
  a container escape is significantly reduced. See
  [ADR-009](docs/adr/009-runtime-base-image.md) for the rationale.
- `docker run` examples in the README now show `--read-only --cap-drop
  ALL --security-opt no-new-privileges --network none` with a
  read-only mount, modelling the least-privilege posture the linter
  itself recommends. The simpler form still works.

### Fixed

- Parser post-YAML traversals (`_collect_lines`, `_strip_lines`) no
  longer recurse one Python frame per nesting level, so pathologically-
  deep input raises `ComposeError` (or lints cleanly) instead of
  crashing with an uncaught `RecursionError`. Found by ClusterFuzzLite.

### Security

- Dockerfile sets `USER 65532:65532` explicitly at the runtime stage.
  Distroless `:nonroot` already enforces this; the redundancy survives
  a future base-image swap that might not default to nonroot.

No CLI, config, or finding-shape changes. Exit codes (0/1/2) are
preserved. A Compose file that passed on 0.3.4 passes identically on
0.3.5.

## [0.3.4] - 2026-04-13

### Changed

- Text output now opens with a branded one-line header showing the tool
  version and active parameters (`files`, `config`, `fail-on`) so runs are
  self-describing in CI logs.
- Severity labels in findings are padded to 8 chars so rule IDs line up
  across `MEDIUM`, `HIGH`, `CRITICAL`, and `LOW` rows.
- "No issues found" message is now green instead of dim gray.
- Multi-file text runs end with an aggregate `N files scanned · N issues
  (...)` line.
- Every text run ends with an explicit verdict relative to `--fail-on`:
  `✓ PASS · threshold: high` or `✗ FAIL · N findings at or above high`.
- Suppressed counts are separated from the severity breakdown and labeled
  `(not counted)` so the severity totals reconcile at a glance.

JSON and SARIF output shapes are unchanged. Exit codes (0/1/2) are
preserved.

## [0.3.3] - 2026-04-12

### Added

- Docker Hub image (`composelint/compose-lint`) — multi-stage build on
  `python:3.13-alpine`, multi-arch (`linux/amd64`, `linux/arm64`), runs as
  non-root, signed with cosign (Sigstore keyless).
- Docker usage section in README.
- README rules table now lists all 19 rules (CL-0011–CL-0019 were missing).
- Automated TestPyPI smoke test in publish workflow — installs from TestPyPI,
  verifies `--version`, runs fixture tests. Real PyPI publish is gated on it.
- Automated post-push verification in Docker publish workflow — pulls by
  digest, verifies cosign signature, checks version output.

## [0.3.0] - 2026-04-12

### Added

- 9 new security rules, bringing the total to 19:
  - **CL-0011**: Dangerous capabilities added — `cap_add` with SYS_ADMIN,
    SYS_PTRACE, NET_ADMIN, SYS_MODULE, SYS_RAWIO, SYS_TIME, or
    DAC_READ_SEARCH (HIGH)
  - **CL-0012**: PIDs cgroup limit disabled — `pids_limit: 0` or `-1` (MEDIUM)
  - **CL-0013**: Sensitive host paths mounted — bind mounts of `/etc`, `/proc`,
    `/sys`, `/boot`, or `/root` in short or long syntax (HIGH)
  - **CL-0014**: Logging driver disabled — `logging.driver: none` (MEDIUM)
  - **CL-0015**: Healthcheck disabled — `healthcheck.disable: true` (LOW)
  - **CL-0016**: Dangerous host devices exposed — `/dev/mem`, `/dev/kmem`,
    `/dev/port`, `/dev/sd*`, `/dev/nvme*`, `/dev/disk/*` (HIGH)
  - **CL-0017**: Shared mount propagation — `:shared` suffix or
    `bind.propagation: shared` (MEDIUM)
  - **CL-0018**: Explicit root user — `user: root` or `user: "0"` overrides
    image USER instruction (MEDIUM)
  - **CL-0019**: Image tag without digest — version tag present but no
    `@sha256:` pin; non-overlapping with CL-0004 (MEDIUM)

### Changed

- **CL-0010** now also detects `uts: host` (CIS 5.21 — sharing the host's UTS
  namespace lets a container change the host's hostname).

## [0.2.0] - 2026-04-10

First public release.

### Added

- 10 security rules grounded in OWASP Docker Security Cheat Sheet and the CIS
  Docker Benchmark:
  - **CL-0001**: Docker socket mounted (CRITICAL)
  - **CL-0002**: Privileged mode enabled (CRITICAL)
  - **CL-0003**: Privilege escalation not blocked (MEDIUM)
  - **CL-0004**: Image not pinned to version (MEDIUM)
  - **CL-0005**: Ports bound to all interfaces (HIGH)
  - **CL-0006**: No capability restrictions (MEDIUM)
  - **CL-0007**: Filesystem not read-only (MEDIUM)
  - **CL-0008**: Host network mode (HIGH)
  - **CL-0009**: Security profile disabled (HIGH)
  - **CL-0010**: Host namespace sharing (HIGH)
- CVSS-aligned severity model with a documented scoring matrix (`docs/severity.md`).
- Output formatters: `text` (colored, with fix guidance and references), `json`
  (for CI integration), and `sarif` (SARIF 2.1.0, for GitHub Code Scanning).
- GitHub Action (`tmatens/compose-lint@v0.2.0`) with optional SARIF upload to the
  Code Scanning tab.
- Auto-discovery of `compose.yml` / `docker-compose.yml` (and their `.yaml` /
  `.override.*` variants) when no file arguments are given.
- Configuration via `.compose-lint.yml`: disable rules, override severity, record
  an exception `reason` that flows through to all output formats.
- Suppressed-finding reporting with `--skip-suppressed` to hide them from output.
- Documented exit code contract (0 = clean, 1 = findings at/above threshold,
  2 = usage error) and `--fail-on` flag to set the threshold.
- Pre-commit hook support via `.pre-commit-hooks.yaml`.
- Python 3.10–3.13 support.

### Security

- PyPI releases use Trusted Publishing (OIDC) with Sigstore build attestations.
  No long-lived API tokens.
- TestPyPI publish gates the real PyPI publish — a TestPyPI failure aborts the
  release before a version number is burned on the real index.
- Supply chain hardening: CodeQL (python + actions), OpenSSF Scorecard, Bandit,
  pip-audit, and Dependabot all run on every push and weekly.
- GitHub Actions workflows are pinned, scoped to least-privilege permissions, and
  use `persist-credentials: false` on checkout. The composite action passes user
  inputs through `env:` rather than direct `${{ }}` interpolation to prevent
  shell injection.

[Unreleased]: https://github.com/tmatens/compose-lint/compare/v1.12.2...HEAD
[1.12.2]: https://github.com/tmatens/compose-lint/compare/v1.12.1...v1.12.2
[1.12.1]: https://github.com/tmatens/compose-lint/compare/v1.12.0...v1.12.1
[1.12.0]: https://github.com/tmatens/compose-lint/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/tmatens/compose-lint/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/tmatens/compose-lint/compare/v1.10.1...v1.11.0
[1.10.1]: https://github.com/tmatens/compose-lint/compare/v1.10.0...v1.10.1
[1.10.0]: https://github.com/tmatens/compose-lint/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/tmatens/compose-lint/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/tmatens/compose-lint/compare/v1.8.2...v1.9.0
[1.8.2]: https://github.com/tmatens/compose-lint/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/tmatens/compose-lint/compare/v1.7.1...v1.8.1
[1.7.1]: https://github.com/tmatens/compose-lint/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/tmatens/compose-lint/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/tmatens/compose-lint/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/tmatens/compose-lint/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/tmatens/compose-lint/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/tmatens/compose-lint/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/tmatens/compose-lint/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/tmatens/compose-lint/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/tmatens/compose-lint/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/tmatens/compose-lint/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/tmatens/compose-lint/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/tmatens/compose-lint/compare/v0.36.3...v1.0.0
[0.36.3]: https://github.com/tmatens/compose-lint/compare/v0.36.2...v0.36.3
[0.36.2]: https://github.com/tmatens/compose-lint/compare/v0.36.1...v0.36.2
[0.36.1]: https://github.com/tmatens/compose-lint/compare/v0.36.0...v0.36.1
[0.36.0]: https://github.com/tmatens/compose-lint/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/tmatens/compose-lint/compare/v0.34.1...v0.35.0
[0.34.1]: https://github.com/tmatens/compose-lint/compare/v0.34.0...v0.34.1
[0.34.0]: https://github.com/tmatens/compose-lint/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/tmatens/compose-lint/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/tmatens/compose-lint/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/tmatens/compose-lint/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/tmatens/compose-lint/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/tmatens/compose-lint/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/tmatens/compose-lint/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/tmatens/compose-lint/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/tmatens/compose-lint/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/tmatens/compose-lint/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/tmatens/compose-lint/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/tmatens/compose-lint/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/tmatens/compose-lint/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/tmatens/compose-lint/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/tmatens/compose-lint/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/tmatens/compose-lint/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/tmatens/compose-lint/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/tmatens/compose-lint/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/tmatens/compose-lint/compare/v0.15.2...v0.16.0
[0.15.2]: https://github.com/tmatens/compose-lint/compare/v0.15.1...v0.15.2
[0.15.1]: https://github.com/tmatens/compose-lint/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/tmatens/compose-lint/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/tmatens/compose-lint/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/tmatens/compose-lint/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/tmatens/compose-lint/compare/v0.12.2...v0.13.0
[0.12.2]: https://github.com/tmatens/compose-lint/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/tmatens/compose-lint/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/tmatens/compose-lint/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/tmatens/compose-lint/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/tmatens/compose-lint/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/tmatens/compose-lint/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/tmatens/compose-lint/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/tmatens/compose-lint/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/tmatens/compose-lint/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/tmatens/compose-lint/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/tmatens/compose-lint/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/tmatens/compose-lint/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/tmatens/compose-lint/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/tmatens/compose-lint/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/tmatens/compose-lint/compare/v0.3.7...v0.4.0
[0.3.7]: https://github.com/tmatens/compose-lint/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/tmatens/compose-lint/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/tmatens/compose-lint/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/tmatens/compose-lint/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/tmatens/compose-lint/compare/v0.3.0...v0.3.3
[0.3.0]: https://github.com/tmatens/compose-lint/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/tmatens/compose-lint/releases/tag/v0.2.0
