# Configuration

compose-lint reads `.compose-lint.yml`, or `.compose-lint.yaml` when that name is absent, from the directory of the first Compose file it lints — the directory Compose itself treats as the project directory — and, when that directory has neither, from the current working directory. So `compose-lint app/docker-compose.yml` run from the repository root reads `app/.compose-lint.yml`, while a single config at the root still covers every project below it that has none of its own. Parent directories are not searched, and the banner names the file that was read (`config: app/.compose-lint.yml`, or `config: none`) ([ADR-039](adr/039-read-the-config-beside-the-compose-file.md)). If both exist in the same directory, `.compose-lint.yml` is used and a stderr warning says so (an error under `--strict-config`, see [Validation](#validation)) — two policy files side by side is almost always one being edited while the other is in force. Use `--config PATH` to point at a different file. `compose-lint init FILE` writes `.compose-lint.yml` beside `FILE` — the place `check` looks first — unless `-o` names another path; when that new file takes over from a config in the working directory, `init` says so on stderr, because the two do not merge.

> **Running in Docker: mount the directory, not the file.** The image's working directory is `/src`, so the config has to be *inside* it:
>
> ```bash
> docker run --rm -v "$(pwd):/src" composelint/compose-lint            # config found
> docker run --rm -v "$(pwd)/docker-compose.yml:/src/docker-compose.yml" \
>   composelint/compose-lint                                            # config NOT found
> ```
>
> The second form leaves `.compose-lint.yml` outside the container, so every suppression is absent and findings you disabled come back. compose-lint cannot tell that apart from having no config at all, so it neither fails nor warns; the banner's `config: none` is the sign.

## Which files get linted

Given explicit paths, compose-lint lints exactly those. With no arguments it looks in the **current directory only**. A `COMPOSE_FILE` list in the `.env` there chooses the documents, as it does for Compose ([What a run reads](what-a-run-reads.md#a-sibling-env-is-read-because-compose-reads-it)); without one, it looks for exactly four names:

```
compose.yml   compose.yaml   docker-compose.yml   docker-compose.yaml
```

Finding none is an error (exit 2), not a pass — a gate reporting success over an unlinted repository is the one outcome this tool must never produce.

**The pre-commit hook is deliberately broader.** It selects any path matching `(^|/)(docker-)?compose([._-][^/]*)?\.ya?ml$` — a name that is `compose` or `docker-compose`, optionally followed by `.`, `-` or `_` and a suffix — so `compose.prod.yml`, `docker-compose.override.yml` and `stack/compose.yml` are linted by the hook and *not* by a bare `compose-lint` run:

| path | `compose-lint` / GitHub Action | pre-commit hook |
| --- | --- | --- |
| `compose.yml` | linted | linted |
| `compose.prod.yml` | not found | linted |
| `docker-compose.override.yml` | merged into whichever of the four names exists (when there are several overrides, Compose's own pick: `compose.override.yml`, then `.yaml`, then this pair) | linted |
| `stack/compose.yml` | not found | linted |
| `compose2.yml`, `composed.yml` | not found | skipped: no separator after `compose` |
| `compose.yml` committed as a symbolic link | linted while the target stays inside the repository | the same: passed to `compose-lint`, which applies that rule |

The asymmetry is intentional. pre-commit hands the hook a filename-filtered list of files you actually changed, so matching broadly is useful and safe. A bare `compose-lint` has no such list and must not guess which of a repository's YAML files are Compose files.

**What this means for you:** if your Compose files are not among the four default names, pass them explicitly (`compose-lint compose.prod.yml`) — the CLI has no glob flag, so expand one in your shell (`compose-lint compose.*.yml`) or let your runner do it. The GitHub Action does take a glob, via its `pattern:` input (`files:` for explicit paths). Otherwise a repository that passes pre-commit can report "no Compose files found" in CI.

`tests/test_discovery_parity.py` holds all three surfaces to this table, so the hook can never become *narrower* than the CLI and the Action's list cannot drift from it.

## Generating a starter config

Rather than hand-author the file from this page, run `compose-lint init` to turn a stack's current findings into a `.compose-lint.yml` you then triage:

```bash
compose-lint init                             # the Compose file in this directory
compose-lint init docker-compose.yml          # writes ./.compose-lint.yml
compose-lint init docker-compose.yml -o ci.yml # write somewhere else
compose-lint init docker-compose.yml --force   # overwrite an existing config
compose-lint init docker-compose.yml -o -      # print it, write nothing
```

Every finding becomes a per-service [`exclude_services`](#per-service-exclusions) entry with a placeholder reason for you to fill in or delete:

```yaml
rules:
  CL-0001:  # CRITICAL — Host control socket exposed
    exclude_services:
      proxy: "TODO: justify or fix"
  CL-0007:  # LOW — Filesystem not read-only
    exclude_services:
      web: "TODO: justify or fix"
      worker: "TODO: justify or fix"
```

- **Per-service, not global.** `init` never writes `enabled: false`; it names the exact services where each rule fired, so a service you add later still trips the rule instead of being silently uncovered.
- **All severities are included** and annotated; review the CRITICAL and HIGH entries first and prefer fixing over suppressing.
- **It refuses to overwrite an existing `.compose-lint.yml`** without `--force`, so a generated file can't clobber suppressions you've already triaged.
- **It grades what `check` grades.** The sibling `compose.override.yml` is merged, the `.env` beside the file is consulted for `COMPOSE_FILE`, and every `env_file:` a service names is read — exactly as `check` does — so the baseline covers the findings the gate will actually see. `--no-merge-overrides` and `--no-env` narrow `init` the same way they narrow `check`; baseline with whichever flags you gate with.
- **A clean file writes nothing** — `init` reports that there is nothing to suppress and exits 0.
- **`-o -` prints the config to stdout** and writes no file. Nothing else is printed there, so `init FILE -o - > .compose-lint.yml` leaves the file `init` would have written. The shell empties that file before `init` starts, so the refusal to replace an existing config cannot protect it, and a run that fails or finds nothing leaves it empty, which `check` reads as no config. It needs no write access to the project, which is what makes it work from the Docker image with a read-only mount:

  ```bash
  docker run --rm -v "$(pwd):/src:ro" composelint/compose-lint init docker-compose.yml -o - > .compose-lint.yml
  ```
- Status goes to stderr; `init` takes a single `FILE`, or one project named with `-f`, in which case the config is written beside the first file.
- **With no file named, `init` uses the Compose file in the current directory**, found the way `check` finds it, and says which file it used. If it finds more than one project, which is two or more of the standard names with no `COMPOSE_FILE` in the `.env` choosing between them, it stops (exit 2) and asks for one by name, because `check` grades each of them and a config written from one would leave the other reported. It also stops when a `COMPOSE_FILE` list starts with a file in another directory: the config goes beside the first file, and with no file named `init` writes only into the directory it was run in. It does not search parent directories.

The generated file is a starting point. Replace each `TODO` reason with a real justification (`enabled: false` plus a `reason` is the right shape if a rule is universally inapplicable), or delete entries you intend to fix.

## Disabling and adjusting rules

```yaml
rules:
  CL-0001:
    enabled: false
  CL-0003:
    enabled: false
    reason: "SEC-1234, approved by J. Smith"
    expires: 2027-07-01
  CL-0005:
    severity: medium
```

`enabled: false` keeps the rule running but marks every finding **SUPPRESSED**. Suppressed findings do not count toward the `--fail-on` threshold but remain visible for auditability. The `reason` field is surfaced in every output format:

- **Text**: shown after the `SUPPRESSED` label.
- **JSON**: `suppression_reason` field on each finding.
- **SARIF**: `suppressions[].justification`.

With no `reason`, JSON has no `suppression_reason` key and the SARIF
suppression has no `justification`, so a present reason is always text from
the config file. The one reason compose-lint writes there itself is the
`TODO: justify or fix` placeholder from [`init`](#generating-a-starter-config),
which stands until someone replaces it. The text report still says where the
suppression came from (`disabled in .compose-lint.yml`).

**GitHub Code Scanning does not read `suppressions[]`.** A suppressed result
in an uploaded SARIF file becomes an ordinary open alert, with no dismissal
and no justification. To keep suppressed findings out of Code Scanning, leave
them out of the upload with `--skip-suppressed` (the Action's
`skip-suppressed: true`); their alerts then close as fixed. That flag also
hides them from the job log, so `.compose-lint.yml` is the record of what was
accepted and why. See [Suppressed findings in Code Scanning](github-action.md#suppressed-findings-in-code-scanning).

`severity:` re-grades a rule's findings rather than suppressing them, and it
leaves its own record so a reader can tell a re-graded finding from one the rule
declared that way. Re-grading is the quietest way to neutralise a rule — three
lines can take a CRITICAL below the default gate — so it is reported:

- **Text**: `(severity overridden from critical)` after the finding.
- **JSON**: `severity_overridden_from` on the finding (absent when not overridden).
- **SARIF**: `properties.severityOverriddenFrom` on the result.

Re-stating a rule's own severity records nothing, because nothing changed.

`severity:` and `enabled: false` on the same rule do not combine: a disabled
rule's findings are all suppressed, and a suppressed finding is never
re-graded, so the `severity:` is inert. compose-lint warns rather than
silently keeping one of the two (see [Validation](#validation)); the value is
still checked and kept, so re-enabling the rule later needs no second edit.

**Duplicate keys are rejected.** Listing the same rule twice is a config error
rather than a last-wins merge: a policy file that disables a rule "with a
reason" and then re-enables it further down reads, to a human, as the first
entry — and used to behave as the second.

To hide suppressed findings entirely:

```bash
compose-lint --skip-suppressed docker-compose.yml
```

## Per-service exclusions

When a rule is valid for some services but architecturally incompatible with others (e.g. CL-0003 `no-new-privileges` and an image whose entrypoint switches users), use `exclude_services` to suppress it only where needed:

```yaml
rules:
  CL-0003:
    exclude_services:
      minecraft: "entrypoint switches users via su-exec"
      backup: "forks as different user"
  CL-0007:
    exclude_services:
      - legacy-worker   # list form when no reason is needed
```

Excluded services still produce **SUPPRESSED** findings, with the per-service reason flowing to `suppression_reason` / SARIF `justification` — same shape as a global disable.

### Hooks and jobs

compose-lint grades every container a file deploys, so a `pre_start` init container, a `post_start` or `pre_stop` exec hook, and a top-level job each have a name of their own ([graded units](compatibility.md#graded-units)): `app.pre_start[0]`, `app.post_start[1]`, `jobs.migrate`. `exclude_services` accepts those names, and for a hook also its **kind name**, the name without the index, which covers every hook of that kind on the service:

```yaml
rules:
  CL-0004:
    exclude_services:
      app.pre_start: "init image is rebuilt from a pinned base in CI"
      jobs.migrate: "one-off tool, run by hand"
```

Prefer the kind name for hooks. The index is the hook's position in the list, so inserting a hook above another renumbers every hook after it, and an exclusion written as `app.pre_start[1]` would then cover a different hook. An exclusion for a service does **not** cover its hooks: a hook is a container of its own, and excluding `app` says nothing about what its init container runs.

### Expiring a suppression

An accepted risk can carry a deadline, so the finding comes back for review
instead of staying accepted for good. Give the entry a mapping with a
`reason` and an `expires` date:

```yaml
rules:
  CL-0001:
    exclude_services:
      dashboard:
        reason: "Reads container status only; moving behind a GET-only socket proxy"
        expires: 2027-03-31
  CL-0007:
    enabled: false
    reason: "Re-evaluate after the base image moves to distroless"
    expires: 2027-01-15
```

- **The entry suppresses through the named day**, judged against the UTC
  date, and stops the day after. From then on the finding is reported and
  counts toward `--fail-on` as if the entry were not there, with a note
  naming the date it expired: `(suppression expired 2027-03-31)` in text,
  `suppression_expired` in JSON, `properties.suppressionExpired` in SARIF.
  The entry stays in the file until someone fixes the finding, deletes the
  entry, or sets a new date in a reviewed change.
- **For the last 14 days** the text report adds `(expires in N days)` to the
  suppressed finding, on the finding's own line so `--quiet` shows it too.
  JSON carries `suppression_expires` and SARIF `properties.expires` on the
  suppression for every dated entry, so a pipeline can build its own notice.
  The countdown never changes the exit code, and `--strict-config` does not
  promote it.
- **A dated entry needs a reason.** An `expires` with no `reason` beside it,
  or an empty one, is a config error (exit 2).
- **The date is `YYYY-MM-DD`**, quoted or not. A time of day, or any other
  spelling, is a config error.
- **The result depends on the date.** The same commit and config can pass one
  day and fail the next. That is the point of a deadline, but it means a run
  is reproducible only for a given day: `--as-of YYYY-MM-DD` on `check` or
  `fix` judges every date as of that day, to reproduce a past run or pin the
  day in a test. A config with no `expires:` is unaffected.
- **A rule-level date covers `enabled: false`.** When it passes, the rule's
  findings fall through to its `exclude_services`, which apply as usual. A
  per-service entry's date covers that entry only.
- **The string and list forms are unchanged** and never expire. `init` does
  not write dates; add them when you triage its entries.

In GitHub Code Scanning a suppressed finding is an open alert unless you set
`skip-suppressed`; with it, an expired entry's finding reappears in the
upload under the same fingerprint. See
[Suppressed findings in Code Scanning](github-action.md#suppressed-findings-in-code-scanning).

### Behaviour

- **Exact-match** service names, unit names and hook kind names. A kind name counts as defined when the service has at least one hook of that kind. A name that no linted file defines warns on stderr and is an error under `--strict-config`; by default it does not change the exit code, since Compose files and config evolve independently and a rename must not break the linter. The check runs after the scan, because only then is the set of services known.
- **Global `enabled: false` wins** over per-service exclusions: if a rule is disabled globally, every service is suppressed regardless of `exclude_services`.
- **No inline suppression syntax** — there is no `# compose-lint: disable` comment form. Suppressions are tracked in config so reviewers can audit them.

## Validation

A `.compose-lint.yml` that silently fails to take effect is a security risk — the user believes a rule is suppressed or re-tuned when it is not. compose-lint validates the file on load:

- **Unknown rule IDs warn.** `rules:` keys are checked against the registered rule set. A typo (`CL-001`) or a retired ID (`CL-9999`) prints a stderr warning so the override isn't silently dropped. <!-- diag: unknown-rule-id -->
- **Unknown top-level keys warn.** Only `rules` is recognized at the top level, plus two escape hatches that are accepted silently: any key starting with `x-`, which holds YAML anchors for reuse the way Compose's own extension fields do, and a `<<:` merge key inside a mapping that pulls one in. A misplaced CLI flag (e.g. a top-level `fail_on:`) or any other key warns instead of being ignored. This is also the path a leftover `profiles:` block now takes — the profile-enrichment preview was withdrawn in 0.15.0 ([ADR-019](adr/019-withdraw-security-profile-catalog.md)), so the key is simply unrecognized and warns like any other. <!-- diag: unknown-top-level-key -->
- **Unknown per-rule keys warn.** Inside a rule block, only `enabled`, `reason`, `severity`, `exclude_services`, and `expires` are recognized. A typo'd `severty:` warns. <!-- diag: unknown-per-rule-key -->
- **A `reason` without `enabled: false` warns.** Inside a rule block, `reason` is the justification that goes with a suppression. On its own it suppresses nothing — the rule stays on and still fails the build — so a lone `reason:` warns and names the rule id. <!-- diag: reason-without-enabled-false -->
- **An `expires` without `enabled: false` warns.** A rule-level `expires` dates the disable beside it. With no disable it has nothing to end, so it warns and names the rule id. The date is still validated. <!-- diag: expires-without-enabled-false -->
- **Unknown keys in an `exclude_services` entry warn.** A mapping-form entry recognizes `reason` and `expires`. A typo'd `expire:` warns, because the entry would otherwise suppress with no deadline. <!-- diag: unknown-exclusion-entry-key -->
- **A dated entry needs a reason, and the date must be `YYYY-MM-DD`.** Both are **hard errors** (exit 2), because an entry that cannot say when or why it ends is the one this key exists to prevent.
- **A `severity` on a disabled rule warns.** `enabled: false` suppresses every finding the rule produces, and a suppressed finding is never re-graded, so the `severity:` beside it has no effect. The warning names the rule id; the value is still validated. <!-- diag: severity-on-disabled-rule -->
- **An `exclude_services` name no linted file defines warns.** Checked once every file has been read, so a service that was renamed, or never existed under that spelling, is not silently left uncovered by an exclusion the config appears to grant. <!-- diag: unknown-excluded-service -->
- **Both config spellings present warns.** When `.compose-lint.yml` and `.compose-lint.yaml` both exist in the directory the config is read from, `.compose-lint.yml` is used and the other is ignored; the warning says which one was read. <!-- diag: both-config-spellings -->
- **A config that is a link leading nowhere warns.** A `.compose-lint.yml` or `.compose-lint.yaml` that is a symbolic link to itself, to a loop, or to a missing target cannot be read, and until 1.9.0 was treated as no config at all: `config: none`, with none of its suppressions or severities in force and nothing saying so. It now warns and names the link. compose-lint 1.11.0 makes it an error (exit 2), as a config that is a directory or cannot be opened already is; `--strict-config` makes it one today. <!-- diag: config-link-not-followed -->
- **`enabled` must be a real boolean.** A quoted `'false'`, `0`, or any non-boolean is a **hard error** (exit 2), not a silent no-op that would leave the rule on. YAML's boolean keywords (`true`/`false`, `yes`/`no`, `on`/`off`) all parse to a real boolean and work as expected.
- **A blank section is empty, not an error.** In YAML a key with no value is `null`, so `rules:`, a blank per-rule block, and a blank `exclude_services:` are read as the empty mapping — exactly as if you had written `{}`. Stubbing a section out is a normal thing to do, not a typo, so the blank value itself does not warn. Every *other* wrong type stays a hard error: `rules: hello` and `exclude_services: 5` still exit 2.

Warnings never change the exit code; only the hard errors above do.

Pass **`--strict-config`** to `check` or `fix` to promote every warning above (unknown rule id, unknown top-level or per-rule key, an unknown key in an `exclude_services` entry, an inert `reason:`, `severity:` or `expires:`, both config spellings present, and — in `check` — an `exclude_services` name no linted file defines) to a hard error (exit 2). Use it in CI, or wherever stderr is redirected, so a typo can't silently disable the wrong rule. The unknown-service error is raised after the scan, so `--format json` and `--format sarif` still carry the findings, with the error in `errors[]` / `toolExecutionNotifications`.

## Output formats

`--format` selects the output (`text` default, `json`, `sarif`). Text writes a human banner, per-file summary, and verdict; `json` and `sarif` emit only the machine document on stdout so redirects stay clean.

### JSON

JSON output is a versioned envelope (see [ADR-015](adr/015-machine-readable-output-contract.md)):

```json
{
  "version": "2",
  "tool": { "name": "compose-lint", "version": "0.24.0" },
  "findings": [
    {
      "file": "docker-compose.yml",
      "line": 5,
      "rule_id": "CL-0001",
      "severity": "critical",
      "service": "proxy",
      "message": "...",
      "fix": "...",
      "references": ["..."],
      "suppressed": false
    }
  ],
  "errors": [
    { "file": "broken.yml", "message": "missing 'services' key", "kind": "parse" }
  ],
  "warnings": []
}
```

- `version` is the envelope schema version. New top-level fields are added without bumping it; a bump signals a breaking change.
- `findings[]` carries one object per finding. `file` names the document the evidence is written in and `line` is a line **within that document** — the two always agree. Every path in the envelope is relative to the working directory, with `/` separators, and absolute only for a file outside it; SARIF's artifact `uri` carries the same value. `severity` is one of `critical`, `high`, `medium`, `low`. `rule_id` is an **opaque string**: match exact values, never the `CL-XXXX` pattern ([compatibility.md](compatibility.md)).
- Six keys are conditional, present only on the branch that produces them: `suppression_reason` (a suppressed finding whose config gave a reason), `suppression_expires` (a suppressed finding whose config entry has an [`expires` date](#expiring-a-suppression)), `suppression_expired` (a finding that is reported because that date has passed), `severity_overridden_from` (the config regraded it), `graded_file` (the evidence is written in a document other than the one graded: an overlay, an included or extended file, or an `env_file:`), and `source_file` (a deprecated alias of `file`, kept for consumers written against schema 1; removing an output field is a MAJOR, so it stays until 2.0, [ADR-037](adr/037-environment-variables-are-cli-surface.md)).
- `line` is `null` when compose-lint has no line in `file` for the offending key. A key a service inherits, through `extends:` or an overlay, names the line that wrote it, so this is rare, but a consumer must handle it. `fix` is `null` when a rule has no guidance to give. Both keys are always present.
- `errors[]` lists the conditions that made the run exit 2, and `warnings[]` the ones reported without failing it. Both are always present, and each entry is `{file, message, kind}`. `kind` is a closed set you can filter on instead of parsing `message`: `parse` (a file could not be read or parsed), `coverage_gap` (part of the stack was not graded; the conditions are listed in [coverage gaps are not findings](compatibility.md#coverage-gaps-are-not-findings)), `rule_crash` (a rule raised; as a SARIF warning, a rule's fixer raised and that finding is reported without a suggested change), `unread_input` (an `env_file:` target Compose would deploy was not read, because it resolves outside the project or exists but could not be read, so the keys it supplies were not graded; always a warning. A missing target is a stderr note only, because Compose refuses a required one and deploys without an optional one), and `run` (not about one file: no Compose files found, a configuration error). A `run` entry has `file: ""`. `warnings[]` carries coverage gaps accepted with `--allow-partial-coverage`, which used to leave no machine-readable trace, `unread_input` entries, and, in SARIF only, a `rule_crash` for each fixer that failed. Files skipped as not-applicable (Compose v1 / fragments / a compose-lint config, [ADR-013](adr/013-missing-services-key.md)) are neither and do not appear.
- Every exit-2 path writes the envelope, except the two that fail before a format is known: an argument the parser rejects, and an `--explain` error.

!!! note "Schema 2 changed what `file` means"

    In schema 1, `file` always named the document being *graded* while `line` indexed wherever the evidence came from — so on a merged run or one reading an `env_file:`, both default behaviour, the pair named a real line of the wrong file. `file` now names the evidence's document, and the graded one moved to `graded_file`. If you consumed `source_file` to work around this, `file` answers it directly.

### SARIF

`--format sarif` emits a SARIF 2.1.0 log for GitHub Code Scanning. Every `errors[]` and `warnings[]` condition appears as an `invocations[].toolExecutionNotifications` record whose `descriptor.id` is its `kind`, at `level` `error` or `warning`; suppressed findings use the native `suppressions[]` array with the reason in `justification` and an [`expires` date](#expiring-a-suppression) in the suppression's `properties.expires`, which Code Scanning does not read (see [above](#disabling-and-adjusting-rules)); a finding reported because that date passed carries `properties.suppressionExpired`. A log holds at most 5,000 results, because GitHub Code Scanning rejects a larger file outright; past that, the most severe 5,000 are kept (critical first, suppressed findings last, file and line order within a severity) and the rest are dropped with a warning notification, and the exit code still reflects every finding. Use `--format json` for the complete set. Columns in a suggested fix count UTF-16 code units, as the run's `columnKind` declares ([SARIF suggested changes](fix.md#sarif-suggested-changes)).
