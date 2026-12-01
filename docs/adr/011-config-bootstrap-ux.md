# ADR-011: UX for Generating a Starter `.compose-lint.yml`

**Status:** Accepted

**Context:** Once a user runs compose-lint against a real file, they often want to convert the findings into a `.compose-lint.yml` so they can triage suppressions deliberately instead of hand-authoring the config from the schema docs. Hand-writing the config is the current friction point: users have to know the rule IDs, the `exclude_services` shape (ADR-010), and the mapping-vs-list forms. The intent of this ADR is to decide the shape of the *user-facing entry point* for generating that starter config, and the destination of its output. The content of the generated file (grouping strategy, placeholder reasons, severity warnings, header comment) is out of scope and will be specified when the feature is built.

**Decision:** Two decisions.

1. **CLI shape:** introduce a subcommand — `compose-lint init <file>`. Bare `compose-lint <file>` keeps working as an implicit alias for `compose-lint check <file>`; `check` is added as an explicit subcommand. No breaking change for existing users or CI pipelines.
2. **Output destination:** `init` writes `.compose-lint.yml` in the current working directory by default. It refuses to overwrite an existing file without `--force`. Status messages ("wrote .compose-lint.yml with N suppressions across M rules") go to stderr. A custom path is supported via `-o PATH`. Stdout emission is **deliberately out of scope for v1** and deferred until a user asks or `fix` forces the issue (see "Out of scope" below).

---

## Part 1 — CLI shape

### Option A — Subcommand (`compose-lint init <file>`) *(chosen)*

Pros:
- Clean separation of concerns. `init` and `check` are different operations with different output contracts. A subcommand makes that boundary explicit in the CLI surface, not just in documentation.
- Idiomatic. Matches `git init`, `terraform init`, `ruff check` / `ruff format`, `cargo new`.
- Leaves `--format` semantically pure: formatters produce finding output. No new value to document as "not really a format."
- Extensible for operations that clearly want subcommand shape (`fix` especially — destructive variant, own flag set).
- Discoverable. `compose-lint --help` lists subcommands; `compose-lint init --help` documents `init`-specific flags without polluting the top-level surface.

Cons:
- Largest implementation cost of the three options. Requires introducing `argparse` subparsers, refactoring `_build_parser` in `src/compose_lint/cli.py`, and keeping the bare `compose-lint <file>` form working as an implicit `check` alias via an argv shim.
- Two ways to invoke the default lint path (`compose-lint file` and `compose-lint check file`) for the v0.x series. Not deprecating the bare form preserves compatibility but leaves two spellings in the wild.
- Help-text surface grows: top-level help, `init --help`, `check --help`.
- Pathological edge case: a compose file literally named `check`, `init`, `fix`, `explain`, or `rules` (no extension) would collide with subcommand names. Workaround: `compose-lint ./init`. Worth a release-note line; not worth blocking on.

### Option B — New top-level flag (`--emit-config`)

Pros:
- Smallest diff. One `add_argument` call, one branch in `main()`. No subparser refactor.
- No change to existing invocations.

Cons:
- Flag soup risk. Each future mode becomes another top-level flag with documented "ignored in this mode" interactions.
- Mode-switching flags are an anti-pattern. `--emit-config` doesn't modify behavior, it replaces it — which is what subcommands exist for.
- Doesn't compose with future operations that clearly want subcommand shape (`fix` with its own flags).

### Option C — Overload `--format init` (original proposal)

Pros:
- Zero new CLI surface.
- Trivial to implement.

Cons:
- Semantically wrong. `--format` controls how findings are rendered. A config generator does not render findings — it emits a different artifact.
- Breaks the formatter contract from CLAUDE.md (`format(findings) -> str`). A config generator needs service names and rule metadata that formatters deliberately don't see.
- Confusing interaction surface (`--format init --skip-suppressed`? `--format init --fail-on critical`?).
- Hard to evolve (`init --minimal`, `init --only-critical` become `--format` siblings or more flag overload).

### Option D — Out-of-band tool (`compose-lint-init` script)

Pros:
- Zero impact on the main CLI.

Cons:
- Discoverability is terrible.
- Second entry point to package, document, and version-lock.
- Duplicates parsing and config-schema knowledge across two binaries.

### Rationale (CLI shape)

The generator is a distinct operation, not a rendering of findings. Subcommands model that honestly; flags and format overloads model it dishonestly. The one-time cost of introducing subparsers is paid back by `fix` alone — a destructive variant with its own flag set (`--in-place`, `--dry-run`, `--only CL-XXXX`) is a strong subcommand candidate on its own merits. `explain` and `rules list` are weaker cases and come along for consistency, not because they needed it.

Preserving bare `compose-lint <file>` as an alias means no CI pipeline breaks on upgrade. `check` is added as an explicit spelling so that CI configs can migrate when they're ready.

---

## Part 2 — Output destination

### Option A — Write `.compose-lint.yml` by default *(chosen)*

Pros:
- Matches newcomer expectations. `npm init`, `cargo init`, `git init`, `terraform init`, `eslint --init` all write files. The stdout-with-redirect pattern is for inspection tools (`kubectl get -o yaml`, `terraform show`), not bootstrap tools.
- No "did you remember to redirect?" failure mode. The common accident — running `compose-lint init docker-compose.yml` without a redirect and getting 200 lines of YAML dumped into the terminal with nothing saved — can't happen.
- Enables safer defaults. Refusing to overwrite an existing `.compose-lint.yml` without `--force` protects deliberate human suppression decisions from being silently clobbered. Pure stdout emission can't offer that guarantee.
- Simplifies the output contract for v1. Status messages go to stderr, the artifact lands on disk — no stdout/stderr collision with `check`'s banner.
- Sidesteps the question of how `check`'s text-mode banner should interact with a stdout-emitting mode. `cli.py:132` already gates the banner behind `output_format == "text"` so JSON/SARIF redirects cleanly today; extending that gate to future stdout modes is a handful of line edits, not a major refactor. Deferring that decision keeps `init` v1 narrow.

Cons:
- Docker users need a writable mount (`-v $(pwd):/src -w /src`) instead of relying on shell redirection. Standard pattern for artifact-producing CLIs, but one more thing to document.
- Preview-before-commit requires two commands (`compose-lint init -o /tmp/preview.yml && less /tmp/preview.yml`) instead of `compose-lint init | less`. Acceptable friction for a one-time operation.
- Chaining into other tools (`compose-lint init | yq ...`) becomes a two-step workflow. Rare enough not to design around.

### Option B — Emit to stdout, user redirects

Pros:
- Composable with shell pipelines.
- Works in Docker without a writable mount.
- Unix-y.

Cons:
- New users forget the redirect and lose the output. High-frequency papercut for a one-time command.
- Cannot refuse to overwrite — stdout doesn't know what the user will do with the bytes.
- Requires deciding now how `check`'s text-mode banner interacts with a stdout-emitting mode (extend the `output_format == "text"` gate, or move status lines to stderr). Tractable — it's a handful of line edits in `cli.py` — but it's design surface that `init` doesn't need to own.
- Mismatches the bootstrap-command mental model that users bring from `npm init` / `cargo init` / `git init`.

### Option C — Interactive prompt (like `eslint --init`)

Pros:
- Guides the user through decisions (which rules to suppress, which services to exclude).

Cons:
- PyYAML has no interactive-prompt story; adds a runtime dep (Prompt Toolkit, Questionary, etc.). CLAUDE.md forbids new runtime deps without discussion.
- Unusable in CI, Docker, and non-TTY contexts without a `--non-interactive` fallback — which is what Option A already is.
- Overkill for the actual problem (generate a starter file the user then edits).

### Rationale (output destination)

`init` is a bootstrap command for a well-known target filename. File-writing is the lower-friction default, fails safer, matches precedent, and lets us ship a narrower v1. The stdout-pipeline use case is real but uncommon, and deferring it costs nothing — it can be added later as `--stdout` (or `-o -`) without breaking anyone.

---

## Out of scope for this ADR

- **Stdout emission for `init`.** Deferred until a user requests it or until another operation (`fix`, `completion`) makes the stdout/stderr boundary decision unavoidable. At that point, adding `--stdout` / `-o -` to `init` is a small additive change.
- **Generalizing `check`'s stdout/stderr split.** Today, `cli.py:132` gates the text-mode banner so JSON/SARIF redirects cleanly; `stderr` is only used for errors and the stale-exclude warning. When a second stdout-emitting mode arrives, that gate either extends to cover it or status lines move to stderr. Either choice is small; calling it out here so the next ADR doesn't rediscover the question.
- **Output content of `init`** — grouping, placeholder reasons, severity-specific comments, header format.
- **Per-severity behavior** (e.g., refusing to auto-suppress CRITICAL without an explicit flag). Policy call, made at implementation time.
- **`--merge` mode** (re-run analysis and add new suppressions without disturbing existing entries). Useful follow-on, deferred.

## Implementation notes (non-binding)

- `cli.py`: convert `_build_parser` to use `add_subparsers(dest="command")`. Register `check` (current behavior) and `init`. An argv shim prepends `check` when the first positional token is not a known subcommand, preserving bare-invocation compatibility. Two tokens are not candidates: anything after `--` (the documented end of options — everything after it is a file path, so `compose-lint -- init` lints a file named `init`), and the value of an option that takes one (`--config fix compose.yml` is a `check` with a config named `fix`). The set of value-taking options is derived from the parsers, not listed by hand; an abbreviated long option (`--conf fix`, which argparse accepts) is outside it, so only the spelled-out option protects its value.
- `--format`, `--fail-on`, `--config`, `--skip-suppressed` belong to `check` only. `--config` may later belong to `init` for merge support; deferred.
- `init` flags (v1): `-o PATH` (default `.compose-lint.yml`), `--force` (overwrite allowed), positional `FILE`.
- `init` shares `load_compose` and the engine with `check`, then hands findings to a config-emitter module. Place it under `src/compose_lint/config_emit.py` or similar; do **not** put it in `formatters/` — it does not satisfy the `format(findings) -> str` contract (it needs the full service list and rule metadata).
- Exit codes: `init` exits 0 on successful write, 2 on usage/parse error or overwrite-without-force, same as `check`. It does not exit 1 on findings — findings are the input, not the failure signal.
- Status messages ("wrote .compose-lint.yml with N suppressions") go to stderr so they don't interfere with any future `--stdout` mode.
- Tests must cover: bare invocation still works, `check` explicit form works, `init` writes a file that round-trips through `load_config`, overwrite refused without `--force`, `-o PATH` honored, compose file literally named `init`/`check`/etc. handled via `./init` workaround.

## Resolution (implemented)

The subparser infrastructure this ADR priced as the dominant cost was already
built when `fix` shipped (0.11.0), so `init` was a small addition on top of the
existing `add_subparsers` + argv shim. The content decisions this ADR deferred
were resolved at build time as follows:

- **Encoding: per-service `exclude_services`, always.** Every finding becomes an
  `exclude_services` entry naming the service it fired on — never a global
  `enabled: false`, and no hybrid that collapses to one when a rule fires on
  every service. "Fired on every service" is not cleanly defined (rules have
  applicability scopes, so a rule can fire everywhere it applies yet not on
  every service in the file), and a global disable fails *open*: a service added
  later is silently uncovered, whereas a named exclusion lets the rule fire on
  the new service. Widening a generated `exclude_services` into one
  `enabled: false` is a trivial manual edit; the reverse is not.
- **Severity: emit all uniformly.** Every finding becomes an active suppression
  regardless of severity, with a per-rule `# SEVERITY — name` annotation so the
  user can prioritize. No severity gating or commented-out high-severity
  entries.
- **Scope: a single positional `FILE`.** No multi-file or directory discovery
  (unlike `check`/`fix`), matching this ADR's `init <file>` wording.
- **No-findings:** writes nothing and reports it on stderr (exit 0) rather than
  emit an empty scaffold that could clobber an existing config.
- **Module:** `src/compose_lint/config_emit.py`, outside `formatters/` as
  specified. The fresh file is written via the same atomic swap `fix` uses (so a
  `--force` overwrite can't truncate a reviewed config), then chmod'd to the
  usual 0644 since `mkstemp` defaults to 0600.

Stdout emission and `--merge` remain out of scope, as above.

**Amendment (2026-09-24) — `init` plans its file the way `check` does:**

The implementation note above had `init` share `load_compose` with `check`.
That stopped being the same document once `check` began merging the sibling
`compose.override.yml` ([ADR-025](025-lint-the-merged-configuration.md)),
letting a `.env` select the documents ([ADR-026](026-read-the-sibling-env-file.md))
and reading `env_file:` targets ([ADR-027](027-grade-env-file-where-the-document-routes-it.md)):
`init` still read the raw file, so on any stack with an override the baseline
it wrote missed the override's findings and `check --config <baseline>` stayed
red — the opposite of what a baseline is for. `init` now plans and loads its
single `FILE` through the same selection and merge path as `check`, and gained
`--no-merge-overrides` / `--no-env` with `check`'s semantics so a gate that
narrows its view can be baselined the same way. The single-`FILE` scope, the
per-service encoding and the write contract are unchanged.

**Amendment (2026-11-30) — `-o -` prints the config to stdout:**

Decision 2 deferred stdout "until a user asks", and named `-o -` as the way to
add it. A user asked ([#1417](https://github.com/tmatens/compose-lint/issues/1417)),
with the case the file-writing default serves worst: the Docker image runs as
UID 65532, so `init` needs a writable mount and `--user`, while every other
read-only use of the image needs neither.

`init FILE -o -` prints the config and writes no file.

1. **Stdout carries the config and nothing else**, on every path through
   `init`. This is the rule `check --format json`, `--format sarif` and the
   `fix` dry-run diff already keep, and the question the "Out of scope" section
   left for a second stdout-emitting mode: status lines were already on
   stderr, so nothing moved. `tests/test_init_stdout.py` pins it, the failure
   paths included.
2. **It is the same text from the same renderer.** `init FILE -o - > PATH`
   leaves the file `init FILE -o PATH` writes.
3. **The write guards do not apply**, because there is no file: no refusal
   over an existing config, no read-only check, no note about a config this
   one takes over from. `--force` has nothing to do and is ignored, so a
   script that always passes it keeps working.
4. **No findings prints nothing** and exits 0, as it writes nothing on disk.
5. **`-o -` no longer names a file called `-`.** `-o ./-` does.
   `check --output -` follows, so the two subcommands agree: it prints the
   report as `check` does with no `--output`, where it used to write a file
   named `-`. That adds no way of printing anything; stdout is where `check`
   already sends this report.

What Option A's pros said stdout cannot offer is still true: a redirect
empties an existing config before `init` starts, and nothing here can refuse
that. It is the user's own command, and the docs say so. The default stays the
file.

A service name reaches the config through the YAML emitter, which escapes
control characters and left the rest of Unicode as it was. Now that the config
can be printed to a terminal or a CI log, a name gets what every other stdout
surface gets: a character that reorders or hides text is written as its YAML
escape, and the bracket of a CI log command opener (`##[`, `##vso[`) is
written as an escape too, as `defuse_json` does for JSON. Both reload as the
same name. The first version of this amendment escaped every non-ASCII
character of such a name and did nothing about the opener; a review before
1.10.0 found both, and found that the longer escaped name could pass PyYAML's
1,024-character limit for a key on one line, which a plain long name already
could. A key past 1,000 characters is now written in the explicit `? key`
form.

`--help` is the one thing besides the config that reaches stdout, as for every
command. On a stream that is not a terminal the line endings are left as the
renderer wrote them, so a redirect gives the bytes the file would hold on
every platform.

**Amendment (2026-11-30) — `init` with no file named finds the project:**

The implementation note scoped `init` to a positional `FILE` with "no
multi-file or directory discovery (unlike `check`/`fix`)", and recorded no
reason beyond matching this ADR's `init <file>` wording.
[ADR-044](044-name-a-project-with-f.md) made `FILE` optional when `-f` is
given and kept "neither" a usage error. A user asked why `init` needs the
file named when `check` does not
([#1418](https://github.com/tmatens/compose-lint/issues/1418)).

`init` with no `FILE` and no `-f` now plans the way `check` with no argument
plans: the working directory, for the four standard names, or for the list a
`COMPOSE_FILE` in the `.env` there selects.

1. **One project found: it is used**, and a note on stderr names the file.
2. **Two or more: exit 2**, naming them, with the instruction to pass `FILE`
   or `-f`. Nothing is written. Two standard names with a `COMPOSE_FILE` that
   selects one are one project, as they are for `check`.
3. **None: the error `check` gives.**
4. **Parent directories are not searched**, as for `check`.
5. **The project has to start in the working directory.** A `COMPOSE_FILE`
   list may put a file in another directory first, and the config is written
   beside the first file. With no file named, that would be a write into a
   directory the user did not point at, chosen by a `.env`, and through a
   linked directory it could be any directory in the repository. `init`
   exits 2 and asks for the file by name. A review before 1.10.0 found this;
   the named-file form is unchanged, because naming a file of the project is
   the user pointing at it.

Compose 5.8.1 does it differently, and the difference is deliberate. With two
standard-named files in a directory it warns and uses one (`compose.yaml`
when the other is `compose.yml` or `docker-compose.yml`), and with none it
uses a file from a parent directory. `check` grades every standard-named file
it finds, so it never grades less than Compose would deploy, and it looks only
in the working directory, so it never grades a file the user did not point it
at. Both stay as they are.

That is why two files are an error here and not Compose's pick. A baseline
exists so that `check` passes on it. A config written from the file Compose
would pick leaves `check` reporting the other, which is the mismatch the
2026-09-24 amendment above removed. One config covering both was considered
and not taken: suppressions are keyed by service name, so a service with the
same name in both files would share them without the config showing it
([#1419](https://github.com/tmatens/compose-lint/issues/1419) records a way to
scope a suppression to a project).

The single-project scope, the per-service encoding and the write contract are
unchanged.
