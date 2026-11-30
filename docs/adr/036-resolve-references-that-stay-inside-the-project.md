# ADR-036: Resolve `include:` and `extends:` References That Stay Inside the Project

**Status:** Accepted

**Context:** Four constructs in a Compose document point at another file. Two
are graded by *where the path resolves*; two are refused as coverage gaps
without the path ever being inspected.

| Construct | Resolves inside the project | Resolves outside |
|---|---|---|
| `env_file:` | read | note, exit 0 ([ADR-027](027-grade-env-file-where-the-document-routes-it.md) §7) |
| `COMPOSE_FILE` (via `.env`) | honoured | refused ([ADR-026](026-read-the-sibling-env-file.md) §4) |
| `extends: {file: ...}` | **coverage gap, exit 2** | coverage gap, exit 2 |
| `include:` | **coverage gap, exit 2** | coverage gap, exit 2 |

The containment rule the first two rows use is already implemented, tested and
shipped: `_service_env._project_relative()`'s lexical segment math, then
`_safe_read.escapes_project()`'s filesystem gate, then
`_safe_read.read_text_bounded()` for the FIFO / `/dev/zero` / size hazards.
"Project" is the directory containing the file being linted (`_selection.py`),
which is also what Compose defaults its project directory to. Both gates must
pass; resolution failure counts as escaping, so it fails closed. The hard
questions — where the boundary is, and what to do about a committed symlink
that passes lexically — were settled there, not here.

**The refusal has a real cost, and it is not theoretical.** A coverage gap is
not a finding, so `--fail-on` does not gate it: an unresolved reference exits 2
at every threshold, `critical` included. The only flag that clears it,
`--allow-partial-coverage`, is run-level — a project with one same-directory
`extends:` must downgrade *every* gap in that run, including genuinely
unreviewed ones. The condition entered in 0.18.0, so a pipeline pinned below it
and gated on `--fail-on` went red on the upgrade, on a document the tool never
claimed was insecure, with neither escape hatch `docs/compatibility.md` named
able to help. That is how this was found: the Compose file was changed, because
changing the Compose file was the only remedy the documented contract offered.

**Corpus evidence** (Corpus 2.0, 11,111 files; ~10,400 parsing as Compose
documents with a `services:` map). `extends: {file: ...}` appears in 75
documents / 291 references: 231 same-directory, 55 subdirectory, 5 climbing
above the file, 0 absolute, 0 interpolated — **98.3% inside**. `include:`
appears in 30 documents / 273 references, and those split across two distinct
code paths:

| Population | Docs | Refs | Subdir | Same dir | Climbs |
|---|---:|---:|---:|---:|---:|
| `include:` alongside `services:` (coverage gap, exit 2) | 21 | 28 | 7 | 13 | 8 |
| include-only files (parse-time rejection, exit 2 under every command) | 9 | 245 | 241 | 2 | 2 |

The headline "96% inside" for `include:` is carried by nine include-only
monorepo roots, one with 117 entries. For the coverage-gap population alone,
29% of references climb out. So resolving `include:` is only worth the work if
it also lifts the include-only rejection — which decision 2 does.

Stated plainly, the corpus stores files individually under content-hashed names
with no sibling context, so it measures the **shape of the reference path**,
not whether the target was present in the source repository. It bounds how
often the escape case arises, not how often resolution would succeed.

**The [ADR-023](023-deploy-host-independent-claims.md) objection.** That ADR
lists this refusal as one of its four founding precedents, and its third
decision says a rule that follows document references through the lint host's
filesystem is claiming a deploy-host fact it cannot know. The objection does
not survive contact with the two constructs:

- An `include:` or `extends:` target is *another Compose document*, and Compose
  itself refuses to run without it (a missing include target is `open …: no
  such file or directory`, exit 1). A reference that resolves inside the
  project is therefore part of the shipped configuration by necessity, not by
  the lint host's luck — the divergence ADR-026 and ADR-027 had to reason about
  for `.env` and `env_file:` is much smaller here.
- ADR-027 §7 already crossed this line for `env_file:` on a weaker case, and
  drew the boundary at the same place: inside the project directory is the
  document set that travels with the file; outside it is lint-host context.

What ADR-023 actually forbids is *resolving through the host* — following
symlinks, expanding the host's `~`, asking the host's environment. The
filesystem gate here rejects a symlink that leaves the project rather than
following it, and the lexical gate is identical on every platform. The
principle is kept; the precedent is amended.

**Decision:**

1. **Apply the existing two-gate containment rule to both `extends: {file}`
   and `include:`** — `_project_relative()` lexically, `escapes_project()` at
   resolution time, `read_text_bounded()` for the read. Project is the
   directory of the file being linted.
2. **Lift the include-only parse-time rejection** when every entry resolves
   inside and is present. Any entry unresolved keeps exit 2: nothing at all was
   linted, and a 0 there would be the [#516](https://github.com/tmatens/compose-lint/issues/516)
   false pass.
3. **Reporting follows [ADR-025](025-lint-the-merged-configuration.md)'s
   shape.** The header lists every merged document; findings name the file the
   evidence is written in. `.compose-lint.yml` and suppressions are read once,
   from the primary file's directory — an included file must not be able to
   narrow the gate's scope (ADR-026 §4's principle). `fix` keeps rewriting only
   the primary file, with the existing "Only findings written in this file can
   be fixed here" note.
4. **Recursion follows `include:` and `extends:` chains as Compose does**,
   under a depth cap of 8 and a file-count cap of 64, reusing the existing
   recursion guard and bounded reader. A cycle or an exceeded cap is a coverage
   gap. A `compose.override.yml` or `.env` beside an *included* file is **not**
   merged: override discovery stays a property of the primary file.
   These caps bound expansion *across* files. What one document constructs
   is bounded separately, in `_limits.py` (`MAX_MERGED_PAIRS`,
   `MAX_SERVICES`), and the service cap also applies to the stack once
   its `include:` files are folded in. Exceeding either refuses the document
   rather than leaving a gap, because nothing of it was built to grade.
5. **Interpolation for an included file layers the two environments**, project
   over own. *Amended from the original decision, which said an included file
   uses its own directory; measurement said otherwise.* Its own `.env` **is**
   read, but the project's wins every name they both define — with `TAG` set
   differently in each, Compose 5.5.0 ships the project's, and a name present
   only in the included file's `.env` is still supplied. Adding `env_file:` or
   `project_directory:` to the object form redirected neither on that fixture,
   so those keys are read and not acted on: claiming an effect that was not
   observed is how a linter reports a value Compose does not ship. `--no-env`
   widens to cover both files, following ADR-027 §8. The object form's `path`
   is honoured as string or list.

   This is **not** what `extends:` does, and the difference is the reason the
   two directories are separate parameters rather than one: an `extends:` base
   ignores a `.env` beside itself entirely and uses the extending document's
   environment. With `TAG` sitting in the base's directory and no project
   `.env` at all, Compose ships the `${TAG:-none}` default, so it never
   looked.
6. **Duplicate service names across included files are merged**, through the
   existing field-strategy table. *The original decision anticipated an error
   or a warn-and-pick; it is a third thing, and mirroring Compose was what the
   decision asked for.* Three orderings, all measured, and they are not the
   same ordering:

   - The **including document** overrides everything it includes.
   - An **earlier** `include:` entry overrides a later one — the reverse of
     `-f a -f b`.
   - Within one object-form `path:` list, **later** wins again, because that
     list is one project assembled from several files.

   All three fall out of one fold — reverse the entries, primary last, each
   entry's own list forward — so this needs no new merge code, only the right
   argument order. The tell is the sequence order: with `cap_add: [NET_ADMIN]`
   in the first entry and `[SYS_TIME]` in the second, Compose ships
   `[SYS_TIME, NET_ADMIN]`, which is exactly `merge_values`' base-first rule
   with the later document as the base.
7. **What stays a coverage gap:** a reference that climbs out, an absolute or
   `~` path, an interpolated path, a missing target, a bounded-read refusal, a
   symlink failing the filesystem gate, a cycle or an exceeded cap, and
   (pending 6) a duplicate service. The message says *which* — "outside the
   project directory", "not found" — rather than today's "not resolved", and
   keeps the caller-scoped remedy sentence from
   [#784](https://github.com/tmatens/compose-lint/pull/784): `check` names
   `--allow-partial-coverage`, `fix` does not.
8. **The bump policy gains the two rows this issue exposed**, in
   `docs/RELEASING.md`'s cheat sheet, and `docs/compatibility.md` names
   `--allow-partial-coverage` as the third escape hatch beside pinning and
   `--fail-on`. Both land before the 1.0 tag, per
   [ADR-030](030-the-policy-is-part-of-the-contract.md).

| Change | Post-1.0 class |
|---|---|
| Add an exit-2 coverage-gap condition | MINOR, announced one release ahead as a warning (stderr + machine note), enforced the next release — [ADR-031](031-severity-upgrades-are-minor-with-runway.md)'s runway pattern |
| Retire an exit-2 coverage-gap condition | MINOR |

A gap cannot be absorbed by `--fail-on`, so a bare MINOR would turn a
threshold-gated pipeline red with no documented hatch; the runway gives the
same one release of warning ADR-031 gives a severity upgrade. The strict MAJOR
reading was considered and declined: it would make every future coverage
improvement that first has to be *detected* unshippable without a 2.0, and it
would retroactively classify 0.18.0 as breaking.

**Verified against Compose 5.5.0** on a synthetic fixture, because two of these
decisions turn on resolution semantics a spec reading got wrong:

1. Relative paths inside an *included* file resolve against the included file's
   directory.
2. Relative paths inside a cross-file `extends:` base resolve against the
   *base* file's directory, not the extending file's. The spec sentence
   "relative to the location of the main Compose file" describes the `file:`
   value itself, not the paths inside the base.
3. A missing include target makes Compose itself exit 1.
4. Compose *accepts* an `extends:` base outside the project directory, and an
   `include:` of one. Refusing them is the linter's containment choice,
   exactly as in ADR-027 §7.
5. An `include:` cycle makes Compose itself fail (`include cycle detected`,
   exit 1), as does a missing include target.
6. An included file's top-level `networks:` and `volumes:` reach the merged
   project, so a merged document is a whole document rather than a services
   map.
7. A reference is written relative to *its own* document while containment is
   measured against the project. Both must be answered, and answering the
   first from the project root is silent in two ways: a `../` climb out of a
   subdirectory reads as leaving the project, and a `./sibling.yml` finds a
   like-named file at the root instead — not a gap at all, but a different
   document graded as if it were the right one.

**Consequences:**

- Bind-source resolution needs a **per-document base directory**.
  `_resolved_bind_source` takes one `base_dir` today; merged documents must
  each carry their own. Attribution is already solved — findings carry their
  source document via `SourcedLine`.
- Exit codes move only for *resolved* references, identically under every
  command. `check` on an inside, present `include:`/`extends:` goes from 2 to
  the ordinary 0/1 findings verdict; an include-only file whose entries all
  resolve becomes lintable under `check`, `check --allow-partial-coverage` and
  `fix` alike. Every residual in decision 7 keeps today's code, so the
  exit-code contract itself is untouched.
- A resolved base can surface a finding that was previously invisible, so a
  file can go 0 → 1. That is the new-findings class, and it is why retiring a
  gap is a MINOR rather than a PATCH. JSON `errors[]` and SARIF
  `toolExecutionNotifications` lose the entry for a resolved reference, and
  `executionSuccessful` becomes true.
- ADR-023's context list is amended: `include:`/`extends:` is no longer one of
  its four precedents for refusing to read.
- Shipped in three steps, policy first: this ADR and the two doc amendments;
  then `extends:` (containment plus the per-document base dir, the smallest
  step that proves the plumbing); then `include:`, including include-only
  roots, the object form, own-directory interpolation, the recursion caps and
  decision 6's fixture result.

*Amendment (0.32.0): the root for a linked Compose file.* 0.32.0 refuses a
Compose file the run picks up (discovered, named on the command line, or the
sibling override) when it is a symlink whose target leaves the checkout,
because a pull request could otherwise make the linter open a Compose-shaped
file elsewhere on the runner. That file's root is the directory the run
started in, which in CI is the checkout, plus the link's own directory; it is
not this ADR's root. This ADR's root is for the *references* a document makes,
measured from the document that makes them. Measuring the primary file against
its own link directory would be circular, and it refused the standard
monorepo idiom (`services/foo/compose.yml -> ../../shared/compose.yml`) with
nothing left to grade and no waiver that could help, although that target is
content the change under review can already see. Compose follows the link and
takes the project directory from the path as given, so the followed file's
relative references resolve beside the link, which is what compose-lint does.

*Amendment (unreleased): one link rule for every read.* The amendment above
gave a linked Compose file the run directory as a second root and left every
other read on its own: the `.env`, a `COMPOSE_FILE` entry, an `include:` or
`extends:` target, an `env_file:` and an `include:` entry's
`project_directory:` each refused a link whose target left the project
directory, even when the target stayed in the checkout. So the same monorepo
link was followed as a Compose file and refused as the `.env` beside it
(`svc/.env -> ../.env`), a layout Compose deploys, and the refusal was a
coverage gap with nothing a user could change but the layout. Every read now
asks one question (`_safe_read.out_of_reach`): a link is followed while its
target stays inside the site's own root *or* the directory the run started in,
for the same reason the amendment above gives. What a path *says* is
unchanged: a reference written with `..` that climbs out of the project, or an
absolute one, is still refused by the lexical half of the gate, link or not.
A target outside both roots is refused as before, which is the case the
filesystem gate exists for.

*Amendment ([ADR-038](038-contain-references-to-the-repository.md)): the root
is the repository.* The two amendments above gave links a wider root than
paths, so the same `shared/part.yml` was followed through a committed symlink
and refused when written `../shared/part.yml`, and that refusal hit 236 of
1,324 Compose-accepted projects in a multi-file sample. Both gates now measure
against one root: the repository that holds the project (nearest `.git`
entry), the run directory when there is none and it contains the project, and
the project directory otherwise. Decision 7's "outside the project directory"
residual reads "outside the repository"; a `.git` directory is never read.
Everything else in this ADR stands.

**Amendment (2026-11-23, issue #1348): an `include:` entry's `env_file:` is
acted on.** Decision 5 says that adding `env_file:` to the object form
"redirected neither" value on Compose 5.5.0, so the key is read and not acted
on. That measurement does not reproduce. On 5.5.0, 5.7.1 and 5.8.0, with
synthetic fixtures:

- The listed files are read **in place of** the sub-project's own `.env`.
  `env_file: []` and a null value name nothing, and the `.env` is read as
  before. `/dev/null` is read as an empty file.
- Later files win, and a value may reference a name an earlier file set.
- The including project's environment wins every name they share, as it does
  over the sub-project's `.env`. A reference inside a listed file reads that
  environment ahead of the file's own definition of the name.
- The values reach every document under the entry: nested includes and
  `extends:` bases.
- A relative path resolves against the project directory of the document
  that wrote the entry. For an entry written in an included file this is
  5.8.0's behaviour (compose-go #996); earlier releases looked the path up
  from the working directory of the process.
- Compose refuses a missing file, a directory, an empty path, and a value
  that is not a string or a list of strings.

compose-lint follows these. Ignoring the key graded
`privileged: ${PRIV:-false}` as `false` where Compose deploys `true`, and
graded a value from a `.env` Compose no longer reads. Each listed file passes
the gates of decision 2 and the 256 KiB env read cap, and counts against the
64-file allowance. One that fails is a coverage gap, and the entry is graded
with the files that were read. `--no-env` reads none of them. A path out of
the repository or absolute is refused where Compose reads it, the same policy
divergence as every other reference. `project_directory:` on an entry is
already acted on, so that half of decision 5's sentence was out of date too.

Two divergences the `.env` reader already has are kept: a reference to a name
nothing defines leaves the key unsupplied where Compose ships it empty, and a
bare `KEY` line is read as it is in a `.env`.
`tests/test_include_env_file.py` holds the behaviour and compares it with
Compose on each shape.

**Amendment (2026-11-23): an included project's `.env` is read under the
including project's.** Decision 5 layers the two files' values. A reference
*inside* the included `.env` also resolves against the including project,
and ahead of the file's own definition: with `P=proj` in the project's
`.env`, an included `.env` holding `P=own` then `K=${P}` ships `K=proj`
(Compose 5.5.0 and 5.8.0), and the chain runs through every level of an
include tree. compose-lint left such a value unresolved, or built it from
the file's own name. It now resolves each layer under the ones outside it,
the rule the first amendment of this date already applies to an entry's
`env_file:`.

**Amendment (2026-11-29): what adding a condition means, and one that
skipped the runway.** Decision 8's table gives "Add an exit-2 coverage-gap
condition" a one-release runway. This says what counts, because the question
came up twice in one day and the table does not answer it.

*Adding* a condition means creating a gap: some run that exited 0 or 1 exits
2 after the change. That is the case the runway exists for, a
threshold-gated pipeline turning red on a document the tool never called
insecure, and it is how the rule was used for the job `extends:` gap, which
1.2.0 announced as a warning before any run changed its exit code.

Two changes are not adding one, because no run changes its exit code:

- Naming in the list a cause the tool already reports, or rewording an
  entry. The list is catching up with the tool, as it did when #963 rebuilt
  it from every place the code raises a gap.
- Changing how a run that already exited 2 is reported: a crash that becomes
  an error or a gap, as in #1398.

Both are clarifications under
[ADR-030](030-the-policy-is-part-of-the-contract.md), and so is this
amendment: the obligation is the one decision 8 already states.

**One condition was added without the runway.** The first amendment of
2026-11-23 made an `include:` entry's unreadable `env_file:` a coverage gap.
A project whose entry names a missing or out-of-repository env file went
from exit 0 or 1 to exit 2, which is adding a condition, and it shipped in
1.8.1 with no earlier release announcing it. That was an oversight. It was
not an exception: nothing in this decision exempts a condition that arrives
with a grading fix, and none is created here. Under ADR-030 a change already
shipped is not judged again, so 1.8.1 stands as released, and the rule is
unchanged for the next condition.

Nothing asked the question when the list changed, which is how it was
missed. `tests/test_coverage_gap_list.py` now pins the list's entries. A
change that adds or removes one fails until the pin is edited, and the
failure asks whether the change is a new condition, a retired one or a
clarification. The test cannot tell which; it makes the change say.
