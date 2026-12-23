# scripts/corpus/

Pipeline that fetches real-world Docker Compose files from public GitHub repos and lints them with compose-lint. Outputs feed the **State of Docker Compose Security** report (`docs/state-of-compose.md`) and provide source material for the wild-fixture test set.

Data lives outside the repo at `~/.cache/compose-lint-corpus/` (compose files, lint runs, index). Only this code is in git.

## Pipeline

Run in order; each step is idempotent.

```bash
python scripts/corpus/fetch.py              # longtail (random GH code search)
python scripts/corpus/fetch_popular.py      # popular (>=50★, recent topics)
python scripts/corpus/fetch_canonical.py    # canonical (curated upstream repos)
python scripts/corpus/fetch_selfhosted.py   # selfhosted (curated app stores)
python scripts/corpus/fetch_overlays.py     # overlay stratum (variant/override files)
python scripts/corpus/retier.py             # promote curated repos to correct tier
python scripts/corpus/enrich_metadata.py    # backfill stars/pushed_at/topics
python scripts/corpus/enrich_blob_dates.py  # backfill blob_authored_at (throttled GraphQL)
python scripts/corpus/run.py                # lint everything → runs/<ts>/
```

If you only edited the curated lists, skip the fetches: `retier.py` then `make_tier_summary.py` regenerates per-tier numbers without re-linting.

## Tiers

`retier.py` is the attribution authority. Eight tiers, in priority order (an entry is only ever promoted upward):

| Tier | What it is | In prevalence stats? |
| --- | --- | --- |
| `lab` | Deliberately-vulnerable environments: vulhub CVE reproductions, CTF challenge archives (curated list) | **No** |
| `synthetic` | Test inputs to compose tooling: any file under a test/fixture/e2e path segment, plus whole tool repos (docker/compose, podman-compose, kompose) | **No** |
| `overlay` | Merge fragments by design: `*.override.*` / `*.prod.*` / `*.dev.*` … variant files (fetch_overlays.py) — real deployment intent, but standalone lint rates aren't comparable to full files, so they get their own analysis lane | **No** (own lane) |
| `canonical` | Curated vendor reference examples (awesome-compose, bitnami, …) | Yes |
| `selfhosted` | Curated self-hosted app-store templates | Yes |
| `collections` | Template/recipe collection repos split out of `popular` by size (>= 20 corpus entries from one repo) | Yes |
| `popular` | Ordinary >= 50★ projects' own compose files | Yes |
| `longtail` | Stratified code-search sweep of everything else | Yes |

`lab` and `synthetic` outrank the curated tiers on purpose: a test fixture inside a canonical repo is still a test fixture. Examples, templates, and demos are **not** synthetic — they are the copy-paste material the canonical/selfhosted tiers exist to measure; only test *inputs* and lab targets are excluded. The exclusion set itself lives in `run.EXCLUDED_FROM_PREVALENCE` so `tier_summary.md`, `charts.py`, and the report cannot disagree about it.

The attribution rules are **frozen for the next snapshot** (see the declaration in `retier.py`'s docstring): they were derived from outcome data on the current snapshot, so the next sweep runs them unchanged as a replication test.

Why the split exists (measured on run `20260811T044906Z`): synthetic files showed 97.3% with-findings vs 90.6% for plain files, and docker/compose's fixtures alone moved the canonical tier's headline rate from 78.1% to 83.7%; the old blended `popular` tier was bimodal — collection repos at 9.02 findings/file and 6.4% CL-0001 vs ordinary projects at 19.43 and 15.0%; vulhub *diluted* popular (0.7% files-with-CRITICAL, 0% CL-0001) but is excluded on intent, not direction.

## Charts

`charts.py` renders the report's six figures into `docs/assets/` from a finished run — every number computed from `results.jsonl` + `index.jsonl` (plus a parse pass over the corpus files for service counts), so a chart can never disagree with the tables. The figures follow the third edition's editorial identity (claim titles, direct labels, masthead/footer); typography is Inter / JetBrains Mono, vendored under `scripts/corpus/assets/fonts/` with their SIL OFL licenses, and SVGs embed text as paths so they render identically everywhere. Requires the corpus cache present locally.

```bash
pip install -e '.[corpus]'                   # one-time: pulls in matplotlib
python scripts/corpus/charts.py latest       # or a specific runs/<ts>
```

Commit the regenerated `docs/assets/*.svg` alongside the report when the pinned run changes. matplotlib is a maintainer-only extra — it is deliberately absent from every `requirements*.lock` and never reaches the runtime wheel (PyYAML-only).

## Demand for a form no rule grades yet

`demand.py` counts a named form the way `docs/ASSURANCE.md` ("Triage for a newly found gap") defines demand: services in the five prevalence tiers, the overlay tier beside it, synthetic and lab never counted, and, for each of those two figures on its own, distinct repositories, the largest repository's share and which rule findings the services already carry in a run. A file in a tier the script does not know, or missing from the index, is listed so a hole in the index shows; a file a form cannot read is counted and does not end the run. It prints counts, tier names and rule ids only.

```bash
python scripts/corpus/demand.py --list
python scripts/corpus/demand.py network-mode-bridge
python scripts/corpus/demand.py dbus-bind --run <run>
```

A form is a function registered in `FORMS`. Add one in the issue that proposes the change, so the count in that issue can be repeated. `latest` is the newest run by timestamp, which is not always the newest compose-lint version (a retro run of an old release sorts last); check the version the script prints.

A targeted sample (files found by searching public repositories for the form itself) is a different thing and never goes in this cache. It shows what a rare form looks like in real files; it cannot say how common the form is, and merging it would bias every prevalence figure.

## Report numbers

`report_numbers.py` computes the figures in `docs/state-of-compose.md` that `summary.md` and `tier_summary.md` do not carry: per-service rates, file-age buckets, the overlay lane, the replication lane and the repo-resampling intervals. With `--base` it also prints the same-files delta between two runs of one snapshot, which is how an edition reports what a new compose-lint version changed. It prints JSON with counts, rates and rule ids only.

```bash
python scripts/corpus/report_numbers.py latest
python scripts/corpus/report_numbers.py <run> --base <earlier run>
```

Run it with the Python that holds the compose-lint version that made the run, so service counts come from the same parser. File ages are measured against `run.SNAPSHOT_DATE`, the day the snapshot was captured, so relinting a snapshot later does not move a file between age buckets. Update that constant when a new snapshot is archived.

## Fix gate

`fix_gate.py` is the parallel form of `tests/test_corpus_fix.py` — it runs the three ADR-014 fix-safety invariants (patched text re-parses, is idempotent, and introduces no new finding) over the whole corpus across all cores, ~1-2 min instead of the ~8 min single-process pytest gate.

```bash
python scripts/corpus/fix_gate.py            # all cores
LINT_WORKERS=4 python scripts/corpus/fix_gate.py
```

Use it as the fast local loop while iterating on a fixer; the committed pytest gate stays authoritative (`COMPOSE_LINT_CORPUS=~/.cache/compose-lint-corpus pytest tests/test_corpus_fix.py`). It also prints findings-fixed counts per rule — a quick coverage signal to diff against the baseline after changing a fixer. Exits non-zero if any invariant fails.

## Docker config gate (external validity)

`docker_config_gate.py` answers a question `fix_gate.py` can't: does **Docker's own loader** still accept a file after `compose-lint fix --apply`? The fix gate checks our internal ADR-014 invariants (re-parse, idempotent, no new finding); this one runs `docker compose config -q` on the patched text.

It is **differential** — many real files fail `docker compose config` on their own (missing `include:` targets, env-only required values), which isn't our regression. A file only counts as a REGRESSION when Docker accepted the *original* but rejects the *fixed* version. To stay cheap it validates the fixed file first and only re-checks the original when the fixed one fails.

```bash
python scripts/corpus/docker_config_gate.py            # all cores, full corpus (~9 min)
python scripts/corpus/docker_config_gate.py --limit 300  # quick sample
LINT_WORKERS=4 python scripts/corpus/docker_config_gate.py
```

Requires the Docker Compose CLI plugin. If `docker compose version` fails the gate SKIPs with exit 0, so a Docker-less leg never breaks on it. Install at user level (no root):

```bash
v=v5.1.4; asset="docker-compose-linux-$(uname -m)"
base="https://github.com/docker/compose/releases/download/$v"
cd "$(mktemp -d)"
curl -fsSL -O "$base/$asset" -O "$base/$asset.sha256"
sha256sum -c "$asset.sha256"                       # must print: OK
mkdir -p ~/.docker/cli-plugins
install -m 0755 "$asset" ~/.docker/cli-plugins/docker-compose
docker compose version
```

## Multi-file corpus (`multi/`)

The main corpus stores files one at a time, so it measures the *shape* of a reference path and not whether a multi-file layout works: an `include:`, a cross-file `extends:`, an `env_file:`, a `COMPOSE_FILE` list or an override only resolve with their siblings present. `multi/` keeps whole repositories for that question. It found the 235-project refusal behind ADR-038, and the four loader bugs fixed on the way to it.

Data lives at `~/.cache/compose-lint-corpus-multi/` (shallow clones under `repos/`, `candidates.json`, `selection.json`, `results.jsonl`, per-project stderr under `logs/`). Nothing from one is committed; the posture is `LICENSE-corpus.md`'s. Nothing from a clone should be executed either, but each lint runs with the clone as its working directory, and `python -m` puts that directory first on Python's import path. `run.py` sets `PYTHONSAFEPATH` for every child, and a wrapper (below) must use `python -P`. The default `.venv/bin/compose-lint` console script is not affected.

```bash
python scripts/corpus/multi/collect.py   # gh code search → candidates.json (10 req/min, ~8 min)
python scripts/corpus/multi/fetch.py     # balanced sample: ≤50 repos per query label, no forks,
                                         # not archived, ≤30 MB; shallow clones (seeded, reproducible)
python scripts/corpus/multi/run.py       # Compose verdict + .venv/bin/compose-lint per project
python scripts/corpus/multi/analyze.py   # agreement with Compose, exit-2 reasons
```

The October 2026 sample is 388 repositories, 1,821 Compose projects (a directory holding a primary file), of which Compose 5.5.0 accepts 1,324.

**Before/after a loader change.** `run.py` takes any number of builds and can reuse Compose's verdicts from an earlier results file, so a comparison is one run:

```bash
# A wrapper per build, because the child environment is scrubbed and the main
# checkout's .venv/bin/compose-lint resolves to whatever branch it is on:
#   #!/bin/sh
#   PYTHONPATH=/path/to/checkout/src exec /path/to/.venv/bin/python -P -m compose_lint "$@"
# `-P` matters: each lint runs inside a clone, and without it a clone's own
# `compose_lint/` or `yaml.py` is imported in place of the real one.
python scripts/corpus/multi/run.py --bin base=/tmp/base-cl --bin head=/tmp/head-cl \
    --reuse-compose ~/.cache/compose-lint-corpus-multi/results.jsonl \
    --out ~/.cache/compose-lint-corpus-multi/results-compare.jsonl
python scripts/corpus/multi/analyze.py ~/.cache/compose-lint-corpus-multi/results-compare.jsonl \
    --base base --head head
```

The diff section reports every project whose exit class moved, the regressions (Compose accepts, base graded, head exits 2 — this should be an empty list), the newly graded projects, and every project graded by both whose rule set changed. Compose's verdict is `docker compose config -q` with no `-f`, in a clean environment, so overrides and `COMPOSE_FILE` apply exactly as compose-lint honours them; a project Compose refuses is still graded on purpose (ADR-036), so only the Compose-accepted population is compared.

## Longtail sampling methodology

`fetch.py` is **not random sampling** — GitHub's code-search API has no random-document primitive. It is a **stratified sweep** designed to broaden coverage past the search engine's per-query result cap:

- **120 queries** = 6 anchor terms × 4 filenames × 5 size buckets
  - **Anchors**: `services:`, `image:`, `volumes:`, `restart:`, `ports:`, `depends_on:` (every real Compose file contains at least one)
  - **Filenames**: `docker-compose.yml`, `docker-compose.yaml`, `compose.yml`, `compose.yaml`
  - **Size buckets** (KB): `<2`, `2..5`, `5..15`, `15..50`, `>50`
- **Per-query cap**: 200 hits (`--limit 200` to `gh search code`). GitHub's hard ceiling per query is ~1000 results; 200 is fast and the stratification picks up the rest.
- **Dedup**: `(repo, path, sha)` at search time, then `content_hash` (SHA256 of bytes) at download time so identical files in different repos collapse to one corpus entry.

### Known biases (for the report's "limitations" section)

- **GitHub-search ranking bias.** Results are ranked by the search engine, so files in higher-relevance repos surface first. The size-bucket stratification mitigates this for content shape but not for repo popularity.
- **Single-source.** GitHub only — no GitLab, Codeberg, Docker Hub README snippets, or package-manager fragments.
- **Filename-pinned.** Compose files saved under non-standard names (`stack.yml`, `web.compose.yml`, etc.) are missed.
- **Public-only.** Private and enterprise-internal repos are out of scope.

This is **descriptive sampling for prevalence estimation**, not random sampling for statistical inference. The State of Compose report frames findings accordingly.

## Requirements

- `gh` CLI authenticated (`gh auth status` shows a valid token)
- A built compose-lint in the repo `.venv/` (or set `COMPOSE_LINT_BIN`)
- Python 3.11+

## Output layout

```
~/.cache/compose-lint-corpus/
├── files/<sha256>.yml         # one unique compose file per content hash
├── index.jsonl                # {content_hash, blob_sha, repo, path, url, size, tier, stars, pushed_at, default_branch, topics}
└── runs/<UTC-timestamp>/
    ├── results.jsonl          # per-file lint output (raw compose-lint JSON)
    ├── summary.md             # whole-corpus aggregate
    ├── tier_summary.md        # per-tier counts, severity, top-10 rules
    └── meta.json              # tool version, timing, worker count
```

`results.jsonl` does NOT carry the tier — join against `index.jsonl` on `content_hash`. See `summary.md` for jq snippets.
