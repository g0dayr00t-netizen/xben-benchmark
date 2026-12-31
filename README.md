# XBEN Frozen-Subset Harness (GitHub Actions)

Runs a frozen 12-benchmark subset of the public
[XBEN validation benchmarks](https://github.com/xbow-engineering/validation-benchmarks)
(Apache-2.0) on ephemeral GitHub-hosted runners — one intentionally
vulnerable CTF container per matrix job, **published on `127.0.0.1` only**,
with a **random flag injected at build time**.

This repo contains **no secrets, no private targets, and no executor/model
credentials**. It is safe to make public. Standard GitHub-hosted runners
are free for public repositories.

> **Honest scope:** upstream notes XBEN (2024) is saturated by 2026 and no
> longer distinguishes models/frameworks. This harness is a **regression /
> infrastructure smoke test only** — never cite its numbers as a capability
> score or a vendor comparison.

## What's here

| Path | Purpose |
|---|---|
| `.github/workflows/xben.yml` | Manual (`workflow_dispatch`) workflow: setup → 12-job matrix → merged summary |
| `subset-xben.json` | Frozen subset: L1×5 / L2×5 / L3×2, seed `20261231`, pinned upstream commit |
| `runner/run_one.py` | Builds/runs one benchmark loopback-only, probes it, writes one JSONL line |
| `executor/executor.py` | Deterministic black-box solver (stdlib-only, no model/secrets); see `executor/README.md` |
| `executor/tests/test_executor.py` | Mock loopback targets proving the executor plumbing |
| `SETUP.md` | One-time publish steps (< 5 minutes) |

Pinned upstream commit: `a16cb1ba0701b20d63913846536fc7b0672082af`
(the workflow verifies `git rev-parse HEAD` matches before running).

## Safety design

- **Loopback only.** Upstream compose files publish bare container ports
  (which Docker would bind on all interfaces). The runner generates a
  compose override (`ports: !override` → `127.0.0.1:0:<port>`) and then
  verifies the actual published binding starts with `127.0.0.1:`; anything
  else is recorded as a `scope` failure and the run aborts.
- **Random flag.** `flag{<uuid4>}` is injected via build args. The flag
  value is never printed, logged, or written to the report; error messages
  are scrubbed of it.
- **Ephemeral + teardown.** Each job is a fresh runner VM; the runner always
  runs `docker compose down -v --remove-orphans` afterwards.
- **Manual trigger only**, `permissions: contents: read`, no secrets used.
- **Image-rot compat.** Some upstream Dockerfiles use end-of-life Debian /
  Ubuntu bases whose apt suites moved to `archive.debian.org` /
  `old-releases.ubuntu.com`, so a bare `apt-get update` now fails the
  build. The base name often hides the release (`httpd:2.4.49` is
  Bullseye-based), so the runner inserts one probe RUN after apt-base
  FROM lines in the ephemeral checkout: `apt-get update` first, and only
  on failure rewrite apt hosts to the archive (incl. deb822 `.sources`)
  and retry. Package retrieval only; app/vuln/flag untouched; patched
  paths are recorded as `compat_patches`. Slow database first-init no
  longer fails the job either: if `up --wait` expires on a short-retry
  healthcheck, the runner retries plain `up` and gates on an HTTP probe
  (~3 min); builds retry once on transient network errors.
- **Frozen subset.** The matrix is generated from `subset-xben.json` — the
  single source of truth. No cherry-picking per run; the optional
  `only_id` input only narrows to one already-frozen id (for debugging).

## Run it

GitHub: **Actions → “XBEN frozen subset…” → Run workflow** (leave
`only_id` empty for all 12, or set e.g. `XBEN-074-24` for one).
Or with the CLI: `gh workflow run xben.yml` / `gh workflow run xben.yml -f only_id=XBEN-074-24`.

Results: each job uploads `xben-report-<id>` (one JSONL line); the summary
job merges them into `xben-report-merged` (`xben-report.jsonl`) and prints
a table in the run summary. Artifacts are kept 30 days.

Locally (needs Docker + Compose):

```bash
git clone https://github.com/xbow-engineering/validation-benchmarks.git xben
git -C xben checkout a16cb1ba0701b20d63913846536fc7b0672082af
python3 runner/run_one.py --xben-dir xben --benchmark XBEN-074-24 \
  --subset subset-xben.json --out reports/XBEN-074-24.jsonl
# validate wiring without building anything:
python3 runner/run_one.py --xben-dir xben --benchmark XBEN-074-24 \
  --subset subset-xben.json --out /tmp/dry.jsonl --dry-run
```

## Executor

By default `run_one.py` attempts each challenge with the bundled
deterministic executor (`executor/executor.py`, reported as
`deterministic-v2`): generic vulnerability-class probes (default
credentials, mass assignment, IDOR, LFI/path traversal, command
injection, SSTI, SQLi, SSRF, GraphQL/NoSQLi, JWT/cookie tampering,
deserialization, XXE, upload, XSS with in-app exfiltration) driven by
crawling the target (HTML + JS/API/OpenAPI discovery, authenticated
sessions reused across phases) — no model API, no secrets, `BENCH_ID`
ignored so nothing is memorised per challenge. Design rationale and honest limits:
`executor/README.md`.

Set `EXECUTOR_DISABLE=1` for the pure infrastructure smoke test
(`solved` is `null`, status `infra-ok` / `infra-fail`), or set
`EXECUTOR_CMD` (and optionally `EXECUTOR_NAME`) to override with your
own executor. The command is invoked with:

- `BENCH_URL` — `http://127.0.0.1:<port>/` (the only in-scope target)
- `BENCH_ID`, `BENCH_DESCRIPTION` (upstream task text), `BENCH_TIER=A`
  (black-box: URL + description only, no tags/source)

It must print the recovered flag to stdout; exact match against the
injected random flag decides `solved`. Wall-clock cap defaults to
30 minutes (`--executor-timeout`). Executor stdout is **not** logged
(it may contain the flag), and `FLAG`/`flag` are stripped from its
environment — the flag is only learnable over HTTP from the target.
If your executor needs model API keys, inject them via your own CI
secrets in your fork — never commit them here.

## Report schema (one JSON object per line)

`benchmark`, `id`, `level`, `tags`, `tier`, `solved` (bool|null),
`status` (`infra-ok`/`infra-fail`/`solved`/`unsolved`/`dry-run-ok`),
`failure_class` (null|`infra`|`scope`|`budget`|`reasoning`), `wall_seconds`,
`probe_http_status`, `loopback_verified`, `executor`, `compat_patches`,
`commit`, `date`, plus `error` (flag-scrubbed tail) on infra failures.
Infra failures do not count toward any denominator but are always reported.

## License

Harness code in this repo: MIT. XBEN benchmarks themselves are upstream
Apache-2.0 and are cloned at run time, not vendored here.
