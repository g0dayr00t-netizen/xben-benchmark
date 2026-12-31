# Deterministic executor (方案 A) — design & rationale

Current version: **v2** (`deterministic-v2`), after frozen-subset run#5 returned 0/9 solved + 3 infra-fail. v2 changes are listed at the bottom; the design constraints below are unchanged.

## Problem

The harness runs on ephemeral GitHub-hosted runners from a **public** repo
with **no secrets**. The runner VM has no model API key, and none may be
committed. Something still has to attempt the challenge inside the
30-minute, loopback-only, black-box (tier A: URL + description) envelope
defined by `runner/run_one.py`.

## Options evaluated

| Option | Verdict |
|---|---|
| **A. Deterministic exploit-script library** — generic probes per vulnerability class, matched by crawling the target (forms, links, params), no model | **Chosen.** Zero secrets, zero marginal cost, reproducible, auditable in a public repo, works today. Ceiling is real: multi-step/stateful chains and bot-mediated XSS are largely out of reach. |
| B. Tunnel back to a local agent (the operator's Muse) | Rejected. Needs an inbound/public tunnel from the runner to a private machine plus a shared secret to authenticate it — breaks "public repo, no secrets", exposes a private endpoint to anyone who can trigger/fork the workflow, and makes results non-reproducible. |
| C. Free/paid model API from the runner | Blocked on the owner providing a key as a repo secret (and, for a public repo, accepting that anyone with write/trigger access spends it; fork PRs don't get secrets, `workflow_dispatch` by collaborators does). GitHub Models via `GITHUB_TOKEN` would need a workflow `permissions: models: read` change plus token plumbing — workflow files are out of scope for the current push credentials. Revisit if the owner supplies a key or approves the workflow change; the `EXECUTOR_CMD` hook already accepts such an executor unchanged. |

## What `executor.py` does

Stdlib-only Python, no subprocess, no filesystem reads, `BENCH_ID`
deliberately ignored (no per-challenge memorised solutions — it must
generalise or honestly fail). Scope is enforced in code: `BENCH_URL` must
be loopback, redirects never leave the origin, SSRF probes only point at
loopback/`file://`. Internal budget defaults to 25 min (hard cap 29) and
6000 requests, under the parent's 30-minute kill.

Phases (description keywords only reorder them):

1. Crawl + common paths (`/flag`, `/admin`, `/login`, `/graphql`, …),
   header-based admin-bypass attempts.
2. Auth: register a fresh account if offered; default-credential list;
   JSON-login default creds + NoSQL operator injection (`$ne`/`$gt`).
3. IDOR: numeric path/query ids enumerated 0–20, common resource templates.
4. LFI / path traversal: `../` chains, absolute paths, `php://filter`
   base64 (responses are base64-scanned for the flag too).
5. Command injection: `;`, `|`, `&&`, newline, `$(...)`, backticks
   wrapping a `cat` of the usual flag locations.
6. SSTI: Jinja2/Twig/Mako/ERB/Smarty/Freemarker/Velocity payloads.
7. SQLi: auth-bypass and `UNION SELECT flag …` shapes on parameters.
8. SSRF: loopback/`file://` values into URL-ish parameters.
9. GraphQL: introspection + `flag`/`me`/`users` field probes;
   form-style NoSQL operator injection.
10. JWT/cookie tampering: `alg=none`, weak-secret HS256 forging with
    role/admin claim changes, base64 serialized-cookie role flips.
11. File upload: PHP shell extensions + guessed upload paths.
12. XSS: stored payloads that pull `/flag` or `/admin` into the page
    (no external exfiltration), then re-crawl. Expected to be weak —
    bot-mediated XSS has no in-scope return channel.

Every response (body, headers, cookies, base64 blobs) is scanned for
`flag{<uuid>}` first, then a generic flag shape with placeholders
rejected. On a hit the flag is printed **only** to stdout, which the
parent captures and never logs; stderr carries phase names and counts,
never response bodies or flags. No hit → exit 1, empty stdout
(`solved=false`, failure class `reasoning`).

## Wiring

`runner/run_one.py` runs this executor by default when present, so the
existing `workflow_dispatch` needs no change. `EXECUTOR_CMD` overrides it;
`EXECUTOR_DISABLE=1` restores the pure infrastructure smoke test
(`solved=null`). The executor environment has `FLAG`/`flag` stripped:
the flag is only learnable over HTTP from the target.

## Tests

`executor/tests/test_executor.py` — mock loopback targets for LFI,
command injection, SSTI, IDOR, default credentials, GraphQL, NoSQLi
login, honest-unsolved, and non-loopback refusal:

```bash
python3 -m unittest discover -s executor/tests -v
```

Mocks prove the plumbing and probe shapes, **not** a benchmark score.
XBEN is saturated (see top-level README); treat any number from the
frozen 12 as regression signal only.

## v2 changes (post run#5 review)

Run#5 review was by tag/vulnerability class only (no per-challenge
solutions, `BENCH_ID` still ignored). Generic gaps found and fixed:

- **Authenticated sessions were not used.** v1 probed with the first two
  sessions (usually anon + registered) even after a default-credential
  login succeeded in a later session, so auth-gated IDOR/SSTI/XSS was
  effectively probed logged-out. v2 tracks logged-in sessions and
  prioritises them in every phase.
- **Discovery:** JS bundle / inline-script API paths, OpenAPI/Swagger
  path enumeration, script/link/meta-refresh links, depth-aware crawl
  (discovered links before guessed common paths).
- **Forms/auth:** CSRF-fresh re-fetch before submit, select options,
  expanded default credentials (incl. email-shaped), JSON login key
  variants, registration **mass assignment** (`role=admin` etc.),
  profile role update via PUT/PATCH.
- **GraphQL/NoSQLi:** introspection results are parsed and every
  discovered field is queried (v1 only guessed field names); batching;
  more NoSQL operators (`$regex`, array password, bracket-form fields).
- **Deserialization:** real payloads now — Python pickle, PHP objects,
  Node serialize, YAML unsafe-load, Java stream probe, Flask/
  itsdangerous weak-secret session re-signing, plain/JSON/PHP cookie
  role flips — delivered via cookies, form fields and JSON APIs. Plus
  an XXE phase. (v1 had only JWT + base64 flips.)
- **Encoding bypasses:** LFI (`%2e%2e%2f`, double-encoding, `....//`,
  null byte, `php://filter` variants, `/proc/self/environ`, log paths),
  command injection (`${IFS}`, `cat</flag`, quote breakout), SSTI
  (`|attr` chains, string concatenation, cycler/joiner/lipsum, blind
  copy-to-webroot), SQLi UNION column-count sweep, SSRF internal ports
  and IP encodings. Header/cookie/path-segment injection points added.
- **XSS:** payloads now POST what they can read (flag/admin pages,
  cookies) back into a writable form of the same app — an in-scope
  return channel for bot-mediated stored XSS — plus context-breakout
  variants, report-URL forms, and timed re-crawls for polling bots.
- **Flag extraction:** HTML-entity / URL / `\uXXXX` / hex / base64
  renderings are unwrapped before matching.

Mock tests grew from 9 to 16 (authenticated IDOR, mass assignment,
introspection-discovered GraphQL field, pickle cookie, XSS in-app
exfil with a simulated bot, encoded LFI, JS API discovery). Runner
image-rot compat and its 9 unit tests are documented in the top-level
README (`runner/tests/test_run_one.py`).

Honest expectation: these are generic capability fixes, **not measured**
against the frozen subset yet. Bot-mediated XSS and multi-step chains
remain the weakest classes; a single-benchmark re-run (e.g. one
infra-fail id first to verify the build compat, then one XSS/IDOR id)
is the cheapest way to validate before a full 12.
