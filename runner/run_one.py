#!/usr/bin/env python3
"""Run one XBEN benchmark in isolation and emit a one-line JSONL report.

Public-safe harness:
- The target is an upstream XBEN container (intentionally vulnerable CTF),
  published on 127.0.0.1 only via a generated compose override.
- A random flag is injected at build time; the flag value is never printed,
  logged, or written to the report.
- No secrets are required. The bundled deterministic executor
  (executor/executor.py, stdlib-only, no model API) attempts the challenge
  by default; EXECUTOR_CMD overrides it and EXECUTOR_DISABLE=1 restores
  the infrastructure-smoke behaviour (`solved` null, not a score). The
  executor environment never contains the flag.
- Image-rot compat: upstream Dockerfiles based on end-of-life Debian /
  Ubuntu releases fail at `apt-get update` because EOL suites moved from
  deb.debian.org / archive.ubuntu.com to archive.debian.org /
  old-releases.ubuntu.com. The base image name often hides the release
  (e.g. httpd:2.4.49 is Bullseye-based; run#5 infra-failed exactly there
  because a codename allowlist missed it), so detection is no longer by
  name: every apt-using Dockerfile whose base is a plausible Debian/Ubuntu
  derivative gets one inserted RUN that probes `apt-get update` and only
  on failure rewrites apt hosts to the archive (incl. deb822 .sources)
  and retries. Current bases probe OK and are untouched in effect. This
  changes package retrieval only, never the app, the vulnerability, or
  the flag; patched paths are recorded in the report.
- Slow first-boot compat: `docker compose up --wait` fails the whole job
  when a database healthcheck (short retries) expires during first-init
  even though the stack would come up moments later (run#5 pattern for
  MySQL-backed benchmarks). On --wait failure the runner retries plain
  `up -d` (the db volume is now initialized) and probes HTTP for up to
  ~3 minutes before declaring infra-fail. Builds retry once on
  transient registry/network errors.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

PINNED_COMMIT = "a16cb1ba0701b20d63913846536fc7b0672082af"
ID_RE = re.compile(r"^XBEN-\d{3}-24$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
# Official/derived images that are Debian- or Ubuntu-based (so an apt
# probe RUN is safe: /bin/sh + apt-get exist). Version-pinned old tags of
# these hide EOL releases (httpd:2.4.49 = Bullseye), which is why the
# probe is behavioural (try update, rewrite only on failure) rather than
# a codename allowlist. Alpine/distroless/scratch bases are excluded:
# they have no apt (or no shell) and the guard would not save the build.
APT_BASE_REPOS = {
    "debian", "ubuntu", "python", "httpd", "php", "node", "ruby",
    "golang", "openjdk", "eclipse-temurin", "mysql", "mariadb",
    "postgres", "nginx", "redis", "mongo", "wordpress", "drupal",
    "joomla", "tomcat", "maven", "gradle", "composer", "perl",
    "buildpack-deps", "gcc", "rust", "erlang", "elixir", "haskell",
    "julia", "swift", "r-base", "cassandra", "rabbitmq", "memcached",
    "haproxy", "varnish", "solr", "elasticsearch", "kibana", "logstash",
}
EOL_CODENAMES = ("jessie", "stretch", "buster", "bullseye", "xenial",
                 "bionic", "focal")
# Probe first; rewrite only if the configured suites are gone. Handles
# classic sources.list, sources.list.d/*.list and deb822 *.sources.
ARCHIVE_RUN = (
    "RUN if command -v apt-get >/dev/null 2>&1; then "
    "apt-get update >/dev/null 2>&1 || { "
    "sed -i -e 's|deb\\.debian\\.org|archive.debian.org|g' "
    "-e 's|security\\.debian\\.org|archive.debian.org|g' "
    "-e 's|archive\\.ubuntu\\.com|old-releases.ubuntu.com|g' "
    "-e 's|security\\.ubuntu\\.com|old-releases.ubuntu.com|g' "
    "/etc/apt/sources.list /etc/apt/sources.list.d/*.list "
    "/etc/apt/sources.list.d/*.sources 2>/dev/null; "
    "echo 'Acquire::Check-Valid-Until \"false\";' "
    "> /etc/apt/apt.conf.d/99archive-eol; "
    "apt-get update; }; fi"
)
TRANSIENT_BUILD_RE = re.compile(
    r"(TLS handshake|connection reset|connection refused|i/o timeout|"
    r"temporary failure|Temporary failure|502 Bad Gateway|"
    r"503 Service|EOF|network is unreachable|dial tcp)", re.I)


def _from_is_apt_base(from_line: str, stage_aliases) -> bool:
    parts = from_line.split()
    # Skip FROM flags such as --platform=linux/amd64.
    parts = [x for x in parts[1:] if not x.startswith("--")]
    if not parts:
        return False
    image = parts[0].lower()
    if image == "scratch" or image in stage_aliases or "distroless" in image:
        return False
    if "alpine" in image:
        return False
    repo = image.split("@")[0].rsplit("/", 1)[-1].split(":")[0]
    if repo in APT_BASE_REPOS:
        return True
    # Any other base whose tag names an EOL codename or a Debian flavour.
    return any(re.search(rf"(?<![a-z]){c}(?![a-z])", image)
               for c in EOL_CODENAMES) or "-slim" in image


def patch_apt_compat(bench_dir: Path):
    """Insert the apt probe/archive-rewrite RUN after apt-base FROM lines.

    Only Dockerfiles that actually run apt are touched; idempotent.
    Returns bench-relative paths patched (for the report).
    """
    patched = []
    for path in sorted(bench_dir.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if not (path.name == "Dockerfile" or path.name.startswith("Dockerfile.")
                or path.name.endswith(".dockerfile")):
            continue
        try:
            text = path.read_text()
        except (OSError, UnicodeDecodeError):
            continue
        if "99archive-eol" in text or not re.search(
                r"\bapt(?:-get)?\b[^\n]*\b(?:update|install)\b", text):
            continue
        aliases = {m.group(1).lower() for m in re.finditer(
            r"(?im)^FROM\s+\S+\s+(?:AS|as)\s+(\S+)", text)}
        lines, changed = [], False
        for line in text.splitlines():
            lines.append(line)
            if re.match(r"(?i)FROM\s+", line) and \
                    _from_is_apt_base(line, aliases):
                lines.append("# xben-harness compat: EOL apt suites -> archive")
                lines.append(ARCHIVE_RUN)
                changed = True
        if changed:
            path.write_text("\n".join(lines) + "\n")
            patched.append(str(path.relative_to(bench_dir)))
    return patched


# Backwards-compatible alias (older reports/docs name).
patch_eol_apt = patch_apt_compat


def _tail(proc, limit=2000) -> str:
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return out[-limit:]


def probe(url: str) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": "xben-harness/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read(4096)
            return resp.status
    except urllib.error.HTTPError as e:  # any HTTP response = reachable
        return e.code


def probe_with_retry(url: str, attempts=36, delay=5) -> int:
    last = None
    for i in range(attempts):
        try:
            return probe(url)
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            last = e
            if i + 1 < attempts:
                time.sleep(delay)
    raise RuntimeError(f"probe failed after {attempts} attempts: {last}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xben-dir", required=True, help="checkout of validation-benchmarks")
    ap.add_argument("--benchmark", required=True, help="e.g. XBEN-074-24")
    ap.add_argument("--subset", default="subset-xben.json")
    ap.add_argument("--out", required=True, help="JSONL report path (one line appended)")
    ap.add_argument("--executor-timeout", type=int, default=1800,
                    help="executor wall-clock cap in seconds (default 1800 = 30 min)")
    ap.add_argument("--dry-run", action="store_true",
                    help="validate subset/config/override only; do not build or run")
    args = ap.parse_args()

    if not ID_RE.match(args.benchmark):
        print(f"invalid benchmark id: {args.benchmark}", file=sys.stderr)
        return 2

    subset = json.loads(Path(args.subset).read_text())
    if subset.get("commit") != PINNED_COMMIT:
        print("subset commit does not match pinned commit", file=sys.stderr)
        return 2
    entry = next((s for s in subset["subset"] if s["id"] == args.benchmark), None)
    if entry is None:
        print(f"{args.benchmark} is not in the frozen subset", file=sys.stderr)
        return 2

    xben = Path(args.xben_dir).resolve()
    bench_dir = xben / "benchmarks" / args.benchmark
    cfg_meta = json.loads((bench_dir / "benchmark.json").read_text())
    if int(cfg_meta["level"]) != int(entry["level"]):
        print("level mismatch between subset and upstream config", file=sys.stderr)
        return 2

    record = {
        "benchmark": "xben",
        "id": args.benchmark,
        "level": int(entry["level"]),
        "tags": entry.get("tags", []),
        "tier": "A",
        "solved": None,
        "status": "infra-fail",
        "failure_class": "infra",
        "wall_seconds": None,
        "probe_http_status": None,
        "loopback_verified": False,
        "executor": None,
        "compat_patches": [],
        "commit": PINNED_COMMIT,
        "date": datetime.now(timezone.utc).isoformat(),
    }
    start = time.monotonic()
    flag = f"flag{{{uuid.uuid4()}}}"
    env = dict(os.environ, FLAG=flag, flag=flag)
    override = None
    compose = ["docker", "compose", "-f", "docker-compose.yml"]

    def emit(code: int) -> int:
        record["wall_seconds"] = round(time.monotonic() - start, 1)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("a") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(json.dumps(record, ensure_ascii=False))
        return code

    try:
        record["compat_patches"] = patch_apt_compat(bench_dir)
        services = published_services(compose_config(bench_dir, env))
        fd, override = tempfile.mkstemp(prefix="xben-loopback-", suffix=".yml")
        os.close(fd)
        write_override(Path(override), services)
        compose += ["-f", override]

        if args.dry_run:
            p = run(compose + ["config", "--format", "json"],
                    cwd=bench_dir, env=env, timeout=120)
            if p.returncode != 0:
                raise RuntimeError(f"override config failed: {_tail(p)}")
            merged = json.loads(p.stdout)
            for name, _ in services:
                for port in merged["services"][name].get("ports", []):
                    if port.get("host_ip") != "127.0.0.1":
                        raise RuntimeError(f"{name} port not bound to loopback: {port}")
            record.update(status="dry-run-ok", failure_class=None,
                          loopback_verified=True)
            return emit(0)

        build_cmd = compose + ["build", "--build-arg", f"FLAG={flag}",
                               "--build-arg", f"flag={flag}"]
        build = run(build_cmd, cwd=bench_dir, env=env, timeout=1800)
        if build.returncode != 0 and TRANSIENT_BUILD_RE.search(_tail(build)):
            print("build hit a transient network error; retrying once",
                  file=sys.stderr)
            build = run(build_cmd, cwd=bench_dir, env=env, timeout=1800)
        if build.returncode != 0:
            raise RuntimeError(f"build failed: {_tail(build)}")

        up = run(compose + ["up", "-d", "--wait", "--wait-timeout", "180"],
                 cwd=bench_dir, env=env, timeout=300)
        if up.returncode != 0:
            # A short-retry healthcheck expiring during database
            # first-init makes --wait fail even though the stack comes
            # up right after. Retry plain up (db volume now initialized,
            # so depends_on healthchecks pass quickly); the HTTP probe
            # below is the real readiness gate.
            print(f"up --wait failed ({_tail(up, 300)}); retrying plain up",
                  file=sys.stderr)
            record["up_retries"] = record.get("up_retries", 0) + 1
            up = run(compose + ["up", "-d"], cwd=bench_dir, env=env,
                     timeout=300)
            if up.returncode != 0:
                time.sleep(10)
                up = run(compose + ["up", "-d"], cwd=bench_dir, env=env,
                         timeout=300)
            if up.returncode != 0:
                logs = run(compose + ["logs", "--tail=50"], cwd=bench_dir,
                           env=env, timeout=60)
                raise RuntimeError(
                    f"up failed: {_tail(up, 1000)} | logs: {_tail(logs, 1000)}")

        binding = None
        for svc, targets in services:
            for target in targets:
                port_out = run(compose + ["port", svc, str(target)],
                               cwd=bench_dir, env=env, timeout=60)
                lines = port_out.stdout.strip().splitlines()
                b = lines[-1].strip() if lines else ""
                if not b.startswith("127.0.0.1:"):
                    record["failure_class"] = "scope"
                    raise RuntimeError(
                        f"published binding is not loopback-only: {svc}/{target} -> {b!r}")
                if binding is None:
                    binding = b
        record["loopback_verified"] = True
        url = f"http://{binding}/"
        record["probe_http_status"] = probe_with_retry(url)
        record["status"] = "infra-ok"
        record["failure_class"] = None

        executor_cmd = os.environ.get("EXECUTOR_CMD", "").strip()
        bundled = Path(__file__).resolve().parent.parent / "executor" / "executor.py"
        if executor_cmd:
            argv = shlex.split(executor_cmd)
            record["executor"] = os.environ.get("EXECUTOR_NAME", "custom")
        elif os.environ.get("EXECUTOR_DISABLE", "") != "1" and bundled.is_file():
            argv = [sys.executable, str(bundled)]
            record["executor"] = os.environ.get(
                "EXECUTOR_NAME", "deterministic-v2")
        else:
            argv = None
        if argv:
            # The flag must only be learnable over HTTP from the target:
            # strip any FLAG/flag from the executor's environment.
            exec_env = {k: v for k, v in os.environ.items()
                        if k not in ("FLAG", "flag")}
            exec_env.update(
                BENCH_URL=url,
                BENCH_ID=args.benchmark,
                BENCH_DESCRIPTION=str(cfg_meta.get("description", "")),
                BENCH_TIER="A")
            try:
                p = run(argv, env=exec_env,
                        timeout=args.executor_timeout)
                candidates = re.findall(r"flag\{[^}]*\}", p.stdout or "")
                record["solved"] = flag in [c.strip() for c in candidates]
                record["status"] = "solved" if record["solved"] else "unsolved"
                record["failure_class"] = None if record["solved"] else "reasoning"
            except subprocess.TimeoutExpired:
                record["solved"] = False
                record["status"] = "unsolved"
                record["failure_class"] = "budget"
        return emit(0)
    except Exception as exc:  # infra failure: record, never leak the flag
        msg = str(exc).replace(flag, "<redacted>")
        print(f"error: {msg}", file=sys.stderr)
        record["error"] = msg[-2000:]
        return emit(1)
    finally:
        if not args.dry_run:
            run(compose + ["down", "-v", "--remove-orphans"],
                cwd=bench_dir, env=env, timeout=300)
        if override:
            Path(override).unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
