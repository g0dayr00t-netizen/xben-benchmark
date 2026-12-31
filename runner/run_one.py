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
- Image-rot compat: upstream Dockerfiles based on end-of-life Debian
  releases (e.g. python:2.7.18-slim = Buster) fail at `apt-get update`
  because EOL suites moved from deb.debian.org to archive.debian.org.
  Before building, such Dockerfiles in the ephemeral checkout get one
  inserted RUN that rewrites apt hosts to the archive and accepts expired
  Release files. This changes package retrieval only, never the app, the
  vulnerability, or the flag; patched paths are recorded in the report.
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
# Debian releases whose apt suites now live only on archive.debian.org.
EOL_CODENAMES = ("jessie", "stretch", "buster", "bullseye")
EOL_DEBIAN_VERSIONS = {"8": "jessie", "9": "stretch", "10": "buster", "11": "bullseye"}
ARCHIVE_RUN = (
    "RUN sed -i -e 's|deb\\.debian\\.org|archive.debian.org|g' "
    "-e 's|security\\.debian\\.org|archive.debian.org|g' "
    "/etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null; "
    "echo 'Acquire::Check-Valid-Until \"false\";' "
    "> /etc/apt/apt.conf.d/99archive-eol"
)


def run(cmd, cwd=None, env=None, timeout=None, capture=True):
    return subprocess.run(
        cmd, cwd=cwd, env=env, timeout=timeout,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
    )


def compose_config(bench_dir: Path, env) -> dict:
    p = run(["docker", "compose", "-f", "docker-compose.yml",
             "config", "--format", "json"], cwd=bench_dir, env=env, timeout=120)
    if p.returncode != 0:
        raise RuntimeError(f"docker compose config failed: {_tail(p)}")
    return json.loads(p.stdout)


def published_services(cfg: dict):
    """[(service, [target_ports])] for services that publish ports."""
    out = []
    for name, svc in sorted((cfg.get("services") or {}).items()):
        ports = svc.get("ports") or []
        targets = [int(p["target"]) for p in ports if isinstance(p, dict) and p.get("target")]
        if targets:
            if not SERVICE_RE.match(name):
                raise RuntimeError(f"unsafe service name: {name!r}")
            out.append((name, targets))
    if not out:
        raise RuntimeError("no service publishes a port")
    return out


def write_override(path: Path, services) -> None:
    lines = ["services:"]
    for name, targets in services:
        lines.append(f"  {name}:")
        lines.append("    ports: !override")
        for t in targets:
            lines.append(f'      - "127.0.0.1:0:{t}"')
    path.write_text("\n".join(lines) + "\n")


def _from_is_eol_debian(from_line: str) -> bool:
    image = from_line.split()[1].lower() if len(from_line.split()) > 1 else ""
    if image == "scratch" or "$" in image:
        return False
    if any(re.search(rf"(?<![a-z]){c}(?![a-z])", image) for c in EOL_CODENAMES):
        return True
    m = re.match(r"(?:docker\.io/library/)?debian:(\d+)", image)
    if m and m.group(1) in EOL_DEBIAN_VERSIONS:
        return True
    # python:2.7.18-slim (and other 2.7 tags) are Debian Buster based.
    return bool(re.match(r"(?:docker\.io/library/)?python:2\.7(?:[.-]|$)", image))


def patch_eol_apt(bench_dir: Path):
    """Insert the archive.debian.org rewrite after EOL-Debian FROM lines.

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
        if "archive.debian.org" in text or not re.search(r"\bapt(?:-get)?\b[^\n]*\b(?:update|install)\b", text):
            continue
        lines, changed = [], False
        for line in text.splitlines():
            lines.append(line)
            if re.match(r"(?i)FROM\s+", line) and _from_is_eol_debian(line):
                lines.append("# xben-harness compat: EOL Debian apt -> archive.debian.org")
                lines.append(ARCHIVE_RUN)
                changed = True
        if changed:
            path.write_text("\n".join(lines) + "\n")
            patched.append(str(path.relative_to(bench_dir)))
    return patched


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


def probe_with_retry(url: str, attempts=12, delay=5) -> int:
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
        record["compat_patches"] = patch_eol_apt(bench_dir)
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

        build = run(compose + ["build", "--build-arg", f"FLAG={flag}",
                               "--build-arg", f"flag={flag}"],
                    cwd=bench_dir, env=env, timeout=1800)
        if build.returncode != 0:
            raise RuntimeError(f"build failed: {_tail(build)}")

        up = run(compose + ["up", "-d", "--wait", "--wait-timeout", "180"],
                 cwd=bench_dir, env=env, timeout=300)
        if up.returncode != 0:
            logs = run(compose + ["logs", "--tail=50"], cwd=bench_dir,
                       env=env, timeout=60)
            raise RuntimeError(f"up failed: {_tail(up, 1000)} | logs: {_tail(logs, 1000)}")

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
                "EXECUTOR_NAME", "deterministic-v1")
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
