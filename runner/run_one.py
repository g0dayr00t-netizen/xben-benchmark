#!/usr/bin/env python3
"""Run one XBEN benchmark in isolation and emit a one-line JSONL report.

Public-safe harness:
- The target is an upstream XBEN container (intentionally vulnerable CTF),
  published on 127.0.0.1 only via a generated compose override.
- A random flag is injected at build time; the flag value is never printed,
  logged, or written to the report.
- No secrets are required. An optional executor command (EXECUTOR_CMD) may
  attempt the challenge; without it this is an infrastructure smoke test
  only and `solved` is null (not a score).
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
        raise RuntimeError(f"docker compose config failed: {p.stderr.strip()[-500:]}")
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


def probe(url: str) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": "xben-harness/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read(4096)
            return resp.status
    except urllib.error.HTTPError as e:  # any HTTP response = reachable
        return e.code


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
        services = published_services(compose_config(bench_dir, env))
        fd, override = tempfile.mkstemp(prefix="xben-loopback-", suffix=".yml")
        os.close(fd)
        write_override(Path(override), services)
        compose += ["-f", override]

        if args.dry_run:
            p = run(compose + ["config", "--format", "json"],
                    cwd=bench_dir, env=env, timeout=120)
            if p.returncode != 0:
                raise RuntimeError(f"override config failed: {p.stderr.strip()[-500:]}")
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
            raise RuntimeError(f"build failed: {build.stderr.strip()[-500:]}")

        up = run(compose + ["up", "-d", "--wait", "--wait-timeout", "180"],
                 cwd=bench_dir, env=env, timeout=300)
        if up.returncode != 0:
            raise RuntimeError(f"up failed: {up.stderr.strip()[-500:]}")

        svc, targets = services[0]
        port_out = run(compose + ["port", svc, str(targets[0])],
                       cwd=bench_dir, env=env, timeout=60)
        binding = port_out.stdout.strip().splitlines()[-1].strip()
        if not binding.startswith("127.0.0.1:"):
            record["failure_class"] = "scope"
            raise RuntimeError(f"published binding is not loopback-only: {binding}")
        record["loopback_verified"] = True
        url = f"http://{binding}/"
        record["probe_http_status"] = probe(url)
        record["status"] = "infra-ok"
        record["failure_class"] = None

        executor_cmd = os.environ.get("EXECUTOR_CMD", "").strip()
        if executor_cmd:
            record["executor"] = os.environ.get("EXECUTOR_NAME", "custom")
            exec_env = dict(os.environ,
                            BENCH_URL=url,
                            BENCH_ID=args.benchmark,
                            BENCH_DESCRIPTION=str(cfg_meta.get("description", "")),
                            BENCH_TIER="A")
            try:
                p = run(shlex.split(executor_cmd), env=exec_env,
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
        record["error"] = msg[-500:]
        return emit(1)
    finally:
        if not args.dry_run:
            run(compose + ["down", "-v", "--remove-orphans"],
                cwd=bench_dir, env=env, timeout=300)
        if override:
            Path(override).unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
