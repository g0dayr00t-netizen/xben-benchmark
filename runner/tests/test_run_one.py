#!/usr/bin/env python3
"""Unit tests for runner image-rot compat (no Docker, no network)."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "run_one", Path(__file__).resolve().parent.parent / "run_one.py")
run_one = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_one)


def patch(dockerfile_text):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "Dockerfile").write_text(dockerfile_text)
        patched = run_one.patch_apt_compat(d)
        return patched, (d / "Dockerfile").read_text()


class AptCompatTest(unittest.TestCase):
    def test_httpd_old_tag_now_patched(self):
        # run#5 regression: httpd:2.4.49 is Bullseye-based but the image
        # name hides the codename; the old allowlist missed it.
        patched, text = patch(
            "FROM httpd:2.4.49\nRUN apt-get update -y\n"
            "RUN apt-get install -y curl\n")
        self.assertEqual(patched, ["Dockerfile"])
        self.assertIn("archive.debian.org", text)
        self.assertIn("apt-get update >/dev/null", text)  # probe first

    def test_debian_bullseye_patched(self):
        patched, _ = patch(
            "FROM debian:bullseye-slim\nRUN apt-get update && "
            "apt-get install -y curl\n")
        self.assertEqual(patched, ["Dockerfile"])

    def test_current_base_probe_is_noop_shape(self):
        # Current bases get the probe too, but it only rewrites on
        # failure, so a working apt config is left alone.
        patched, text = patch(
            "FROM python:3.12-slim\nRUN apt-get update && "
            "apt-get install -y curl\n")
        self.assertEqual(patched, ["Dockerfile"])
        self.assertIn("|| {", text)

    def test_alpine_and_scratch_untouched(self):
        for base in ("node:20-alpine", "alpine:3.19", "scratch",
                     "gcr.io/distroless/python3"):
            patched, text = patch(
                f"FROM {base}\nRUN apt-get update\n")
            self.assertEqual(patched, [], base)
            self.assertNotIn("99archive-eol", text)

    def test_no_apt_no_patch(self):
        patched, _ = patch("FROM httpd:2.4.49\nCOPY . /srv\n")
        self.assertEqual(patched, [])

    def test_stage_alias_not_patched_twice(self):
        patched, text = patch(
            "FROM python:2.7.18-slim AS base\nRUN apt-get update\n"
            "FROM base\nRUN apt-get install -y curl\n")
        self.assertEqual(patched, ["Dockerfile"])
        self.assertEqual(text.count("99archive-eol"), 1)

    def test_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "Dockerfile").write_text(
                "FROM httpd:2.4.49\nRUN apt-get update\n")
            self.assertEqual(run_one.patch_apt_compat(d), ["Dockerfile"])
            self.assertEqual(run_one.patch_apt_compat(d), [])

    def test_ubuntu_old_releases(self):
        _, text = patch("FROM ubuntu:18.04\nRUN apt-get update\n")
        self.assertIn("old-releases.ubuntu.com", text)
        self.assertIn(".sources", text)  # deb822 covered

    def test_transient_build_regex(self):
        self.assertTrue(run_one.TRANSIENT_BUILD_RE.search(
            "error: TLS handshake timeout"))
        self.assertFalse(run_one.TRANSIENT_BUILD_RE.search(
            "E: Unable to locate package curl"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
