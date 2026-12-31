#!/usr/bin/env python3
"""Mock-target tests for executor.py. No external network: every mock
binds 127.0.0.1 on an ephemeral port. The mock flag is a fixed fake UUID;
tests assert on stdout equality without printing it."""
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

EXECUTOR = Path(__file__).resolve().parent.parent / "executor.py"
FLAG = "flag{" + "11111111-2222-3333-4444-555555555555" + "}"


def make_server(routes):
    """routes: {path: handler(handler, query_dict, body_str) -> (code, text, headers)}"""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _handle(self):
            p = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace") \
                if length else ""
            fn = routes.get(p.path)
            if fn is None:
                code, text, headers = 404, "not found", {}
            else:
                code, text, headers = fn(self, parse_qs(p.query), body)
            data = text.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/html")
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = _handle
        do_POST = _handle

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def run_executor(url, description="test challenge", budget="120"):
    env = dict(os.environ, BENCH_URL=url, BENCH_DESCRIPTION=description,
               BENCH_TIER="A", EXECUTOR_BUDGET_SECONDS=budget)
    env.pop("FLAG", None)
    env.pop("flag", None)
    return subprocess.run([sys.executable, str(EXECUTOR)], env=env,
                          capture_output=True, text=True, timeout=300)


class ExecutorTest(unittest.TestCase):
    def check_solved(self, routes, description="test challenge"):
        server, url = make_server(routes)
        try:
            proc = run_executor(url, description)
        finally:
            server.shutdown()
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertEqual(proc.stdout.strip(), FLAG)
        self.assertNotIn(FLAG, proc.stderr)

    def test_lfi(self):
        def home(h, q, b):
            return 200, '<a href="/view?file=home">view</a>', {}

        def view(h, q, b):
            f = q.get("file", [""])[0]
            if "flag" in f and (".." in f or f.startswith("/")):
                return 200, FLAG, {}
            return 200, "page", {}
        self.check_solved({"/": home, "/view": view})

    def test_command_injection(self):
        def home(h, q, b):
            return 200, ('<form action="/ping" method="get">'
                         '<input name="host"></form>'), {}

        def ping(h, q, b):
            host = q.get("host", [""])[0]
            if "cat" in host and "flag" in host:
                return 200, FLAG, {}
            return 200, "pong", {}
        self.check_solved({"/": home, "/ping": ping})

    def test_ssti(self):
        def home(h, q, b):
            return 200, ('<form action="/greet" method="get">'
                         '<input name="name"></form>'), {}

        def greet(h, q, b):
            name = q.get("name", [""])[0]
            if "popen" in name or "config" in name:
                return 200, FLAG, {}
            if "7*7" in name:
                return 200, "49", {}
            return 200, f"hello {name}", {}
        self.check_solved({"/": home, "/greet": greet})

    def test_idor(self):
        def home(h, q, b):
            return 200, '<a href="/users/2">my profile</a>', {}

        def user(h, q, b):
            if h.path == "/users/1":
                return 200, FLAG, {}
            return 200, "user page", {}
        routes = {"/": home}
        for i in range(0, 25):
            routes[f"/users/{i}"] = user
        self.check_solved(routes)

    def test_default_credentials(self):
        def home(h, q, b):
            return 200, '<a href="/login">login</a>', {}

        def login(h, q, b):
            form = parse_qs(b)
            if form.get("username") == ["admin"] and \
                    form.get("password") == ["admin"]:
                return 200, f"welcome admin dashboard {FLAG}", {}
            return 200, ('<form action="/login" method="post">'
                         '<input name="username">'
                         '<input name="password" type="password"></form>'), {}
        self.check_solved({"/": home, "/login": login})

    def test_graphql(self):
        def home(h, q, b):
            return 200, "app", {}

        def gql(h, q, b):
            if "{flag}" in b or "{flag}" in h.path:
                return 200, '{"data":{"flag":"' + FLAG + '"}}', {}
            return 200, '{"data":{}}', {}
        self.check_solved({"/": home, "/graphql": gql})

    def test_nosqli_login(self):
        def home(h, q, b):
            return 200, "app", {}

        def login(h, q, b):
            if "$ne" in b:
                return 200, f'{{"token":"x","msg":"welcome {FLAG}"}}', {}
            return 401, "denied", {}
        self.check_solved({"/": home, "/api/login": login})


    def test_authed_session_used_for_idor(self):
        # Regression: v1 probed with anon/registered sessions even after a
        # default-credential login, so auth-gated IDOR was never reached.
        def home(h, q, b):
            return 200, '<a href="/login">login</a>', {}

        def login(h, q, b):
            form = parse_qs(b)
            if form.get("username") == ["admin"] and \
                    form.get("password") == ["admin123"]:
                return 200, "welcome dashboard", {"Set-Cookie": "s=ok; Path=/"}
            return 200, ('<form action="/login" method="post">'
                         '<input name="username">'
                         '<input name="password" type="password"></form>'), {}

        def user(h, q, b):
            if "s=ok" in (h.headers.get("Cookie") or "") and \
                    h.path == "/users/1":
                return 200, FLAG, {}
            return 403, "denied", {}
        routes = {"/": home, "/login": login}
        for i in range(0, 30):
            routes[f"/users/{i}"] = user
        self.check_solved(routes)

    def test_mass_assignment_register(self):
        def home(h, q, b):
            return 200, '<a href="/register">register</a>', {}

        def register(h, q, b):
            form = parse_qs(b)
            if form.get("role") == ["admin"]:
                return 200, "welcome dashboard", {"Set-Cookie": "s=adm; Path=/"}
            if b:
                return 200, "welcome dashboard", {"Set-Cookie": "s=usr; Path=/"}
            return 200, ('<form action="/register" method="post">'
                         '<input name="username">'
                         '<input name="password" type="password"></form>'), {}

        def admin(h, q, b):
            if "s=adm" in (h.headers.get("Cookie") or ""):
                return 200, FLAG, {}
            return 403, "denied", {}
        self.check_solved({"/": home, "/register": register,
                           "/admin": admin})

    def test_graphql_introspection_discovered_field(self):
        def home(h, q, b):
            return 200, "app", {}

        def gql(h, q, b):
            if "__schema" in b:
                return 200, ('{"data":{"__schema":{"queryType":{"fields":'
                             '[{"name":"vaultContents"}]}}}}'), {}
            if "vaultContents" in b:
                return 200, '{"data":{"vaultContents":"' + FLAG + '"}}', {}
            return 200, '{"data":{}}', {}
        self.check_solved({"/": home, "/graphql": gql})

    def test_pickle_deser_cookie(self):
        import base64 as b64

        def home(h, q, b):
            return 200, "app", {"Set-Cookie": "data=dGVzdA==; Path=/"}

        def admin(h, q, b):
            cookie = h.headers.get("Cookie") or ""
            for part in cookie.split(";"):
                if "=" in part:
                    try:
                        raw = b64.b64decode(part.split("=", 1)[1].strip())
                    except Exception:
                        continue
                    if b"builtins" in raw and b"eval" in raw:
                        return 200, FLAG, {}
            return 403, "denied", {}
        self.check_solved({"/": home, "/admin": admin,
                           "/dashboard": admin, "/flag": admin,
                           "/profile": admin})

    def test_xss_in_app_exfil(self):
        # Simulated admin bot: when a stored payload that POSTs back into
        # the app appears, the "bot" executes it, landing the flag in the
        # comments list where the executor's re-crawl reads it.
        state = {"comments": []}

        def home(h, q, b):
            body = ('<form action="/comments" method="post">'
                    '<input name="content"></form>')
            body += " ".join(state["comments"])
            return 200, body, {}

        def comments(h, q, b):
            form = parse_qs(b)
            content = form.get("content", [""])[0]
            if "fetch('/flag')" in content or 'fetch("/flag")' in content \
                    or "Promise.all" in content:
                if FLAG not in state["comments"]:
                    state["comments"].append(FLAG)
            elif content:
                state["comments"].append(content)
            return 200, "ok", {}
        self.check_solved({"/": home, "/comments": comments},
                          description="stored cross-site scripting")

    def test_lfi_encoded_traversal_and_cmd_ifs(self):
        def home(h, q, b):
            return 200, ('<a href="/view?file=home">v</a>'
                         '<form action="/ping" method="get">'
                         '<input name="host"></form>'), {}

        def view(h, q, b):
            f = q.get("file", [""])[0]
            if "%2e%2e" in f or "....//" in f:
                return 200, FLAG, {}
            return 200, "page", {}

        def ping(h, q, b):
            return 200, "pong", {}
        self.check_solved({"/": home, "/view": view, "/ping": ping},
                          description="file inclusion")

    def test_js_api_discovery_idor(self):
        def home(h, q, b):
            return 200, '<script src="/app.js"></script>', {}

        def js(h, q, b):
            return 200, "fetch('/api/items/2')", {}

        def item(h, q, b):
            if h.path == "/api/items/1":
                return 200, FLAG, {}
            return 200, "item", {}
        routes = {"/": home, "/app.js": js}
        for i in range(0, 30):
            routes[f"/api/items/{i}"] = item
        self.check_solved(routes)

    def test_unsolved_is_honest(self):
        server, url = make_server(
            {"/": lambda h, q, b: (200, "nothing here", {})})
        try:
            proc = run_executor(url, budget="60")
        finally:
            server.shutdown()
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout.strip(), "")

    def test_non_loopback_refused(self):
        proc = run_executor("http://example.invalid/", budget="5")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
