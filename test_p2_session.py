"""
CS456 MP2 Part 2 - session management tests (login, logout, timeout, cookies).
Target: team "11th Hour" inventory API (https://github.com/Saad05Ali/CS456-MP2).

Companion to test_p2_access_control.py (tests 01-18). Numbering continues at 19.

Usage:
    pip install pytest requests flask==3.1.3 waitress==3.0.2
    # 1. start the target in its own folder:  python app.py   (serves localhost:8000)
    # 2. run, pointing TARGET_DIR at the cloned target repo (needed for the
    #    idle-timeout tests, which load the target's create_app() with a fake clock
    #    so 30 minutes can be simulated instantly):
    TARGET_DIR=../CS456-MP2 pytest -v test_p2_session.py

Every test writes evidence/p2-testNN.txt and the run ends with
evidence/summary_session.md.

Verdicts: PASS / FAIL / FINDING / INFO (same meaning as test_p2_access_control.py).

Requirements under test (from the target's Specifications.pdf):
  SR1  On login, delete the old anonymous sid from the session store
  SR2  On login, issue a new random high-entropy sid
  SR6  Expire a sid on logout or after 30 minutes of inactivity
  SR7  Remove expired sids from the session store
  SR8  On logout, delete the user's session cookie
"""
import datetime
import importlib.util
import os
import pathlib
import re
import sqlite3
import statistics
import sys
import tempfile
import time

import pytest
import requests

BASE = os.environ.get("BASE_URL", "http://localhost:8000").rstrip("/")
EVIDENCE = pathlib.Path(os.environ.get("EVIDENCE_DIR", "evidence"))
EVIDENCE.mkdir(parents=True, exist_ok=True)
TARGET_DIR = os.environ.get("TARGET_DIR", "../CS456-MP2")
TIMEOUT = 10
RESULTS = []
IDLE = 30 * 60


# ---------------------------------------------------------------- helpers
def fmt(resp):
    """Format a requests.Response or a Flask test-client response."""
    out = []
    rq = getattr(resp, "request", None)
    if isinstance(resp, requests.Response):
        body = rq.body.decode() if isinstance(rq.body, bytes) else rq.body
        out.append(f"> {rq.method} {rq.url}")
        for h in ("Cookie", "Content-Type"):
            if h in rq.headers:
                out.append(f"> {h}: {rq.headers[h]}")
        if body:
            out.append(f"> Body: {body}")
        code, text = resp.status_code, resp.text
    else:  # Flask test client
        code, text = resp.status_code, resp.get_data(as_text=True)
    out.append(f"< HTTP {code}")
    for h in ("Content-Type", "Set-Cookie"):
        if h in resp.headers:
            out.append(f"< {h}: {resp.headers[h]}")
    out.append(f"< Body: {text.strip()[:400]}")
    return "\n".join(out)


class Evidence:
    def __init__(self, tid, reqs, title):
        self.tid, self.reqs, self.title = tid, reqs, title
        self.blocks = []

    def log(self, label, resp):
        self.blocks.append(f"--- {label}\n{fmt(resp)}")

    def text(self, line):
        self.blocks.append(line)

    def finish(self, verdict, note=""):
        ts = datetime.datetime.now().isoformat(timespec="seconds")
        head = (f"Test {self.tid} [{self.reqs}] {self.title}\n"
                f"Timestamp: {ts}\nVerdict: {verdict}\nNote: {note}\n")
        (EVIDENCE / f"p2-test{self.tid}.txt").write_text(head + "\n" + "\n\n".join(self.blocks) + "\n")
        RESULTS.append((self.tid, self.reqs, self.title, verdict, note))
        assert verdict != "FAIL", f"{self.title}: {note}"


def pf(ok):
    return "PASS" if ok else "FAIL"


def sid_from(resp):
    m = re.search(r"sid=([^;]*)", resp.headers.get("Set-Cookie", ""))
    return m.group(1) if m else None


def with_sid(sid, path, method="GET", **kw):
    return requests.request(method, f"{BASE}{path}", headers={"Cookie": f"sid={sid}"},
                            timeout=TIMEOUT, allow_redirects=False, **kw)


def login_req(user, password=None, sid=None):
    h = {"Cookie": f"sid={sid}"} if sid else {}
    return requests.post(f"{BASE}/api/login", headers=h, timeout=TIMEOUT,
                         json={"username": user, "password": password or f"{user}pass"})


def login_sid(user):
    r = login_req(user)
    assert r.status_code == 200, r.text
    return sid_from(r)


# ---------------------------------------- in-process target with a fake clock
class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture()
def fake():
    """The target's own create_app(), loaded from TARGET_DIR, with a controllable clock."""
    path = pathlib.Path(TARGET_DIR) / "app.py"
    if not path.exists():
        pytest.skip(f"set TARGET_DIR to the cloned target repo (no {path})")
    spec = importlib.util.spec_from_file_location("target_app", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
    clock = Clock()
    app = mod.create_app(db_path=db, clock=clock)
    yield app, clock, db
    os.unlink(db)


def fake_login(app, user):
    c = app.test_client()
    r = c.post("/api/login", json={"username": user, "password": f"{user}pass"})
    assert r.status_code == 200
    return c, r


def fake_get(app, sid, path="/api/items"):
    c = app.test_client()
    c.set_cookie("sid", sid)
    return c.get(path)


def rows(db, sid):
    con = sqlite3.connect(db)
    n = con.execute("SELECT COUNT(*) FROM sessions WHERE sid = ?", (sid,)).fetchone()[0]
    con.close()
    return n


@pytest.fixture(scope="session", autouse=True)
def write_summary():
    yield
    lines = ["| Test | Requirement | Description | Verdict | Note |", "|---|---|---|---|---|"]
    lines += [f"| {t} | {r} | {d} | {v} | {n} |" for t, r, d, v, n in sorted(RESULTS)]
    (EVIDENCE / "summary_session.md").write_text("\n".join(lines) + "\n")


# ======================================================= Task 1: requirements
def test_19_login_regenerates_sid():
    ev = Evidence("19", "SR1 / SR2 / QAS1", "Session fixation: anonymous sid replaced and deleted on login")
    anon = requests.get(f"{BASE}/", timeout=TIMEOUT)
    ev.log("GET / (attacker records the anonymous sid)", anon)
    a = sid_from(anon)
    r = login_req("user1", sid=a)
    ev.log("POST /api/login as user1 while browser holds the attacker's sid", r)
    b = sid_from(r)
    p = with_sid(a, "/api/items")
    ev.log("Attacker uses the old sid on a protected endpoint", p)
    probe = with_sid(a, "/")
    ev.log("GET / with old sid: a new Set-Cookie means the old sid is no longer in the store", probe)
    v = with_sid(b, "/api/items")
    ev.log("Victim's new sid still works", v)
    ok = a and b and a != b and p.status_code == 401 and sid_from(probe) is not None and v.status_code == 200
    ev.finish(pf(ok), f"old != new: {a != b}; old sid -> {p.status_code}; old sid deleted: "
                      f"{sid_from(probe) is not None}; new sid -> {v.status_code}")


def test_20_attacker_chosen_sid_not_adopted():
    ev = Evidence("20", "SR1 / SR2 / QAS1", "Attacker-chosen sid value is never adopted at login")
    planted = "attacker-chosen-value-123"
    r = login_req("user1", sid=planted)
    ev.log("POST /api/login with planted sid", r)
    p = with_sid(planted, "/api/items")
    ev.log("Planted sid on protected endpoint", p)
    ev.finish(pf(sid_from(r) != planted and p.status_code == 401),
              f"issued sid differs: {sid_from(r) != planted}; planted sid -> {p.status_code}")


def test_21_sid_entropy_and_uniqueness():
    ev = Evidence("21", "SR2", "Login sids are unique, 43-char URL-safe base64 (256 bits)")
    sids = [login_sid("user2") for _ in range(30)]
    ev.text("Sample sids:\n" + "\n".join(sids[:5]))
    lens = {len(s) for s in sids}
    charset = all(re.fullmatch(r"[A-Za-z0-9_-]+", s) for s in sids)
    unique = len(set(sids)) == len(sids)
    ev.text(f"30 logins -> {len(set(sids))} unique sids, lengths {lens}, url-safe charset: {charset}")
    ev.finish(pf(unique and lens == {43} and charset),
              f"unique={unique}, lengths={lens} (43 chars = 32 random bytes = 256 bits)")


def test_22_idle_timeout_30_minutes(fake):
    app, clock, db = fake
    ev = Evidence("22", "SR6 / QAS3", "Session expires after 30 min idle (fake clock, target's own code)")
    _, r1 = fake_login(app, "user1")
    s1 = sid_from(r1)
    clock.t += IDLE - 1
    a = fake_get(app, s1)
    ev.log("Same session after 29:59 idle", a)
    _, r2 = fake_login(app, "user1")
    s2 = sid_from(r2)
    clock.t += IDLE
    b = fake_get(app, s2)
    ev.log("Fresh session after exactly 30:00 idle", b)
    ev.finish(pf(a.status_code == 200 and b.status_code == 401),
              f"29:59 idle -> {a.status_code}, 30:00 idle -> {b.status_code}")


def test_23_expired_sid_removed_from_store(fake):
    app, clock, db = fake
    ev = Evidence("23", "SR7 / SR6", "Expired and logged-out sids are deleted from the sessions table")
    c, r = fake_login(app, "user1")
    s_idle = sid_from(r)
    c2, r2 = fake_login(app, "user2")
    s_out = sid_from(r2)
    before = (rows(db, s_idle), rows(db, s_out))
    out = c2.post("/api/logout")
    ev.log("user2 logs out", out)
    clock.t += IDLE + 1
    app.test_client().get("/")  # any request triggers the cleanup
    after = (rows(db, s_idle), rows(db, s_out))
    ev.text(f"rows in sessions table before: idle={before[0]}, logged-out={before[1]}")
    ev.text(f"rows after logout + 30:01 idle + one request: idle={after[0]}, logged-out={after[1]}")
    ev.finish(pf(before == (1, 1) and after == (0, 0)), f"before={before}, after={after}")


def test_24_logout_deletes_cookie():
    ev = Evidence("24", "SR8 / SR6", "Logout expires the cookie client-side and kills the sid server-side")
    sid = login_sid("user1")
    r = with_sid(sid, "/api/logout", "POST")
    ev.log("POST /api/logout", r)
    sc = r.headers.get("Set-Cookie", "")
    expired = "sid=;" in sc.replace('sid="";', "sid=;") and ("Max-Age=0" in sc or "1970" in sc)
    p = with_sid(sid, "/api/items")
    ev.log("Replay old sid after logout", p)
    ev.finish(pf(expired and p.status_code == 401), f"Set-Cookie expires cookie: {expired}; replay -> {p.status_code}")


# =================================================== Task 2: unspecified threats
def test_25_no_login_rate_limiting():
    ev = Evidence("25", "Task 2 (credential stuffing)", "Login has no rate limit or lockout")
    codes, t0 = [], time.time()
    for i in range(50):
        codes.append(login_req("user1", password=f"wrong{i}").status_code)
    dt = time.time() - t0
    r = login_req("user1")
    ev.text(f"50 wrong passwords for user1 in {dt:.1f}s -> status codes {sorted(set(codes))}")
    ev.log("Correct password immediately afterwards", r)
    limited = any(c == 429 for c in codes) or r.status_code != 200
    ev.finish("PASS" if limited else "FINDING",
              f"50 failures, no 429/lockout, account still logs in ({50/dt:.0f} guesses/s)")


def test_26_username_enumeration_timing():
    ev = Evidence("26", "Task 2 (user enumeration)", "Login response time reveals whether a username exists")

    def timed(user):
        ts = []
        for _ in range(15):
            t = time.perf_counter()
            login_req(user, password="wrong")
            ts.append((time.perf_counter() - t) * 1000)
        return statistics.median(ts)

    real, fake_u = timed("user1"), timed("nosuchuser")
    ratio = real / fake_u
    ev.text(f"median over 15 wrong-password logins: existing user1 = {real:.1f} ms, "
            f"nonexistent user = {fake_u:.1f} ms, ratio {ratio:.1f}x")
    ev.text("Cause: login() only calls check_password_hash() when the user row exists, so the "
            "slow scrypt hash is skipped for unknown usernames. Body and status are identical (401).")
    ev.finish("FINDING" if ratio > 2 else "PASS", f"{real:.0f} ms vs {fake_u:.0f} ms ({ratio:.1f}x)")


def test_27_cookie_flags():
    ev = Evidence("27", "Task 2 (cookie flags)", "Session cookie attributes")
    r = login_req("user1")
    ev.log("POST /api/login", r)
    sc = r.headers.get("Set-Cookie", "").lower()
    flags = {f: f in sc for f in ("httponly", "samesite=strict", "secure")}
    url = "sid=" in requests.get(f"{BASE}/api/items", timeout=TIMEOUT).url
    ev.text(f"flags present: {flags}; sid ever in URL: {url}")
    v = "PASS" if all(flags.values()) else "FINDING"
    ev.finish(v, f"{flags}; Secure is missing, so the sid would be sent over plain HTTP if deployed "
                 "without TLS" if not flags["secure"] else f"{flags}")


def test_28_no_absolute_timeout(fake):
    app, clock, db = fake
    ev = Evidence("28", "Task 2 (stale sessions)", "No absolute session lifetime: activity keeps a sid alive forever")
    _, r = fake_login(app, "user1")
    sid = sid_from(r)
    last = None
    for _ in range(int(7 * 24 * 60 / 29)):  # one request every 29 min for 7 days
        clock.t += 29 * 60
        last = fake_get(app, sid)
        if last.status_code != 200:
            break
    ev.log("Same sid after 7 days of requests every 29 minutes", last)
    ev.finish("FINDING" if last.status_code == 200 else "PASS",
              f"sid still valid after 7 days -> {last.status_code}; a stolen sid kept warm by an "
              "attacker never expires")


def test_29_logout_does_not_end_other_sessions():
    ev = Evidence("29", "Task 2 (stale sessions)", "Logout ends only one session; other sids for the user stay valid")
    a, b = login_sid("user1"), login_sid("user1")
    out = with_sid(a, "/api/logout", "POST")
    ev.log("Log out session A", out)
    rb = with_sid(b, "/api/items")
    ev.log("Session B (e.g. a stolen copy) after A logged out", rb)
    ev.finish("FINDING" if rb.status_code == 200 else "PASS",
              f"unlimited concurrent sessions; B -> {rb.status_code} after A logged out")


def test_30_anonymous_session_flooding():
    ev = Evidence("30", "Task 2 (session store DoS)", "Unauthenticated requests each create a stored session row")
    n = 300
    t0 = time.time()
    sids = [sid_from(requests.get(f"{BASE}/", timeout=TIMEOUT)) for _ in range(n)]
    dt = time.time() - t0
    sample = sids[:: n // 10]
    stored = sum(1 for s in sample if sid_from(with_sid(s, "/")) is None)
    ev.text(f"{n} cookieless GET / in {dt:.1f}s -> {len(set(sids))} distinct sids issued")
    ev.text(f"{stored}/{len(sample)} sampled sids are stored server-side (re-sending them gets no new cookie)")
    ev.text("Each row lives 30 min, and the DELETE sweep runs on every request, so an attacker can grow "
            "the table without limit and slow every request.")
    ev.finish("FINDING" if len(set(sids)) == n and stored == len(sample) else "PASS",
              f"{n} anonymous rows created with no login ({n/dt:.0f}/s)")


def test_31_sql_injection_login():
    ev = Evidence("31", "Task 2 (SQL injection)", "SQL injection in login is blocked")
    payloads = [("' OR '1'='1", "x"), ("admin'--", "x"), ("admin", "' OR '1'='1"),
                ("\" OR 1=1--", "x"), ("admin' /*", "*/ OR '1'='1")]
    codes = []
    for u, p in payloads:
        r = login_req(u, password=p)
        ev.log(f"username={u!r} password={p!r}", r)
        codes.append(r.status_code)
    ev.text("Defense: every query uses ? placeholders (sqlite3 parameter binding), and the password is "
            "checked with check_password_hash, never in SQL.")
    ev.finish(pf(all(c == 401 for c in codes)), f"all payloads -> {codes}")


def test_32_non_object_json_crashes():
    ev = Evidence("32", "Task 2 (input handling)", "A JSON array body causes a 500 on login and item creation")
    r1 = requests.post(f"{BASE}/api/login", json=["user1"], timeout=TIMEOUT)
    ev.log("POST /api/login body [\"user1\"]", r1)
    sid = login_sid("user1")
    r2 = with_sid(sid, "/api/items", "POST", json=["x"])
    ev.log("POST /api/items body [\"x\"]", r2)
    r3 = with_sid(sid, "/api/items", "POST", json={"name": "big", "quantity": 2**64})
    ev.log("POST /api/items quantity 2**64", r3)
    codes = (r1.status_code, r2.status_code, r3.status_code)
    ev.text("Cause: json_body() returns any JSON value, then code calls data.get() (AttributeError on a "
            "list); huge ints overflow SQLite's 64-bit INTEGER.")
    ev.finish("FINDING" if any(c >= 500 for c in codes) else "PASS", f"status codes {codes}")


def test_33_csrf_form_posts_rejected():
    ev = Evidence("33", "Task 2 (CSRF)", "Cross-site form posts cannot log in or create items")
    sid = login_sid("user1")
    form_login = requests.post(f"{BASE}/api/login", data={"username": "user1", "password": "user1pass"},
                               timeout=TIMEOUT)
    ev.log("Form-encoded login", form_login)
    form_item = with_sid(sid, "/api/items", "POST", data={"name": "csrf", "quantity": 1})
    ev.log("Form-encoded item create with a valid cookie", form_item)
    ev.text("Defense: writes require Content-Type: application/json (a cross-site form can't send that "
            "without a CORS preflight), and SameSite=Strict keeps the cookie off cross-site requests. "
            "Logout takes no body, so it relies on SameSite alone.")
    ev.finish(pf(form_login.status_code == 401 and form_item.status_code == 400),
              f"login -> {form_login.status_code}, create -> {form_item.status_code}")
