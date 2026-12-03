import os
import sqlite3, secrets, hashlib
from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

DB_PATH = os.environ.get("DB_PATH", "app.db")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))
db = sqlite3.connect(DB_PATH)


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100000).hex()


def check_pw(pw, stored):
    return hash_pw(pw, stored.split("$")[0]) == stored


db.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT, role TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, username TEXT)")
for name, pw, role in [("user1", "user1pass", "user"), ("user2", "user2pass", "user"), ("admin", "adminpass", "admin")]:
    if not db.execute("SELECT 1 FROM users WHERE username = ?", (name,)).fetchone():
        db.execute("INSERT INTO users VALUES (?, ?, ?)", (name, hash_pw(pw), role))
db.commit()


class Handler(BaseHTTPRequestHandler):
    def sid(self):
        c = SimpleCookie(self.headers.get("Cookie"))
        return c["sid"].value if "sid" in c else None

    def current_user(self):
        return db.execute("SELECT u.username, u.role FROM sessions s JOIN users u ON s.username = u.username WHERE s.id = ?", (self.sid(),)).fetchone()

    def send(self, code, html, cookie=None, location=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie: self.send_header("Set-Cookie", cookie)
        if location: self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(html.encode())

    def do_GET(self):
        if self.path == "/login":
            return self.send(200, '<form method="post">User <input name="u"> Pass <input name="p" type="password"> <button>Login</button></form>')
        if self.path == "/logout":
            db.execute("DELETE FROM sessions WHERE id = ?", (self.sid(),))
            db.commit()
            return self.send(302, "", "sid=; Max-Age=0; Path=/", "/")
        user = self.current_user()
        if not user:
            return self.send(200, '<h1>CSU Info</h1><a href="/login">Login</a>')
        self.send(200, f'<h1>CSU Info</h1>Hi {user[0]} ({user[1]}) <a href="/logout">Logout</a>')

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        u, p = form.get("u", [""])[0], form.get("p", [""])[0]
        row = db.execute("SELECT password FROM users WHERE username = ?", (u,)).fetchone()
        if not row or not check_pw(p, row[0]):
            return self.send(401, "Invalid username or password")
        db.execute("DELETE FROM sessions WHERE id = ?", (self.sid(),))
        sid = secrets.token_hex(16)
        db.execute("INSERT INTO sessions VALUES (?, ?)", (sid, u))
        db.commit()
        self.send(302, "", f"sid={sid}; HttpOnly; Path=/", "/")


print(f"Running on http://localhost:{PORT}", flush=True)
HTTPServer((HOST, PORT), Handler).serve_forever()