from __future__ import annotations

import os
import re
import sqlite3
import subprocess
import threading
import time
import signal
import sys
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, g, redirect, render_template, render_template_string, request, session, url_for


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "instance" / "security_lab.sqlite3"

app = Flask(__name__)
app.secret_key = os.environ.get("STUDY_WEB_SECURITY_SECRET", "local-dev-only-secret")


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    owner TEXT NOT NULL,
    notes TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    remote_addr TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query_string TEXT NOT NULL,
    form_body TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    suspicious INTEGER NOT NULL,
    reasons TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

SEED_SQL = """
INSERT OR IGNORE INTO users (id, username, password, role) VALUES
    (1, 'admin', 'admin123', 'admin'),
    (2, 'alice', 'alice123', 'sales'),
    (3, 'bob', 'bob123', 'support');

INSERT OR IGNORE INTO customers (id, name, email, owner, notes) VALUES
    (1, 'Acme Manufacturing', 'buyer@acme.example', 'alice', 'Renewal due this quarter.'),
    (2, 'Northwind Clinic', 'ops@northwind.example', 'bob', 'Asked about SSO.'),
    (3, 'Blue Harbor Retail', 'it@blueharbor.example', 'alice', 'Prefers email contact.');

INSERT OR IGNORE INTO settings (key, value) VALUES
    ('waf_enabled', '0');
"""

SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sql-injection", re.compile(r"('|--|;|\bOR\b\s+\d=\d|\bUNION\b|\bSELECT\b|\bDROP\b)", re.I)),
    ("xss", re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=)", re.I)),
    ("path-traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e)", re.I)),
    ("command-injection", re.compile(r"(\|\||&&|;|\bcat\b\s+/|\bwhoami\b|\bid\b)", re.I)),
]


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_: BaseException | None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    DB_PATH.parent.mkdir(exist_ok=True)
    with sqlite3.connect(DB_PATH) as db:
        db.executescript(SCHEMA)
        db.executescript(SEED_SQL)


def setting(key: str, default: str = "") -> str:
    row = get_db().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    get_db().execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    get_db().commit()


def inspect_payload() -> tuple[bool, list[str]]:
    decoded_values = " ".join(f"{key}={value}" for key, value in request.values.items())
    payload = " ".join(
        [
            request.path,
            request.query_string.decode("utf-8", errors="replace"),
            decoded_values,
            " ".join(f"{key}={value}" for key, value in request.form.items()),
        ]
    )
    reasons = [name for name, pattern in SUSPICIOUS_PATTERNS if pattern.search(payload)]
    return bool(reasons), reasons


@app.before_request
def local_only_and_waf() -> Response | None:
    if request.remote_addr not in {"127.0.0.1", "::1"}:
        return Response("This lab only accepts local requests.\n", status=403)

    suspicious, reasons = inspect_payload()
    g.suspicious = suspicious
    g.reasons = reasons
    if setting("waf_enabled", "0") == "1" and suspicious:
        return Response(f"Blocked by training WAF: {', '.join(reasons)}\n", status=403)
    return None


@app.after_request
def write_audit_log(response: Response) -> Response:
    db = get_db()
    db.execute(
        """
        INSERT INTO audit_log
            (created_at, remote_addr, method, path, query_string, form_body, status_code, suspicious, reasons)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.now(timezone.utc).isoformat(),
            request.remote_addr or "",
            request.method,
            request.path,
            request.query_string.decode("utf-8", errors="replace"),
            "&".join(f"{key}={value}" for key, value in request.form.items()),
            response.status_code,
            1 if getattr(g, "suspicious", False) else 0,
            ",".join(getattr(g, "reasons", [])),
        ),
    )
    db.commit()
    return response


def current_user() -> sqlite3.Row | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def template(page: str, **context: Any) -> str:
    return render_template_string(
        LAYOUT,
        page=page,
        user=current_user(),
        waf_enabled=setting("waf_enabled", "0") == "1",
        **context,
    )


@app.route("/")
def index() -> str:
    customers = get_db().execute("SELECT * FROM customers ORDER BY id").fetchall()
    recent = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 8").fetchall()
    return template("home", customers=customers, recent=recent)


@app.route("/login", methods=["GET", "POST"])
def login() -> str | Response:
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if setting("waf_enabled", "0") == "1":
            row = get_db().execute(
                "SELECT * FROM users WHERE username = ? AND password = ?",
                (username, password),
            ).fetchone()
        else:
            # Intentional training flaw: string-built SQL demonstrates login bypass risk.
            query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
            row = get_db().execute(query).fetchone()
        if row:
            session["user_id"] = row["id"]
            return redirect(url_for("index"))
        error = "Login failed"
    return template("login", error=error)


@app.route("/logout", methods=["POST"])
def logout() -> Response:
    session.clear()
    return redirect(url_for("index"))


@app.route("/customers/<int:customer_id>")
def customer(customer_id: int) -> str | Response:
    row = get_db().execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
    if row is None:
        return Response("Not found\n", status=404)
    return template("customer", customer=row)


@app.route("/search")
def search() -> str:
    query = request.args.get("q", "")
    rows = get_db().execute(
        "SELECT * FROM customers WHERE name LIKE ? OR email LIKE ? ORDER BY id",
        (f"%{query}%", f"%{query}%"),
    ).fetchall()
    return template("search", query=query, rows=rows)


@app.route("/tools/ping", methods=["GET", "POST"])
def ping_tool() -> str:
    host = request.values.get("host", "127.0.0.1")
    if setting("waf_enabled", "0") == "1":
        cleaned = re.sub(r"[^a-zA-Z0-9.\-]", "", host)[:80]
        output = f"Simulated ping to {cleaned}: ok"
    else:
        output = f"Simulated shell command: ping -c 1 {host}"
    return template("ping", host=host, output=output)


@app.route("/admin/waf", methods=["POST"])
def toggle_waf() -> Response:
    set_setting("waf_enabled", "1" if request.form.get("enabled") == "1" else "0")
    return redirect(url_for("index"))


@app.route("/api/audit")
def audit_api() -> dict[str, Any]:
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50").fetchall()
    return {"events": [dict(row) for row in rows], "waf_enabled": setting("waf_enabled", "0") == "1"}


LAYOUT = """
<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Training CRM Security Lab</title>
  <style>
    :root { color-scheme: light; --ink:#17202a; --muted:#5d6d7e; --line:#d7dde5; --bg:#f7f8fa; --panel:#fff; --accent:#0f766e; --warn:#b42318; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: Arial, "Helvetica Neue", sans-serif; color:var(--ink); background:var(--bg); }
    header { background:#22313f; color:#fff; padding:16px 24px; display:flex; align-items:center; justify-content:space-between; gap:16px; }
    header a { color:#fff; text-decoration:none; font-weight:700; }
    nav { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
    nav a, button, .button { border:1px solid var(--line); background:#fff; color:var(--ink); padding:8px 11px; border-radius:6px; text-decoration:none; cursor:pointer; font-size:14px; }
    main { max-width:1120px; margin:0 auto; padding:24px; }
    .band { background:var(--panel); border:1px solid var(--line); padding:18px; border-radius:8px; margin-bottom:16px; }
    .grid { display:grid; grid-template-columns: 1fr 1fr; gap:16px; }
    table { width:100%; border-collapse:collapse; background:#fff; }
    th, td { text-align:left; padding:10px; border-bottom:1px solid var(--line); vertical-align:top; }
    th { font-size:13px; color:var(--muted); }
    input { width:100%; max-width:360px; padding:9px 10px; border:1px solid var(--line); border-radius:6px; }
    label { display:block; font-size:13px; color:var(--muted); margin:10px 0 5px; }
    .status { display:inline-flex; align-items:center; gap:6px; padding:5px 8px; border-radius:999px; font-size:13px; background:#eef7f5; color:var(--accent); }
    .status.off { background:#fff2f0; color:var(--warn); }
    .muted { color:var(--muted); }
    .danger { color:var(--warn); font-weight:700; }
    code { background:#eef1f4; padding:2px 4px; border-radius:4px; }
    @media (max-width: 760px) { header { align-items:flex-start; flex-direction:column; } main { padding:14px; } .grid { grid-template-columns:1fr; } table { font-size:14px; } }
  </style>
</head>
<body>
<header>
  <a href="/">Training CRM Security Lab</a>
  <nav>
    <a href="/search">Search</a>
    <a href="/tools/ping">Ping Tool</a>
    {% if user %}
      <span>{{ user["username"] }} / {{ user["role"] }}</span>
      <form method="post" action="/logout"><button type="submit">Logout</button></form>
    {% else %}
      <a href="/login">Login</a>
    {% endif %}
  </nav>
</header>
<main>
  {% if page == "home" %}
    <section class="band">
      <h1>Dummy CRM</h1>
      <p class="muted">ローカル学習用の CRM です。防御モードを切り替えてログと挙動の差を確認できます。</p>
      <form method="post" action="/admin/waf">
        <input type="hidden" name="enabled" value="{{ '0' if waf_enabled else '1' }}">
        <button type="submit">{{ 'Disable' if waf_enabled else 'Enable' }} Training WAF</button>
        <span class="status {{ '' if waf_enabled else 'off' }}">WAF {{ 'ON' if waf_enabled else 'OFF' }}</span>
      </form>
    </section>
    <div class="grid">
      <section class="band">
        <h2>Customers</h2>
        <table>
          <tr><th>ID</th><th>Name</th><th>Owner</th></tr>
          {% for customer in customers %}
            <tr><td>{{ customer["id"] }}</td><td><a href="/customers/{{ customer["id"] }}">{{ customer["name"] }}</a></td><td>{{ customer["owner"] }}</td></tr>
          {% endfor %}
        </table>
      </section>
      <section class="band">
        <h2>Recent Security Events</h2>
        <table>
          <tr><th>Path</th><th>Status</th><th>Reason</th></tr>
          {% for event in recent %}
            <tr><td><code>{{ event["path"] }}</code></td><td>{{ event["status_code"] }}</td><td class="{{ 'danger' if event["suspicious"] else 'muted' }}">{{ event["reasons"] or 'normal' }}</td></tr>
          {% endfor %}
        </table>
      </section>
    </div>
  {% elif page == "login" %}
    <section class="band">
      <h1>Login</h1>
      {% if error %}<p class="danger">{{ error }}</p>{% endif %}
      <form method="post">
        <label>Username</label><input name="username" autocomplete="username">
        <label>Password</label><input name="password" type="password" autocomplete="current-password">
        <p><button type="submit">Login</button></p>
      </form>
      <p class="muted">Training account: <code>alice / alice123</code></p>
    </section>
  {% elif page == "customer" %}
    <section class="band">
      <h1>{{ customer["name"] }}</h1>
      <p><strong>Email:</strong> {{ customer["email"] }}</p>
      <p><strong>Owner:</strong> {{ customer["owner"] }}</p>
      <p><strong>Notes:</strong> {{ customer["notes"] }}</p>
    </section>
  {% elif page == "search" %}
    <section class="band">
      <h1>Search Customers</h1>
      <form method="get">
        <label>Query</label><input name="q" value="{{ query }}">
        <button type="submit">Search</button>
      </form>
      {% if query %}<p>Results for: {{ query|safe if not waf_enabled else query }}</p>{% endif %}
      <table>
        <tr><th>Name</th><th>Email</th><th>Owner</th></tr>
        {% for row in rows %}
          <tr><td>{{ row["name"] }}</td><td>{{ row["email"] }}</td><td>{{ row["owner"] }}</td></tr>
        {% endfor %}
      </table>
    </section>
  {% elif page == "ping" %}
    <section class="band">
      <h1>Diagnostics</h1>
      <form method="post">
        <label>Host</label><input name="host" value="{{ host }}">
        <button type="submit">Run</button>
      </form>
      <p><code>{{ output }}</code></p>
    </section>
  {% endif %}
</main>
</body>
</html>
"""


class AttackerManager:
    def __init__(self):
        self.process = None
        self.thread = None
        self.logs: list[dict[str, Any]] = []
        self.read_index = 0
        self.status = "stopped"

    def start(self, rounds: int = 8, delay: float = 1.0, use_llm: bool = False, model: str = "llama3") -> tuple[bool, str]:
        if self.process and self.process.poll() is None:
            return False, "Already running"

        self.logs = []
        self.read_index = 0
        self.status = "running"
        
        # Build command. Force unbuffered python output so we can read logs in real time.
        cmd = [sys.executable, "-u", str(BASE_DIR / "attacker.py"), "--rounds", str(rounds), "--delay", str(delay)]
        if use_llm:
            cmd.append("--use-llm")
            cmd.append("--model")
            cmd.append(model)

        try:
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=str(BASE_DIR)
            )
        except Exception as e:
            self.status = "stopped"
            return False, str(e)

        self.thread = threading.Thread(target=self._read_output, daemon=True)
        self.thread.start()
        return True, "Started"

    def _read_output(self) -> None:
        self.logs.append({"type": "sys", "message": f"[System] Attacker process started with PID {self.process.pid if self.process else 'unknown'}"})
        
        if self.process and self.process.stdout:
            while True:
                line = self.process.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                
                try:
                    data = json.loads(line)
                    self.logs.append({
                        "type": "probe",
                        "name": data.get("name"),
                        "status_code": data.get("status_code"),
                        "url": data.get("url"),
                        "finding": data.get("finding"),
                        "evidence": data.get("evidence")
                    })
                except Exception:
                    self.logs.append({"type": "sys", "message": f"[Attacker Output] {line}"})

        if self.process:
            ret = self.process.wait()
        else:
            ret = 0
            
        self.status = "stopped"
        self.logs.append({"type": "sys", "message": f"[System] Attacker process finished (exit code {ret})."})

    def stop(self) -> tuple[bool, str]:
        if not self.process or self.process.poll() is not None:
            self.status = "stopped"
            return False, "Not running"
        
        self.process.terminate()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.kill()
            
        self.status = "stopped"
        return True, "Stopped"

    def get_new_logs(self) -> list[dict[str, Any]]:
        new_logs = self.logs[self.read_index:]
        self.read_index = len(self.logs)
        return new_logs


attacker_manager = AttackerManager()


@app.route("/admin/dashboard")
def admin_dashboard() -> str:
    return render_template("dashboard.html", current_mode="integrated")


@app.route("/admin/defender")
def admin_defender() -> str:
    return render_template("dashboard.html", current_mode="defender")


@app.route("/admin/attacker")
def admin_attacker() -> str:
    return render_template("dashboard.html", current_mode="attacker")


@app.route("/api/attack/start", methods=["POST"])
def api_attack_start() -> dict[str, Any]:
    data = request.json or {}
    rounds = int(data.get("rounds", 8))
    delay = float(data.get("delay", 1.0))
    use_llm = bool(data.get("use_llm", False))
    model = str(data.get("model", "llama3"))
    
    success, msg = attacker_manager.start(rounds, delay, use_llm, model)
    if success:
        return {"status": "started"}
    else:
        return {"status": "error", "message": msg}


@app.route("/api/attack/stop", methods=["POST"])
def api_attack_stop() -> dict[str, Any]:
    success, msg = attacker_manager.stop()
    if success:
        return {"status": "stopped"}
    else:
        return {"status": "error", "message": msg}


@app.route("/api/attack/status")
def api_attack_status() -> dict[str, Any]:
    new_logs = attacker_manager.get_new_logs()
    return {
        "status": attacker_manager.status,
        "new_logs": new_logs
    }


def shutdown_server() -> None:
    attacker_manager.stop()
    time.sleep(0.8)
    os._exit(0)


@app.route("/api/shutdown", methods=["POST"])
def api_shutdown() -> dict[str, str]:
    threading.Thread(target=shutdown_server, daemon=True).start()
    return {"status": "shutdown_initiated"}


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)

