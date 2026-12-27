#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Eclipse Launcher authentication service.

Stores PBKDF2-HMAC-SHA256 password hashes and SHA-256 hashes of random session
tokens. Supports SQLite for local development and PostgreSQL (Supabase/Render)
when DATABASE_URL is set. Profiles are managed by an administrator through
the local CLI; the launcher cannot change game nicknames.

Optional email confirmation uses SMTP (for example Resend) when
REQUIRE_EMAIL_VERIFICATION=1 and SMTP_* variables are configured.

Run:
  python server/auth_server.py serve --host 127.0.0.1 --port 8765
  python server/auth_server.py admin add player "StrongPassword123" --game-name Player
  python server/auth_server.py admin list
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("ECLIPSE_AUTH_DB", str(BASE_DIR / "eclipse_auth.db")))
SESSION_TTL_SECONDS = 30 * 24 * 3600
PBKDF2_ITERATIONS = 210_000
VERIFY_CODE_TTL_SECONDS = 15 * 60
VERIFY_MAX_ATTEMPTS = 5
RESEND_COOLDOWN_SECONDS = 60
REGISTER_IP_LIMIT = 10
REGISTER_EMAIL_LIMIT = 3
VERIFY_IP_LIMIT = 30
RESEND_IP_LIMIT = 5
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
GAMENAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
LOGIN_FAILURE_LIMIT = 5
LOGIN_FAILURE_WINDOW = 300
FAILED_LOGINS = {}
FAILED_LOGINS_LOCK = threading.Lock()


def safe_log(message: str):
    """Logging that never breaks HTTP handling when stderr is unavailable (pythonw)."""
    try:
        if sys.stderr is not None:
            sys.stderr.write("[auth] " + str(message) + "\n")
            sys.stderr.flush()
    except Exception:
        pass


def login_blocked(key):
    now = time.time()
    with FAILED_LOGINS_LOCK:
        attempts = [t for t in FAILED_LOGINS.get(key, []) if now - t < LOGIN_FAILURE_WINDOW]
        if attempts:
            FAILED_LOGINS[key] = attempts
        else:
            FAILED_LOGINS.pop(key, None)
        if len(attempts) >= LOGIN_FAILURE_LIMIT:
            return int(LOGIN_FAILURE_WINDOW - (now - attempts[0])) + 1
    return 0


def record_login_failure(key):
    now = time.time()
    with FAILED_LOGINS_LOCK:
        attempts = [t for t in FAILED_LOGINS.get(key, []) if now - t < LOGIN_FAILURE_WINDOW]
        attempts.append(now)
        FAILED_LOGINS[key] = attempts
        if len(FAILED_LOGINS) > 5000:
            for stale in list(FAILED_LOGINS.keys())[:1000]:
                FAILED_LOGINS.pop(stale, None)


def clear_login_failures(key):
    with FAILED_LOGINS_LOCK:
        FAILED_LOGINS.pop(key, None)


def reset_rate_limits():
    """Used by tests and reloads; limits are in-memory and reset on process restart."""
    with FAILED_LOGINS_LOCK:
        FAILED_LOGINS.clear()
    with RATE_LIMITER._lock:
        RATE_LIMITER._events.clear()


class SlidingWindowLimiter:
    """In-memory per-key sliding-window limiter for registration/verification endpoints."""

    def __init__(self):
        self._lock = threading.Lock()
        self._events = {}

    def retry_after(self, key: str, limit: int, window: int):
        now = time.time()
        with self._lock:
            events = [t for t in self._events.get(key, []) if now - t < window]
            if events:
                self._events[key] = events
            else:
                self._events.pop(key, None)
            if len(events) >= limit:
                return int(window - (now - events[0])) + 1
        return 0

    def record(self, key: str, window: int):
        now = time.time()
        with self._lock:
            events = [t for t in self._events.get(key, []) if now - t < window]
            events.append(now)
            self._events[key] = events
            if len(self._events) > 10000:
                for stale in list(self._events.keys())[:2000]:
                    self._events.pop(stale, None)


RATE_LIMITER = SlidingWindowLimiter()


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def database_url() -> str:
    return os.environ.get("DATABASE_URL", "").strip()


def is_postgres() -> bool:
    return bool(database_url())


def email_verification_required() -> bool:
    return os.environ.get("REQUIRE_EMAIL_VERIFICATION", "").strip().lower() in ("1", "true", "yes", "on")


def smtp_config():
    return {
        "host": os.environ.get("SMTP_HOST", "").strip(),
        "port": os.environ.get("SMTP_PORT", "587").strip() or "587",
        "user": os.environ.get("SMTP_USER", ""),
        "password": os.environ.get("SMTP_PASSWORD", ""),
        "from": os.environ.get("SMTP_FROM", "").strip(),
        "security": os.environ.get("SMTP_SECURITY", "").strip().lower(),
    }


def email_config_problem():
    """Returns a short configuration problem name, or None when SMTP looks usable."""
    cfg = smtp_config()
    if not cfg["host"] or any(ch in cfg["host"] for ch in "\r\n \t"):
        return "SMTP_HOST"
    try:
        port = int(cfg["port"])
    except ValueError:
        return "SMTP_PORT"
    if port <= 0 or port > 65535:
        return "SMTP_PORT"
    if cfg["security"] not in ("", "starttls", "ssl", "none"):
        return "SMTP_SECURITY"
    if not cfg["from"] or "@" not in cfg["from"] or any(ch in cfg["from"] for ch in "\r\n"):
        return "SMTP_FROM"
    if cfg["user"] and not cfg["password"]:
        return "SMTP_PASSWORD"
    return None


# ---------------------------------------------------------------------------
# Database layer (SQLite local / PostgreSQL cloud via DATABASE_URL)
# ---------------------------------------------------------------------------

class CompatConn:
    """Thin DB-API compatibility layer for SQLite (local) and PostgreSQL (Render/Supabase)."""

    def __init__(self, conn, pg: bool):
        self._conn = conn
        self.pg = pg

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self._conn.commit()
            else:
                self._conn.rollback()
        finally:
            try:
                self._conn.close()
            except Exception:
                pass
        return False

    def execute(self, sql: str, params=()):
        if self.pg:
            sql = sql.replace("username = ? COLLATE NOCASE", "LOWER(username) = LOWER(?)")
            sql = sql.replace("email = ? COLLATE NOCASE", "LOWER(email) = LOWER(?)")
            sql = sql.replace("COLLATE NOCASE", "")
            sql = sql.replace("?", "%s")
            return self._conn.execute(sql, params)
        return self._conn.execute(sql, params)

    def commit(self):
        self._conn.commit()


def db_connect():
    url = database_url()
    if url:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError("psycopg is required when DATABASE_URL is set; add psycopg[binary] to requirements.txt") from exc
        if url.startswith("postgres://"):
            url = "postgresql://" + url[len("postgres://"):]
        return CompatConn(psycopg.connect(url, row_factory=dict_row, connect_timeout=10), True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return CompatConn(conn, False)


def init_db():
    if is_postgres():
        with db_connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS profiles (
                id SERIAL PRIMARY KEY,
                username TEXT NOT NULL,
                email TEXT,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                iterations INTEGER NOT NULL,
                game_name TEXT NOT NULL,
                allowed_versions TEXT NOT NULL DEFAULT '1.21.11',
                blocked INTEGER NOT NULL DEFAULT 0,
                created_at BIGINT NOT NULL,
                email_verified INTEGER NOT NULL DEFAULT 1,
                verify_code_hash TEXT,
                verify_expires BIGINT,
                verify_attempts INTEGER NOT NULL DEFAULT 0,
                verify_sent_at BIGINT
            )""")
            for column_ddl in (
                "ALTER TABLE profiles ADD COLUMN IF NOT EXISTS email_verified INTEGER NOT NULL DEFAULT 1",
                "ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_code_hash TEXT",
                "ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_expires BIGINT",
                "ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_attempts INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE profiles ADD COLUMN IF NOT EXISTS verify_sent_at BIGINT",
            ):
                conn.execute(column_ddl)
            conn.execute("""CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                profile_id INTEGER NOT NULL UNIQUE REFERENCES profiles(id) ON DELETE CASCADE,
                expires_at BIGINT NOT NULL,
                created_at BIGINT NOT NULL
            )""")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_username_lower ON profiles (LOWER(username))")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_email_lower ON profiles (LOWER(email)) WHERE email IS NOT NULL")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_profile_unique ON sessions (profile_id)")
        return

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db_connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            email TEXT,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            iterations INTEGER NOT NULL,
            game_name TEXT NOT NULL,
            allowed_versions TEXT NOT NULL DEFAULT '1.21.11',
            blocked INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            email_verified INTEGER NOT NULL DEFAULT 1,
            verify_code_hash TEXT,
            verify_expires INTEGER,
            verify_attempts INTEGER NOT NULL DEFAULT 0,
            verify_sent_at INTEGER
        )""")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(profiles)")}
        for name, ddl in (
            ("email_verified", "INTEGER NOT NULL DEFAULT 1"),
            ("verify_code_hash", "TEXT"),
            ("verify_expires", "INTEGER"),
            ("verify_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("verify_sent_at", "INTEGER"),
        ):
            if name not in columns:
                conn.execute("ALTER TABLE profiles ADD COLUMN " + name + " " + ddl)
        conn.execute("""CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            profile_id INTEGER NOT NULL UNIQUE,
            expires_at INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_profile ON sessions(profile_id)")


def hash_password(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def split_versions(value: str):
    return [v.strip() for v in value.split(",") if v.strip()]


def public_profile(row):
    return {
        "username": row["username"],
        "displayName": row["username"],
        "email": row["email"] or "",
        "gameName": row["game_name"],
        "allowedVersions": split_versions(row["allowed_versions"]),
        "blocked": bool(row["blocked"]),
    }


def find_user(conn, username: str):
    return conn.execute(
        "SELECT * FROM profiles WHERE username = ? COLLATE NOCASE "
        "OR (email IS NOT NULL AND email = ? COLLATE NOCASE)",
        (username, username),
    ).fetchone()


def create_session(conn, profile_id: int, ttl_seconds: int = SESSION_TTL_SECONDS):
    # In PostgreSQL, lock the profile row so concurrent logins are serialized and
    # the UNIQUE(profile_id) constraint guarantees exactly one active session.
    if getattr(conn, "pg", False):
        conn.execute("SELECT id FROM profiles WHERE id = ? FOR UPDATE", (profile_id,)).fetchone()
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    expires = now + max(60, ttl_seconds)
    # One active session per profile: a new login terminates the previous session.
    conn.execute("DELETE FROM sessions WHERE profile_id = ?", (profile_id,))
    conn.execute(
        "INSERT INTO sessions(token_hash, profile_id, expires_at, created_at) VALUES(?,?,?,?)",
        (token_hash(token), profile_id, expires, now),
    )
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    return token, expires


def session_profile(conn, token: str):
    if not token:
        return None
    row = conn.execute(
        "SELECT p.* FROM sessions s JOIN profiles p ON p.id = s.profile_id "
        "WHERE s.token_hash = ? AND s.expires_at > ?",
        (token_hash(token), int(time.time())),
    ).fetchone()
    return row


def is_integrity_error(exc) -> bool:
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    return type(exc).__name__ in ("IntegrityError", "UniqueViolation")


# ---------------------------------------------------------------------------
# Email confirmation (optional, SMTP / Resend)
# ---------------------------------------------------------------------------

class EmailSendError(Exception):
    pass


def generate_verification_code() -> str:
    return "%06d" % secrets.randbelow(1_000_000)


def verification_code_hash(email: str, code: str) -> str:
    material = "eclipse-verify:" + email.strip().lower() + ":" + code.strip()
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def send_verification_email(to_email: str, code: str, username: str):
    problem = email_config_problem()
    if problem:
        raise EmailSendError("smtp_not_configured:" + problem)
    cfg = smtp_config()
    port = int(cfg["port"])
    security = cfg["security"] or ("ssl" if port == 465 else "starttls")

    message = EmailMessage()
    message["Subject"] = "Eclipse — подтверждение email"
    message["From"] = cfg["from"]
    message["To"] = to_email
    message.set_content(
        "Здравствуйте!\n\n"
        "Код подтверждения Eclipse: " + code + "\n\n"
        "Код действует 15 минут. Если вы не регистрировались в Eclipse, просто проигнорируйте это письмо.\n"
    )

    server = None
    try:
        context = ssl.create_default_context()
        if security == "ssl":
            server = smtplib.SMTP_SSL(cfg["host"], port, timeout=10, context=context)
        else:
            server = smtplib.SMTP(cfg["host"], port, timeout=10)
        try:
            server.ehlo()
        except Exception:
            pass
        if security == "starttls":
            server.starttls(context=context)
            try:
                server.ehlo()
            except Exception:
                pass
        if cfg["user"]:
            server.login(cfg["user"], cfg["password"])
        server.send_message(message)
        try:
            server.quit()
        except Exception:
            try:
                server.close()
            except Exception:
                pass
        server = None
    except Exception as exc:
        if server is not None:
            try:
                server.close()
            except Exception:
                pass
        raise EmailSendError(type(exc).__name__) from exc


# ---------------------------------------------------------------------------
# Web pages
# ---------------------------------------------------------------------------

REGISTER_PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Eclipse — регистрация</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Segoe UI,Arial,sans-serif;color:#f5f1ff;background:radial-gradient(1200px 600px at 70% 20%,#3a1d5e 0,#0b0c1a 55%,#070812 100%);display:flex;align-items:center;justify-content:center;padding:24px}
.card{width:100%;max-width:430px;border:1px solid rgba(255,255,255,.16);border-radius:24px;padding:32px;background:rgba(15,18,36,.9);box-shadow:0 24px 80px rgba(0,0,0,.5)}
.brand{font-size:13px;letter-spacing:.28em;color:#d7c6ff;font-weight:700;margin-bottom:22px}
h1{font-size:28px;margin:0 0 8px}p{font-size:14px;line-height:1.5;color:#b9bdd8;margin:0 0 22px}
label{display:block;font-size:11px;letter-spacing:.08em;color:#aeb2d0;margin:14px 0 6px}
input{width:100%;padding:13px 14px;border-radius:12px;border:1px solid rgba(255,255,255,.22);background:rgba(10,12,26,.75);color:#fff;font-size:15px;outline:none}
input:focus{border-color:#d7c6ff}button{width:100%;margin-top:22px;padding:14px;border:0;border-radius:14px;background:linear-gradient(135deg,#e8d7ff,#c8b2ff,#ffd2b8);color:#171225;font-size:16px;font-weight:700;cursor:pointer}
button:disabled{opacity:.5}.msg{margin-top:16px;font-size:13px;line-height:1.45;min-height:20px}.ok{color:#9af0d0}.err{color:#ffb4ae}.foot{margin-top:18px;font-size:12px;color:#8f94b6}
#verifyBox{display:none;margin-top:20px;padding-top:18px;border-top:1px solid rgba(255,255,255,.14)}
.link{display:block;width:100%;margin-top:10px;padding:10px;border:1px solid rgba(255,255,255,.18);border-radius:12px;background:rgba(255,255,255,.06);color:#d7d3ef;font-size:13px;cursor:pointer}
</style></head><body><div class="card">
<div class="brand">ECLIPSE</div><h1>Регистрация</h1>
<p>Создай аккаунт Eclipse. После регистрации войди с этой почтой и паролем в лаунчер.</p>
<label>EMAIL</label><input id="email" type="email" autocomplete="email" placeholder="you@example.com">
<label>ПАРОЛЬ</label><input id="password" type="password" autocomplete="new-password" placeholder="Минимум 8 символов">
<button id="go">Зарегистрироваться</button>
<div id="verifyBox">
<label>КОД ИЗ ПИСЬМА</label><input id="code" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6 цифр">
<button id="verify">Подтвердить email</button>
<button id="resend" class="link" type="button">Отправить код ещё раз</button>
</div>
<div id="msg" class="msg"></div>
<div class="foot">Один аккаунт — одна активная сессия. Пароль хранится только в виде PBKDF2-хеша.</div>
</div><script>
const go=document.getElementById('go'),msg=document.getElementById('msg'),verifyBox=document.getElementById('verifyBox'),verifyBtn=document.getElementById('verify'),resendBtn=document.getElementById('resend');
function show(text,kind){msg.className='msg '+(kind||'');msg.textContent=text;}
async function api(path,body){try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});let d={};try{d=await r.json()}catch(e){}return {ok:r.ok,status:r.status,d};}catch(e){return {ok:false,status:0,d:{message:'Сервер недоступен. Если он запускался после сна, подожди около минуты и попробуй снова.'}};}}
async function register(){const email=document.getElementById('email').value.trim(),password=document.getElementById('password').value;
if(!email||password.length<8){show('Укажи email и пароль минимум 8 символов','err');return}
go.disabled=true;show('Создаём аккаунт…','');
const res=await api('/api/register',{email,password});
if(res.ok){if(res.d.verificationRequired){verifyBox.style.display='block';go.textContent='Код отправлен';show('Аккаунт создан. Мы отправили код подтверждения на '+email+'. Введи его ниже.','ok');}
else{show('Аккаунт создан. Теперь войди в лаунчер с этой почтой и паролем.','ok');go.textContent='Готово';}}
else{show(res.d.message||'Ошибка регистрации','err');go.disabled=false}}
async function verify(){const email=document.getElementById('email').value.trim(),code=document.getElementById('code').value.trim();
if(!email||code.length!==6){show('Введи 6-значный код из письма','err');return}
verifyBtn.disabled=true;show('Проверяем код…','');
const res=await api('/api/verify',{email,code});
if(res.ok){verifyBtn.textContent='Email подтверждён';resendBtn.disabled=true;show('Email подтверждён! Теперь войди в лаунчер с этой почтой и паролем.','ok');}
else{verifyBtn.disabled=false;show(res.d.message||'Неверный код','err')}}
async function resend(){const email=document.getElementById('email').value.trim();
if(!email){show('Укажи email','err');return}
resendBtn.disabled=true;show('Отправляем новый код…','');
const res=await api('/api/resend',{email});
resendBtn.disabled=false;show(res.d.message||(res.ok?'Код отправлен.':'Не удалось отправить код'),res.ok?'ok':'err')}
go.onclick=register;verifyBtn.onclick=verify;resendBtn.onclick=resend;
</script></body></html>"""


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "EclipseAuth/1.1"

    def log_message(self, fmt, *args):
        # Keep access logs concise and never print request bodies, tokens or passwords.
        try:
            safe_log("%s - %s" % (self.address_string(), fmt % args))
        except Exception:
            pass

    def send_json(self, status: int, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, status: int, html: str):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def try_send_error(self, status: int, data):
        try:
            self.send_json(status, data)
        except Exception:
            pass

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > 16384:
            return None
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    def bearer_token(self):
        header = self.headers.get("Authorization", "")
        if header.lower().startswith("bearer "):
            return header[7:].strip()
        return ""

    def do_GET(self):
        try:
            self._handle_get()
        except Exception as exc:
            safe_log("GET handler error: " + type(exc).__name__)
            self.try_send_error(503, {"error": "service_unavailable", "message": "Сервер авторизации временно недоступен. Повтори запрос позже."})

    def do_POST(self):
        try:
            self._handle_post()
        except Exception as exc:
            safe_log("POST handler error: " + type(exc).__name__)
            self.try_send_error(503, {"error": "service_unavailable", "message": "Сервер авторизации временно недоступен. Повтори запрос позже."})

    def _handle_get(self):
        path = urlparse(self.path).path
        if path == "/" or path == "/register":
            self.send_html(200, REGISTER_PAGE)
            return
        if path == "/api/health" or path == "/health":
            try:
                with db_connect() as conn:
                    conn.execute("SELECT 1").fetchone()
            except Exception:
                self.send_json(503, {"status": "degraded", "service": "eclipse-auth", "database": "unavailable"})
                return
            self.send_json(200, {"status": "ok", "service": "eclipse-auth"})
            return
        if path == "/api/me":
            auth_token = self.bearer_token()
            with db_connect() as conn:
                row = session_profile(conn, auth_token)
                if row is None:
                    self.send_json(401, {"error": "unauthorized", "message": "Сессия недействительна или истекла"})
                    return
                if bool(row["blocked"]):
                    self.send_json(403, {"error": "blocked", "message": "Доступ профиля заблокирован"})
                    return
                # Sliding session: an active launcher keeps the profile signed in.
                # Renewal happens only for a valid, non-blocked, non-expired session.
                conn.execute("UPDATE sessions SET expires_at=? WHERE token_hash=?",
                             (int(time.time()) + SESSION_TTL_SECONDS, token_hash(auth_token)))
                conn.commit()
                self.send_json(200, {"profile": public_profile(row)})
            return
        self.send_json(404, {"error": "not_found"})

    def _handle_post(self):
        path = urlparse(self.path).path
        if path == "/api/register":
            self._register()
            return
        if path == "/api/verify":
            self._verify_email()
            return
        if path == "/api/resend":
            self._resend_code()
            return
        if path == "/api/login":
            self._login()
            return
        if path == "/api/logout":
            token = self.bearer_token()
            if token:
                with db_connect() as conn:
                    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))
                    conn.commit()
            self.send_json(200, {"ok": True})
            return
        self.send_json(404, {"error": "not_found"})

    def _register(self):
        data = self.read_json()
        if not isinstance(data, dict):
            self.send_json(400, {"error": "bad_request", "message": "Некорректный запрос"})
            return
        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))
        if not EMAIL_RE.match(email):
            self.send_json(400, {"error": "bad_email", "message": "Укажи корректный email"})
            return
        if len(password) < 8:
            self.send_json(400, {"error": "weak_password", "message": "Пароль должен содержать минимум 8 символов"})
            return
        if len(password) > 256:
            self.send_json(400, {"error": "weak_password", "message": "Слишком длинный пароль"})
            return

        ip = self.client_address[0]
        wait = RATE_LIMITER.retry_after("register:ip:" + ip, REGISTER_IP_LIMIT, 3600)
        if wait == 0:
            wait = RATE_LIMITER.retry_after("register:email:" + email, REGISTER_EMAIL_LIMIT, 3600)
        if wait > 0:
            self.send_json(429, {"error": "rate_limited", "message": "Слишком много попыток регистрации. Повтори через %d сек." % wait})
            return
        RATE_LIMITER.record("register:ip:" + ip, 3600)
        RATE_LIMITER.record("register:email:" + email, 3600)

        require_verify = email_verification_required()
        if require_verify:
            problem = email_config_problem()
            if problem:
                safe_log("registration blocked: email config problem " + problem)
                self.send_json(503, {"error": "email_unavailable", "message": "Регистрация временно недоступна: не настроена отправка писем."})
                return

        code = generate_verification_code() if require_verify else None
        code_hash = verification_code_hash(email, code) if require_verify else None
        now = int(time.time())
        created_username = None
        token = None
        expires = None
        row = None
        try:
            with db_connect() as conn:
                if conn.execute("SELECT 1 FROM profiles WHERE email = ? COLLATE NOCASE", (email,)).fetchone():
                    self.send_json(409, {"error": "email_exists", "message": "Этот email уже зарегистрирован"})
                    return
                base = re.sub(r"[^A-Za-z0-9_]", "", email.split("@")[0])[:16]
                if len(base) < 3:
                    base = (base + "Player")[:16]
                username = base
                suffix = 1
                while conn.execute("SELECT 1 FROM profiles WHERE username = ? COLLATE NOCASE", (username,)).fetchone():
                    tail = str(suffix)
                    username = (base[:16 - len(tail)] + tail)
                    suffix += 1
                salt = secrets.token_bytes(16)
                hash_value = hash_password(password, salt, PBKDF2_ITERATIONS)
                if require_verify:
                    conn.execute(
                        "INSERT INTO profiles(username,email,password_hash,salt,iterations,game_name,allowed_versions,blocked,created_at,email_verified,verify_code_hash,verify_expires,verify_attempts,verify_sent_at) "
                        "VALUES(?,?,?,?,?,?,?,0,?,0,?,?,0,?)",
                        (username, email, hash_value, salt.hex(), PBKDF2_ITERATIONS, username, "1.21.11", now, code_hash, now + VERIFY_CODE_TTL_SECONDS, now),
                    )
                else:
                    conn.execute(
                        "INSERT INTO profiles(username,email,password_hash,salt,iterations,game_name,allowed_versions,blocked,created_at) "
                        "VALUES(?,?,?,?,?,?,?,0,?)",
                        (username, email, hash_value, salt.hex(), PBKDF2_ITERATIONS, username, "1.21.11", now),
                    )
                row = conn.execute("SELECT * FROM profiles WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
                if not require_verify:
                    token, expires = create_session(conn, row["id"])
                conn.commit()
                created_username = username
        except Exception as exc:
            if is_integrity_error(exc):
                self.send_json(409, {"error": "email_exists", "message": "Этот email уже зарегистрирован или логин занят. Попробуй ещё раз."})
                return
            raise

        if not require_verify:
            self.send_json(201, {"token": token, "expiresAt": expires, "profile": public_profile(row)})
            return

        try:
            send_verification_email(email, code, created_username)
        except EmailSendError as exc:
            safe_log("verification email failed: " + type(exc).__name__)
            try:
                with db_connect() as conn:
                    conn.execute("DELETE FROM profiles WHERE email = ? COLLATE NOCASE AND email_verified = 0 AND verify_code_hash = ?", (email, code_hash))
                    conn.commit()
            except Exception as cleanup_exc:
                safe_log("verification cleanup failed: " + type(cleanup_exc).__name__)
            self.send_json(503, {"error": "email_unavailable", "message": "Не удалось отправить письмо с кодом. Проверь адрес или попробуй позже."})
            return

        self.send_json(201, {"verificationRequired": True, "email": email, "message": "Мы отправили код подтверждения на " + email})

    def _verify_email(self):
        data = self.read_json()
        if not isinstance(data, dict):
            self.send_json(400, {"error": "bad_request", "message": "Некорректный запрос"})
            return
        email = str(data.get("email", "")).strip().lower()
        code = str(data.get("code", "")).strip()
        if not EMAIL_RE.match(email) or not re.match(r"^\d{6}$", code):
            self.send_json(400, {"error": "invalid_code", "message": "Введи 6-значный код из письма"})
            return
        ip = self.client_address[0]
        wait = RATE_LIMITER.retry_after("verify:ip:" + ip, VERIFY_IP_LIMIT, 600)
        if wait > 0:
            self.send_json(429, {"error": "rate_limited", "message": "Слишком много попыток. Повтори через %d сек." % wait})
            return
        RATE_LIMITER.record("verify:ip:" + ip, 600)

        with db_connect() as conn:
            row = conn.execute("SELECT * FROM profiles WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
            if row is None:
                self.send_json(400, {"error": "invalid_code", "message": "Неверный или просроченный код"})
                return
            if bool(row["email_verified"]):
                self.send_json(409, {"error": "already_verified", "message": "Email уже подтверждён. Войди в лаунчер."})
                return
            now = int(time.time())
            expires_at = int(row["verify_expires"] or 0)
            attempts = int(row["verify_attempts"] or 0)
            if not row["verify_code_hash"] or expires_at <= now:
                self.send_json(400, {"error": "code_expired", "message": "Код истёк. Запроси новый код на странице регистрации."})
                return
            if attempts >= VERIFY_MAX_ATTEMPTS:
                self.send_json(429, {"error": "too_many_attempts", "message": "Слишком много неверных попыток. Запроси новый код."})
                return
            candidate = verification_code_hash(email, code)
            if not hmac.compare_digest(candidate, str(row["verify_code_hash"])):
                conn.execute("UPDATE profiles SET verify_attempts = verify_attempts + 1 WHERE id = ?", (row["id"],))
                conn.commit()
                self.send_json(400, {"error": "invalid_code", "message": "Неверный код. Проверь письмо и попробуй снова."})
                return
            if bool(row["blocked"]):
                self.send_json(403, {"error": "blocked", "message": "Доступ профиля заблокирован администратором"})
                return
            conn.execute(
                "UPDATE profiles SET email_verified = 1, verify_code_hash = NULL, verify_expires = NULL, verify_attempts = 0 WHERE id = ?",
                (row["id"],),
            )
            fresh = conn.execute("SELECT * FROM profiles WHERE id = ?", (row["id"],)).fetchone()
            token, expires = create_session(conn, row["id"])
            conn.commit()
            self.send_json(200, {"verified": True, "token": token, "expiresAt": expires, "profile": public_profile(fresh)})

    def _resend_code(self):
        data = self.read_json()
        if not isinstance(data, dict):
            self.send_json(400, {"error": "bad_request", "message": "Некорректный запрос"})
            return
        email = str(data.get("email", "")).strip().lower()
        if not EMAIL_RE.match(email):
            self.send_json(400, {"error": "bad_email", "message": "Укажи корректный email"})
            return
        if not email_verification_required():
            self.send_json(400, {"error": "verification_disabled", "message": "Подтверждение email сейчас не требуется."})
            return
        problem = email_config_problem()
        if problem:
            self.send_json(503, {"error": "email_unavailable", "message": "Отправка писем временно недоступна."})
            return
        ip = self.client_address[0]
        wait = RATE_LIMITER.retry_after("resend:ip:" + ip, RESEND_IP_LIMIT, 3600)
        if wait > 0:
            self.send_json(429, {"error": "rate_limited", "message": "Слишком много запросов. Повтори через %d сек." % wait})
            return
        RATE_LIMITER.record("resend:ip:" + ip, 3600)

        now = int(time.time())
        new_code = None
        target_username = None
        with db_connect() as conn:
            row = conn.execute("SELECT * FROM profiles WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
            if row is not None and not bool(row["email_verified"]) and not bool(row["blocked"]):
                last_sent = int(row["verify_sent_at"] or 0)
                if now - last_sent >= RESEND_COOLDOWN_SECONDS:
                    new_code = generate_verification_code()
                    conn.execute(
                        "UPDATE profiles SET verify_code_hash = ?, verify_expires = ?, verify_attempts = 0, verify_sent_at = ? WHERE id = ?",
                        (verification_code_hash(email, new_code), now + VERIFY_CODE_TTL_SECONDS, now, row["id"]),
                    )
                    conn.commit()
                    target_username = row["username"]
        if new_code is not None:
            try:
                send_verification_email(email, new_code, target_username)
            except EmailSendError as exc:
                safe_log("resend email failed: " + type(exc).__name__)
        self.send_json(200, {"ok": True, "message": "Если аккаунт существует и ещё не подтверждён, мы отправили новый код. Проверь почту и папку «Спам»."})

    def _login(self):
        data = self.read_json()
        if not isinstance(data, dict):
            self.send_json(400, {"error": "bad_request", "message": "Некорректный запрос"})
            return
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if not username or not password:
            self.send_json(400, {"error": "bad_request", "message": "Введите логин и пароль"})
            return
        rate_key = (self.client_address[0], username.lower())
        wait_seconds = login_blocked(rate_key)
        if wait_seconds > 0:
            self.send_json(429, {"error": "rate_limited",
                                 "message": "Слишком много неверных попыток. Повтори через %d сек." % wait_seconds})
            return
        with db_connect() as conn:
            row = find_user(conn, username)
            if row is None:
                # Constant-work dummy verification to avoid a timing oracle.
                hash_password(password, b"eclipse-invalid-user-salt", PBKDF2_ITERATIONS)
                record_login_failure(rate_key)
                self.send_json(401, {"error": "invalid_credentials", "message": "Неверный логин или пароль"})
                return
            candidate = hash_password(password, bytes.fromhex(row["salt"]), int(row["iterations"]))
            if not hmac.compare_digest(candidate, row["password_hash"]):
                record_login_failure(rate_key)
                self.send_json(401, {"error": "invalid_credentials", "message": "Неверный логин или пароль"})
                return
            clear_login_failures(rate_key)
            if bool(row["blocked"]):
                self.send_json(403, {"error": "blocked", "message": "Доступ профиля заблокирован администратором"})
                return
            if not bool(row["email_verified"]) and email_verification_required():
                self.send_json(403, {"error": "email_not_verified", "message": "Email не подтверждён. Введи код из письма на странице регистрации."})
                return
            token, expires = create_session(conn, row["id"])
            conn.commit()
            self.send_json(200, {
                "token": token,
                "expiresAt": expires,
                "profile": public_profile(row),
            })


# ---------------------------------------------------------------------------
# Admin CLI (runs locally or in a Render shell; never exposed over HTTP)
# ---------------------------------------------------------------------------

def admin_add(args):
    if not USERNAME_RE.match(args.username):
        raise SystemExit("Username must be 3-32 chars: letters, digits, _ . -")
    if len(args.password) < 8:
        raise SystemExit("Password must contain at least 8 characters")
    game_name = args.game_name or args.username
    if not GAMENAME_RE.match(game_name):
        raise SystemExit("Game name must be 3-16 chars: letters, digits, underscore")
    versions = ",".join(split_versions(args.versions))
    if not versions:
        raise SystemExit("At least one allowed version is required")
    email = (args.email or "").strip().lower() or None
    if email and not EMAIL_RE.match(email):
        raise SystemExit("Invalid email format")
    salt = secrets.token_bytes(16)
    iterations = PBKDF2_ITERATIONS
    hash_value = hash_password(args.password, salt, iterations)
    with db_connect() as conn:
        if find_user(conn, args.username) is not None:
            raise SystemExit("Profile already exists: " + args.username)
        if email and conn.execute("SELECT 1 FROM profiles WHERE email = ? COLLATE NOCASE", (email,)).fetchone():
            raise SystemExit("Email already used by another profile")
        conn.execute(
            "INSERT INTO profiles(username,email,password_hash,salt,iterations,game_name,allowed_versions,blocked,created_at) "
            "VALUES(?,?,?,?,?,?,?,0,?)",
            (args.username, email, hash_value, salt.hex(), iterations, game_name, versions, int(time.time())),
        )
        conn.commit()
    print("Profile created: %s (game name %s, versions %s)" % (args.username, game_name, versions))


def admin_list(_args):
    with db_connect() as conn:
        rows = conn.execute("SELECT username, email, game_name, allowed_versions, blocked, created_at FROM profiles ORDER BY username").fetchall()
    if not rows:
        print("No profiles.")
        return
    for row in rows:
        print("%-20s email=%-28s game=%-16s versions=%-18s blocked=%s" % (
            row["username"], row["email"] or "-", row["game_name"], row["allowed_versions"],
            "yes" if row["blocked"] else "no"))


def admin_email(args):
    email = (args.email or "").strip().lower()
    if not EMAIL_RE.match(email):
        raise SystemExit("Invalid email format")
    with db_connect() as conn:
        row = find_user(conn, args.username)
        if row is None:
            raise SystemExit("Profile not found: " + args.username)
        conn.execute(
            "UPDATE profiles SET email=?, email_verified=1, verify_code_hash=NULL, verify_expires=NULL, verify_attempts=0 WHERE id=?",
            (email, row["id"]),
        )
        conn.commit()
    print("Email updated for " + args.username)


def admin_passwd(args):
    if len(args.password) < 8:
        raise SystemExit("Password must contain at least 8 characters")
    salt = secrets.token_bytes(16)
    hash_value = hash_password(args.password, salt, PBKDF2_ITERATIONS)
    with db_connect() as conn:
        row = find_user(conn, args.username)
        if row is None:
            raise SystemExit("Profile not found: " + args.username)
        conn.execute("UPDATE profiles SET password_hash=?, salt=?, iterations=? WHERE id=?",
                     (hash_value, salt.hex(), PBKDF2_ITERATIONS, row["id"]))
        conn.execute("DELETE FROM sessions WHERE profile_id=?", (row["id"],))
        conn.commit()
    print("Password changed and all sessions revoked: " + args.username)


def admin_block(args, blocked: bool):
    with db_connect() as conn:
        row = find_user(conn, args.username)
        if row is None:
            raise SystemExit("Profile not found: " + args.username)
        conn.execute("UPDATE profiles SET blocked=? WHERE id=?", (1 if blocked else 0, row["id"]))
        if blocked:
            conn.execute("DELETE FROM sessions WHERE profile_id=?", (row["id"],))
        conn.commit()
    print(("Blocked: " if blocked else "Unblocked: ") + args.username)


def admin_versions(args):
    versions = ",".join(split_versions(args.versions))
    if not versions:
        raise SystemExit("At least one allowed version is required")
    with db_connect() as conn:
        row = find_user(conn, args.username)
        if row is None:
            raise SystemExit("Profile not found: " + args.username)
        conn.execute("UPDATE profiles SET allowed_versions=? WHERE id=?", (versions, row["id"]))
        conn.commit()
    print("Allowed versions for %s: %s" % (args.username, versions))


def admin_kick(args):
    with db_connect() as conn:
        row = find_user(conn, args.username)
        if row is None:
            raise SystemExit("Profile not found: " + args.username)
        conn.execute("DELETE FROM sessions WHERE profile_id=?", (row["id"],))
        conn.commit()
    print("Active sessions revoked: " + args.username)


def admin_delete(args):
    with db_connect() as conn:
        row = find_user(conn, args.username)
        if row is None:
            raise SystemExit("Profile not found: " + args.username)
        conn.execute("DELETE FROM profiles WHERE id=?", (row["id"],))
        conn.commit()
    print("Deleted: " + args.username)


def main():
    parser = argparse.ArgumentParser(prog="auth_server.py")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve")
    serve.add_argument("--host", default="0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    serve.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")))

    admin = sub.add_parser("admin")
    admin_sub = admin.add_subparsers(dest="admin_command", required=True)

    add = admin_sub.add_parser("add")
    add.add_argument("username")
    add.add_argument("password")
    add.add_argument("--game-name", default=None)
    add.add_argument("--email", default=None)
    add.add_argument("--versions", default="1.21.11")
    add.set_defaults(func=admin_add)

    email = admin_sub.add_parser("email")
    email.add_argument("username")
    email.add_argument("email")
    email.set_defaults(func=admin_email)

    lst = admin_sub.add_parser("list")
    lst.set_defaults(func=admin_list)

    passwd = admin_sub.add_parser("passwd")
    passwd.add_argument("username")
    passwd.add_argument("password")
    passwd.set_defaults(func=admin_passwd)

    block = admin_sub.add_parser("block")
    block.add_argument("username")
    block.set_defaults(func=lambda a: admin_block(a, True))

    unblock = admin_sub.add_parser("unblock")
    unblock.add_argument("username")
    unblock.set_defaults(func=lambda a: admin_block(a, False))

    versions = admin_sub.add_parser("versions")
    versions.add_argument("username")
    versions.add_argument("versions")
    versions.set_defaults(func=admin_versions)

    kick = admin_sub.add_parser("kick")
    kick.add_argument("username")
    kick.set_defaults(func=admin_kick)

    delete = admin_sub.add_parser("delete")
    delete.add_argument("username")
    delete.set_defaults(func=admin_delete)

    args = parser.parse_args()
    init_db()
    if args.command == "serve":
        if email_verification_required():
            problem = email_config_problem()
            if problem:
                raise SystemExit("REQUIRE_EMAIL_VERIFICATION is enabled, but SMTP configuration is incomplete: " + problem)
        server = ThreadingHTTPServer((args.host, args.port), Handler)
        db_label = "postgresql" if is_postgres() else str(DB_PATH)
        print("Eclipse auth service on http://%s:%d (db=%s, email_verification=%s)" % (
            args.host, args.port, db_label, "on" if email_verification_required() else "off"), flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return
    args.func(args)


if __name__ == "__main__":
    main()
