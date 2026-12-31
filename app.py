import hashlib
import hmac
import ipaddress
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for


DB_PATH = os.environ.get("PW_POCKET_DB", os.path.join(os.path.dirname(__file__), "pwpocket.sqlite3"))
SALT_SIZE = 16
KEY_SIZE = 32
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
FIELDS = ("title", "username", "password", "website", "notes")

app = Flask(__name__)
app.secret_key = os.environ.get("PW_POCKET_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("PW_POCKET_HTTPS", "0") == "1",
    MAX_CONTENT_LENGTH=64 * 1024,
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA journal_mode = WAL")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                salt BLOB NOT NULL,
                verifier BLOB NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title BLOB NOT NULL,
                username BLOB NOT NULL,
                password BLOB NOT NULL,
                website BLOB NOT NULL,
                notes BLOB NOT NULL,
                read_only INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS entries_user_idx ON entries(user_id);
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                nonce BLOB NOT NULL,
                wrapped_key BLOB NOT NULL,
                created_at TEXT NOT NULL,
                last_activity TEXT NOT NULL
            );
            """
        )
        entry_columns = {row[1] for row in db.execute("PRAGMA table_info(entries)")}
        if "read_only" not in entry_columns:
            db.execute("ALTER TABLE entries ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0")
        session_columns = {row[1] for row in db.execute("PRAGMA table_info(auth_sessions)")}
        if "last_activity" not in session_columns:
            db.execute("ALTER TABLE auth_sessions ADD COLUMN last_activity TEXT")
            db.execute("UPDATE auth_sessions SET last_activity=created_at WHERE last_activity IS NULL")


def derive_key(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=KEY_SIZE,
        maxmem=64 * 1024 * 1024,
    )


def make_verifier(key):
    return hmac.new(key, b"PW_POCKET_LOGIN_VERIFIER_V1", hashlib.sha256).digest()


def verify_master_credentials(user_id, supplied_username, supplied_password):
    if not supplied_username or not supplied_password:
        return False
    user = get_db().execute("SELECT username,salt,verifier FROM users WHERE id=?", (user_id,)).fetchone()
    supplied_id = supplied_username.strip().casefold().encode("utf-8")
    actual_id = user["username"].casefold().encode("utf-8") if user is not None else b""
    if user is None or not hmac.compare_digest(supplied_id, actual_id):
        return False
    candidate_key = derive_key(supplied_password, user["salt"])
    return hmac.compare_digest(make_verifier(candidate_key), user["verifier"])


def wrapping_key():
    return hashlib.sha256(app.secret_key.encode("utf-8")).digest()


def store_auth_session(db, user_id, key):
    token = secrets.token_urlsafe(32)
    nonce = secrets.token_bytes(12)
    wrapped = AESGCM(wrapping_key()).encrypt(nonce, key, token.encode("ascii"))
    db.execute(
        "INSERT INTO auth_sessions(token,user_id,nonce,wrapped_key,created_at,last_activity) VALUES(?,?,?,?,?,?)",
        (token, user_id, nonce, wrapped, datetime.now(timezone.utc).isoformat(), datetime.now(timezone.utc).isoformat()),
    )
    db.commit()
    session["auth_token"] = token


def encrypt_value(key, user_id, field, value):
    nonce = secrets.token_bytes(12)
    aad = f"pw-pocket:v1:{user_id}:{field}".encode()
    return nonce + AESGCM(key).encrypt(nonce, value.encode("utf-8"), aad)


def decrypt_value(key, user_id, field, value):
    aad = f"pw-pocket:v1:{user_id}:{field}".encode()
    return AESGCM(key).decrypt(value[:12], value[12:], aad).decode("utf-8")


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.before_request
def require_loopback():
    remote = request.remote_addr or ""
    try:
        is_local = ipaddress.ip_address(remote).is_loopback
    except ValueError:
        is_local = False
    host = urlsplit("//" + request.host).hostname
    container_mode = os.environ.get("PW_POCKET_CONTAINER") == "1"
    if (not is_local and not container_mode) or host not in {"localhost", "127.0.0.1", "::1"}:
        abort(403)


@app.before_request
def protect_posts():
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not hmac.compare_digest(supplied, expected):
            abort(400, "요청 토큰이 유효하지 않습니다. 페이지를 새로고침해 주세요.")


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session or "auth_token" not in session:
            return redirect(url_for("login"))
        db = get_db()
        auth = db.execute(
            "SELECT last_activity FROM auth_sessions WHERE token=? AND user_id=?",
            (session["auth_token"], session["user_id"]),
        ).fetchone()
        if auth is None:
            session.clear()
            return redirect(url_for("login"))
        now = datetime.now(timezone.utc)
        last_activity = datetime.fromisoformat(auth["last_activity"])
        if now - last_activity >= timedelta(minutes=10):
            db.execute("DELETE FROM auth_sessions WHERE token=?", (session["auth_token"],))
            db.commit()
            session.clear()
            flash("10분 동안 활동이 없어 자동 로그아웃했습니다.", "error")
            return redirect(url_for("login"))
        db.execute("UPDATE auth_sessions SET last_activity=? WHERE token=?", (now.isoformat(), session["auth_token"]))
        db.commit()
        return view(*args, **kwargs)
    return wrapped


def current_key():
    try:
        token = session["auth_token"]
        row = get_db().execute(
            "SELECT nonce,wrapped_key FROM auth_sessions WHERE token=? AND user_id=?",
            (token, session["user_id"]),
        ).fetchone()
        if row is None:
            abort(401)
        return AESGCM(wrapping_key()).decrypt(row["nonce"], row["wrapped_key"], token.encode("ascii"))
    except (KeyError, ValueError, TypeError):
        abort(401)


@app.get("/")
def index():
    if "user_id" in session and "auth_token" in session:
        return redirect(url_for("vault"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("master_password", "")
        if len(username) < 3 or len(username) > 80:
            flash("아이디는 3~80자로 입력해 주세요.", "error")
        elif len(password) < 12:
            flash("마스터 비밀번호는 12자 이상이어야 합니다.", "error")
        else:
            salt = secrets.token_bytes(SALT_SIZE)
            key = derive_key(password, salt)
            try:
                db = get_db()
                cur = db.execute(
                    "INSERT INTO users(username, salt, verifier, created_at) VALUES (?, ?, ?, ?)",
                    (username, salt, make_verifier(key), datetime.now(timezone.utc).isoformat()),
                )
                session.clear()
                session["user_id"] = cur.lastrowid
                session["username"] = username
                session["csrf_token"] = secrets.token_urlsafe(32)
                store_auth_session(db, cur.lastrowid, key)
                return redirect(url_for("vault"))
            except sqlite3.IntegrityError:
                flash("이미 사용 중인 아이디입니다.", "error")
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("master_password", "")
        user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user:
            key = derive_key(password, user["salt"])
            valid = hmac.compare_digest(make_verifier(key), user["verifier"])
        else:
            # Keep invalid-user attempts from being substantially cheaper.
            derive_key(password or "invalid", b"\0" * SALT_SIZE)
            valid = False
        if valid:
            db = get_db()
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            store_auth_session(db, user["id"], key)
            return redirect(url_for("vault"))
        flash("아이디 또는 마스터 비밀번호를 확인해 주세요.", "error")
    return render_template("auth.html", mode="login")


@app.post("/logout")
@login_required
def logout():
    get_db().execute("DELETE FROM auth_sessions WHERE token=?", (session.get("auth_token", ""),))
    get_db().commit()
    session.clear()
    flash("로그아웃했습니다.", "success")
    return redirect(url_for("login"))


@app.post("/activity")
@login_required
def activity():
    return "", 204


@app.get("/vault")
@login_required
def vault():
    key = current_key()
    rows = get_db().execute("SELECT * FROM entries WHERE user_id = ? ORDER BY updated_at DESC", (session["user_id"],)).fetchall()
    entries = []
    for row in rows:
        try:
            entries.append({"id": row["id"], "title": decrypt_value(key, row["user_id"], "title", row["title"]),
                            "username": decrypt_value(key, row["user_id"], "username", row["username"]),
                            "website": decrypt_value(key, row["user_id"], "website", row["website"]),
                            "read_only": bool(row["read_only"]),
                            "updated_at": row["updated_at"][:10]})
        except Exception:
            abort(500, "보관함 데이터를 복호화할 수 없습니다.")
    return render_template("vault.html", entries=entries)


def entry_values(form):
    values = {field: form.get(field, "").strip() for field in FIELDS}
    if not values["title"]:
        raise ValueError("서비스 이름을 입력해 주세요.")
    if any(len(value) > 10000 for value in values.values()):
        raise ValueError("입력값이 너무 깁니다.")
    return values


@app.route("/entries/new", methods=["GET", "POST"])
@login_required
def new_entry():
    if request.method == "POST":
        try:
            values = entry_values(request.form)
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("entry_form.html", entry=request.form, editing=False, locked=request.form.get("read_only") == "1")
        locked = request.form.get("read_only") == "1"
        if locked and not verify_master_credentials(
            session["user_id"], request.form.get("master_username", ""), request.form.get("master_password_confirm", "")
        ):
            flash("읽기 전용 잠금을 설정하려면 마스터 ID와 비밀번호를 확인해 주세요.", "error")
            return render_template("entry_form.html", entry=request.form, editing=False, locked=True, require_master=True)
        user_id, key = session["user_id"], current_key()
        encrypted = [encrypt_value(key, user_id, field, values[field]) for field in FIELDS]
        now = datetime.now(timezone.utc).isoformat()
        db = get_db()
        db.execute("INSERT INTO entries(user_id,title,username,password,website,notes,read_only,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                   (user_id, *encrypted, int(locked), now, now))
        db.commit()
        flash("항목을 안전하게 저장했습니다.", "success")
        return redirect(url_for("vault"))
    return render_template("entry_form.html", entry={}, editing=False, locked=False)


@app.route("/entries/<int:entry_id>", methods=["GET", "POST"])
@login_required
def edit_entry(entry_id):
    db = get_db()
    row = db.execute("SELECT * FROM entries WHERE id = ? AND user_id = ?", (entry_id, session["user_id"])).fetchone()
    if not row:
        abort(404)
    key, user_id = current_key(), session["user_id"]
    entry = {field: decrypt_value(key, user_id, field, row[field]) for field in FIELDS}
    entry["read_only"] = bool(row["read_only"])
    if request.method == "POST":
        try:
            values = entry_values(request.form)
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("entry_form.html", entry=request.form, editing=True, entry_id=entry_id,
                                   locked=request.form.get("read_only") == "1", require_master=bool(row["read_only"]))
        locked = request.form.get("read_only") == "1"
        password_changed = values["password"] != entry["password"]
        lock_changed = locked != bool(row["read_only"])
        must_confirm = password_changed or lock_changed or bool(row["read_only"])
        if must_confirm and not verify_master_credentials(
            user_id, request.form.get("master_username", ""), request.form.get("master_password_confirm", "")
        ):
            flash("비밀번호 변경 또는 읽기 전용 보호 작업에는 마스터 ID와 비밀번호 확인이 필요합니다.", "error")
            return render_template("entry_form.html", entry=request.form, editing=True, entry_id=entry_id,
                                   locked=locked, require_master=True)
        encrypted = [encrypt_value(key, user_id, field, values[field]) for field in FIELDS]
        db.execute("UPDATE entries SET title=?,username=?,password=?,website=?,notes=?,read_only=?,updated_at=? WHERE id=? AND user_id=?",
                   (*encrypted, int(locked), datetime.now(timezone.utc).isoformat(), entry_id, user_id))
        db.commit()
        flash("항목을 수정했습니다.", "success")
        return redirect(url_for("vault"))
    return render_template("entry_form.html", entry=entry, editing=True, entry_id=entry_id,
                           locked=bool(row["read_only"]), require_master=bool(row["read_only"]))


@app.post("/entries/<int:entry_id>/delete")
@login_required
def delete_entry(entry_id):
    db = get_db()
    row = db.execute("SELECT read_only FROM entries WHERE id=? AND user_id=?", (entry_id, session["user_id"])).fetchone()
    if row is None:
        abort(404)
    if row["read_only"] and not verify_master_credentials(
        session["user_id"], request.form.get("master_username", ""), request.form.get("master_password_confirm", "")
    ):
        flash("읽기 전용 항목을 삭제하려면 마스터 ID와 비밀번호를 확인해 주세요.", "error")
        return redirect(url_for("edit_entry", entry_id=entry_id))
    db.execute("DELETE FROM entries WHERE id = ? AND user_id = ?", (entry_id, session["user_id"]))
    db.commit()
    flash("항목을 삭제했습니다.", "success")
    return redirect(url_for("vault"))


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store"
    return response


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
