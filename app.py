"""
FileHub 2.0 "Harbor"
File sharing: uploads, share links (password / expiry / QR), ZIP, previews,
favorites, dashboard and admin analytics.

Environment variables (all optional except the admin pair if you want /admin):
    SECRET_KEY       session signing key (auto-generated into .secret_key if unset)
    ADMIN_USERNAME   admin login name
    ADMIN_PASSWORD   admin login password
    FLASK_DEBUG=1    debug mode when running `python app.py`
"""
import hmac
import io
import os
import re
import hashlib
import secrets
import shutil
import sqlite3
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from functools import wraps

import qrcode
import qrcode.image.svg
from flask import (Flask, Response, abort, flash, jsonify, redirect,
                   render_template, request, send_file, send_from_directory,
                   session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "database.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_FILE_BYTES = 3 * 1024 ** 3       # largest single file: 3 GB
CHUNK_MB = 8                         # browser sends files in pieces this big
USER_QUOTA = 10 * 1024 ** 3          # storage per user: 10 GB
PART_DIR = os.path.join(UPLOAD_DIR, ".parts")
os.makedirs(PART_DIR, exist_ok=True)
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
LEGACY_OWNER = "__admin__"           # owner of link entries created in v1
RESERVED_NAMES = {"admin", "administrator", "root", "filehub", "system"}


def load_secret():
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    path = os.path.join(BASE_DIR, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as fh:
            fh.write(secrets.token_hex(32))
    with open(path) as fh:
        return fh.read().strip()


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
app.config.update(
    SECRET_KEY=load_secret(),
    MAX_CONTENT_LENGTH=(CHUNK_MB + 24) * 1024 * 1024,   # one chunk per request
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

BLOCKED_EXT = {
    "exe", "msi", "bat", "cmd", "com", "scr", "pif", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "ps1", "sh", "php", "php3", "php5", "phtml", "py", "pl", "rb",
    "jar", "dll", "apk", "app", "deb", "rpm", "hta", "cpl", "reg", "lnk",
    "html", "htm", "xhtml",
}
KINDS = {
    "image": {"png", "jpg", "jpeg", "gif", "webp", "bmp", "svg"},
    "video": {"mp4", "webm", "mov", "mkv", "avi"},
    "audio": {"mp3", "wav", "ogg", "m4a", "flac", "aac"},
    "document": {"pdf", "doc", "docx", "txt", "md", "ppt", "pptx", "xls",
                 "xlsx", "csv", "rtf"},
    "archive": {"zip", "rar", "7z", "tar", "gz"},
}
KIND_ORDER = ["image", "video", "audio", "document", "archive", "other"]
# Only these are ever shown inline in the browser. Everything else downloads.
PREVIEW_MIME = {
    "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
    "gif": "image/gif", "webp": "image/webp",
    "mp4": "video/mp4", "webm": "video/webm",
    "mp3": "audio/mpeg", "wav": "audio/wav", "ogg": "audio/ogg",
    "m4a": "audio/mp4", "pdf": "application/pdf",
}
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,29}$")


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------
def db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def q(sql, args=(), one=False):
    conn = db()
    try:
        rows = conn.execute(sql, args).fetchall()
    finally:
        conn.close()
    if one:
        return rows[0] if rows else None
    return rows


def x(sql, args=()):
    conn = db()
    try:
        cur = conn.execute(sql, args)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    """Creates tables and upgrades a v1 database in place (no data is lost)."""
    conn = db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    );
    CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        category TEXT,
        download_link TEXT,
        downloads INTEGER DEFAULT 0,
        created_by TEXT,
        featured INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS comments(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER,
        username TEXT,
        comment TEXT
    );
    CREATE TABLE IF NOT EXISTS favorites(
        username TEXT,
        file_id INTEGER,
        PRIMARY KEY(username, file_id)
    );
    CREATE TABLE IF NOT EXISTS downloads_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER,
        username TEXT,
        at TEXT
    );
    """)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(files)")}
    fresh_upgrade = "share_token" not in cols
    for name, decl in {
        "stored_name": "TEXT", "original_name": "TEXT",
        "size": "INTEGER DEFAULT 0", "share_token": "TEXT",
        "share_enabled": "INTEGER DEFAULT 0", "listed": "INTEGER DEFAULT 0",
        "share_password": "TEXT", "expires_at": "TEXT", "created_at": "TEXT",
    }.items():
        if name not in cols:
            conn.execute(f"ALTER TABLE files ADD COLUMN {name} {decl}")
    if fresh_upgrade:
        # v1 entries were public links managed by the admin: keep them public.
        conn.execute(
            "UPDATE files SET share_enabled=1, listed=1, created_at=?, "
            "created_by=? WHERE stored_name IS NULL", (now(), LEGACY_OWNER))
    for r in conn.execute("SELECT id FROM files WHERE share_token IS NULL").fetchall():
        conn.execute("UPDATE files SET share_token=? WHERE id=?",
                     (secrets.token_urlsafe(8), r["id"]))
    conn.commit()
    conn.close()


init_db()


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def parse(ts):
    try:
        return datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None


def expired(f):
    e = parse(f["expires_at"])
    return bool(e and e < datetime.now(timezone.utc))


def ext_of(name):
    return name.rsplit(".", 1)[-1].lower() if name and "." in name else ""


def kind_of(ext):
    for kind, exts in KINDS.items():
        if ext in exts:
            return kind
    return "other"


def cur_user():
    return session.get("user")


def is_admin():
    return bool(session.get("admin"))


def get_file(fid):
    return q("SELECT * FROM files WHERE id=?", (fid,), one=True)


def owns(f):
    return bool(f) and (is_admin() or f["created_by"] == cur_user())


def usage(username):
    r = q("SELECT COALESCE(SUM(size),0) s FROM files "
          "WHERE created_by=? AND stored_name IS NOT NULL", (username,), one=True)
    return r["s"]


def log_download(f):
    x("UPDATE files SET downloads = COALESCE(downloads,0) + 1 WHERE id=?", (f["id"],))
    x("INSERT INTO downloads_log(file_id, username, at) VALUES (?,?,?)",
      (f["id"], cur_user() or "guest", now()))


def safe_link(url):
    return bool(url) and url.startswith(("http://", "https://"))


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        if not cur_user():
            flash("Log in to continue.", "err")
            return redirect(url_for("login"))
        return fn(*a, **k)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        if not is_admin():
            return redirect(url_for("admin_login"))
        return fn(*a, **k)
    return wrapper


def send_stored(f, attachment):
    ext = ext_of(f["original_name"])
    mime = PREVIEW_MIME.get(ext)
    if not attachment and not mime:
        abort(404)
    resp = send_from_directory(
        UPLOAD_DIR, f["stored_name"],
        mimetype=mime if (mime and not attachment) else "application/octet-stream",
        as_attachment=attachment, download_name=f["original_name"],
        conditional=True)
    resp.headers["Cache-Control"] = "private, max-age=0"
    return resp


def file_ctx(f, raw_url, dl_url):
    ext = ext_of(f["original_name"])
    mime = PREVIEW_MIME.get(ext) if f["stored_name"] else None
    pkind = None
    if mime:
        pkind = "pdf" if ext == "pdf" else mime.split("/")[0]
    return dict(f=f, raw_url=raw_url, dl_url=dl_url, pkind=pkind, ext=ext,
                share_url=url_for("share_page", token=f["share_token"], _external=True))


# --------------------------------------------------------------------------
# Security: CSRF + headers, template helpers
# --------------------------------------------------------------------------
@app.before_request
def csrf_protect():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF") or ""
        if not hmac.compare_digest(sent, session["csrf"]):
            abort(400)


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp


@app.context_processor
def inject():
    u = cur_user()
    return dict(csrf_token=lambda: session.get("csrf", ""), is_admin=is_admin(),
                used=usage(u) if u else 0, quota=USER_QUOTA)


@app.template_filter("filesize")
def filesize(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


@app.template_filter("when")
def when(ts):
    d = parse(ts)
    return d.strftime("%d %b %Y") if d else "–"


@app.template_filter("extlabel")
def extlabel(f):
    e = ext_of(f["original_name"])
    return e[:4].upper() if e else "LINK" if not f["stored_name"] else "FILE"


@app.template_filter("kindcls")
def kindcls(f):
    return f["category"] if f["category"] in KINDS else "other"


@app.template_filter("previewable")
def previewable(f):
    return bool(f["stored_name"]) and ext_of(f["original_name"]) in PREVIEW_MIME


@app.errorhandler(413)
def too_large(e):
    msg = "That piece of the upload was too large. Reload the page and try again."
    if request.path == "/upload":
        return jsonify(ok=False, error=msg), 413
    return msg, 413


# --------------------------------------------------------------------------
# Accounts
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not USERNAME_RE.match(username):
            flash("Username needs 3 to 30 characters: letters, numbers, dot, dash or underscore.", "err")
        elif username.lower() in RESERVED_NAMES or username.lower() == ADMIN_USERNAME.lower():
            flash("That username is reserved. Choose another.", "err")
        elif len(password) < 6:
            flash("Password needs at least 6 characters.", "err")
        elif q("SELECT 1 FROM users WHERE lower(username)=lower(?)", (username,), one=True):
            flash("That username is taken. Choose another.", "err")
        else:
            x("INSERT INTO users(username,password) VALUES(?,?)",
              (username, generate_password_hash(password)))
            flash("Account created. Log in to continue.", "ok")
            return redirect(url_for("login"))
    return render_template("auth.html", mode="register", active="")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = q("SELECT * FROM users WHERE username=?", (username,), one=True)
        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user"] = user["username"]
            flash("Welcome back.", "ok")
            return redirect(url_for("home"))
        flash("Wrong username or password.", "err")
    return render_template("auth.html", mode="login", active="")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You are logged out.", "ok")
    return redirect(url_for("explore"))


@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        if not ADMIN_USERNAME or not ADMIN_PASSWORD:
            flash("Admin login is off. Set ADMIN_USERNAME and ADMIN_PASSWORD on the server.", "err")
        else:
            u_ok = hmac.compare_digest(request.form.get("username", "").encode(), ADMIN_USERNAME.encode())
            p_ok = hmac.compare_digest(request.form.get("password", "").encode(), ADMIN_PASSWORD.encode())
            if u_ok and p_ok:
                session.clear()
                session["admin"] = True
                return redirect(url_for("admin"))
            flash("Wrong admin username or password.", "err")
    return render_template("auth.html", mode="admin", active="admin")


# --------------------------------------------------------------------------
# Dashboard and listings
# --------------------------------------------------------------------------
@app.route("/")
def home():
    u = cur_user()
    if not u:
        return redirect(url_for("explore"))
    mine = "created_by=? AND stored_name IS NOT NULL"
    s = q("SELECT COUNT(*) n, COALESCE(SUM(size),0) used, COALESCE(SUM(downloads),0) dl, "
          f"COALESCE(SUM(share_enabled),0) shared FROM files WHERE {mine}", (u,), one=True)
    by_kind = {r["category"]: r["s"] for r in q(
        f"SELECT category, COALESCE(SUM(size),0) s FROM files WHERE {mine} GROUP BY category", (u,))}
    kinds = [{"name": k, "s": by_kind.get(k, 0)} for k in KIND_ORDER]
    recent = q(f"SELECT * FROM files WHERE {mine} ORDER BY id DESC LIMIT 6", (u,))
    top = q(f"SELECT * FROM files WHERE {mine} AND downloads>0 ORDER BY downloads DESC, id DESC LIMIT 5", (u,))
    history = q("SELECT f.id, f.title, f.category, f.original_name, f.stored_name, f.share_token, "
                "f.share_enabled, f.created_by, l.at "
                "FROM downloads_log l JOIN files f ON f.id=l.file_id "
                "WHERE l.username=? ORDER BY l.id DESC LIMIT 6", (u,))
    return render_template("dashboard.html", s=s, kinds=kinds, recent=recent,
                           top=top, history=history, active="dash")


def listing(view):
    u = cur_user()
    search = request.args.get("search", "").strip()
    category = request.args.get("category", "")
    where, args = [], []
    if view == "mine":
        where.append("f.created_by=? AND f.stored_name IS NOT NULL")
        args.append(u)
    elif view == "fav":
        where.append("f.id IN (SELECT file_id FROM favorites WHERE username=?)")
        where.append("(f.created_by=? OR f.share_enabled=1)")
        args += [u, u]
    else:
        where.append("f.listed=1 AND f.share_enabled=1")
    if search:
        where.append("(f.title LIKE ? OR f.original_name LIKE ?)")
        args += [f"%{search}%"] * 2
    if category:
        where.append("f.category=?")
        args.append(category)
    rows = q(f"SELECT f.* FROM files f WHERE {' AND '.join(where)} ORDER BY f.id DESC", args)
    if view != "mine":
        rows = [r for r in rows if not expired(r)]
    favs = {r["file_id"] for r in q("SELECT file_id FROM favorites WHERE username=?", (u,))} if u else set()
    cats = [r[0] for r in q("SELECT DISTINCT category FROM files "
                            "WHERE category IS NOT NULL AND category != '' ORDER BY category")]
    heading, sub = {
        "mine": ("My files", "Everything you have uploaded."),
        "fav": ("Favorites", "Files you starred."),
        "explore": ("Explore", "Files people chose to share publicly."),
    }[view]
    return render_template("files.html", files=rows, view=view, favs=favs, cats=cats,
                           search=search, category=category, heading=heading, sub=sub,
                           active={"mine": "files", "fav": "fav", "explore": "explore"}[view])


@app.route("/files")
@login_required
def my_files():
    return listing("mine")


@app.route("/favorites")
@login_required
def favorites():
    return listing("fav")


@app.route("/explore")
def explore():
    return listing("explore")


@app.route("/fav/<int:fid>", methods=["POST"])
@login_required
def toggle_fav(fid):
    u, f = cur_user(), get_file(fid)
    if not f or not (owns(f) or f["share_enabled"]):
        abort(404)
    if q("SELECT 1 FROM favorites WHERE username=? AND file_id=?", (u, fid), one=True):
        x("DELETE FROM favorites WHERE username=? AND file_id=?", (u, fid))
        return jsonify(on=False)
    x("INSERT INTO favorites(username, file_id) VALUES (?,?)", (u, fid))
    return jsonify(on=True)


# --------------------------------------------------------------------------
# Upload
# --------------------------------------------------------------------------
UPLOAD_ID_RE = re.compile(r"^[a-f0-9]{32}$")


def clean_parts():
    """Delete half-finished uploads older than a day."""
    cutoff = time.time() - 86400
    for n in os.listdir(PART_DIR):
        p = os.path.join(PART_DIR, n)
        try:
            if os.path.getmtime(p) < cutoff:
                os.remove(p)
        except OSError:
            pass


clean_parts()


def parse_name(orig):
    parts = orig.lower().split(".")[1:]
    ext = re.sub(r"[^a-z0-9]", "", parts[-1]) if parts else ""
    name = secure_filename(orig) or (f"file.{ext}" if ext else "file")
    return name, ext, any(p in BLOCKED_EXT for p in parts)


def upload_error(msg, code=400, **extra):
    return jsonify(ok=False, error=msg, **extra), code


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "GET":
        return render_template("upload.html", blocked=sorted(BLOCKED_EXT),
                               max_file=MAX_FILE_BYTES, active="upload")
    # POST receives one chunk of one file. Chunks arrive in order; the file
    # is finished when the received size reaches the declared total.
    u = cur_user()
    chunk = request.files.get("chunk")
    uid = request.form.get("upload_id", "")
    try:
        offset = int(request.form.get("offset", "0"))
        total = int(request.form.get("total", "0"))
    except ValueError:
        return upload_error("Bad upload request.")
    if chunk is None or not UPLOAD_ID_RE.match(uid) or offset < 0 or total <= 0:
        return upload_error("Bad upload request.")
    name, ext, blocked = parse_name(request.form.get("name", ""))
    if blocked:
        return upload_error(f"{name}: this file type is not allowed.")
    if total > MAX_FILE_BYTES:
        return upload_error(f"{name}: files can be at most {filesize(MAX_FILE_BYTES)}.", 413)

    owner = hashlib.sha1(u.encode()).hexdigest()[:10]
    part = os.path.join(PART_DIR, f"{owner}_{uid}.part")
    if offset == 0:
        if usage(u) + total > USER_QUOTA:
            return upload_error(f"{name}: not enough storage left.", 413)
        open(part, "wb").close()
    elif not os.path.exists(part) or os.path.getsize(part) != offset:
        got = os.path.getsize(part) if os.path.exists(part) else 0
        return upload_error("Upload out of sync.", 409, received=got)

    with open(part, "ab") as out:
        shutil.copyfileobj(chunk.stream, out, 1024 * 1024)
    size = os.path.getsize(part)
    if size > total:
        os.remove(part)
        return upload_error(f"{name}: received more data than expected.")
    if size < total:
        return jsonify(ok=True, done=False, received=size)

    if usage(u) + size > USER_QUOTA:
        os.remove(part)
        return upload_error(f"{name}: not enough storage left.", 413)
    stored = uuid.uuid4().hex + (f".{ext}" if ext else "")
    os.replace(part, os.path.join(UPLOAD_DIR, stored))
    x("INSERT INTO files(title, category, downloads, created_by, stored_name, "
      "original_name, size, share_token, share_enabled, listed, created_at) "
      "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      (name, kind_of(ext), 0, u, stored, name, size,
       secrets.token_urlsafe(8), 0, 0, now()))
    return jsonify(ok=True, done=True, name=name)


# --------------------------------------------------------------------------
# Owner file page, previews, downloads, delete, ZIP
# --------------------------------------------------------------------------
@app.route("/file/<int:fid>")
@login_required
def file_detail(fid):
    f = get_file(fid)
    if not owns(f) or not f["stored_name"]:
        abort(404)
    return render_template("share.html", state="ok", owner=True, active="files",
                           **file_ctx(f, url_for("preview", fid=fid),
                                      url_for("download_file", fid=fid)))


@app.route("/preview/<int:fid>")
@login_required
def preview(fid):
    f = get_file(fid)
    if not owns(f) or not f["stored_name"]:
        abort(404)
    return send_stored(f, attachment=False)


@app.route("/download/<int:fid>")
def download_file(fid):
    f = get_file(fid)
    if not f:
        abort(404)
    if not f["stored_name"]:                      # v1 link entries stay public
        if not safe_link(f["download_link"]):
            abort(404)
        log_download(f)
        return redirect(f["download_link"])
    if not owns(f):
        abort(404)
    log_download(f)
    return send_stored(f, attachment=True)


@app.route("/delete/<int:fid>", methods=["POST"])
def delete_file(fid):
    f = get_file(fid)
    if not owns(f):
        return redirect(url_for("login"))
    if f["stored_name"]:
        try:
            os.remove(os.path.join(UPLOAD_DIR, f["stored_name"]))
        except OSError:
            pass
    x("DELETE FROM files WHERE id=?", (fid,))
    x("DELETE FROM favorites WHERE file_id=?", (fid,))
    x("DELETE FROM downloads_log WHERE file_id=?", (fid,))
    flash("File deleted.", "ok")
    if request.form.get("from") == "admin" and is_admin():
        return redirect(url_for("admin"))
    return redirect(url_for("my_files"))


@app.route("/zip", methods=["POST"])
@login_required
def zip_files():
    u = cur_user()
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()]
    base = "SELECT * FROM files WHERE created_by=? AND stored_name IS NOT NULL"
    if request.form.get("all"):
        rows = q(base, (u,))
    elif ids:
        rows = q(f"{base} AND id IN ({','.join('?' * len(ids))})", [u] + ids)
    else:
        rows = []
    if not rows:
        flash("Select at least one file first.", "err")
        return redirect(url_for("my_files"))
    tmp = tempfile.SpooledTemporaryFile(max_size=50 * 1024 * 1024)
    seen = set()
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for r in rows:
            name = r["original_name"] or r["title"]
            base_name, e = os.path.splitext(name)
            n, i = name, 1
            while n in seen:
                n, i = f"{base_name} ({i}){e}", i + 1
            seen.add(n)
            z.write(os.path.join(UPLOAD_DIR, r["stored_name"]), n)
            log_download(r)
    tmp.seek(0)
    return send_file(tmp, mimetype="application/zip", as_attachment=True,
                     download_name="filehub-files.zip")


# --------------------------------------------------------------------------
# Sharing
# --------------------------------------------------------------------------
@app.route("/share/<int:fid>", methods=["POST"])
@login_required
def share_settings(fid):
    f = get_file(fid)
    if not owns(f) or not f["stored_name"]:
        abort(404)
    title = request.form.get("title", "").strip()[:120] or f["title"]
    enabled = 1 if request.form.get("enabled") else 0
    listed = 1 if enabled and request.form.get("listed") else 0
    pw = f["share_password"]
    if request.form.get("clear_password"):
        pw = None
    elif request.form.get("password"):
        pw = generate_password_hash(request.form["password"])
    expires = f["expires_at"]
    choice = request.form.get("expires", "keep")
    if choice == "never":
        expires = None
    elif choice.isdigit():
        expires = (datetime.now(timezone.utc) + timedelta(days=int(choice))).isoformat(timespec="seconds")
    token = secrets.token_urlsafe(8) if request.form.get("new_link") else f["share_token"]
    x("UPDATE files SET title=?, share_enabled=?, listed=?, share_password=?, "
      "expires_at=?, share_token=? WHERE id=?",
      (title, enabled, listed, pw, expires, token, fid))
    flash("Sharing settings saved.", "ok")
    return redirect(url_for("my_files"))


def shared_file(token):
    f = q("SELECT * FROM files WHERE share_token=?", (token,), one=True)
    if not f or not f["share_enabled"]:
        abort(404)
    if expired(f):
        return f, "expired"
    if f["share_password"] and token not in session.get("unlocked", []) and not owns(f):
        return f, "locked"
    return f, "ok"


@app.route("/s/<token>", methods=["GET", "POST"])
def share_page(token):
    f, state = shared_file(token)
    if request.method == "POST" and state == "locked":
        if check_password_hash(f["share_password"], request.form.get("password", "")):
            session["unlocked"] = (session.get("unlocked", []) + [token])[-20:]
            return redirect(url_for("share_page", token=token))
        flash("Wrong password. Try again.", "err")
    return render_template("share.html", state=state, owner=owns(f), active="",
                           **file_ctx(f, url_for("share_raw", token=token),
                                      url_for("share_download", token=token)))


@app.route("/s/<token>/raw")
def share_raw(token):
    f, state = shared_file(token)
    if state != "ok" or not f["stored_name"]:
        abort(403)
    return send_stored(f, attachment=False)


@app.route("/s/<token>/download")
def share_download(token):
    f, state = shared_file(token)
    if state != "ok":
        return redirect(url_for("share_page", token=token))
    log_download(f)
    if not f["stored_name"]:
        if not safe_link(f["download_link"]):
            abort(404)
        return redirect(f["download_link"])
    return send_stored(f, attachment=True)


@app.route("/qr/<token>.svg")
def qr(token):
    f = q("SELECT share_enabled FROM files WHERE share_token=?", (token,), one=True)
    if not f or not f["share_enabled"]:
        abort(404)
    img = qrcode.make(url_for("share_page", token=token, _external=True),
                      image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return Response(buf.getvalue(), mimetype="image/svg+xml")


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin():
    totals = q("SELECT COUNT(*) files, COALESCE(SUM(size),0) storage, "
               "COALESCE(SUM(downloads),0) downloads FROM files", one=True)
    n_users = q("SELECT COUNT(*) n FROM users", one=True)["n"]
    users = q("SELECT u.username, COUNT(f.id) n, COALESCE(SUM(f.size),0) used FROM users u "
              "LEFT JOIN files f ON f.created_by=u.username AND f.stored_name IS NOT NULL "
              "GROUP BY u.id ORDER BY n DESC, u.username")
    top = q("SELECT * FROM files ORDER BY downloads DESC, id DESC LIMIT 5")
    recent = q("SELECT l.at, l.username, f.title FROM downloads_log l "
               "JOIN files f ON f.id=l.file_id ORDER BY l.id DESC LIMIT 10")
    files = q("SELECT * FROM files ORDER BY id DESC")
    edit = None
    if request.args.get("edit", "").isdigit():
        edit = get_file(int(request.args["edit"]))
        if edit and edit["stored_name"]:
            edit = None
    return render_template("admin.html", totals=totals, n_users=n_users, users=users,
                           top=top, recent=recent, files=files, edit=edit, active="admin")


@app.route("/admin/save", methods=["POST"])
@admin_required
def admin_save():
    fid = request.form.get("id", "")
    title = request.form.get("title", "").strip()
    desc = request.form.get("description", "").strip()
    cat = request.form.get("category", "").strip()
    link = request.form.get("download_link", "").strip()
    if not title or not safe_link(link):
        flash("A title and a link starting with http:// or https:// are required.", "err")
        return redirect(url_for("admin"))
    if fid.isdigit():
        x("UPDATE files SET title=?, description=?, category=?, download_link=? "
          "WHERE id=? AND stored_name IS NULL", (title, desc, cat, link, int(fid)))
        flash("Link updated.", "ok")
    else:
        x("INSERT INTO files(title, description, category, download_link, downloads, "
          "created_by, created_at, share_token, share_enabled, listed) "
          "VALUES (?,?,?,?,0,?,?,?,1,1)",
          (title, desc, cat, link, LEGACY_OWNER, now(), secrets.token_urlsafe(8)))
        flash("Link added.", "ok")
    return redirect(url_for("admin"))


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
