import base64
import hmac
import hashlib
import os
import secrets
import re
import time
from collections import defaultdict
from functools import wraps
from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import analyzer
import database
import recommend
import secret_box
from ngram_model import NGramModel

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024

database.init_db(os.environ.get("ADMIN_USER", "anshu"),
                 os.environ.get("ADMIN_PASS", "anshu"))
BASE_COMMON = analyzer.load_common_passwords()

MODEL = NGramModel()
_train = analyzer.BASE_DIR / "data" / "training_sample.txt"
MODEL.train(_train.read_text(encoding="utf-8").splitlines() if _train.exists() else BASE_COMMON)

FAILS = defaultdict(list)          # simple login rate limit: 5 failures per minute


def too_many_tries(key):
    now = time.time()
    FAILS[key] = [t for t in FAILS[key] if now - t < 60]
    return len(FAILS[key]) >= 5


def common_set():
    return BASE_COMMON | database.extra_common_words()


def log(action, strength=None, length=None):
    with database.connect() as db:
        db.execute("INSERT INTO usage_log (action, strength, length) VALUES (?, ?, ?)",
                   (action, strength, length))


@app.before_request
def csrf_guard():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method in ("POST", "DELETE"):
        if request.is_json or request.path.startswith("/api/"):
            if request.path != "/api/check" and request.headers.get("X-CSRF") != session["csrf"]:
                abort(400)
        elif request.form.get("csrf") != session["csrf"]:
            abort(400)


app.jinja_env.globals["csrf"] = lambda: session.get("csrf", "")


def admin_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if not session.get("admin_id"):
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


# ---------- User pages ----------
@app.route("/")
def check_page():
    return render_template("check.html")


@app.post("/api/check")
def api_check():
    data = request.get_json(silent=True) or {}
    password = str(data.get("password", ""))[:128]
    words = [w for w in str(data.get("words", "")).replace(",", " ").split()][:10]
    leaked = database.is_leaked(analyzer.sha1_hex(password)) if password else False
    result = analyzer.analyze(password, common_set(), words, leaked, MODEL)
    if result:
        result["recommendations"] = [
            {"title": t, "password": p, "score": analyzer.analyze(p, common_set(), (), False, None)["score"]}
            for t, p in recommend.suggest(password)]
        if data.get("final"):
            log("check", result["label"], result["length"])
    return jsonify(result)


@app.route("/generator")
def generator_page():
    return render_template("generator.html")


@app.route("/secret", methods=["GET", "POST"])
def secret_page():
    output, mode = None, request.form.get("mode", "hide")
    if request.method == "POST":
        text, passphrase = request.form.get("text", ""), request.form.get("passphrase", "")
        if not text or not passphrase:
            flash("Enter both the text and a passphrase.", "error")
        else:
            try:
                output = secret_box.hide(text, passphrase) if mode == "hide" \
                    else secret_box.reveal(text, passphrase)
                log(mode)
            except ValueError as e:
                flash(str(e), "error")
    return render_template("secret.html", output=output, mode=mode)


# ---------- Admin ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if too_many_tries("admin:" + request.remote_addr):
            flash("Too many wrong attempts. Wait one minute and try again.", "error")
            return render_template("login.html")
        with database.connect() as db:
            row = db.execute("SELECT * FROM admin WHERE username = ?",
                             (request.form.get("username", ""),)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            session.clear()
            session["admin_id"] = row["admin_id"]
            session["csrf"] = secrets.token_hex(16)
            return redirect(url_for("dashboard"))
        FAILS["admin:" + request.remote_addr].append(time.time())
        flash("Wrong username or password.", "error")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("check_page"))


@app.route("/dashboard")
@admin_required
def dashboard():
    with database.connect() as db:
        totals = {r["action"]: r["n"] for r in
                  db.execute("SELECT action, COUNT(*) n FROM usage_log GROUP BY action")}
        strength = {r["strength"]: r["n"] for r in db.execute(
            "SELECT strength, COUNT(*) n FROM usage_log WHERE action='check' GROUP BY strength")}
        avg = db.execute("SELECT AVG(length) a FROM usage_log WHERE action='check'").fetchone()["a"]
        updates = db.execute(
            "SELECT u.words_added, u.updated_on, a.username FROM dataset_update u "
            "JOIN admin a ON a.admin_id = u.admin_id ORDER BY u.update_id DESC LIMIT 5").fetchall()
        extra = db.execute("SELECT COUNT(*) n FROM common_password").fetchone()["n"]
        users = db.execute("SELECT COUNT(*) n FROM user_account").fetchone()["n"]
        items = db.execute("SELECT COUNT(*) n FROM vault_item").fetchone()["n"]
        leaked = db.execute("SELECT COUNT(*) n FROM leaked_password").fetchone()["n"]
    return render_template("dashboard.html", totals=totals, strength=strength,
                           avg=round(avg, 1) if avg else 0, updates=updates,
                           list_size=len(BASE_COMMON) + extra,
                           users=users, items=items, leaked=leaked, model=MODEL)


@app.post("/dashboard/words")
@admin_required
def add_words():
    words = {w.strip().lower() for w in request.form.get("words", "").splitlines() if w.strip()}
    with database.connect() as db:
        before = db.total_changes
        db.executemany("INSERT OR IGNORE INTO common_password (word) VALUES (?)",
                       [(w,) for w in words if w not in BASE_COMMON])
        added = db.total_changes - before
        db.execute("INSERT INTO dataset_update (admin_id, words_added) VALUES (?, ?)",
                   (session["admin_id"], added))
    flash(f"{added} new password(s) added to the list.", "ok")
    return redirect(url_for("dashboard"))


# ---------- Zero-knowledge vault ----------
# The browser derives two keys from the master password (PBKDF2). One encrypts the
# vault items (AES-256-GCM). The other becomes a login token. The server stores only
# a hash of the token and encrypted items, so it never sees the master password.
@app.route("/vault")
def vault_page():
    return render_template("vault.html")


def fake_salt(username):
    mac = hmac.new(app.secret_key.encode(), username.lower().encode(), hashlib.sha256).digest()
    return base64.b64encode(mac[:16]).decode()


@app.post("/api/account/salt")
def account_salt():
    name = str((request.get_json(silent=True) or {}).get("username", "")).strip().lower()
    with database.connect() as db:
        row = db.execute("SELECT kdf_salt FROM user_account WHERE username = ?", (name,)).fetchone()
    return jsonify({"salt": row["kdf_salt"] if row else fake_salt(name)})   # same shape for unknown users


@app.post("/api/account/register")
def account_register():
    d = request.get_json(silent=True) or {}
    name, salt, auth = str(d.get("username", "")).strip().lower(), d.get("salt", ""), d.get("auth", "")
    if not (3 <= len(name) <= 30) or len(salt) < 16 or len(auth) < 32:
        return jsonify({"error": "Username must be 3 to 30 characters."}), 400
    try:
        with database.connect() as db:
            db.execute("INSERT INTO user_account (username, kdf_salt, auth_hash) VALUES (?, ?, ?)",
                       (name, salt, generate_password_hash(auth)))
    except Exception:
        return jsonify({"error": "That username is taken."}), 409
    return jsonify({"ok": True})


@app.post("/api/account/login")
def account_login():
    d = request.get_json(silent=True) or {}
    name = str(d.get("username", "")).strip().lower()
    key = "user:" + name
    if too_many_tries(key):
        return jsonify({"error": "Too many wrong attempts. Wait one minute."}), 429
    with database.connect() as db:
        row = db.execute("SELECT * FROM user_account WHERE username = ?", (name,)).fetchone()
    if row and check_password_hash(row["auth_hash"], str(d.get("auth", ""))):
        session["user_id"] = row["user_id"]
        return jsonify({"ok": True})
    FAILS[key].append(time.time())
    return jsonify({"error": "Wrong username or master password."}), 401


@app.post("/api/account/logout")
def account_logout():
    session.pop("user_id", None)
    return jsonify({"ok": True})


def user_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if not session.get("user_id"):
            return jsonify({"error": "Please log in."}), 401
        return view(*a, **kw)
    return wrapper


@app.get("/api/vault")
@user_required
def vault_list():
    with database.connect() as db:
        rows = db.execute("SELECT item_id, iv, data FROM vault_item WHERE user_id = ? ORDER BY item_id DESC",
                          (session["user_id"],)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/vault")
@user_required
def vault_add():
    d = request.get_json(silent=True) or {}
    iv, data = str(d.get("iv", "")), str(d.get("data", ""))
    if not iv or not data or len(data) > 20000:
        return jsonify({"error": "Invalid item."}), 400
    with database.connect() as db:
        cur = db.execute("INSERT INTO vault_item (user_id, iv, data) VALUES (?, ?, ?)",
                         (session["user_id"], iv, data))
    return jsonify({"item_id": cur.lastrowid, "iv": iv, "data": data})


@app.delete("/api/vault/<int:item_id>")
@user_required
def vault_delete(item_id):
    with database.connect() as db:
        db.execute("DELETE FROM vault_item WHERE item_id = ? AND user_id = ?", (item_id, session["user_id"]))
    return jsonify({"ok": True})


# ---------- Team page ----------
PHOTO_DIR = os.path.join(app.static_folder, "team")
PHOTO_NAME = re.compile(r"^[0-9a-f]{16}\.(png|jpg|webp)$")


def clean(text, limit):
    return str(text or "").strip()[:limit]


def clean_url(text):
    text = clean(text, 200)
    return text if text.startswith(("https://", "http://")) else ""


def save_photo(file):
    if not file or not file.filename:
        return None
    data = file.read(2 * 1024 * 1024 + 1)
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("Photo must be smaller than 2 MB.")
    if data.startswith(b"\x89PNG\r\n\x1a\n"): ext = ".png"
    elif data.startswith(b"\xff\xd8\xff"): ext = ".jpg"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP": ext = ".webp"
    else:
        raise ValueError("Please upload a PNG, JPG or WEBP photo.")
    os.makedirs(PHOTO_DIR, exist_ok=True)
    name = secrets.token_hex(8) + ext
    with open(os.path.join(PHOTO_DIR, name), "wb") as f:
        f.write(data)
    return name


def remove_photo(name):
    if name and PHOTO_NAME.match(name):
        try:
            os.remove(os.path.join(PHOTO_DIR, name))
        except OSError:
            pass


@app.route("/team")
def team_page():
    with database.connect() as db:
        rows = db.execute("SELECT * FROM team_member ORDER BY is_guide, sort_order, member_id").fetchall()
    members = [dict(r) for r in rows if not r["is_guide"]]
    guides = [dict(r) for r in rows if r["is_guide"]]
    for m in members + guides:
        m["initials"] = "".join(w[0] for w in m["name"].replace(".", " ").split()[:2]).upper()
        m["photo"] = m["photo"] if PHOTO_NAME.match(m["photo"] or "") else ""
    return render_template("team.html", members=members, guides=guides)


@app.route("/dashboard/team")
@admin_required
def team_admin():
    with database.connect() as db:
        rows = db.execute("SELECT * FROM team_member ORDER BY is_guide, sort_order, member_id").fetchall()
    return render_template("team_admin.html", members=[dict(r) for r in rows])


@app.post("/dashboard/team/save")
@admin_required
def team_save():
    f = request.form
    name = clean(f.get("name"), 80)
    if not name:
        flash("Name is required.", "error")
        return redirect(url_for("team_admin"))
    mid = f.get("member_id", type=int)
    try:
        photo = save_photo(request.files.get("photo"))
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("team_admin"))
    fields = (name, clean(f.get("role"), 60), clean(f.get("enrollment"), 40), clean(f.get("email"), 100),
              clean_url(f.get("github")), clean_url(f.get("linkedin")), clean(f.get("bio"), 400),
              1 if f.get("is_guide") else 0, f.get("sort_order", default=5, type=int))
    with database.connect() as db:
        if mid:
            old = db.execute("SELECT photo FROM team_member WHERE member_id = ?", (mid,)).fetchone()
            if not old:
                abort(404)
            db.execute("UPDATE team_member SET name=?, role=?, enrollment=?, email=?, github=?, linkedin=?, "
                       "bio=?, is_guide=?, sort_order=? WHERE member_id=?", fields + (mid,))
            if photo:
                remove_photo(old["photo"])
                db.execute("UPDATE team_member SET photo=? WHERE member_id=?", (photo, mid))
        else:
            db.execute("INSERT INTO team_member (name, role, enrollment, email, github, linkedin, bio, is_guide, "
                       "sort_order, photo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", fields + (photo or "",))
    flash("Team member saved.", "ok")
    return redirect(url_for("team_admin"))


@app.post("/dashboard/team/<int:member_id>/delete")
@admin_required
def team_delete(member_id):
    with database.connect() as db:
        row = db.execute("SELECT photo FROM team_member WHERE member_id = ?", (member_id,)).fetchone()
        if row:
            remove_photo(row["photo"])
            db.execute("DELETE FROM team_member WHERE member_id = ?", (member_id,))
    flash("Team member removed.", "ok")
    return redirect(url_for("team_admin"))


if __name__ == "__main__":
    app.run(debug=False, port=42820)
