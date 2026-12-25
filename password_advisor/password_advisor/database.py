"""SQLite helpers. Tables: admin, common_password, dataset_update, usage_log."""
import os
import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("ADVISOR_DB", os.path.join(os.path.dirname(__file__), "advisor.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS admin (
    admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS common_password (
    word_id INTEGER PRIMARY KEY AUTOINCREMENT,
    word TEXT NOT NULL UNIQUE,
    added_on TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS dataset_update (
    update_id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER NOT NULL REFERENCES admin(admin_id),
    words_added INTEGER NOT NULL,
    updated_on TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS usage_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,          -- check / hide / reveal
    strength TEXT,                 -- Weak / Medium / Strong (checks only)
    length INTEGER,                -- password length only, never the password
    logged_on TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS user_account (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    kdf_salt TEXT NOT NULL,        -- random salt, used by the browser to derive keys
    auth_hash TEXT NOT NULL        -- hash of the browser-derived login token, not the master password
);
CREATE TABLE IF NOT EXISTS vault_item (
    item_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES user_account(user_id),
    iv TEXT NOT NULL,
    data TEXT NOT NULL,            -- AES-256-GCM ciphertext made in the browser
    created_on TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS team_member (
    member_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    role TEXT DEFAULT '',
    enrollment TEXT DEFAULT '',
    email TEXT DEFAULT '',
    github TEXT DEFAULT '',
    linkedin TEXT DEFAULT '',
    bio TEXT DEFAULT '',
    photo TEXT DEFAULT '',          -- file name inside static/team/
    is_guide INTEGER DEFAULT 0,
    sort_order INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS leaked_password (
    sha1 TEXT PRIMARY KEY          -- SHA-1 of a leaked password (imported wordlist)
);
"""


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(admin_user="anshu", admin_pass="anshu"):
    with connect() as db:
        db.executescript(SCHEMA)
        if not db.execute("SELECT 1 FROM admin").fetchone():
            db.execute("INSERT INTO admin (username, password_hash) VALUES (?, ?)",
                       (admin_user, generate_password_hash(admin_pass)))
        if not db.execute("SELECT 1 FROM team_member").fetchone():
            db.executemany("INSERT INTO team_member (name, role, is_guide, sort_order) VALUES (?, ?, ?, ?)", [
                ("Anshuman Kumar", "Developer", 0, 1), ("Rashee Vijay", "Developer", 0, 2),
                ("Asutosh Kumar", "Developer", 0, 3), ("Prof. Sunny Badgujar", "Project Guide", 1, 9)])


def is_leaked(sha1):
    with connect() as db:
        return db.execute("SELECT 1 FROM leaked_password WHERE sha1 = ?", (sha1,)).fetchone() is not None


def extra_common_words():
    with connect() as db:
        return {r["word"] for r in db.execute("SELECT word FROM common_password")}
