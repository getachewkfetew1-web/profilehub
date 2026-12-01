"""Secure account and profile app (Flask + SQLite).

Features: register, login, logout, view and edit your profile.
Security: hashed passwords, CSRF tokens, parameterized SQL, safe session cookies.
"""
import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# On a real server set SECRET_KEY as an environment variable.
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
    MAX_CONTENT_LENGTH=16 * 1024,
)

DB_PATH = os.environ.get("DB_PATH", "app.db")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")


# ---------- database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS users (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 username TEXT UNIQUE NOT NULL,
                 password_hash TEXT NOT NULL,
                 display_name TEXT NOT NULL DEFAULT '',
                 bio TEXT NOT NULL DEFAULT '',
                 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"""
        )


# ---------- security helpers ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Invalid or missing form token. Go back and try again.")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'"
    return resp


def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if current_user() is None:
            flash("Please sign in first.")
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


# ---------- templates ----------
BASE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title or 'Profile app' }}</title>
<style>
:root{--bg:#f3f5f9;--surface:#fff;--ink:#14213d;--muted:#56627a;--accent:#2f5bea;--line:#d9dfeb;--err:#b3261e}
@media (prefers-color-scheme:dark){:root{--bg:#0f1626;--surface:#18233a;--ink:#e8ecf5;--muted:#9aa7c0;--accent:#7f9cff;--line:#2a3858;--err:#ff8a80}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:system-ui,sans-serif;line-height:1.6}
main{max-width:460px;margin:0 auto;padding:32px 20px}
nav{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}
nav a{color:var(--accent);text-decoration:none;margin-left:14px}
nav strong{font-family:Georgia,serif;font-size:1.1rem}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:22px}
h1{font-family:Georgia,serif;font-size:1.5rem;margin:0 0 14px}
label{display:block;margin:14px 0 4px;font-size:.9rem;color:var(--muted)}
input,textarea{width:100%;padding:11px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:inherit}
input:focus,textarea:focus{outline:2px solid var(--accent);outline-offset:1px}
button{margin-top:18px;width:100%;padding:12px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;cursor:pointer}
.msg{background:var(--surface);border-left:4px solid var(--accent);padding:10px 14px;margin-bottom:14px;border-radius:4px}
.hint{color:var(--muted);font-size:.85rem}
.muted{color:var(--muted)}
p.sw{margin-top:16px;text-align:center}
a{color:var(--accent)}
</style></head><body><main>
<nav><strong>Profile app</strong><span>
{% if user %}<a href="{{ url_for('profile') }}">Profile</a>
<form method="post" action="{{ url_for('logout') }}" style="display:inline">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button style="width:auto;margin:0 0 0 14px;padding:6px 12px">Sign out</button></form>
{% else %}<a href="{{ url_for('login') }}">Sign in</a><a href="{{ url_for('register') }}">Create account</a>{% endif %}
</span></nav>
{% for m in get_flashed_messages() %}<div class="msg" role="status">{{ m }}</div>{% endfor %}
{% block body %}{% endblock %}
</main></body></html>"""

HOME = BASE.replace("{% block body %}{% endblock %}", """
<div class="card"><h1>Welcome</h1>
<p class="muted">Create an account to keep your own profile. Passwords are stored hashed, never as plain text.</p>
<p><a href="{{ url_for('register') }}">Create account</a> or <a href="{{ url_for('login') }}">sign in</a>.</p></div>""")

REGISTER = BASE.replace("{% block body %}{% endblock %}", """
<div class="card"><h1>Create account</h1>
<form method="post" autocomplete="on">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<label for="u">Username</label>
<input id="u" name="username" required minlength="3" maxlength="20" pattern="[A-Za-z0-9_]+" autocomplete="username">
<div class="hint">3 to 20 letters, numbers or underscores.</div>
<label for="p">Password</label>
<input id="p" type="password" name="password" required minlength="8" maxlength="128" autocomplete="new-password">
<div class="hint">At least 8 characters.</div>
<label for="p2">Repeat password</label>
<input id="p2" type="password" name="password2" required autocomplete="new-password">
<button>Create account</button></form>
<p class="sw">Already have an account? <a href="{{ url_for('login') }}">Sign in</a></p></div>""")

LOGIN = BASE.replace("{% block body %}{% endblock %}", """
<div class="card"><h1>Sign in</h1>
<form method="post">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<label for="u">Username</label>
<input id="u" name="username" required autocomplete="username">
<label for="p">Password</label>
<input id="p" type="password" name="password" required autocomplete="current-password">
<button>Sign in</button></form>
<p class="sw">New here? <a href="{{ url_for('register') }}">Create account</a></p></div>""")

PROFILE = BASE.replace("{% block body %}{% endblock %}", """
<div class="card"><h1>Your profile</h1>
<p class="muted">Signed in as <strong>@{{ user['username'] }}</strong></p>
<form method="post">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<label for="d">Display name</label>
<input id="d" name="display_name" maxlength="40" value="{{ user['display_name'] }}">
<label for="b">About you</label>
<textarea id="b" name="bio" rows="5" maxlength="500">{{ user['bio'] }}</textarea>
<div class="hint">Up to 500 characters.</div>
<button>Save profile</button></form></div>""")


def render(tpl, **ctx):
    return render_template_string(tpl, user=current_user(), **ctx)


# ---------- routes ----------
@app.route("/")
def home():
    if current_user():
        return redirect(url_for("profile"))
    return render(HOME, title="Welcome")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        pw2 = request.form.get("password2", "")
        error = None
        if not USERNAME_RE.match(username):
            error = "Username must be 3 to 20 letters, numbers or underscores."
        elif len(pw) < 8 or len(pw) > 128:
            error = "Password must be 8 to 128 characters."
        elif pw != pw2:
            error = "The two passwords do not match."
        if error is None:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)",
                    (username.lower(), generate_password_hash(pw), username),
                )
                db.commit()
            except sqlite3.IntegrityError:
                error = "That username is already taken."
        if error:
            flash(error)
            return render(REGISTER, title="Create account"), 400
        flash("Account created. You can sign in now.")
        return redirect(url_for("login"))
    return render(REGISTER, title="Create account")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row and check_password_hash(row["password_hash"], pw):
            session.clear()  # new session on login
            session["uid"] = row["id"]
            return redirect(url_for("profile"))
        flash("Wrong username or password.")
        return render(LOGIN, title="Sign in"), 401
    return render(LOGIN, title="Sign in")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You are signed out.")
    return redirect(url_for("login"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = current_user()
    if request.method == "POST":
        name = request.form.get("display_name", "").strip()[:40]
        bio = request.form.get("bio", "").strip()[:500]
        db = get_db()
        db.execute("UPDATE users SET display_name = ?, bio = ? WHERE id = ?",
                   (name, bio, user["id"]))
        db.commit()
        flash("Profile saved.")
        return redirect(url_for("profile"))
    return render(PROFILE, title="Your profile")


init_db()

if __name__ == "__main__":
    app.run(debug=False)
