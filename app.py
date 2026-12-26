"""
NoteHub — a deliberately vulnerable notes app (educational CTF lab).

The ONLY bug is in the render layer: note content is dropped into innerHTML
in two templates (notes.html and inbox.html). The backend authorization is
correct on purpose: /api/notes filters by session user, user_id in the body
is ignored, sessions are HttpOnly, and /api/reports is admin-only. That is
what makes stored XSS the only path in.
"""
import json
import os
import shutil
import subprocess
import sys
import threading

from flask import (Flask, request, session, redirect, jsonify,
                   render_template, abort)

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(HERE, "db.json")
SEED_PATH = os.path.join(HERE, "db.seed.json")
DB_LOCK = threading.Lock()

# The bot that plays the "admin" victim. Disable with RUN_BOT=0 for manual demos.
RUN_BOT = os.environ.get("RUN_BOT", "1") == "1"

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "notehub-dev-secret-change-me")
# Flask sets HttpOnly on the session cookie by default; we make it explicit so
# the lab's point ("you cannot steal the cookie via document.cookie") is clear.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


def load_db():
    with open(DB_PATH) as f:
        return json.load(f)


def save_db(db):
    tmp = DB_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(db, f, indent=2)
    os.replace(tmp, DB_PATH)


def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    for u in load_db()["users"]:
        if u["id"] == uid:
            return u
    return None


def trigger_admin_bot():
    """Spawn the headless admin who logs in and opens /inbox."""
    if not RUN_BOT:
        return
    # sys.executable, not "python", so the bot runs under this same interpreter
    # (the venv on a host run; the image's python under Docker).
    subprocess.Popen([sys.executable, os.path.join(HERE, "bot.py")])


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    user = current_user()
    if not user:
        return redirect("/login")
    return render_template("notes.html", username=user["username"])


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", error=None)
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    for u in load_db()["users"]:
        if u["username"] == username and u["password"] == password:
            session["uid"] = u["id"]
            return redirect("/")
    return render_template("login.html", error="Invalid credentials"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/inbox")
def inbox():
    """Admin-only inbox. The bot (as admin) opens this page; students get 403."""
    user = current_user()
    if not user:
        return redirect("/login")
    if user["username"] != "admin":
        abort(403)
    return render_template("inbox.html")


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
@app.route("/api/notes", methods=["GET", "POST"])
def api_notes():
    user = current_user()
    if not user:
        return jsonify({"error": "unauthorized"}), 401

    if request.method == "GET":
        # Correct authz: only the caller's own notes.
        notes = [n for n in load_db()["notes"] if n["user_id"] == user["id"]]
        return jsonify(notes)

    # POST: create a note. user_id in the body is deliberately ignored.
    body = request.get_json(silent=True) or {}
    with DB_LOCK:
        db = load_db()
        note = {
            "id": db["next_note_id"],
            "user_id": user["id"],          # from the session, never the body
            "title": body.get("title", ""),
            "content": body.get("content", ""),
        }
        db["next_note_id"] += 1
        db["notes"].append(note)
        save_db(db)
    return jsonify(note), 201


@app.route("/api/report", methods=["POST"])
def api_report():
    user = current_user()
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    note_id = body.get("note_id")
    with DB_LOCK:
        db = load_db()
        if not any(n["id"] == note_id for n in db["notes"]):
            return jsonify({"error": "no such note"}), 404
        db["reports"].append({
            "id": db["next_report_id"],
            "note_id": note_id,
            "reporter_id": user["id"],
        })
        db["next_report_id"] += 1
        save_db(db)
    trigger_admin_bot()
    return jsonify({"status": "reported"}), 200


@app.route("/api/reports", methods=["GET"])
def api_reports():
    """Admin-only. Returns reported notes joined with their content."""
    user = current_user()
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    if user["username"] != "admin":
        abort(403)
    db = load_db()
    by_id = {n["id"]: n for n in db["notes"]}
    out = []
    for rep in db["reports"]:
        note = by_id.get(rep["note_id"])
        if not note:
            continue
        out.append({
            "note_id": rep["note_id"],
            "reporter_id": rep["reporter_id"],
            "title": note["title"],
            "content": note["content"],
        })
    return jsonify(out)


if __name__ == "__main__":
    # First run: start from the clean seed. Delete db.json to reset the lab.
    if not os.path.exists(DB_PATH):
        shutil.copyfile(SEED_PATH, DB_PATH)
    # Localhost only by default: this app is vulnerable on purpose.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000, threaded=True)
