
import os
import sqlite3
from datetime import datetime, timedelta

from flask import (
    Flask, render_template, request,
    redirect, url_for, session
)
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

app = Flask(__name__)

# SECURITY CONFIGURATION
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "local-development-secret-key"
)

DATABASE = "brute_force.db"
MAX_ATTEMPTS = 5
LOCKOUT_TIME = 300


# DATABASE CONNECTION
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# CREATE DATABASE TABLES
def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            ip_address TEXT,
            status TEXT,
            timestamp TEXT
        )
    """)

    conn.commit()
    conn.close()


# LOGIN PAGE
@app.route("/", methods=["GET", "POST"])
def login():

    message = ""
    remaining_seconds = 0

    ip = request.remote_addr or "127.0.0.1"

    conn = get_db()

    since = (
        datetime.now() - timedelta(seconds=LOCKOUT_TIME)
    ).isoformat()

    failed_logs = conn.execute("""
        SELECT timestamp FROM login_logs
        WHERE ip_address = ?
        AND status = 'Failed'
        AND timestamp >= ?
        ORDER BY timestamp DESC
    """, (ip, since)).fetchall()

    if len(failed_logs) >= MAX_ATTEMPTS:

        latest_attempt = datetime.fromisoformat(
            failed_logs[0]["timestamp"]
        )

        elapsed = (
            datetime.now() - latest_attempt
        ).total_seconds()

        remaining_seconds = max(
            0, LOCKOUT_TIME - int(elapsed)
        )

    if request.method == "POST":

        if remaining_seconds > 0:
            conn.close()

            return render_template(
                "login.html",
                message="Too many failed attempts!",
                remaining_seconds=remaining_seconds
            )

        username = request.form["username"]
        password = request.form["password"]

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user and check_password_hash(
            user["password"], password
        ):

            conn.execute("""
                INSERT INTO login_logs
                (username, ip_address, status, timestamp)
                VALUES (?, ?, ?, ?)
            """, (
                username,
                ip,
                "Success",
                datetime.now().isoformat()
            ))

            conn.commit()
            conn.close()

            session["username"] = username

            return redirect(url_for("dashboard"))

        else:

            conn.execute("""
                INSERT INTO login_logs
                (username, ip_address, status, timestamp)
                VALUES (?, ?, ?, ?)
            """, (
                username,
                ip,
                "Failed",
                datetime.now().isoformat()
            ))

            conn.commit()

            message = "Invalid username or password!"

            failed_logs = conn.execute("""
                SELECT timestamp FROM login_logs
                WHERE ip_address = ?
                AND status = 'Failed'
                AND timestamp >= ?
                ORDER BY timestamp DESC
            """, (ip, since)).fetchall()

            if len(failed_logs) >= MAX_ATTEMPTS:

                latest_attempt = datetime.fromisoformat(
                    failed_logs[0]["timestamp"]
                )

                elapsed = (
                    datetime.now() - latest_attempt
                ).total_seconds()

                remaining_seconds = max(
                    0, LOCKOUT_TIME - int(elapsed)
                )

                message = "Too many failed attempts!"

            conn.close()

            return render_template(
                "login.html",
                message=message,
                remaining_seconds=remaining_seconds
            )

    conn.close()

    return render_template(
        "login.html",
        message=message,
        remaining_seconds=remaining_seconds
    )


# REGISTRATION PAGE
@app.route("/register", methods=["GET", "POST"])
def register():

    message = ""

    if request.method == "POST":

        username = request.form["username"].strip()
        password = request.form["password"]

        if len(password) < 8:
            message = "Password must contain at least 8 characters!"

        else:
            conn = get_db()

            try:
                hashed_password = generate_password_hash(password)

                conn.execute("""
                    INSERT INTO users (username, password)
                    VALUES (?, ?)
                """, (username, hashed_password))

                conn.commit()

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                message = "Username already exists!"

            finally:
                conn.close()

    return render_template(
        "register.html",
        message=message
    )


# DASHBOARD PAGE
@app.route("/dashboard")
def dashboard():

    if "username" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    logs = conn.execute("""
        SELECT * FROM login_logs
        ORDER BY id DESC
        LIMIT 50
    """).fetchall()

    failed = conn.execute("""
        SELECT COUNT(*) FROM login_logs
        WHERE status = 'Failed'
    """).fetchone()[0]

    conn.close()

    return render_template(
        "dashboard.html",
        logs=logs,
        failed=failed
    )


# LOGOUT
@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# START APPLICATION
if __name__ == "__main__":

    init_db()

    from waitress import serve

    port = int(os.environ.get("PORT", 5000))

    serve(
        app,
        host="0.0.0.0",
        port=port
    )



