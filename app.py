"""
IDOR Vulnerability Demo Application
====================================
This is an INTENTIONALLY VULNERABLE application for educational purposes.
DO NOT deploy this in production.

Vulnerability: Users can access any other user's profile, orders, and
documents by simply changing the user ID in the API endpoint URL.
No authorization check verifies that the requesting user owns the resource.
"""

from flask import Flask, request, jsonify, session
from functools import wraps
import sqlite3
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)

DB_PATH = "app.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            ssn TEXT,
            salary REAL
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            item TEXT NOT NULL,
            amount REAL NOT NULL,
            status TEXT DEFAULT 'pending',
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            classification TEXT DEFAULT 'internal',
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    """)

    # Seed demo data
    users = [
        (1, "alice", "password123", "alice@example.com", "admin", "123-45-6789", 150000),
        (2, "bob", "password123", "bob@example.com", "user", "987-65-4321", 85000),
        (3, "charlie", "password123", "charlie@example.com", "user", "555-12-3456", 92000),
        (4, "diana", "password123", "diana@example.com", "manager", "111-22-3333", 120000),
        (5, "eve", "password123", "eve@example.com", "user", "444-55-6666", 78000),
    ]

    orders = [
        (1, 1, "Enterprise License", 50000, "completed"),
        (2, 1, "Support Plan", 12000, "active"),
        (3, 2, "Basic License", 500, "completed"),
        (4, 3, "Premium Add-on", 2500, "pending"),
        (5, 4, "Team License", 15000, "active"),
        (6, 5, "Starter Pack", 99, "completed"),
    ]

    documents = [
        (1, 1, "Q4 Financial Report", "Revenue: $2.4M, Net: $800K", "confidential"),
        (2, 1, "Employee Termination List", "Layoffs planned for Q1: 12 positions", "top-secret"),
        (3, 2, "Personal Tax Return", "AGI: $85,000, Deductions: $12,400", "private"),
        (4, 3, "Medical Records", "Diagnosis: Confidential medical info", "private"),
        (5, 4, "Merger Plans", "Acquiring CompetitorCo for $50M", "top-secret"),
        (6, 5, "Resume", "Looking for new opportunities", "private"),
    ]

    for u in users:
        cursor.execute(
            "INSERT OR IGNORE INTO users VALUES (?, ?, ?, ?, ?, ?, ?)", u
        )
    for o in orders:
        cursor.execute(
            "INSERT OR IGNORE INTO orders VALUES (?, ?, ?, ?, ?)", o
        )
    for d in documents:
        cursor.execute(
            "INSERT OR IGNORE INTO documents VALUES (?, ?, ?, ?, ?)", d
        )

    conn.commit()
    conn.close()


# EDUCATION NOTE: This decorator only checks AUTHENTICATION (is the user logged in?)
# but provides no AUTHORIZATION (is the user allowed to access THIS resource?).
# Authentication answers "who are you?", authorization answers "are you allowed to do this?"
# A secure app needs BOTH. This is the root cause of the IDOR vulnerability below.
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required"}), 401
        # BUG: We confirm the user is logged in, but we never check whether
        # they are allowed to access the specific resource they're requesting.
        return f(*args, **kwargs)
    return decorated


# ── Auth endpoints ──────────────────────────────────────────────

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    conn = get_db()
    user = conn.execute(
        "SELECT id, username, role FROM users WHERE username = ? AND password = ?",
        (username, password),
    ).fetchone()
    conn.close()

    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]

    return jsonify({
        "message": "Login successful",
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"],
    })


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "Logged out"})


# ── VULNERABLE endpoints (IDOR) ────────────────────────────────
#
# EDUCATION: What is IDOR?
# ========================
# IDOR (Insecure Direct Object Reference) is an access control vulnerability
# that occurs when an application uses user-supplied input (like an ID in the
# URL) to directly access objects without verifying the user's authorization.
#
# It is listed in the OWASP Top 10 under "A01:2021 - Broken Access Control".
#
# The pattern below is:
#   1. User logs in (authentication) ........... DONE
#   2. User requests /api/users/<id>/resource
#   3. App checks if user is logged in ......... DONE
#   4. App checks if user OWNS <id> ............ MISSING  <-- this is the bug
#   5. App returns the data
#
# Because step 4 is missing, any authenticated user can access any resource
# by simply changing the <id> in the URL.

@app.route("/api/users/<int:user_id>/profile")
@login_required
def get_profile(user_id):
    """VULNERABLE: Any authenticated user can view any other user's profile
    including SSN and salary by changing the user_id parameter."""

    # ┌──────────────────────────────────────────────────────────────┐
    # │ VULNERABILITY: IDOR (Insecure Direct Object Reference)       │
    # │                                                              │
    # │ The user_id comes directly from the URL. An attacker who is  │
    # │ logged in as bob (id=2) can request /api/users/1/profile to  │
    # │ see alice's SSN, salary, and email.                          │
    # │                                                              │
    # │ WHAT'S MISSING (the fix):                                    │
    # │                                                              │
    # │   if session["user_id"] != user_id and                       │
    # │      session["role"] != "admin":                             │
    # │       return jsonify({"error": "Forbidden"}), 403            │
    # │                                                              │
    # │ Without this check, the endpoint trusts that the caller is   │
    # │ authorized to view ANY user's data just because they have a  │
    # │ valid session.                                               │
    # └──────────────────────────────────────────────────────────────┘

    conn = get_db()
    user = conn.execute(
        "SELECT id, username, email, role, ssn, salary FROM users WHERE id = ?",
        (user_id,),  # <-- VULNERABLE: user_id is attacker-controlled, never validated
    ).fetchone()
    conn.close()

    if not user:
        return jsonify({"error": "User not found"}), 404

    # VULNERABLE: Returns ALL fields including sensitive PII (ssn, salary)
    # to ANY authenticated user, regardless of who they are.
    return jsonify(dict(user))


@app.route("/api/users/<int:user_id>/orders")
@login_required
def get_orders(user_id):
    """VULNERABLE: Any authenticated user can view any other user's orders."""

    # VULNERABILITY: Same IDOR pattern as /profile.
    # Bob (id=2) can call /api/users/4/orders to see diana's $15,000 purchase.
    #
    # SECURE ALTERNATIVE: Replace the URL parameter with the session user:
    #   orders = conn.execute(
    #       "SELECT * FROM orders WHERE user_id = ?", (session["user_id"],)
    #   ).fetchall()
    # This way users can ONLY ever see their own orders.

    conn = get_db()
    orders = conn.execute(
        "SELECT * FROM orders WHERE user_id = ?", (user_id,)  # <-- VULNERABLE
    ).fetchall()
    conn.close()

    return jsonify([dict(o) for o in orders])


@app.route("/api/users/<int:user_id>/documents")
@login_required
def get_documents(user_id):
    """VULNERABLE: Any authenticated user can view any other user's
    documents, including top-secret and confidential files."""

    # VULNERABILITY: Same IDOR pattern again.
    # The classification field ("confidential", "top-secret") exists in the
    # data but is NEVER enforced. Even if we fixed the IDOR, we'd also need
    # role-based access control (RBAC) to restrict who can view top-secret docs.
    #
    # TWO FIXES NEEDED:
    # 1. Authorization check: session["user_id"] == user_id
    # 2. Classification check: user's clearance level >= doc classification

    conn = get_db()
    docs = conn.execute(
        "SELECT * FROM documents WHERE user_id = ?", (user_id,)  # <-- VULNERABLE
    ).fetchall()
    conn.close()

    return jsonify([dict(d) for d in docs])


# ── Info endpoint ───────────────────────────────────────────────

@app.route("/")
def index():
    return jsonify({
        "app": "IDOR Vulnerability Demo",
        "warning": "INTENTIONALLY VULNERABLE - FOR EDUCATIONAL USE ONLY",
        "endpoints": {
            "POST /api/login": "Login with {username, password}",
            "POST /api/logout": "Logout",
            "GET /api/users/<id>/profile": "Get user profile (VULNERABLE)",
            "GET /api/users/<id>/orders": "Get user orders (VULNERABLE)",
            "GET /api/users/<id>/documents": "Get user documents (VULNERABLE)",
        },
        "demo_users": [
            {"username": "alice", "password": "password123", "role": "admin"},
            {"username": "bob", "password": "password123", "role": "user"},
            {"username": "charlie", "password": "password123", "role": "user"},
            {"username": "diana", "password": "password123", "role": "manager"},
            {"username": "eve", "password": "password123", "role": "user"},
        ],
    })


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
