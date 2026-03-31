# IDOR Vulnerability Demo

**INTENTIONALLY VULNERABLE — FOR EDUCATIONAL USE ONLY**

A Flask application demonstrating an Insecure Direct Object Reference (IDOR) vulnerability, along with an exploit script that proves the flaw.

## The Vulnerability

The API **authenticates** users (login required) but never **authorizes** — any logged-in user can access any other user's data by changing the `user_id` in the URL:

- `GET /api/users/<id>/profile` — exposes SSN, salary
- `GET /api/users/<id>/orders` — exposes financial transactions
- `GET /api/users/<id>/documents` — exposes confidential/top-secret docs

## Project Structure

| File | Purpose |
|---|---|
| `app.py` | Flask app with IDOR-vulnerable endpoints (profile, orders, documents) |
| `exploit.py` | PoC that logs in as `bob` and exfiltrates all users' data |
| `Dockerfile` | Container image for the app |
| `docker-compose.yml` | Orchestrates the app + optional exploit runner |
| `requirements.txt` | Python dependencies |

## How to Run

### Start the app

```bash
docker compose up --build vulnerable-app
```

### Run the exploit (separate terminal)

```bash
docker compose run --rm exploit
```

### Or run the exploit locally

```bash
python exploit.py --base-url http://localhost:5000
```

## Demo Users

| Username | Password | Role |
|---|---|---|
| alice | password123 | admin |
| bob | password123 | user |
| charlie | password123 | user |
| diana | password123 | manager |
| eve | password123 | user |

## What the Exploit Does

The exploit logs in as `bob` (regular user), then enumerates user IDs 1–19 to steal:

- **Profiles** — SSNs, salaries, emails of all employees
- **Orders** — financial transactions across the organization
- **Documents** — confidential and top-secret files (financial reports, medical records, merger plans)

## The Fix

Add authorization checks to verify that the authenticated user owns the requested resource:

```python
@app.route("/api/users/<int:user_id>/profile")
@login_required
def get_profile(user_id):
    if session["user_id"] != user_id and session["role"] != "admin":
        return jsonify({"error": "Forbidden"}), 403
    # ... rest of handler
```
