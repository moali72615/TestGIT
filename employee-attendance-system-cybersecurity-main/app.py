import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import threading
import time
from datetime import date, datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (
    Flask, Response, abort, flash, g, jsonify, redirect, render_template,
    request, send_file, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
BACKUP_DIR = ROOT / "backups"
FILES = {
    "users": DATA_DIR / "users.json",
    "attendance": DATA_DIR / "attendance.json",
    "security_logs": DATA_DIR / "security_logs.json",
}
KEY_FILE = DATA_DIR / ".app_secret"
SIGNATURE_FILE = DATA_DIR / "integrity.json"
DATA_LOCK = threading.RLock()
LOGIN_FAILURES = {}
REQUESTS = {}
MAX_TEXT_LENGTH = 100
LATE_AFTER = "09:00"

app = Flask(__name__)
app.config.update(
    SECRET_KEY="temporary-secret",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Localhost uses HTTP; use HTTPS in a deployed system.
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)
app.secret_key = None


class IntegrityError(Exception):
    """Raised when a locally stored data file fails its HMAC check."""


def _key():
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not KEY_FILE.exists():
        KEY_FILE.write_bytes(secrets.token_bytes(32))
        try:
            KEY_FILE.chmod(0o600)
        except OSError:
            pass
    return KEY_FILE.read_bytes()


app.secret_key = _key()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _signature(name, value):
    message = (name + ":" + _canonical(value)).encode("utf-8")
    return hmac.new(_key(), message, hashlib.sha256).hexdigest()


def _write_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        temporary.chmod(0o600)
    except OSError:
        pass
    os.replace(temporary, path)


def read_data(name):
    with DATA_LOCK:
        path = FILES[name]
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            signatures = json.loads(SIGNATURE_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, KeyError) as error:
            raise IntegrityError(f"Could not read the {name} data file or its integrity record.") from error
        expected = signatures.get(name, "")
        if not hmac.compare_digest(expected, _signature(name, value)):
            raise IntegrityError(f"The {name} data file failed its HMAC integrity check. Restore a trusted backup.")
        return value


def write_data(name, value):
    if name not in FILES or not isinstance(value, (list, dict)):
        raise ValueError("Invalid data set.")
    with DATA_LOCK:
        # Refuse to overwrite data after an integrity failure.
        read_data(name)
        signatures = json.loads(SIGNATURE_FILE.read_text(encoding="utf-8"))
        _write_json(FILES[name], value)
        signatures[name] = _signature(name, value)
        _write_json(SIGNATURE_FILE, signatures)


def log_event(action, detail="", user_id=None, outcome="success"):
    try:
        events = read_data("security_logs")
        events.append({
            "time": datetime.now().isoformat(timespec="seconds"),
            "user_id": user_id or session.get("user_id", "anonymous"),
            "action": action[:60],
            "detail": detail[:200],
            "outcome": outcome,
        })
        write_data("security_logs", events[-2000:])
    except IntegrityError as error:
        app.logger.error("Security log integrity failure: %s", error)


def initialize_files():
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    defaults = {
        "users": [],
        "attendance": [],
        "security_logs": [],
    }
    for name, path in FILES.items():
        if not path.exists():
            _write_json(path, defaults[name])
    if not SIGNATURE_FILE.exists():
        signatures = {}
        for name, path in FILES.items():
            value = json.loads(path.read_text(encoding="utf-8"))
            signatures[name] = _signature(name, value)
        _write_json(SIGNATURE_FILE, signatures)
    users = read_data("users")
    if not users:
        users = [
            {"id": "EMP001", "name": "Alex Employee", "email": "employee@local.test",
             "department": "Operations", "role": "employee",
             "password_hash": generate_password_hash("Employee123!")},
            {"id": "MGR001", "name": "Morgan Manager", "email": "manager@local.test",
             "department": "Operations", "role": "manager",
             "password_hash": generate_password_hash("Manager123!")},
            {"id": "ADM001", "name": "Avery Administrator", "email": "admin@local.test",
             "department": "IT", "role": "admin",
             "password_hash": generate_password_hash("Admin123!")},
        ]
        _write_json(FILES["users"], users)
        signatures = json.loads(SIGNATURE_FILE.read_text(encoding="utf-8"))
        signatures["users"] = _signature("users", users)
        _write_json(SIGNATURE_FILE, signatures)


initialize_files()


def valid_text(value, label, maximum=MAX_TEXT_LENGTH):
    value = (value or "").strip()
    if not value or len(value) > maximum or any(ord(char) < 32 for char in value):
        raise ValueError(f"{label} must be 1–{maximum} characters.")
    return value


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@app.before_request
def request_protections():
    g.request_id = secrets.token_hex(4)
    if request.method == "POST":
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not hmac.compare_digest(supplied, expected):
            abort(400, description="The form expired or its security token is invalid. Reload and try again.")
    # Simple per-IP demonstration throttle. It is local-only, in-memory, and resets on restart.
    now = time.time()
    ip = request.remote_addr or "local"
    recent = [item for item in REQUESTS.get(ip, []) if now - item < 10]
    if len(recent) >= 60:
        abort(429, description="Too many requests. Wait a few seconds and try again.")
    recent.append(now)
    REQUESTS[ip] = recent


@app.context_processor
def template_context():
    return {
        "csrf_token": csrf_token,
        "current_user": g.get("current_user"),
        "today_date": date.today().strftime("%A, %B %d, %Y"),
    }


@app.before_request
def load_current_user():
    user_id = session.get("user_id")
    g.current_user = None
    if user_id:
        try:
            g.current_user = next((u for u in read_data("users") if u["id"] == user_id), None)
        except IntegrityError:
            g.current_user = None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.current_user:
            flash("Please sign in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.current_user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def dashboard_endpoint(role):
    return {"employee": "employee_dashboard", "manager": "manager_dashboard",
            "admin": "admin_dashboard"}.get(role, "login")


def attendance_for(user_id=None):
    rows = read_data("attendance")
    if user_id:
        return [row for row in rows if row["user_id"] == user_id]
    return rows


def get_user(user_id):
    return next((u for u in read_data("users") if u["id"] == user_id), None)


def month_workdays(start, end):
    count = 0
    current = start
    while current <= end:
        if current.weekday() < 5:
            count += 1
        current += timedelta(days=1)
    return count


@app.route("/")
def home():
    if g.current_user:
        return redirect(url_for(dashboard_endpoint(g.current_user["role"])))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.current_user:
        return redirect(url_for(dashboard_endpoint(g.current_user["role"])))
    if request.method == "POST":
        identity = (request.form.get("identity") or "").strip()[:100].lower()
        password = request.form.get("password") or ""
        try:
            user = next((u for u in read_data("users")
                         if identity in (u["id"].lower(), u["email"].lower())), None)
            # Use the canonical account ID so alternating between ID and email
            # cannot reset or bypass the same account's lockout counter.
            key = user["id"].lower() if user else identity
            until = LOGIN_FAILURES.get(key, {}).get("blocked_until", 0)
            if time.time() < until:
                log_event("login_blocked", identity, outcome="blocked")
                flash("Sign-in temporarily locked after repeated failures. Try again in 60 seconds.", "error")
                return render_template("login.html")
            if user and check_password_hash(user["password_hash"], password):
                LOGIN_FAILURES.pop(key, None)
                session.clear()
                session["user_id"] = user["id"]
                session.permanent = True
                log_event("login", "Successful sign-in", user["id"])
                flash(f"Welcome back, {user['name']}.", "success")
                return redirect(url_for(dashboard_endpoint(user["role"])))
        except IntegrityError as error:
            flash(str(error), "error")
            return render_template("login.html"), 503
        state = LOGIN_FAILURES.setdefault(key, {"count": 0, "blocked_until": 0})
        state["count"] += 1
        if state["count"] >= 5:
            state["count"] = 0
            state["blocked_until"] = time.time() + 60
        log_event("failed_login", identity, outcome="failure")
        flash("The username or password was not recognized.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    log_event("logout", "Signed out")
    session.clear()
    flash("You have been securely signed out.", "success")
    return redirect(url_for("login"))


@app.route("/employee")
@roles_required("employee")
def employee_dashboard():
    rows = attendance_for(g.current_user["id"])
    today_row = next((row for row in rows if row["date"] == date.today().isoformat()), None)
    present = sum(1 for row in rows if row.get("check_in"))
    late = sum(1 for row in rows if row.get("late"))
    month_start = date.today().replace(day=1)
    absent = max(0, month_workdays(month_start, date.today()) -
                 sum(1 for row in rows if row.get("check_in") and row["date"] >= month_start.isoformat()))
    return render_template("dashboard.html", kind="employee", rows=rows[-5:][::-1],
                           today_row=today_row, present=present, late=late, absent=absent)


@app.route("/manager")
@roles_required("manager", "admin")
def manager_dashboard():
    users = [u for u in read_data("users") if u["role"] == "employee"]
    today = date.today().isoformat()
    records = attendance_for()
    today_records = [row for row in records if row["date"] == today]
    present_ids = {row["user_id"] for row in today_records if row.get("check_in")}
    late = [row for row in today_records if row.get("late")]
    absent = [u for u in users if u["id"] not in present_ids]
    return render_template("dashboard.html", kind="manager", users=users,
                           today_records=today_records, late=late, absent=absent)


@app.route("/admin")
@roles_required("admin")
def admin_dashboard():
    users = read_data("users")
    return render_template("dashboard.html", kind="admin", users=users,
                           attendance=read_data("attendance"), logs=read_data("security_logs")[-5:][::-1])


@app.route("/attendance", methods=["GET", "POST"])
@roles_required("employee")
def attendance_page():
    if request.method == "POST":
        records = attendance_for()
        today = date.today().isoformat()
        row = next((item for item in records
                    if item["user_id"] == g.current_user["id"] and item["date"] == today), None)
        action = request.form.get("action")
        now = datetime.now().isoformat(timespec="minutes")
        if action == "check_in" and not row:
            late = datetime.now().strftime("%H:%M") > LATE_AFTER
            records.append({"user_id": g.current_user["id"], "date": today,
                            "check_in": now, "check_out": None, "late": late})
            write_data("attendance", records)
            log_event("check_in", today)
            flash("Check-in recorded.", "success")
        elif action == "check_out" and row and row.get("check_in") and not row.get("check_out"):
            row["check_out"] = now
            write_data("attendance", records)
            log_event("check_out", today)
            flash("Check-out recorded.", "success")
        else:
            flash("That attendance action is not available right now.", "error")
        return redirect(url_for("attendance_page"))
    today_row = next((item for item in attendance_for(g.current_user["id"])
                      if item["date"] == date.today().isoformat()), None)
    return render_template("attendance.html", today_row=today_row)


@app.route("/history")
@roles_required("employee")
def history_page():
    rows = attendance_for(g.current_user["id"])
    rows.sort(key=lambda item: item["date"], reverse=True)
    present = sum(1 for row in rows if row.get("check_in"))
    late = sum(1 for row in rows if row.get("late"))
    return render_template("history.html", rows=rows, present=present, late=late)


@app.route("/employees", methods=["GET", "POST"])
@roles_required("admin")
def employees_page():
    if request.method == "POST":
        action = request.form.get("action")
        users = read_data("users")
        try:
            user_id = valid_text(request.form.get("id"), "User ID", 20).upper()
            if action == "create":
                name = valid_text(request.form.get("name"), "Name", 80)
                email = valid_text(request.form.get("email"), "Email", 120).lower()
                department = valid_text(request.form.get("department"), "Department", 60)
                role = request.form.get("role")
                password = request.form.get("password") or ""
                if role not in ("employee", "manager") or "@" not in email:
                    raise ValueError("Choose a valid role and email address.")
                if len(password) < 10:
                    raise ValueError("Password must contain at least 10 characters.")
                if any(u["id"] == user_id or u["email"].lower() == email for u in users):
                    raise ValueError("That ID or email address is already in use.")
                users.append({"id": user_id, "name": name, "email": email,
                              "department": department, "role": role,
                              "password_hash": generate_password_hash(password)})
                write_data("users", users)
                log_event("user_created", f"{user_id} ({role})")
                flash("Account created. The password was stored as a hash.", "success")
            elif action == "update":
                user = next((u for u in users if u["id"] == user_id), None)
                if not user:
                    raise ValueError("User ID was not found.")
                user["name"] = valid_text(request.form.get("name"), "Name", 80)
                user["department"] = valid_text(request.form.get("department"), "Department", 60)
                write_data("users", users)
                log_event("user_updated", user_id)
                flash("User information updated.", "success")
            elif action == "delete":
                if user_id == g.current_user["id"]:
                    raise ValueError("You cannot remove your own administrator account.")
                user = next((u for u in users if u["id"] == user_id), None)
                if not user:
                    raise ValueError("User ID was not found.")
                write_data("users", [u for u in users if u["id"] != user_id])
                write_data("attendance", [r for r in read_data("attendance") if r["user_id"] != user_id])
                log_event("user_removed", user_id)
                flash("Account and associated attendance records removed.", "success")
            else:
                raise ValueError("Unknown account action.")
        except ValueError as error:
            flash(str(error), "error")
        return redirect(url_for("employees_page"))
    users = read_data("users")
    return render_template("employees.html", users=users)


@app.route("/reports")
@roles_required("manager", "admin")
def reports_page():
    query = (request.args.get("q") or "").strip().lower()[:80]
    users = [u for u in read_data("users") if u["role"] == "employee"]
    if query:
        users = [u for u in users if query in u["name"].lower() or query in u["id"].lower()]
    records = read_data("attendance")
    selected_date = request.args.get("date", date.today().isoformat())
    if not selected_date or len(selected_date) != 10:
        selected_date = date.today().isoformat()
    rows = []
    for user in users:
        record = next((r for r in records if r["user_id"] == user["id"] and r["date"] == selected_date), None)
        rows.append({"user": user, "record": record})
    return render_template("reports.html", rows=rows, selected_date=selected_date, query=query)


@app.get("/reports.csv")
@roles_required("manager", "admin")
def report_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Employee ID", "Name", "Date", "Check-in", "Check-out", "Status"])
    users = {u["id"]: u for u in read_data("users")}
    for record in read_data("attendance"):
        user = users.get(record["user_id"])
        if user and user["role"] == "employee":
            writer.writerow([user["id"], user["name"], record["date"],
                             record.get("check_in") or "", record.get("check_out") or "",
                             "Late" if record.get("late") else "Present"])
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=attendance-report.csv"})


@app.route("/security")
@roles_required("admin")
def security_page():
    logs = read_data("security_logs")
    logs.sort(key=lambda item: item["time"], reverse=True)
    failed = sum(1 for item in logs if item["outcome"] != "success")
    return render_template("security.html", logs=logs[:200], failed=failed)


@app.post("/backup")
@roles_required("admin")
def backup():
    BACKUP_DIR.mkdir(mode=0o700, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = BACKUP_DIR / f"attendance-{stamp}.json"
    data = read_data("attendance")
    _write_json(path, data)
    log_event("attendance_backup", path.name)
    flash("Attendance backup created in the local backups folder.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile_page():
    if request.method == "POST":
        users = read_data("users")
        user = next(u for u in users if u["id"] == g.current_user["id"])
        try:
            name = valid_text(request.form.get("name"), "Name", 80)
            department = valid_text(request.form.get("department"), "Department", 60)
            user["name"], user["department"] = name, department
            write_data("users", users)
            log_event("profile_updated", user["id"])
            flash("Your profile was updated.", "success")
        except ValueError as error:
            flash(str(error), "error")
        return redirect(url_for("profile_page"))
    return render_template("profile.html")


@app.route("/demonstrations", methods=["GET", "POST"])
@login_required
def demonstrations_page():
    safe_preview = ""
    if request.method == "POST":
        action = request.form.get("action")
        value = (request.form.get("demo_text") or "")[:200]
        if action == "xss":
            safe_preview = value
    return render_template("demonstrations.html", safe_preview=safe_preview)


@app.post("/demo/rate-limit")
@login_required
def demo_rate_limit():
    attempts = session.get("demo_attempts", 0) + 1
    session["demo_attempts"] = attempts
    if attempts > 5:
        return jsonify({"message": "Demo limit reached: wait and reload to reset this local simulation.",
                        "blocked": True}), 429
    return jsonify({"message": f"Safe simulated request {attempts} of 5 was accepted.",
                    "blocked": False})


@app.route("/documentation")
@login_required
def documentation_page():
    return render_template("documentation.html")


@app.errorhandler(IntegrityError)
def integrity_error(error):
    app.logger.error("Data integrity check failed: %s", error)
    return render_template("error.html", code=503,
                           message="A local data file failed integrity verification. No data was changed. "
                                   "Check the security dashboard and restore a trusted local backup."), 503


@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403,
                           message="Your account does not have permission to access this page."), 403


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400,
                           message=getattr(error, "description", "The request was invalid.")), 400


@app.errorhandler(429)
def too_many_requests(_error):
    return render_template("error.html", code=429,
                           message="The local request-rate limit was reached. Wait briefly and try again."), 429


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    # Keep the development server local. Do not expose it to a public network.
    app.run(host="127.0.0.1", port=5000, debug=False)
