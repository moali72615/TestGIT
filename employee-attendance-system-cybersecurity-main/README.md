# Employee Attendance System

A local-only Flask project for a university cybersecurity assessment. It uses HTML, CSS, JavaScript, Python, and local JSON files; it does not use a database or send application data to the internet.

## Project structure

```text
Employee_Attendance_System/
├── app.py
├── requirements.txt
├── README.md
├── data/                       # Created automatically on first run
│   ├── users.json
│   ├── attendance.json
│   ├── security_logs.json
│   ├── integrity.json
│   └── .app_secret
├── backups/                    # Created when an administrator makes a backup
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── dashboard.html
│   ├── attendance.html
│   ├── history.html
│   ├── employees.html
│   ├── reports.html
│   ├── security.html
│   ├── demonstrations.html
│   ├── profile.html
│   ├── documentation.html
│   └── error.html
└── static/
    ├── css/style.css
    └── js/script.js
```

## Start locally in VS Code

1. Install Python 3.10 or later and open this folder in VS Code.
2. Open **Terminal → New Terminal** and create a virtual environment:
   - Windows: `py -m venv .venv` then `.venv\Scripts\activate`
   - macOS/Linux: `python3 -m venv .venv` then `source .venv/bin/activate`
3. Install packages once: `python -m pip install -r requirements.txt`
4. Start the server: `python app.py`
5. In Chrome or Edge, open `http://127.0.0.1:5000`.
6. Stop the server with **Ctrl+C** in the terminal.

The server binds only to `127.0.0.1`. Normal app use is offline after dependencies have been installed. Do not change the host to `0.0.0.0` or expose this classroom demo to a network.

## Demo accounts

| Role | User ID or email | Password |
|---|---|---|
| Employee | `EMP001` / `employee@local.test` | `Employee123!` |
| Manager | `MGR001` / `manager@local.test` | `Manager123!` |
| Administrator | `ADM001` / `admin@local.test` | `Admin123!` |

These are public demonstration credentials, not suitable for real accounts. Change them or use fresh local data before presenting. First-run files are initialized automatically and persist in `data/` across restarts. To reset this demo, stop the server and manually remove the local `data/` and `backups/` contents.

## Main feature walkthrough

- Employee: sign in, mark one check-in/check-out per day, inspect personal history and profile.
- Manager: view today's present, absent, and late employees; search/filter attendance by date; download a CSV report.
- Administrator: create employee and manager accounts, edit or remove accounts, review security events, and create an attendance JSON backup.
- Five selected cybersecurity demonstrations: conceptual SQL injection prevention, safe XSS output escaping, brute-force login protection, a bounded local DoS rate-limit simulation, and ransomware backup/recovery. Other topics in the security guide are background analysis, not additional hands-on demonstrations.
- Documentation: assets, threats, vulnerabilities, CIA analysis, security rules, attack analyses, and cryptographic controls for the viva.

## Security notes for the viva

- Passwords use Werkzeug's salted password hash, never plaintext.
- Role checks guard every sensitive route; form submissions require a session CSRF token.
- Jinja auto-escapes displayed input; security headers add a restrictive Content Security Policy.
- Failed logins are temporarily blocked after five incorrect attempts per identity. A small in-memory per-IP throttle limits the local demo to 60 requests per ten seconds.
- JSON writes use a temporary file and atomic replacement. HMAC-SHA256 signatures detect unauthorized edits to JSON data; changing the data files by hand makes the corresponding data unavailable rather than silently accepting it.
- The secret key and HMAC key are stored locally with restrictive file permissions where supported. Anyone with full access to the computer and both the data and key can still tamper with this classroom project's files.
- Flask's built-in development server is for localhost learning only, not production. HTTPS is required to protect traffic on an untrusted network.

## Test checklist

1. Sign in with each demo role; confirm each lands on a different dashboard.
2. As employee, check in, check out, inspect history and profile. Try `/reports` directly and confirm access is denied.
3. As manager, search by employee name/ID, select a date, and download the CSV. Try `/employees` and confirm access is denied.
4. As admin, create a manager and an employee, edit a profile, remove a non-admin test user, review failed sign-ins, and create a backup.
5. Enter `<script>alert(1)</script>` into the XSS demo: it should be displayed as text, not executed.
6. Use the rate-limit demo six times; the sixth request is blocked. Send five wrong passwords to trigger temporary login protection.
7. Restart the server and confirm records persist. HMAC integrity checking remains a core data-protection control; the five selected attack demonstrations are listed above.
8. Confirm the demonstrations page contains exactly five selected problems: SQL injection, XSS, brute force, DoS, and ransomware/backup.
