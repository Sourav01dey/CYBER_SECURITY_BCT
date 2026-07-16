# Enterprise Security Assessment

College cybersecurity and ethical hacking project prototype with an advanced 50% prototype UI.

## Features

- Login page with demo users
- Security assessment form
- Working risk calculator
- Dashboard totals for total, high, medium, and low risk assessments
- Recommendations by risk level
- Report generation with assessment summary
- Security architecture page with network diagram and explanation
- Professional animated login screen
- Advanced login page with hidden demo credentials
- Command-center dashboard UI
- Collapsible sidebar dashboard navigation
- Premium sidebar styling with workspace/session sections
- Sidebar section spacing and internal scroll support
- Polished sidebar account controls and logout button
- Login input focus/autofill visibility fix
- Animated live risk gauge and segmented controls
- Printable report layout
- Live Cyber Threat Feed dashboard panel
- Speedometer-style risk meter
- Security Health Score battery indicator
- Dark hacker theme with neon cards
- Light and dark theme toggle
- Fully readable polished light theme
- High-contrast presentation-ready Assessment Register
- Search and risk-level filter for Assessment Register
- Responsive overlap-safe layout for mobile and presentation screens
- Downloadable PDF report generation
- PDF report pagination for longer recommendations
- Advanced report actions: select report, PDF, JSON, copy summary, print
- Executive summary and priority action plan in reports
- Practical URL security scanner with phishing link, brute-force exposure, and vulnerability checks
- Saved URL reports with PDF, JSON, copy, and print actions
- Security maturity level
- Clickable interactive network diagram
- Threat heat map by department
- SQLite database storage
- Basic Flask security headers and safer session cookie settings

## Tech Stack

- HTML, CSS, JavaScript
- Bootstrap
- React
- Python Flask
- SQLite
- Node.js utility script

## Run

```bash
pip install -r requirements.txt
python app.py
```

Open on this computer:

```text
http://127.0.0.1:5000
```

Open from another computer or phone on the same Wi-Fi/LAN:

```text
http://YOUR-COMPUTER-IP:5000
```

On Windows, find your IPv4 address with:

```powershell
ipconfig
```

If Windows Firewall asks, allow Python/Flask on private networks. For public internet hosting,
deploy the project to a hosting service instead of exposing the Flask development server directly.

## Deploy

This is a Flask app, so GitHub Pages alone will show a 404 or a broken page. GitHub Pages only
publishes static HTML, CSS, and JavaScript, but this project needs Python routes like `/api/config`,
`/api/login`, and `/api/assessments`.

Use GitHub to store the code, then connect the GitHub repository to a Python web host such as
Render, Railway, PythonAnywhere, or similar.

For Render:

```text
Build Command: pip install -r requirements.txt
Start Command: gunicorn app:app
```

Add a `SECRET_KEY` environment variable in the host dashboard before sharing the live link.

The URL scanner blocks private, localhost, and reserved IP targets by default to reduce SSRF risk
when deployed. For an authorized internal lab only, set `ALLOW_PRIVATE_SCAN_TARGETS=true` before
starting Flask.

Note: the included SQLite database is fine for a demo. On many free hosts, uploaded SQLite changes
can be reset after redeploys unless you configure persistent storage or move to a managed database.

## Demo Login

```text
Username: admin
Password: admin123
```

```text
Username: student
Password: student123
```

## Node.js Check

```bash
npm run node:info
```
