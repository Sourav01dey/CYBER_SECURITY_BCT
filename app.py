import hashlib
import hmac
import math
import secrets
import time
from datetime import datetime
import html
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import tempfile
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import parse_qsl, unquote, urljoin, urlparse, urlunparse

from flask import Blueprint, Flask, Response, g, jsonify, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from urllib.parse import urlparse

def valid_url(url):
    result = urlparse(url)
    return all([result.scheme, result.netloc])


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def get_database_path():
    configured_path = os.environ.get("DATABASE_PATH")
    if configured_path:
        return configured_path
    # Vercel functions have a read-only deployment filesystem. SQLite needs
    # the writable temporary directory while the function instance is alive.
    if os.environ.get("VERCEL"):
        return os.path.join(tempfile.gettempdir(), "security_assessment.db")
    return os.path.join(BASE_DIR, "security_assessment.db")


def get_geo_db_path():
    configured_path = os.environ.get("GEO_DB_PATH")
    if configured_path:
        return configured_path
    if os.environ.get("VERCEL"):
        return os.path.join(tempfile.gettempdir(), "geodesic_auth.db")
    return os.path.join(BASE_DIR, "geodesic_auth.db")


DATABASE = get_database_path()

QUESTIONS = [
    {
        "id": "firewall_installed",
        "label": "Firewall installed?",
        "weight": 15,
        "control": "Network perimeter filtering",
    },
    {
        "id": "antivirus_installed",
        "label": "Antivirus installed?",
        "weight": 12,
        "control": "Endpoint malware protection",
    },
    {
        "id": "mfa_enabled",
        "label": "MFA enabled?",
        "weight": 15,
        "control": "Identity protection",
    },
    {
        "id": "backup_available",
        "label": "Backup available?",
        "weight": 13,
        "control": "Recovery readiness",
    },
    {
        "id": "patch_management",
        "label": "Patch management followed?",
        "weight": 12,
        "control": "Vulnerability reduction",
    },
    {
        "id": "data_encryption",
        "label": "Sensitive data encrypted?",
        "weight": 10,
        "control": "Data confidentiality",
    },
    {
        "id": "employee_training",
        "label": "Security awareness training done?",
        "weight": 8,
        "control": "Human risk reduction",
    },
    {
        "id": "incident_response",
        "label": "Incident response plan available?",
        "weight": 8,
        "control": "Response preparedness",
    },
    {
        "id": "network_segmentation",
        "label": "Network segmentation used?",
        "weight": 7,
        "control": "Lateral movement control",
    },
]

RECOMMENDATIONS = {
    "Low": [
        "Keep firewall, antivirus, MFA, and backups under regular review.",
        "Schedule quarterly vulnerability scans and patch verification.",
        "Test backup restoration every semester.",
        "Review access logs for unusual activity.",
    ],
    "Medium": [
        "Enable MFA for all privileged and student-facing accounts.",
        "Close missing endpoint protection gaps and verify antivirus updates.",
        "Create a documented backup and restore process.",
        "Run patch checks on servers, labs, and network devices.",
        "Train users on phishing, password hygiene, and reporting steps.",
    ],
    "High": [
        "Install and configure a firewall before exposing services to the network.",
        "Deploy antivirus or EDR protection on all endpoints.",
        "Enable MFA immediately for admin, email, VPN, and cloud accounts.",
        "Create offline or cloud backups and test restoration.",
        "Prepare an incident response plan with roles, contacts, and escalation steps.",
        "Segment critical servers from student labs and guest networks.",
    ],
}

SCAN_TIMEOUT_SECONDS = 7
MAX_SCAN_BYTES = 180_000
ALLOW_PRIVATE_SCAN_TARGETS = os.environ.get("ALLOW_PRIVATE_SCAN_TARGETS", "").lower() in {
    "1",
    "true",
    "yes",
    "on",
}

FINDING_POINTS = {"Critical": 28, "High": 20, "Medium": 11, "Low": 5, "Info": 0}

SUSPICIOUS_URL_KEYWORDS = {
    "account",
    "bank",
    "billing",
    "confirm",
    "credential",
    "login",
    "otp",
    "password",
    "payment",
    "secure",
    "signin",
    "support",
    "unlock",
    "update",
    "verify",
    "wallet",
}

URL_SHORTENER_HOSTS = {
    "bit.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "lnkd.in",
    "ow.ly",
    "rebrand.ly",
    "shorturl.at",
    "t.co",
    "tiny.cc",
    "tinyurl.com",
}

HIGH_RISK_TLDS = {"zip", "mov", "click", "country", "gq", "kim", "loan", "rest", "surf", "tk", "top", "work", "xyz"}

COMMON_ADMIN_PATH_MARKERS = (
    "/admin",
    "/administrator",
    "/login",
    "/phpmyadmin",
    "/wp-admin",
    "/wp-login",
)

OPEN_REDIRECT_PARAM_NAMES = {
    "continue",
    "dest",
    "destination",
    "next",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "returnto",
    "return_to",
    "target",
    "url",
}

SENSITIVE_FORM_TOKENS = {
    "account",
    "card",
    "cc",
    "cvv",
    "email",
    "login",
    "otp",
    "pass",
    "password",
    "phone",
    "pin",
    "ssn",
    "token",
    "user",
}

SECURITY_HEADER_LABELS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content Security Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "COOP",
    "cross-origin-resource-policy": "CORP",
    "cross-origin-embedder-policy": "COEP",
}

# ==========================================================================
# Geodesic Two-Factor Auth module (merged in as a Blueprint)
#
# Mounted at /geo-auth so its routes never collide with the main app's
# /api/login, /api/register, etc. Uses its own SQLite database file and
# its own g.geo_db connection so it never touches the main app's g.db.
# ==========================================================================

GEO_DB_PATH = get_geo_db_path()

GEO_GRID_SIZE_DEG = 1.0
GEO_MIN_POINTS = 3
GEO_MAX_POINTS = 6

GEO_PBKDF2_ITERATIONS = 310_000

GEO_MAX_FAILED_ATTEMPTS = 5
GEO_LOCKOUT_SECONDS = 60

geo_auth_bp = Blueprint("geo_auth", __name__)


def ensure_geo_column(conn, table_name, column_name, definition):
    columns = [row[1] for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()]
    if column_name not in columns:
        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")


def init_geo_db():
    with sqlite3.connect(get_geo_db_path()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                geo_salt TEXT NOT NULL,
                geo_hash TEXT NOT NULL,
                num_geo_points INTEGER NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                lockout_until REAL NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                role TEXT NOT NULL DEFAULT 'assessor'
            )
            """
        )
        ensure_geo_column(conn, "users", "role", "TEXT NOT NULL DEFAULT 'assessor'")
        conn.commit()


def get_geo_conn():
    if "geo_db" not in g:
        g.geo_db = sqlite3.connect(get_geo_db_path())
        g.geo_db.row_factory = sqlite3.Row
    return g.geo_db


def close_geo_db(_exception=None):
    db = g.pop("geo_db", None)
    if db is not None:
        db.close()


def close_geo_db_for_tests():
    try:
        db = getattr(g, "geo_db", None)
    except RuntimeError:
        db = None
    if db is not None:
        db.close()
        g.pop("geo_db", None)


def _geo_pbkdf2(value, salt):
    dk = hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt, GEO_PBKDF2_ITERATIONS)
    return dk.hex()


def geo_hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex(), _geo_pbkdf2(password, salt)


def geo_verify_password(password, salt_hex, expected_hash_hex):
    salt = bytes.fromhex(salt_hex)
    candidate = _geo_pbkdf2(password, salt)
    return hmac.compare_digest(candidate, expected_hash_hex)


def geo_snap_to_grid(lat, lng):
    snapped_lat = round(lat / GEO_GRID_SIZE_DEG) * GEO_GRID_SIZE_DEG
    snapped_lng = round(lng / GEO_GRID_SIZE_DEG) * GEO_GRID_SIZE_DEG
    snapped_lat = max(-90.0, min(90.0, snapped_lat))
    snapped_lng = ((snapped_lng + 180.0) % 360.0) - 180.0
    return snapped_lat, snapped_lng


def geo_canonicalize_points(points):
    snapped = []
    for p in points:
        lat = float(p["lat"])
        lng = float(p["lng"])
        snapped.append(geo_snap_to_grid(lat, lng))
    snapped.sort()
    return "|".join(f"{int(lat)},{int(lng)}" for lat, lng in snapped)


def geo_hash_points(points, salt=None):
    salt = salt or secrets.token_bytes(16)
    canonical = geo_canonicalize_points(points)
    return salt.hex(), _geo_pbkdf2(canonical, salt)


def geo_verify_points(points, salt_hex, expected_hash_hex):
    salt = bytes.fromhex(salt_hex)
    canonical = geo_canonicalize_points(points)
    candidate = _geo_pbkdf2(canonical, salt)
    return hmac.compare_digest(candidate, expected_hash_hex)


def geo_validate_points(points):
    if not isinstance(points, list):
        return "points must be a list"
    if not (GEO_MIN_POINTS <= len(points) <= GEO_MAX_POINTS):
        return f"must supply between {GEO_MIN_POINTS} and {GEO_MAX_POINTS} points"

    seen = set()
    for p in points:
        if not isinstance(p, dict) or "lat" not in p or "lng" not in p:
            return "each point must be an object with lat/lng"
        try:
            lat = float(p["lat"])
            lng = float(p["lng"])
        except (TypeError, ValueError):
            return "lat/lng must be numeric"
        if not (-90.0 <= lat <= 90.0) or not (-180.0 <= lng <= 180.0):
            return "lat/lng out of range"
        if math.isnan(lat) or math.isnan(lng):
            return "lat/lng must be finite"

        snapped = geo_snap_to_grid(lat, lng)
        if snapped in seen:
            return "points must snap to distinct grid cells"
        seen.add(snapped)

    return None


def geo_is_locked_out(user_row):
    return time.time() < user_row["lockout_until"]


def geo_register_failed_attempt(conn, user_id, current_failed):
    new_failed = current_failed + 1
    lockout_until = 0.0
    if new_failed >= GEO_MAX_FAILED_ATTEMPTS:
        lockout_until = time.time() + GEO_LOCKOUT_SECONDS
        new_failed = 0
    conn.execute(
        "UPDATE users SET failed_attempts = ?, lockout_until = ? WHERE id = ?",
        (new_failed, lockout_until, user_id),
    )
    conn.commit()


def geo_clear_failed_attempts(conn, user_id):
    conn.execute(
        "UPDATE users SET failed_attempts = 0, lockout_until = 0 WHERE id = ?",
        (user_id,),
    )
    conn.commit()


def ensure_main_app_user(username, password, role="assessor"):
    role = role.lower()
    if role == "user":
        role = "assessor"
    elif role not in {"admin", "assessor"}:
        role = "assessor"

    conn = sqlite3.connect(get_database_path())
    try:
        existing = conn.execute(
            "SELECT id, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        password_hash = generate_password_hash(password)
        if existing is None:
            cursor = conn.execute(
                """
                INSERT INTO users (username, password_hash, display_name, role)
                VALUES (?, ?, ?, ?)
                """,
                (username, password_hash, username, role),
            )
            user_id = cursor.lastrowid
        else:
            conn.execute(
                """
                UPDATE users
                SET password_hash = ?, display_name = ?, role = ?
                WHERE username = ?
                """,
                (password_hash, username, role, username),
            )
            user_id = existing[0]

        conn.commit()
        return user_id
    finally:
        conn.close()


GEO_PAGE_HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Geodesic Auth</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" />
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: radial-gradient(circle at top, rgba(56, 189, 248, 0.14), transparent 28%),
      linear-gradient(180deg, #020617 0%, #0b152b 52%, #0f172a 100%);
    color: #e2e8f0;
  }
  html, body {
    height: 100%;
  }
  .page-shell {
    display: grid;
    grid-template-columns: minmax(320px, 1.35fr) minmax(360px, 1fr);
    gap: 28px;
    align-items: stretch;
    min-height: 100%;
    padding: 24px;
    max-width: 1420px;
    margin: 0 auto;
  }
  .hero-panel,
  .auth-panel {
    border-radius: 30px;
    background: rgba(15, 23, 42, 0.92);
    border: 1px solid rgba(148, 163, 184, 0.12);
    box-shadow: 0 32px 80px rgba(15, 23, 42, 0.35);
    padding: 38px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .hero-panel {
    position: relative;
    overflow: hidden;
  }
  .hero-panel::before {
    content: "";
    position: absolute;
    inset: -20% auto auto -10%;
    width: 420px;
    height: 420px;
    background: radial-gradient(circle, rgba(59, 130, 246, 0.28), transparent 58%);
    filter: blur(80px);
    pointer-events: none;
  }
  .brand-pill {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    padding: 10px 16px;
    border-radius: 999px;
    background: rgba(16, 185, 129, 0.12);
    color: #7dd3fc;
    font-size: 12px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    width: fit-content;
    z-index: 1;
  }
  .hero-title {
    margin: 26px 0 0;
    font-size: clamp(44px, 5vw, 72px);
    line-height: 0.98;
    max-width: 12ch;
    letter-spacing: -0.04em;
    font-weight: 800;
    z-index: 1;
  }
  .hero-copy {
    margin: 22px 0 0;
    max-width: 540px;
    line-height: 1.75;
    color: #cbd5e1;
    font-size: 16px;
    z-index: 1;
  }
  .feature-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 16px;
    margin-top: 32px;
    z-index: 1;
  }
  .feature-pill {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 18px;
    border-radius: 20px;
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(148, 163, 184, 0.12);
    color: #e2e8f0;
    font-size: 14px;
  }
  .feature-pill i {
    font-size: 1rem;
    width: 32px;
    height: 32px;
    display: grid;
    place-items: center;
    border-radius: 12px;
    background: rgba(99, 102, 241, 0.16);
    color: #c7d2fe;
  }
  .hero-visual {
    margin-top: 32px;
    border-radius: 28px;
    overflow: hidden;
    border: 1px solid rgba(148, 163, 184, 0.12);
    height: 300px;
    background: linear-gradient(180deg, rgba(15, 23, 42, 0.84), rgba(15, 23, 42, 0.52));
    display: grid;
    place-items: center;
  }
  .hero-visual p {
    margin: 0;
    color: #94a3b8;
    font-size: 14px;
  }
  .auth-panel {
    padding: 36px;
    display: grid;
    gap: 28px;
    position: relative;
    background: rgba(9, 16, 33, 0.94);
    backdrop-filter: blur(18px);
    border: 1px solid rgba(148, 163, 184, 0.16);
    box-shadow: 0 36px 90px rgba(15, 23, 42, 0.45);
  }
  .auth-head {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .auth-copy h2 {
    margin: 0;
    font-size: clamp(26px, 2.4vw, 30px);
    letter-spacing: -0.04em;
    font-weight: 750;
    color: #f8fafc;
  }
  .auth-copy p {
    margin: 6px 0 0;
    color: #cbd5e1;
    font-size: 14px;
    font-weight: 600;
    line-height: 1.5;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    max-width: 34rem;
  }
  .form-switch {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 18px;
    margin-top: 12px;
    padding: 20px 22px;
    background: rgba(15, 23, 42, 0.24);
    border: 1px solid rgba(99, 102, 241, 0.18);
    border-radius: 24px;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04);
  }
  .form-switch-copy h2 {
    margin: 0;
    font-size: 20px;
    color: #e2e8f0;
  }
  .form-switch-copy p {
    margin: 8px 0 0;
    color: #94a3b8;
    font-size: 13px;
    line-height: 1.6;
  }
  .switch-button {
    border: 1px solid rgba(99, 102, 241, 0.35);
    background: rgba(99, 102, 241, 0.14);
    color: #dbeafe;
    font-weight: 700;
    cursor: pointer;
    padding: 14px 22px;
    border-radius: 999px;
    transition: transform 0.2s ease, background 0.2s ease, border-color 0.2s ease;
  }
  .switch-button:hover {
    background: rgba(99, 102, 241, 0.28);
    border-color: rgba(99, 102, 241, 0.55);
    transform: translateY(-1px);
  }
  .form-body {
    display: flex;
    flex-direction: column;
    gap: 18px;
    margin-top: 16px;
  }
  label {
    display: block;
    margin-bottom: 10px;
    font-size: 12px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: #94a3b8;
  }
  input,
  select {
    width: 100%;
    border-radius: 16px;
    border: 1px solid rgba(148, 163, 184, 0.16);
    background: rgba(15, 23, 42, 0.95);
    color: #e2e8f0;
    padding: 16px;
    font-size: 15px;
    outline: none;
  }
  input:focus,
  select:focus {
    border-color: rgba(99, 102, 241, 0.8);
    box-shadow: 0 0 0 4px rgba(99, 102, 241, 0.12);
  }
  .hint {
    margin: 0;
    font-size: 13px;
    color: #7dd3fc;
    line-height: 1.6;
  }
  .map-card {
    border-radius: 22px;
    overflow: hidden;
    border: 1px solid rgba(148, 163, 184, 0.14);
    height: 280px;
    background: linear-gradient(180deg, rgba(15, 23, 42, 0.96), rgba(15, 23, 42, 0.84));
  }
  .point-chip-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 8px;
  }
  .point-chip {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 10px 14px;
    border-radius: 999px;
    background: rgba(59, 130, 246, 0.12);
    color: #7dd3fc;
    font-size: 13px;
    border: 1px solid rgba(59, 130, 246, 0.16);
  }
  .point-chip button {
    background: none;
    border: none;
    color: #38bdf8;
    cursor: pointer;
    font-size: 14px;
  }
  .action-button {
    width: 100%;
    margin-top: 4px;
    padding: 16px;
    border-radius: 18px;
    border: none;
    color: white;
    font-size: 15px;
    font-weight: 700;
    background: linear-gradient(135deg, #6366f1, #22c55e);
    cursor: pointer;
    transition: transform 0.18s ease, opacity 0.18s ease, box-shadow 0.18s ease;
    box-shadow: 0 20px 48px rgba(56, 189, 248, 0.22);
  }
  .action-button:hover:not(:disabled) {
    transform: translateY(-1px);
  }
  .action-button:disabled {
    opacity: 0.7;
    cursor: not-allowed;
    transform: none;
    box-shadow: none;
  }
  #message {
    min-height: 24px;
    margin-top: 14px;
    font-size: 14px;
  }
  .message.success {
    color: #86efac;
  }
  .message.error {
    color: #fda4af;
  }
  .hidden {
    display: none !important;
  }
  .message.success { color: #86efac; }
  .message.error { color: #fda4af; }
  @media (max-width: 1100px) {
    .page-shell { grid-template-columns: 1fr; padding: 18px; }
    .hero-panel, .auth-panel { padding: 28px; }
  }
  @media (max-width: 680px) {
    .page-shell { gap: 18px; }
    .feature-grid { grid-template-columns: 1fr; }
    .hero-visual { height: 220px; }
  }
</style>
</head>
<body>
  <div class="page-shell">
    <section class="hero-panel">
      <span class="brand-pill">Enterprise Security Assessment</span>
      <h1 class="hero-title">Enterprise<br>Security<br>Assessment</h1>
      <p class="hero-copy">A professional college project for scoring controls, identifying cyber risk, and generating a practical remediation report.</p>

      <div class="feature-grid">
        <div class="feature-pill"><i class="bi bi-bar-chart-line-fill"></i><span>Risk Insights</span></div>
        <div class="feature-pill"><i class="bi bi-speedometer2"></i><span>Risk Gauge</span></div>
        <div class="feature-pill"><i class="bi bi-file-earmark-pdf-fill"></i><span>PDF Reports</span></div>
      </div>

      <div class="hero-visual">
        <p>Tap the map to place secret coordinates and protect your account with location-aware verification.</p>
      </div>
    </section>

    <section class="auth-panel">
      <div class="auth-head">
        <div class="auth-copy">
          <h2>Access assessment workspace</h2>
          <p>Secure Login</p>
        </div>
      </div>

      <div class="form-switch">
        <div class="form-switch-copy">
          <h2 id="auth-title">Register</h2>
          <p id="auth-subtitle">Create a new account with password and map points.</p>
        </div>
        <button id="switch-mode" type="button" class="switch-button">Already registered? Login</button>
      </div>

      <form id="register-form" class="panel form-body">
        <div>
          <label for="reg-username">Username</label>
          <input type="text" id="reg-username" required minlength="3" placeholder="Enter your username">
        </div>
        <div>
          <label for="reg-password">Password</label>
          <input type="password" id="reg-password" required minlength="8" placeholder="Enter your password">
        </div>
        <div>
          <label for="reg-role">Account Type</label>
          <select id="reg-role">
            <option value="user">User</option>
            <option value="admin">Admin</option>
          </select>
        </div>
        <div>
          <label>Secret Points — click the map to place __MIN__ to __MAX__ points</label>
          <p class="hint">Each click snaps to the nearest integer map coordinate.</p>
          <div class="map-card" id="register-map"></div>
          <div class="point-chip-row" id="register-chips"></div>
          <p class="hint" id="register-count">0 / __MAX__ points selected (min __MIN__)</p>
        </div>
        <button type="submit" id="register-submit" class="action-button" disabled>Create Account</button>
      </form>

      <form id="login-form" class="panel form-body hidden">
        <div>
          <label for="login-username">Username</label>
          <input type="text" id="login-username" required placeholder="Enter your username">
        </div>
        <div>
          <label for="login-password">Password</label>
          <input type="password" id="login-password" required placeholder="Enter your password">
        </div>
        <div>
          <label>Secret Points — click the same locations you registered with</label>
          <p class="hint">Each click snaps to the nearest integer map coordinate.</p>
          <div class="map-card" id="login-map"></div>
          <div class="point-chip-row" id="login-chips"></div>
          <p class="hint" id="login-count">0 / __MAX__ points selected (min __MIN__)</p>
        </div>
        <button type="submit" id="login-submit" class="action-button" disabled>Login</button>
      </form>

      <div id="message"></div>
    </section>
  </div>

<script>
  const MIN_POINTS = __MIN__;
  const MAX_POINTS = __MAX__;
  const GRID_SIZE_DEG = __GRID__;

  const switchMode = document.getElementById("switch-mode");
  const authTitle = document.getElementById("auth-title");
  const authSubtitle = document.getElementById("auth-subtitle");
  const registerForm = document.getElementById("register-form");
  const loginForm = document.getElementById("login-form");
  const messageBox = document.getElementById("message");

  let isRegisterMode = true;
  switchMode.addEventListener("click", () => toggleMode());

  function toggleMode() {
    isRegisterMode = !isRegisterMode;
    registerForm.classList.toggle("hidden", !isRegisterMode);
    loginForm.classList.toggle("hidden", isRegisterMode);
    authTitle.textContent = isRegisterMode ? "Register" : "Login";
    authSubtitle.textContent = isRegisterMode
      ? "Create a new account with password and map points."
      : "Login with your credentials and secret grid points.";
    switchMode.textContent = isRegisterMode
      ? "Already registered? Login"
      : "Need a new account? Register";
    clearMessage();
    setTimeout(() => {
      if (state.register.map) state.register.map.invalidateSize();
      if (state.login.map) state.login.map.invalidateSize();
    }, 50);
  }

  function showMessage(text, type) {
    messageBox.textContent = text;
    messageBox.className = type;
  }
  function clearMessage() {
    messageBox.textContent = "";
    messageBox.className = "";
  }

  // Snap a raw click to the nearest selectable map point —
  // mirrors the server-side geo_snap_to_grid() function exactly.
  function snapToGrid(lat, lng) {
    let snappedLat = Math.round(lat / GRID_SIZE_DEG) * GRID_SIZE_DEG;
    let snappedLng = Math.round(lng / GRID_SIZE_DEG) * GRID_SIZE_DEG;
    snappedLat = Math.max(-90, Math.min(90, snappedLat));
    snappedLng = ((snappedLng + 180) % 360 + 360) % 360 - 180;
    return { lat: Math.round(snappedLat), lng: Math.round(snappedLng) };
  }

  // ---- Point picker state, one set per form ----
  const state = {
    register: { points: [], markers: [], map: null },
    login: { points: [], markers: [], map: null },
  };

  function updateChips(which) {
    const chipRow = document.getElementById(which + "-chips");
    const countLabel = document.getElementById(which + "-count");
    const submitBtn = document.getElementById(which + "-submit");
    const pts = state[which].points;

    chipRow.innerHTML = "";
    pts.forEach((p, idx) => {
      const chip = document.createElement("div");
      chip.className = "point-chip";
      chip.innerHTML = "<span>" + formatCoord(p.lat) + ", " + formatCoord(p.lng) + "</span>";
      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.textContent = "✕";
      removeBtn.addEventListener("click", () => removePoint(which, idx));
      chip.appendChild(removeBtn);
      chipRow.appendChild(chip);
    });

    countLabel.textContent = pts.length + " / " + MAX_POINTS + " points selected (min " + MIN_POINTS + ")";
    submitBtn.disabled = pts.length < MIN_POINTS;
  }

  function formatCoord(value) {
    return String(Math.round(Number(value)));
  }

  function removePoint(which, idx) {
    state[which].map.removeLayer(state[which].markers[idx]);
    state[which].markers.splice(idx, 1);
    state[which].points.splice(idx, 1);
    relabelMarkers(which);
    updateChips(which);
  }

  function relabelMarkers(which) {
    state[which].markers.forEach((marker, i) => {
      marker.setIcon(makeNumberedIcon(i + 1));
    });
  }

  function makeNumberedIcon(number) {
    return L.divIcon({
      className: "",
      html: '<div style="background:#6366f1;color:white;width:26px;height:26px;' +
            'border-radius:50%;display:flex;align-items:center;justify-content:center;' +
            'font-size:13px;font-weight:600;border:2px solid white;">' + number + '</div>',
      iconSize: [26, 26],
      iconAnchor: [13, 13],
    });
  }

  function addPoint(which, rawLat, rawLng) {
    if (state[which].points.length >= MAX_POINTS) {
      showMessage("Maximum of " + MAX_POINTS + " points reached. Remove one to add another.", "error");
      return;
    }

    const snapped = snapToGrid(rawLat, rawLng);

    // Reject duplicate grid cells right away, before even adding a marker.
    const alreadyUsed = state[which].points.some(
      (p) => p.lat === snapped.lat && p.lng === snapped.lng
    );
    if (alreadyUsed) {
      showMessage(
        "You already selected this point. Choose another location on the map.",
        "error"
      );
      return;
    }

    const map = state[which].map;
    const marker = L.marker([snapped.lat, snapped.lng], {
      icon: makeNumberedIcon(state[which].points.length + 1),
    }).addTo(map);

    marker.on("click", () => {
      const idx = state[which].markers.indexOf(marker);
      if (idx !== -1) removePoint(which, idx);
    });

    state[which].markers.push(marker);
    state[which].points.push(snapped);
    updateChips(which);
  }

  function initMap(which, elementId) {
    const map = L.map(elementId, {
      center: [22.5, 88.4],
      zoom: 4,
    });
    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18,
    }).addTo(map);

    map.on("click", (e) => {
      addPoint(which, e.latlng.lat, e.latlng.lng);
    });

    state[which].map = map;
    return map;
  }

  function initMaps() {
    initMap("register", "register-map");
    initMap("login", "login-map");
  }

  registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearMessage();

    const username = document.getElementById("reg-username").value.trim();
    const password = document.getElementById("reg-password").value;
    const role = document.getElementById("reg-role").value;
    const points = state.register.points;

    try {
      const res = await fetch("/geo-auth/api/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, role, points }),
      });
      const data = await res.json();

      if (res.ok) {
        showMessage("Registered successfully. You can log in now.", "success");
        registerForm.reset();
        state.register.markers.forEach(m => state.register.map.removeLayer(m));
        state.register.markers = [];
        state.register.points = [];
        updateChips("register");
      } else {
        showMessage(data.error || "Registration failed", "error");
      }
    } catch (err) {
      showMessage("Network error: " + err.message, "error");
    }
  });

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearMessage();

    const username = document.getElementById("login-username").value.trim();
    const password = document.getElementById("login-password").value;
    const points = state.login.points;

    try {
      const res = await fetch("/geo-auth/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, points }),
      });
      const data = await res.json();

      if (res.ok) {
        showMessage("Login successful! Redirecting…", "success");
        if (data.redirect_url) {
          window.location.href = data.redirect_url;
        }
      } else {
        showMessage(data.error || "Login failed", "error");
      }
    } catch (err) {
      showMessage("Network error: " + err.message, "error");
    }
  });
</script>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
  initMaps();
</script>
</body>
</html>
"""

GEO_PAGE_HTML = (
    GEO_PAGE_HTML.replace("__MIN__", str(GEO_MIN_POINTS))
    .replace("__MAX__", str(GEO_MAX_POINTS))
    .replace("__GRID__", str(GEO_GRID_SIZE_DEG))
)


@geo_auth_bp.route("/")
def geo_index():
    return Response(GEO_PAGE_HTML, mimetype="text/html")


@geo_auth_bp.route("/api/register", methods=["POST"])
def geo_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    points = data.get("points")

    if not username or len(username) < 3:
        return jsonify({"error": "username must be at least 3 characters"}), 400
    if not password or len(password) < 8:
        return jsonify({"error": "password must be at least 8 characters"}), 400

    points_error = geo_validate_points(points)
    if points_error:
        return jsonify({"error": points_error}), 400

    role_value = (data.get("role") or "").strip().lower()
    if role_value == "user":
        role_value = "assessor"
    elif role_value not in {"admin", "assessor"}:
        role_value = "assessor"

    password_salt, password_hash = geo_hash_password(password)
    geo_salt, geo_hash = geo_hash_points(points)

    conn = get_geo_conn()
    try:
        conn.execute(
            """
            INSERT INTO users
                (username, password_salt, password_hash, geo_salt, geo_hash,
                 num_geo_points, failed_attempts, lockout_until, created_at, role)
            VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?)
            """,
            (username, password_salt, password_hash, geo_salt, geo_hash,
             len(points), time.time(), role_value),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "username already exists"}), 409

    session["geo_auth_authenticated"] = True
    session["geo_auth_username"] = username
    session["user_id"] = ensure_main_app_user(username, password, role=role_value)
    return jsonify({"status": "ok", "redirect_url": "/geo-auth/after-login"}), 201


@geo_auth_bp.route("/api/login", methods=["POST"])
def geo_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    points = data.get("points")

    conn = get_geo_conn()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if row is None:
        geo_hash_password(password, salt=b"\x00" * 16)
        return jsonify({"error": "invalid username or password"}), 401

    if geo_is_locked_out(row):
        retry_after = int(row["lockout_until"] - time.time())
        return jsonify({
            "error": "account temporarily locked out",
            "retry_after_seconds": max(retry_after, 1),
        }), 423

    points_error = geo_validate_points(points) if points is not None else "points are required"

    role_value = (row["role"] if "role" in row.keys() and row["role"] else "assessor").strip().lower()
    if role_value == "user":
        role_value = "assessor"
    elif role_value not in {"admin", "assessor"}:
        role_value = "assessor"

    password_ok = geo_verify_password(password, row["password_salt"], row["password_hash"])
    points_ok = points_error is None and geo_verify_points(points, row["geo_salt"], row["geo_hash"])

    if password_ok and points_ok:
        geo_clear_failed_attempts(conn, row["id"])
        session["geo_auth_authenticated"] = True
        session["geo_auth_username"] = username
        session["user_id"] = ensure_main_app_user(username, password, role=role_value)
        return jsonify({"status": "ok", "redirect_url": "/geo-auth/after-login"}), 200

    geo_register_failed_attempt(conn, row["id"], row["failed_attempts"])
    return jsonify({"error": "invalid username or password"}), 401


@geo_auth_bp.route("/after-login")
def geo_after_login():
    if not session.get("geo_auth_authenticated"):
        return redirect("/geo-auth/")

    return redirect("/dashboard")


@geo_auth_bp.route("/api/grid-info", methods=["GET"])
def geo_grid_info():
    return jsonify({
        "grid_size_deg": GEO_GRID_SIZE_DEG,
        "min_points": GEO_MIN_POINTS,
        "max_points": GEO_MAX_POINTS,
    })


# ==========================================================================
# End of Geodesic Auth module
# ==========================================================================


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get(
        "SECRET_KEY", "college-demo-enterprise-security-assessment"
    )
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    app.register_blueprint(geo_auth_bp, url_prefix="/geo-auth")
    app.teardown_appcontext(close_geo_db)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    @app.before_request
    def before_request():
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row

    @app.teardown_request
    def teardown_request(_exception):
        db = getattr(g, "db", None)
        if db is not None:
            db.close()

    @app.route("/")
    def index():
        return redirect("/geo-auth/")

    @app.route("/dashboard")
    def dashboard_page():
        if not session.get("user_id"):
            return redirect("/geo-auth/")
        return render_template("index.html")

    @app.route("/api/config")
    def config():
        return jsonify(
            {
                "questions": QUESTIONS,
                "recommendations": RECOMMENDATIONS,
                "user": current_user(),
            }
        )

    @app.route("/api/login", methods=["POST"])
    def login():
        data = request.get_json(force=True)
        username = data.get("username", "").strip()
        password = data.get("password", "")

        user = g.db.execute(
            "SELECT id, username, password_hash, display_name, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            return jsonify({"message": "Invalid username or password"}), 401

        geo_conn = sqlite3.connect(GEO_DB_PATH)
        try:
            geo_conn.row_factory = sqlite3.Row
            geo_row = geo_conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        finally:
            geo_conn.close()

        if geo_row is None:
            session["password_verified_username"] = username
            session["password_verified_at"] = time.time()
            return jsonify({
                "message": "Password verified. Complete geo authentication to continue.",
                "geo_required": True,
                "redirect_url": "/geo-auth/",
            }), 200

        session["password_verified_username"] = username
        session["password_verified_at"] = time.time()
        return jsonify({
            "message": "Password verified. Complete geo authentication.",
            "geo_required": True,
            "redirect_url": "/geo-auth/",
        }), 200

    @app.route("/api/logout", methods=["POST"])
    def logout():
        session.clear()
        return jsonify({"message": "Logged out"})

    @app.route("/api/assessments", methods=["GET", "POST"])
    def assessments():
        auth = require_login()
        if auth:
            return auth

        if request.method == "GET":
            rows = g.db.execute(
                """
                SELECT id, organization_name, assessor_name, answers, risk_score,
                       risk_level, created_at
                FROM assessments
                ORDER BY created_at DESC
                """
            ).fetchall()
            return jsonify({"assessments": [assessment_from_row(row) for row in rows]})

        data = request.get_json(force=True)
        organization_name = data.get("organization_name", "").strip()
        assessor_name = data.get("assessor_name", "").strip()
        answers = data.get("answers", {})

        if not organization_name or not assessor_name:
            return jsonify({"message": "Organization and assessor name are required"}), 400

        normalized_answers = normalize_answers(answers)
        risk_score, risk_level = calculate_risk(normalized_answers)
        created_at = datetime.utcnow().isoformat(timespec="seconds") + "Z"

        cursor = g.db.execute(
            """
            INSERT INTO assessments (
                organization_name, assessor_name, answers, risk_score, risk_level,
                created_at, created_by
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                organization_name,
                assessor_name,
                json.dumps(normalized_answers),
                risk_score,
                risk_level,
                created_at,
                session["user_id"],
            ),
        )
        g.db.commit()

        assessment = {
            "id": cursor.lastrowid,
            "organization_name": organization_name,
            "assessor_name": assessor_name,
            "answers": normalized_answers,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "created_at": created_at,
            "recommendations": RECOMMENDATIONS[risk_level],
        }
        return jsonify({"assessment": assessment}), 201

    @app.route("/api/dashboard")
    def dashboard():
        auth = require_login()
        if auth:
            return auth

        stats = g.db.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium,
                SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low,
                ROUND(AVG(risk_score), 1) AS average_score
            FROM assessments
            """
        ).fetchone()

        recent = g.db.execute(
            """
            SELECT id, organization_name, assessor_name, answers, risk_score,
                   risk_level, created_at
            FROM assessments
            ORDER BY created_at DESC
            LIMIT 5
            """
        ).fetchall()

        return jsonify(
            {
                "stats": {
                    "total": stats["total"] or 0,
                    "high": stats["high"] or 0,
                    "medium": stats["medium"] or 0,
                    "low": stats["low"] or 0,
                    "average_score": stats["average_score"] or 0,
                },
                "recent": [assessment_from_row(row) for row in recent],
            }
        )

    @app.route("/api/report/<int:assessment_id>")
    def report(assessment_id):
        auth = require_login()
        if auth:
            return auth

        row = g.db.execute(
            """
            SELECT id, organization_name, assessor_name, answers, risk_score,
                   risk_level, created_at
            FROM assessments
            WHERE id = ?
            """,
            (assessment_id,),
        ).fetchone()

        if row is None:
            return jsonify({"message": "Assessment not found"}), 404

        assessment = assessment_from_row(row)
        missing_controls = [
            question
            for question in QUESTIONS
            if assessment["answers"].get(question["id"]) == "no"
        ]
        assessment["recommendations"] = RECOMMENDATIONS[assessment["risk_level"]]
        assessment["missing_controls"] = missing_controls
        return jsonify({"report": assessment})

    @app.route("/api/url-scans", methods=["GET", "POST"])
    def url_scans():
        auth = require_login()
        if auth:
            return auth

        if request.method == "GET":
            rows = g.db.execute(
                """
                SELECT id, target_url, normalized_url, final_url, status_code,
                       page_title, phishing_score, brute_force_score,
                       vulnerability_score, overall_score, risk_level, findings,
                       created_at
                FROM url_scans
                ORDER BY created_at DESC
                LIMIT 30
                """
            ).fetchall()
            return jsonify({"scans": [url_scan_from_row(row) for row in rows]})

        data = request.get_json(force=True)
        target_url = data.get("target_url", "").strip()
        if not target_url:
            return jsonify({"message": "A target URL is required"}), 400

        try:
            scan = run_url_security_scan(target_url)
        except ScanInputError as exc:
            return jsonify({"message": str(exc)}), 400

        created_at = datetime.utcnow().isoformat(timespec="seconds") + "Z"
        cursor = g.db.execute(
            """
            INSERT INTO url_scans (
                target_url, normalized_url, final_url, status_code, page_title,
                phishing_score, brute_force_score, vulnerability_score,
                overall_score, risk_level, findings, created_at, created_by
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target_url,
                scan["normalized_url"],
                scan["final_url"],
                scan["status_code"],
                scan["page_title"],
                scan["scores"]["phishing"],
                scan["scores"]["brute_force"],
                scan["scores"]["vulnerability"],
                scan["overall_score"],
                scan["risk_level"],
                json.dumps(scan["findings"]),
                created_at,
                session["user_id"],
            ),
        )
        g.db.commit()

        scan["id"] = cursor.lastrowid
        scan["created_at"] = created_at
        return jsonify({"scan": scan}), 201

    @app.route("/api/admin/users")
    def admin_users():
        auth = require_admin()
        if auth:
            return auth

        users = g.db.execute(
            """
            SELECT id, username, display_name, role
            FROM users
            ORDER BY role DESC, username ASC
            """
        ).fetchall()
        audits = g.db.execute(
            """
            SELECT audit_logs.id, audit_logs.action, audit_logs.created_at,
                   actor.username AS actor_username,
                   target.username AS target_username
            FROM audit_logs
            LEFT JOIN users actor ON actor.id = audit_logs.actor_id
            LEFT JOIN users target ON target.id = audit_logs.target_user_id
            ORDER BY audit_logs.created_at DESC
            LIMIT 8
            """
        ).fetchall()

        return jsonify(
            {
                "users": [row_to_user(row) for row in users],
                "audit_logs": [dict(row) for row in audits],
                "current_user": current_user(),
            }
        )

    @app.route("/api/admin/users/<int:user_id>", methods=["POST"])
    def admin_update_user(user_id):
        auth = require_admin()
        if auth:
            return auth

        data = request.get_json(force=True)
        username = data.get("username", "").strip()
        display_name = data.get("display_name", "").strip()
        new_password = data.get("password", "")
        admin_password = data.get("admin_password", "")

        target = g.db.execute(
            "SELECT id, username, display_name, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if target is None:
            return jsonify({"message": "User not found"}), 404

        validation_error = validate_user_update(username, display_name, new_password)
        if validation_error:
            return jsonify({"message": validation_error}), 400

        duplicate = g.db.execute(
            "SELECT id FROM users WHERE username = ? AND id != ?", (username, user_id)
        ).fetchone()
        if duplicate:
            return jsonify({"message": "Username already exists"}), 400

        if username != target["username"] or new_password:
            actor = g.db.execute(
                "SELECT password_hash FROM users WHERE id = ?", (session["user_id"],)
            ).fetchone()
            if not admin_password or not check_password_hash(actor["password_hash"], admin_password):
                return jsonify({"message": "Admin password confirmation is required"}), 403

        if new_password:
            g.db.execute(
                """
                UPDATE users
                SET username = ?, display_name = ?, password_hash = ?
                WHERE id = ?
                """,
                (username, display_name, generate_password_hash(new_password), user_id),
            )
            action = "Updated username/display name/password"
        else:
            g.db.execute(
                "UPDATE users SET username = ?, display_name = ? WHERE id = ?",
                (username, display_name, user_id),
            )
            action = "Updated username/display name"

        write_audit_log(g.db, session["user_id"], user_id, action)
        g.db.commit()
        updated = g.db.execute(
            "SELECT id, username, display_name, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return jsonify({"user": row_to_user(updated), "current_user": current_user()})

    with app.app_context():
        init_db()
        init_geo_db()

    return app


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


def init_db():
    db = sqlite3.connect(DATABASE)
    try:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'assessor'
            )
            """
        )
        ensure_column(db, "users", "role", "TEXT NOT NULL DEFAULT 'assessor'")
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_name TEXT NOT NULL,
                assessor_name TEXT NOT NULL,
                answers TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_by INTEGER,
                FOREIGN KEY (created_by) REFERENCES users(id)
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS url_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                final_url TEXT,
                status_code INTEGER,
                page_title TEXT,
                phishing_score INTEGER NOT NULL,
                brute_force_score INTEGER NOT NULL,
                vulnerability_score INTEGER NOT NULL,
                overall_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                findings TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_by INTEGER,
                FOREIGN KEY (created_by) REFERENCES users(id)
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER,
                target_user_id INTEGER,
                action TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (actor_id) REFERENCES users(id),
                FOREIGN KEY (target_user_id) REFERENCES users(id)
            )
            """
        )
        ensure_user(db, "admin", "admin123", "Security Admin", "admin")
        ensure_user(db, "student", "student123", "Cybersecurity Student", "assessor")
        seed_assessments(db)
        db.commit()
    finally:
        db.close()


def ensure_column(db, table_name, column_name, definition):
    columns = [row[1] for row in db.execute(f"PRAGMA table_info({table_name})").fetchall()]
    if column_name not in columns:
        db.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")


def ensure_user(db, username, password, display_name, role):
    if role == "admin":
        admin = db.execute("SELECT id FROM users WHERE role = 'admin'").fetchone()
        if admin is not None:
            return

    existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing is None:
        db.execute(
            """
            INSERT INTO users (username, password_hash, display_name, role)
            VALUES (?, ?, ?, ?)
            """,
            (username, generate_password_hash(password), display_name, role),
        )
    else:
        db.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))


def seed_assessments(db):
    count = db.execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
    if count:
        return

    samples = [
        (
            "College Admin Office",
            "Demo Assessor",
            {
                "firewall_installed": "yes",
                "antivirus_installed": "yes",
                "mfa_enabled": "yes",
                "backup_available": "yes",
                "patch_management": "yes",
                "data_encryption": "yes",
                "employee_training": "no",
                "incident_response": "yes",
                "network_segmentation": "yes",
            },
        ),
        (
            "Computer Lab Network",
            "Demo Assessor",
            {
                "firewall_installed": "yes",
                "antivirus_installed": "yes",
                "mfa_enabled": "no",
                "backup_available": "yes",
                "patch_management": "no",
                "data_encryption": "yes",
                "employee_training": "no",
                "incident_response": "yes",
                "network_segmentation": "no",
            },
        ),
        (
            "Guest Wi-Fi Segment",
            "Demo Assessor",
            {
                "firewall_installed": "no",
                "antivirus_installed": "no",
                "mfa_enabled": "no",
                "backup_available": "no",
                "patch_management": "no",
                "data_encryption": "no",
                "employee_training": "no",
                "incident_response": "no",
                "network_segmentation": "yes",
            },
        ),
    ]

    created_at = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    for organization_name, assessor_name, answers in samples:
        score, level = calculate_risk(answers)
        db.execute(
            """
            INSERT INTO assessments (
                organization_name, assessor_name, answers, risk_score, risk_level,
                created_at, created_by
            )
            VALUES (?, ?, ?, ?, ?, ?, 1)
            """,
            (
                organization_name,
                assessor_name,
                json.dumps(answers),
                score,
                level,
                created_at,
            ),
        )


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None

    row = g.db.execute(
        "SELECT id, username, display_name, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    return row_to_user(row) if row else None


def require_login():
    if not session.get("user_id"):
        return jsonify({"message": "Authentication required"}), 401
    return None


def require_admin():
    auth = require_login()
    if auth:
        return auth

    row = g.db.execute(
        "SELECT role FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    if row is None or row["role"] != "admin":
        return jsonify({"message": "Admin access required"}), 403
    return None


def row_to_user(row):
    role = row["role"] if "role" in row.keys() else "assessor"
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": role,
        "is_admin": role == "admin",
    }


def validate_user_update(username, display_name, password):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return "Username must be 3-32 characters and use letters, numbers, dot, dash, or underscore"
    if not (2 <= len(display_name) <= 60):
        return "Display name must be 2-60 characters"
    if password:
        if len(password) < 8:
            return "New password must be at least 8 characters"
        if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
            return "New password must include letters and numbers"
    return None


def write_audit_log(db, actor_id, target_user_id, action):
    created_at = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    db.execute(
        """
        INSERT INTO audit_logs (actor_id, target_user_id, action, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (actor_id, target_user_id, action, created_at),
    )


def normalize_answers(answers):
    normalized = {}
    for question in QUESTIONS:
        value = answers.get(question["id"], "no")
        normalized[question["id"]] = "yes" if value == "yes" else "no"
    return normalized


def calculate_risk(answers):
    score = 0
    for question in QUESTIONS:
        if answers.get(question["id"]) != "yes":
            score += question["weight"]

    if score <= 25:
        return score, "Low"
    if score <= 60:
        return score, "Medium"
    return score, "High"


def assessment_from_row(row):
    assessment = dict(row)
    assessment["answers"] = json.loads(assessment["answers"])
    return assessment


class ScanInputError(ValueError):
    pass


class NoRedirectHandler(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PageSignalParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self.forms = []
        self.links = []
        self.resources = []
        self.scripts = []
        self.meta = {}
        self.canonical_url = ""
        self.base_url = ""
        self._current_form = None
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attributes = {name.lower(): value or "" for name, value in attrs if name}

        if tag == "title":
            self._in_title = True
            return

        if tag == "meta":
            key = attributes.get("name") or attributes.get("property") or attributes.get("http-equiv")
            if key:
                self.meta[key.lower()] = attributes.get("content", "")
            return

        if tag == "base" and attributes.get("href"):
            self.base_url = attributes["href"]
            return

        if tag == "form":
            self._current_form = {
                "action": attributes.get("action", ""),
                "method": attributes.get("method", "get").lower(),
                "has_password": False,
                "has_csrf": False,
                "has_captcha": False,
                "password_autocomplete": "",
                "input_names": [],
                "input_types": [],
                "sensitive_fields": [],
            }
            return

        if tag == "input" and self._current_form is not None:
            input_type = attributes.get("type", "text").lower()
            name_blob = " ".join(
                [
                    attributes.get("name", ""),
                    attributes.get("id", ""),
                    attributes.get("class", ""),
                    attributes.get("aria-label", ""),
                ]
            ).lower()
            self._current_form["input_names"].append(name_blob)
            self._current_form["input_types"].append(input_type)
            if input_type == "password":
                self._current_form["has_password"] = True
                self._current_form["password_autocomplete"] = attributes.get("autocomplete", "")
            if any(token in name_blob for token in SENSITIVE_FORM_TOKENS):
                self._current_form["sensitive_fields"].append(name_blob[:80])
            if input_type == "hidden" and any(token in name_blob for token in ("csrf", "xsrf", "token", "nonce")):
                self._current_form["has_csrf"] = True
            if any(token in name_blob for token in ("captcha", "recaptcha", "hcaptcha", "turnstile")):
                self._current_form["has_captcha"] = True
            return

        if tag == "a" and attributes.get("href"):
            self.links.append(attributes["href"])
            return

        resource_attr = "src" if tag in {"script", "img", "iframe"} else "href"
        resource_url = attributes.get(resource_attr)
        if tag in {"script", "img", "iframe", "link"} and resource_url:
            self.resources.append({"tag": tag, "url": resource_url})
            if tag == "script":
                self.scripts.append(resource_url)
            if tag == "link" and attributes.get("rel", "").lower() == "canonical":
                self.canonical_url = resource_url

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data):
        if self._in_title and data:
            self.title += data.strip()


def normalize_target_url(value):
    raw = value.strip()
    if not raw:
        raise ScanInputError("A target URL is required")
    if len(raw) > 2048:
        raise ScanInputError("Target URL is too long")
    if any(ord(character) < 32 for character in raw):
        raise ScanInputError("Target URL contains invalid control characters")

    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw):
        raw = f"https://{raw}"

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ScanInputError("Only http and https URLs can be scanned")
    if not parsed.hostname:
        raise ScanInputError("Target URL must include a valid host")
    if parsed.username or parsed.password:
        raise ScanInputError("URLs with embedded credentials are not supported")

    try:
        parsed.port
    except ValueError as exc:
        raise ScanInputError("Target URL contains an invalid port") from exc

    path = parsed.path or "/"
    normalized = urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            path,
            "",
            parsed.query,
            "",
        )
    )
    validate_public_target(normalized)
    return normalized


def validate_public_target(target_url):
    parsed = urlparse(target_url)
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ScanInputError("Target URL must include a valid host")
    if hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".local"):
        if not ALLOW_PRIVATE_SCAN_TARGETS:
            raise ScanInputError("Private or localhost targets are blocked by default")
        return
    if ALLOW_PRIVATE_SCAN_TARGETS:
        return

    try:
        address = ipaddress.ip_address(hostname.strip("[]"))
        if not address.is_global:
            raise ScanInputError("Private or reserved IP addresses are blocked by default")
        return
    except ValueError:
        pass

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanInputError("Unable to resolve target host") from exc

    for family, _socktype, _proto, _canonname, sockaddr in addresses:
        raw_address = sockaddr[0]
        address = ipaddress.ip_address(raw_address)
        if not address.is_global:
            raise ScanInputError("Target host resolves to a private or reserved address")


def fetch_scan_target(normalized_url):
    opener = urlrequest.build_opener(NoRedirectHandler)
    current_url = normalized_url
    redirects = []

    for _attempt in range(4):
        validate_public_target(current_url)
        request_object = urlrequest.Request(
            current_url,
            headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "User-Agent": "EnterpriseSecurityAssessment/1.0 defensive-url-report",
            },
        )
        try:
            response = opener.open(request_object, timeout=SCAN_TIMEOUT_SECONDS)
            return response_to_scan_result(response, current_url, redirects)
        except urlerror.HTTPError as exc:
            location = exc.headers.get("Location")
            if 300 <= exc.code < 400 and location:
                next_url = normalize_target_url(urljoin(current_url, location))
                redirects.append({"from": current_url, "to": next_url, "status": exc.code})
                current_url = next_url
                continue
            return response_to_scan_result(exc, current_url, redirects, status_code=exc.code)
        except (TimeoutError, socket.timeout, ssl.SSLError, urlerror.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            return {
                "requested_url": normalized_url,
                "final_url": current_url,
                "status_code": 0,
                "headers": {},
                "cookies": [],
                "body_text": "",
                "redirects": redirects,
                "network_error": str(reason),
            }

    raise ScanInputError("Too many redirects while scanning the target")


def response_to_scan_result(response, requested_url, redirects, status_code=None):
    headers = {key.lower(): value for key, value in response.headers.items()}
    cookies = response.headers.get_all("Set-Cookie") or []
    body = response.read(MAX_SCAN_BYTES)
    content_type = response.headers.get("Content-Type", "")
    charset = response.headers.get_content_charset() or "utf-8"
    body_text = ""
    content_type_lower = content_type.lower()
    if not content_type_lower or any(
        marker in content_type_lower
        for marker in ("text/html", "application/xhtml", "text/plain")
    ):
        body_text = body.decode(charset, errors="replace")

    return {
        "requested_url": requested_url,
        "final_url": getattr(response, "url", requested_url),
        "status_code": status_code if status_code is not None else response.getcode(),
        "headers": headers,
        "cookies": cookies,
        "body_text": body_text,
        "redirects": redirects,
        "network_error": "",
    }


def parse_page_signals(body_text):
    parser = PageSignalParser()
    if body_text:
        try:
            parser.feed(body_text)
            if parser._current_form is not None:
                parser.forms.append(parser._current_form)
        except Exception:
            pass
    return parser


def make_finding(category, severity, title, detail, recommendation, status="warn"):
    return {
        "category": category,
        "severity": severity,
        "status": status,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
    }


def is_ip_hostname(hostname):
    try:
        ipaddress.ip_address((hostname or "").strip("[]"))
        return True
    except ValueError:
        return False


def host_matches(base_url, candidate_url):
    base_host = (urlparse(base_url).hostname or "").lower()
    candidate_host = (urlparse(candidate_url).hostname or "").lower()
    return base_host == candidate_host


def absolute_url(base_url, value):
    return urljoin(base_url, value or "")


def password_forms(parser):
    return [form for form in parser.forms if form.get("has_password")]


def check_phishing_indicators(final_url, fetch_result, parser):
    findings = []
    parsed = urlparse(final_url)
    host = (parsed.hostname or "").lower()
    host_without_dot = host.rstrip(".")
    netloc = parsed.netloc.lower()
    path_query = f"{parsed.path} {parsed.query}".lower()

    if parsed.scheme == "https":
        findings.append(
            make_finding(
                "Phishing",
                "Info",
                "HTTPS link",
                "The supplied link uses HTTPS, which reduces basic transport tampering risk.",
                "Still verify the destination domain and login flow before trusting the page.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Phishing",
                "High",
                "Non-HTTPS link",
                "The supplied link uses plain HTTP, which is risky for login or payment pages.",
                "Use HTTPS with a valid certificate for all user-facing pages.",
                "fail",
            )
        )

    if "@" in netloc:
        findings.append(
            make_finding(
                "Phishing",
                "High",
                "Deceptive @ character",
                "The URL contains an @ symbol, which can hide the real destination host.",
                "Reject links with embedded user-info markers and share clean canonical URLs.",
            )
        )

    if host_without_dot in URL_SHORTENER_HOSTS:
        findings.append(
            make_finding(
                "Phishing",
                "Medium",
                "Shortened URL",
                "The hostname is a public URL shortener, so the final destination is less visible to users.",
                "Expand and verify shortened URLs before opening them in enterprise environments.",
            )
        )

    if is_ip_hostname(host):
        findings.append(
            make_finding(
                "Phishing",
                "Medium",
                "IP-address hostname",
                "Legitimate enterprise login portals should normally use a recognizable DNS name, not a raw IP address.",
                "Use a trusted domain name and certificate for public services.",
            )
        )

    if "xn--" in host:
        findings.append(
            make_finding(
                "Phishing",
                "Medium",
                "Internationalized domain marker",
                "The hostname contains punycode, which can be used in lookalike-domain attacks.",
                "Review the decoded domain carefully and monitor for brand impersonation.",
            )
        )

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in HIGH_RISK_TLDS:
        findings.append(
            make_finding(
                "Phishing",
                "Low",
                "Higher-risk top-level domain",
                f"The URL uses .{tld}, a TLD often seen in low-cost abuse campaigns.",
                "Treat the link with extra caution and verify domain ownership.",
            )
        )

    keyword_hits = sorted({word for word in SUSPICIOUS_URL_KEYWORDS if word in host or word in path_query})
    if len(keyword_hits) >= 3:
        findings.append(
            make_finding(
                "Phishing",
                "Medium",
                "Credential-themed URL words",
                f"The URL contains multiple phishing-themed terms: {', '.join(keyword_hits[:6])}.",
                "Use brand-owned domains and avoid urgent credential words in public links.",
            )
        )
    elif keyword_hits:
        findings.append(
            make_finding(
                "Phishing",
                "Low",
                "Sensitive URL wording",
                f"The URL contains sensitive terms: {', '.join(keyword_hits[:3])}.",
                "Confirm the page belongs to the expected organization before entering credentials.",
            )
        )

    if len(host) > 45 or host.count(".") >= 4 or host.count("-") >= 3:
        findings.append(
            make_finding(
                "Phishing",
                "Low",
                "Unusually complex hostname",
                "The hostname is long, deeply nested, or heavily hyphenated, which can reduce user readability.",
                "Prefer short, recognizable service domains for authentication and payment journeys.",
            )
        )

    for form in password_forms(parser):
        action_url = absolute_url(final_url, form.get("action"))
        if action_url and not host_matches(final_url, action_url):
            findings.append(
                make_finding(
                    "Phishing",
                    "High",
                    "Credential form posts off-domain",
                    "A password form submits to a different hostname than the page being scanned.",
                    "Keep credential collection on trusted domains and review third-party form actions.",
                )
            )

    body_text = fetch_result.get("body_text", "").lower()
    social_phrases = ("verify your account", "password expires", "account suspended", "urgent action required")
    phrase_hits = [phrase for phrase in social_phrases if phrase in body_text]
    if phrase_hits:
        findings.append(
            make_finding(
                "Phishing",
                "Medium",
                "Urgent account language",
                f"The page contains urgent account language: {', '.join(phrase_hits[:3])}.",
                "Review the copy for social-engineering tone and make official communication channels clear.",
            )
        )

    if not any(item["category"] == "Phishing" and item["status"] in {"warn", "fail"} for item in findings):
        findings.append(
            make_finding(
                "Phishing",
                "Info",
                "No obvious phishing link indicators",
                "The URL and scanned page did not match the built-in phishing heuristics.",
                "Continue user-awareness training and domain monitoring.",
                "pass",
            )
        )

    return findings


def check_brute_force_exposure(final_url, fetch_result, parser):
    findings = []
    headers = fetch_result["headers"]
    forms = password_forms(parser)

    if fetch_result["status_code"] == 401 and headers.get("www-authenticate"):
        findings.append(
            make_finding(
                "Brute Force",
                "Medium",
                "HTTP authentication challenge exposed",
                "The target returned a browser authentication challenge. These endpoints need lockout and monitoring.",
                "Use MFA where possible and enforce rate limiting, lockout, and alerting for repeated failures.",
            )
        )

    if not forms:
        findings.append(
            make_finding(
                "Brute Force",
                "Info",
                "No password form detected",
                "The provided URL did not expose a password input in the scanned HTML.",
                "Run this check against the official login page to assess authentication exposure.",
                "pass",
            )
        )
        return findings

    findings.append(
        make_finding(
            "Brute Force",
            "Info",
            "Login surface detected",
            f"{len(forms)} password form(s) were detected on the supplied page.",
            "Protect login surfaces with MFA, throttling, lockout, monitoring, and bot protection.",
            "info",
        )
    )

    if any(form.get("method") != "post" for form in forms):
        findings.append(
            make_finding(
                "Brute Force",
                "High",
                "Password form not submitted with POST",
                "At least one password form appears to use GET or an unspecified method.",
                "Submit credentials only with POST over HTTPS and avoid placing secrets in URLs.",
            )
        )
    else:
        findings.append(
            make_finding(
                "Brute Force",
                "Info",
                "Password form uses POST",
                "Detected password forms are configured to submit with POST.",
                "Keep authentication handling server-side and audit failed-login telemetry.",
                "pass",
            )
        )

    if any(form.get("has_csrf") for form in forms):
        findings.append(
            make_finding(
                "Brute Force",
                "Info",
                "CSRF token hint detected",
                "A token-like hidden field was detected in at least one login form.",
                "Validate anti-CSRF tokens server-side for every state-changing request.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Brute Force",
                "Medium",
                "No visible CSRF token",
                "The scanned login form did not expose a token-like hidden field.",
                "Add server-validated CSRF protection to login and account-management forms.",
            )
        )

    if any(form.get("has_captcha") for form in forms):
        findings.append(
            make_finding(
                "Brute Force",
                "Info",
                "Bot challenge hint detected",
                "A captcha or bot-challenge marker was visible in the login form.",
                "Use bot challenges adaptively after suspicious failed-login patterns.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Brute Force",
                "Low",
                "No visible bot challenge",
                "No captcha or bot-challenge marker was found in the scanned form.",
                "Use adaptive bot protection for repeated failures, risky networks, or credential-stuffing signals.",
            )
        )

    rate_limit_headers = ("ratelimit-limit", "ratelimit-remaining", "retry-after", "x-ratelimit-limit")
    if any(headers.get(header) for header in rate_limit_headers):
        findings.append(
            make_finding(
                "Brute Force",
                "Info",
                "Rate-limit header present",
                "The response includes a rate-limit related header.",
                "Verify rate limits are enforced on failed login attempts, not only documented in headers.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Brute Force",
                "Medium",
                "No rate-limit header observed",
                "The response did not advertise rate-limiting. This is not proof of absence, but it should be verified.",
                "Implement login throttling, account lockout, credential-stuffing detection, and SIEM alerts.",
            )
        )

    if urlparse(final_url).scheme != "https":
        findings.append(
            make_finding(
                "Brute Force",
                "High",
                "Login over non-HTTPS page",
                "Password inputs were detected on a page served without HTTPS.",
                "Serve authentication pages only over HTTPS with HSTS enabled.",
            )
        )

    return findings


def check_web_vulnerabilities(final_url, fetch_result, parser):
    findings = []
    headers = fetch_result["headers"]
    status_code = fetch_result["status_code"]
    body_text = fetch_result.get("body_text", "")
    parsed = urlparse(final_url)

    if fetch_result.get("network_error"):
        findings.append(
            make_finding(
                "Vulnerability",
                "Medium",
                "Target could not be fetched",
                f"The scanner could not complete an HTTP request: {fetch_result['network_error']}",
                "Confirm the URL is reachable from the server running this assessment tool.",
            )
        )
        return findings

    if status_code >= 500:
        findings.append(
            make_finding(
                "Vulnerability",
                "Medium",
                "Server error response",
                f"The target returned HTTP {status_code}, which may reveal unstable or misconfigured services.",
                "Investigate server logs and fix application errors before exposing the page.",
            )
        )
    elif status_code in {401, 403}:
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "Access-controlled response",
                f"The target returned HTTP {status_code}. Header checks still ran on the response.",
                "Keep protected endpoints monitored and avoid detailed error disclosure.",
                "info",
            )
        )

    if parsed.scheme == "https":
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "HTTPS enabled",
                "The target was scanned over HTTPS.",
                "Keep TLS certificates renewed and redirect HTTP to HTTPS.",
                "pass",
            )
        )
        if headers.get("strict-transport-security"):
            findings.append(
                make_finding(
                    "Vulnerability",
                    "Info",
                    "HSTS present",
                    "The response includes Strict-Transport-Security.",
                    "Use a long max-age after validating all subdomains are HTTPS-ready.",
                    "pass",
                )
            )
        else:
            findings.append(
                make_finding(
                    "Vulnerability",
                    "Medium",
                    "Missing HSTS",
                    "HTTPS is enabled, but Strict-Transport-Security was not observed.",
                    "Add HSTS to reduce SSL-stripping and downgrade risk.",
                )
            )
    else:
        findings.append(
            make_finding(
                "Vulnerability",
                "High",
                "Plain HTTP service",
                "The target is reachable over HTTP instead of HTTPS.",
                "Redirect HTTP to HTTPS and use a valid certificate for all public pages.",
                "fail",
            )
        )

    csp = headers.get("content-security-policy", "")
    if csp:
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "Content Security Policy present",
                "A Content-Security-Policy header was observed.",
                "Review the policy for unsafe-inline, broad wildcards, and missing frame-ancestors.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Vulnerability",
                "Medium",
                "Missing Content Security Policy",
                "No Content-Security-Policy header was observed.",
                "Add a CSP to reduce XSS impact and restrict untrusted script, frame, and form destinations.",
            )
        )

    if headers.get("x-frame-options") or "frame-ancestors" in csp.lower():
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "Clickjacking protection present",
                "Frame protection was found through X-Frame-Options or CSP frame-ancestors.",
                "Prefer CSP frame-ancestors for modern applications.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Vulnerability",
                "Medium",
                "Missing clickjacking protection",
                "No X-Frame-Options header or CSP frame-ancestors directive was observed.",
                "Add frame-ancestors or X-Frame-Options to prevent hostile framing.",
            )
        )

    if headers.get("x-content-type-options", "").lower() == "nosniff":
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "MIME sniffing protection present",
                "X-Content-Type-Options is set to nosniff.",
                "Keep this header on all HTML, script, and style responses.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Vulnerability",
                "Low",
                "Missing nosniff header",
                "X-Content-Type-Options: nosniff was not observed.",
                "Add X-Content-Type-Options: nosniff to reduce MIME confusion attacks.",
            )
        )

    if headers.get("referrer-policy"):
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "Referrer policy present",
                "A Referrer-Policy header was observed.",
                "Use strict-origin-when-cross-origin or a stricter policy for sensitive portals.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Vulnerability",
                "Low",
                "Missing referrer policy",
                "No Referrer-Policy header was observed.",
                "Add a Referrer-Policy header to limit sensitive URL leakage.",
            )
        )

    if headers.get("permissions-policy"):
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "Permissions policy present",
                "A Permissions-Policy header was observed.",
                "Disable browser capabilities that the application does not need.",
                "pass",
            )
        )
    else:
        findings.append(
            make_finding(
                "Vulnerability",
                "Low",
                "Missing permissions policy",
                "No Permissions-Policy header was observed.",
                "Add a Permissions-Policy header to restrict camera, microphone, geolocation, and similar features.",
            )
        )

    if headers.get("server") or headers.get("x-powered-by"):
        exposed = ", ".join(
            [name for name in ("server", "x-powered-by") if headers.get(name)]
        )
        findings.append(
            make_finding(
                "Vulnerability",
                "Low",
                "Technology header exposed",
                f"The response exposes stack information through: {exposed}.",
                "Reduce verbose technology headers where practical and keep exposed components patched.",
            )
        )

    cors_origin = headers.get("access-control-allow-origin", "")
    cors_credentials = headers.get("access-control-allow-credentials", "").lower()
    if cors_origin == "*" and cors_credentials == "true":
        findings.append(
            make_finding(
                "Vulnerability",
                "High",
                "Unsafe CORS combination",
                "CORS allows any origin while credentials are enabled.",
                "Restrict Access-Control-Allow-Origin to trusted origins and avoid wildcard credentialed CORS.",
            )
        )
    elif cors_origin == "*":
        findings.append(
            make_finding(
                "Vulnerability",
                "Low",
                "Wildcard CORS",
                "CORS allows any origin. This may be acceptable for public APIs but risky for authenticated data.",
                "Restrict CORS origins for authenticated or sensitive endpoints.",
            )
        )

    findings.extend(check_cookie_flags(final_url, fetch_result["cookies"]))
    findings.extend(check_form_and_resource_security(final_url, parser))
    findings.extend(check_content_exposure(final_url, body_text, parser))

    return findings


def check_cookie_flags(final_url, cookies):
    findings = []
    if not cookies:
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "No cookies set",
                "The scanned response did not set cookies.",
                "When cookies are used, mark session cookies Secure, HttpOnly, and SameSite.",
                "pass",
            )
        )
        return findings

    insecure_count = 0
    for cookie in cookies:
        name = cookie.split("=", 1)[0][:40] or "cookie"
        lower_cookie = cookie.lower()
        issues = []
        severity = "Low"
        if urlparse(final_url).scheme == "https" and "; secure" not in lower_cookie:
            issues.append("Secure")
            severity = "Medium"
        if "; httponly" not in lower_cookie:
            issues.append("HttpOnly")
        if "samesite" not in lower_cookie:
            issues.append("SameSite")
        if issues:
            insecure_count += 1
            findings.append(
                make_finding(
                    "Vulnerability",
                    severity,
                    f"Cookie missing {', '.join(issues)}",
                    f"The {name} cookie does not declare all recommended security attributes.",
                    "Set Secure, HttpOnly, and SameSite=Lax or Strict on session cookies.",
                )
            )

    if insecure_count == 0:
        findings.append(
            make_finding(
                "Vulnerability",
                "Info",
                "Cookie flags look hardened",
                "Observed cookies include the common Secure, HttpOnly, and SameSite protections.",
                "Keep reviewing cookie scope, lifetime, and SameSite behavior after authentication changes.",
                "pass",
            )
        )

    return findings


def check_form_and_resource_security(final_url, parser):
    findings = []
    insecure_forms = []
    external_forms = []
    for form in parser.forms:
        action_url = absolute_url(final_url, form.get("action"))
        if action_url.startswith("http://"):
            insecure_forms.append(action_url)
        if form.get("has_password") and action_url and not host_matches(final_url, action_url):
            external_forms.append(action_url)

    if insecure_forms:
        findings.append(
            make_finding(
                "Vulnerability",
                "High",
                "Form submits over HTTP",
                "At least one form action points to an insecure HTTP URL.",
                "Submit forms only to HTTPS endpoints and redirect insecure endpoints.",
            )
        )

    if external_forms:
        findings.append(
            make_finding(
                "Vulnerability",
                "Medium",
                "Sensitive form posts off-domain",
                "A password form appears to submit to a different hostname.",
                "Review third-party form actions and avoid off-domain credential collection.",
            )
        )

    if urlparse(final_url).scheme == "https":
        mixed_resources = [
            item["url"]
            for item in parser.resources
            if absolute_url(final_url, item["url"]).startswith("http://")
        ]
        if mixed_resources:
            findings.append(
                make_finding(
                    "Vulnerability",
                    "Medium",
                    "Mixed content resources",
                    f"{len(mixed_resources)} insecure resource reference(s) were found on an HTTPS page.",
                    "Load scripts, images, iframes, and styles over HTTPS.",
                )
            )
        else:
            findings.append(
                make_finding(
                    "Vulnerability",
                    "Info",
                    "No mixed content detected",
                    "The scanned HTML did not include obvious HTTP resources on the HTTPS page.",
                    "Keep dependency URLs pinned to HTTPS.",
                    "pass",
                )
            )

    return findings


def check_content_exposure(final_url, body_text, parser):
    findings = []
    lower_body = body_text.lower()

    if "index of /" in lower_body and "<title>index of" in lower_body:
        findings.append(
            make_finding(
                "Vulnerability",
                "High",
                "Directory listing exposed",
                "The page looks like an exposed directory index.",
                "Disable directory listing and publish only intended files.",
            )
        )

    debug_markers = ("traceback", "stack trace", "debug mode", "sql syntax", "exception occurred")
    marker_hits = [marker for marker in debug_markers if marker in lower_body]
    if marker_hits:
        findings.append(
            make_finding(
                "Vulnerability",
                "Medium",
                "Debug or error details visible",
                f"The page contains possible debug/error markers: {', '.join(marker_hits[:3])}.",
                "Disable debug output in production and return generic error pages.",
            )
        )

    admin_links = []
    for link in parser.links:
        path = urlparse(absolute_url(final_url, link)).path.lower()
        if any(marker in path for marker in COMMON_ADMIN_PATH_MARKERS):
            admin_links.append(path)
    if admin_links:
        findings.append(
            make_finding(
                "Vulnerability",
                "Low",
                "Administrative links visible",
                "The scanned page links to common admin or login paths.",
                "Restrict admin panels with MFA, IP allowlists, monitoring, and least-privilege roles.",
            )
        )

    outdated_scripts = []
    for script in parser.scripts:
        match = re.search(r"jquery[-.]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", script.lower())
        if match and version_tuple(match.group(1)) < (3, 5, 0):
            outdated_scripts.append(script)
    if outdated_scripts:
        findings.append(
            make_finding(
                "Vulnerability",
                "Medium",
                "Potentially outdated jQuery",
                "A script URL references a jQuery version older than 3.5.0.",
                "Update client-side libraries and track them in a dependency inventory.",
            )
        )

    return findings


def version_tuple(value):
    parts = [int(part) for part in value.split(".") if part.isdigit()]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def category_score(findings, category):
    return min(
        100,
        sum(
            FINDING_POINTS.get(item["severity"], 0)
            for item in findings
            if item["category"] == category and item["status"] in {"warn", "fail"}
        ),
    )


def risk_level_from_score(score):
    if score >= 70:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def run_url_security_scan(target_url):
    normalized_url = normalize_target_url(target_url)
    fetch_result = fetch_scan_target(normalized_url)
    final_url = fetch_result["final_url"] or normalized_url
    parser = parse_page_signals(fetch_result.get("body_text", ""))

    findings = []
    findings.extend(check_phishing_indicators(final_url, fetch_result, parser))
    findings.extend(check_brute_force_exposure(final_url, fetch_result, parser))
    findings.extend(check_web_vulnerabilities(final_url, fetch_result, parser))

    scores = {
        "phishing": category_score(findings, "Phishing"),
        "brute_force": category_score(findings, "Brute Force"),
        "vulnerability": category_score(findings, "Vulnerability"),
    }
    overall_score = min(
        100,
        round(
            scores["phishing"] * 0.3
            + scores["brute_force"] * 0.25
            + scores["vulnerability"] * 0.45
        ),
    )
    if fetch_result.get("network_error"):
        overall_score = max(overall_score, 35)

    return {
        "target_url": target_url,
        "normalized_url": normalized_url,
        "final_url": final_url,
        "status_code": fetch_result["status_code"],
        "page_title": parser.title[:140] if parser.title else "",
        "scores": scores,
        "overall_score": overall_score,
        "risk_level": risk_level_from_score(overall_score),
        "findings": findings,
        "redirects": fetch_result["redirects"],
        "methodology": "Passive URL, header, cookie, form, and content checks only. No password guessing, exploitation, or intrusive payload testing is performed.",
    }


def url_scan_from_row(row):
    scan = dict(row)
    scan["findings"] = json.loads(scan["findings"])
    scan["scores"] = {
        "phishing": scan["phishing_score"],
        "brute_force": scan["brute_force_score"],
        "vulnerability": scan["vulnerability_score"],
    }
    return scan


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes", "on"}
    app.run(host=host, port=port, debug=debug, use_reloader=False)
