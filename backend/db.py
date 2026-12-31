"""
Persistent SQLite auth, OTP, and analysis history store for TunnelXray.
Drop-in zero-config local database (works offline without Docker/PostgreSQL).
For PostgreSQL/Supabase deployments, mirror the same schema using DATABASE_URL.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

DB_PATH = Path(os.getenv("TUNNELXRAY_DB_PATH", str(Path(__file__).resolve().parent / "data" / "tunnelxray.db")))
OTP_TTL_SECONDS = 600          # 10 minutes
OTP_MAX_ATTEMPTS = 5           # Rate-limit per email per window
OTP_RATE_WINDOW_SECONDS = 600  # 10 minutes


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Security Analyst',
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS otp_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                purpose TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                consumed INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                packet_count INTEGER NOT NULL,
                ipsec_ratio REAL NOT NULL,
                predicted_class TEXT NOT NULL,
                confidence REAL NOT NULL,
                anomaly_score REAL NOT NULL,
                is_anomaly INTEGER NOT NULL,
                created_at REAL NOT NULL
            );
            """
        )


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    actual_salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt.encode("utf-8"), 120_000)
    return dk.hex(), actual_salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    computed, _ = hash_password(password, salt)
    return hmac.compare_digest(computed, stored_hash)


def _hash_otp(email: str, code: str) -> str:
    return hashlib.sha256(f"{email.lower()}:{code}".encode("utf-8")).hexdigest()


def create_user(email: str, full_name: str, password: str, role: str = "Security Analyst") -> dict[str, Any]:
    norm_email = email.strip().lower()
    pw_hash, salt = hash_password(password)
    user_id = secrets.token_hex(16)
    now = time.time()
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO users (id, email, full_name, role, password_hash, salt, verified, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
            (user_id, norm_email, full_name.strip()[:100], role, pw_hash, salt, now),
        )
    return {"id": user_id, "email": norm_email, "fullName": full_name.strip()[:100], "role": role, "verified": False}


def get_user(email: str) -> sqlite3.Row | None:
    with get_connection() as conn:
        return conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()


def issue_otp(email: str, purpose: str = "signup") -> str:
    norm_email = email.strip().lower()
    now = time.time()
    with get_connection() as conn:
        recent_count = conn.execute(
            "SELECT COUNT(*) FROM otp_codes WHERE email = ? AND created_at >= ?",
            (norm_email, now - OTP_RATE_WINDOW_SECONDS),
        ).fetchone()[0]
        if recent_count >= OTP_MAX_ATTEMPTS:
            raise ValueError("Rate limit exceeded: too many OTP requests. Please wait 10 minutes.")
        code = f"{secrets.randbelow(900000) + 100000:06d}"
        conn.execute(
            "INSERT INTO otp_codes (email, purpose, code_hash, expires_at, attempts, consumed, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)",
            (norm_email, purpose, _hash_otp(norm_email, code), now + OTP_TTL_SECONDS, now),
        )
    return code


def verify_otp(email: str, code: str, purpose: str = "signup") -> bool:
    norm_email = email.strip().lower()
    now = time.time()
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM otp_codes WHERE email = ? AND purpose = ? AND consumed = 0 ORDER BY id DESC LIMIT 1",
            (norm_email, purpose),
        ).fetchone()
        if not row or now > row["expires_at"] or row["attempts"] >= OTP_MAX_ATTEMPTS:
            return False
        expected = row["code_hash"]
        actual = _hash_otp(norm_email, code.strip())
        if not hmac.compare_digest(expected, actual):
            conn.execute("UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
            return False
        conn.execute("UPDATE otp_codes SET consumed = 1 WHERE id = ?", (row["id"],))
        if purpose == "signup":
            conn.execute("UPDATE users SET verified = 1 WHERE email = ?", (norm_email,))
        return True


def record_analysis(
    file_name: str,
    sha256: str,
    packet_count: int,
    ipsec_ratio: float,
    predicted_class: str,
    confidence: float,
    anomaly_score: float,
    is_anomaly: bool,
) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO analyses
            (file_name, sha256, packet_count, ipsec_ratio, predicted_class, confidence, anomaly_score, is_anomaly, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (file_name, sha256, packet_count, ipsec_ratio, predicted_class, confidence, anomaly_score, int(is_anomaly), time.time()),
        )


def list_recent_analyses(limit: int = 25) -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM analyses ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
