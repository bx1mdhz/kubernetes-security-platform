"""SQLite storage for the Kubernetes Security Platform.

Defensive, offline audit of Kubernetes manifests YOU own: the platform
only reads YAML/JSON text you paste or import (or the clearly-labelled
DEMO manifests). It never connects to a cluster, never runs kubectl and
contains no network code at all. Secret values found in manifests are
redacted before anything is stored.
"""
import os
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB = os.environ.get(
    "K8S_SEC_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "k8s_sec.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'import',
    resource_count INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    score REAL NOT NULL DEFAULT 100,
    grade TEXT NOT NULL DEFAULT 'A',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT '',
    api_version TEXT DEFAULT '',
    spec_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    resource_ref TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT DEFAULT '',
    remediation TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT DEFAULT ''
);
"""

TABLES = ("findings", "resources", "scans", "audit_log")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db(path=None):
    conn = sqlite3.connect(path or DEFAULT_DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def audit(conn, action, detail=""):
    conn.execute("INSERT INTO audit_log(ts, action, detail) VALUES (?,?,?)",
                 (now_iso(), action, detail))
    conn.commit()


def recent_audit(conn, limit=50):
    return conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
        (int(limit),)).fetchall()


def clear_all(conn):
    for table in TABLES:
        conn.execute(f"DELETE FROM {table}")
    conn.commit()


def is_empty(conn):
    row = conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()
    return row["n"] == 0
