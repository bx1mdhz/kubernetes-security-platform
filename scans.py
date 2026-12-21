"""Scan lifecycle: import manifests, run checks, persist (redacted)."""
import json

import db as dbmod
from checks import run_checks
from manifest import (kind_of, name_of, namespace_of, parse_documents,
                      redact_resource, summarise)
from scoring import summarise_scan


def create_scan(conn, name, text, source="import"):
    """Parse + audit manifest text and store the scan. Returns scan id."""
    name = (name or "").strip()
    if not name:
        raise ValueError("Scan name is required.")
    resources = parse_documents(text)
    findings = run_checks(resources)
    summary = summarise_scan(findings)
    cursor = conn.execute(
        "INSERT INTO scans(name, source, resource_count, finding_count,"
        " score, grade, created_at) VALUES (?,?,?,?,?,?,?)",
        (name, source, len(resources), len(findings), summary["score"],
         summary["grade"], dbmod.now_iso()))
    scan_id = cursor.lastrowid
    for resource in resources:
        redacted = redact_resource(resource)
        conn.execute(
            "INSERT INTO resources(scan_id, kind, name, namespace,"
            " api_version, spec_json) VALUES (?,?,?,?,?,?)",
            (scan_id, kind_of(resource), name_of(resource),
             namespace_of(resource), str(resource.get("apiVersion") or ""),
             json.dumps(redacted, sort_keys=True)))
    for finding in findings:
        conn.execute(
            "INSERT INTO findings(scan_id, rule_id, severity, category,"
            " resource_ref, title, detail, remediation)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, finding["rule_id"], finding["severity"],
             finding["category"], finding["resource_ref"],
             finding["title"], finding["detail"],
             finding["remediation"]))
    conn.commit()
    dbmod.audit(conn, "scan.create",
                f"{name}: {len(resources)} resources, "
                f"{len(findings)} findings, score {summary['score']}")
    return scan_id


def list_scans(conn):
    return conn.execute(
        "SELECT * FROM scans ORDER BY id DESC").fetchall()


def get_scan(conn, scan_id):
    return conn.execute("SELECT * FROM scans WHERE id=?",
                        (scan_id,)).fetchone()


def delete_scan(conn, scan_id):
    scan = get_scan(conn, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")
    conn.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
    conn.execute("DELETE FROM resources WHERE scan_id=?", (scan_id,))
    conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    conn.commit()
    dbmod.audit(conn, "scan.delete", scan["name"])


def scan_resources(conn, scan_id):
    rows = conn.execute(
        "SELECT * FROM resources WHERE scan_id=? ORDER BY kind, namespace,"
        " name", (scan_id,)).fetchall()
    return [dict(row) for row in rows]


def scan_findings(conn, scan_id, severity=None, category=None):
    query = "SELECT * FROM findings WHERE scan_id=?"
    params = [scan_id]
    if severity:
        query += " AND severity=?"
        params.append(severity)
    if category:
        query += " AND category=?"
        params.append(category)
    query += (" ORDER BY CASE severity WHEN 'critical' THEN 0"
              " WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
              " WHEN 'low' THEN 3 ELSE 4 END, resource_ref, rule_id")
    return [dict(row) for row in conn.execute(query, params).fetchall()]


def scan_summary(conn, scan_id):
    scan = get_scan(conn, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")
    findings = scan_findings(conn, scan_id)
    resources = [json.loads(r["spec_json"])
                 for r in scan_resources(conn, scan_id)]
    summary = summarise_scan(findings)
    summary["scan"] = dict(scan)
    summary["resources"] = summarise(resources)
    summary["findings"] = findings
    return summary


def _finding_keys(findings):
    return {(f["rule_id"], f["resource_ref"], f["title"]) for f in findings}


def compare_scans(conn, old_id, new_id):
    """Diff two scans: new / fixed / persisting findings + score delta."""
    old = scan_summary(conn, old_id)
    new = scan_summary(conn, new_id)
    old_keys, new_keys = _finding_keys(old["findings"]), \
        _finding_keys(new["findings"])
    by_key_new = {(f["rule_id"], f["resource_ref"], f["title"]): f
                  for f in new["findings"]}
    by_key_old = {(f["rule_id"], f["resource_ref"], f["title"]): f
                  for f in old["findings"]}
    return {
        "old": old["scan"], "new": new["scan"],
        "score_delta": round(new["score"] - old["score"], 1),
        "introduced": [by_key_new[k] for k in sorted(new_keys - old_keys)],
        "fixed": [by_key_old[k] for k in sorted(old_keys - new_keys)],
        "persisting": [by_key_new[k]
                       for k in sorted(new_keys & old_keys)],
    }


def dashboard_metrics(conn):
    scans = list_scans(conn)
    latest = dict(scans[0]) if scans else None
    metrics = {"scans": len(scans), "latest": latest,
               "total_resources": 0, "total_findings": 0,
               "severity_counts": {}, "category_scores": {},
               "average_score": None}
    if scans:
        metrics["average_score"] = round(
            sum(s["score"] for s in scans) / len(scans), 1)
        summary = scan_summary(conn, latest["id"])
        metrics["total_resources"] = latest["resource_count"]
        metrics["total_findings"] = latest["finding_count"]
        metrics["severity_counts"] = summary["severity_counts"]
        metrics["category_scores"] = summary["category_scores"]
    return metrics
