#!/usr/bin/env python3
"""Flask web UI — Kubernetes Security Platform, port 3131.

Offline audit of manifests you own: paste/import YAML or JSON, get
RBAC / pod-security / network / secrets / image findings and a score.
This app never connects to a cluster.
"""
from flask import Flask, Response, abort, redirect, render_template, \
    request, url_for

import db as dbmod
import demo_data
import reports as rep
import scans

app = Flask(__name__)


def conn():
    return dbmod.get_db()


@app.errorhandler(404)
def not_found(exc):
    return render_template("error.html", message="Page not found."), 404


@app.route("/")
def dashboard():
    with conn() as c:
        metrics = scans.dashboard_metrics(c)
        recent = scans.list_scans(c)[:5]
        audit = dbmod.recent_audit(c, 10)
    return render_template("dashboard.html", m=metrics, scans=recent,
                           audit=audit)


@app.route("/demo", methods=["POST"])
def load_demo():
    with conn() as c:
        demo_data.load_demo(c)
    return redirect(url_for("dashboard"))


@app.route("/scans")
def scan_list():
    with conn() as c:
        all_scans = scans.list_scans(c)
    return render_template("scans.html", scans=all_scans)


@app.route("/import", methods=["GET", "POST"])
def import_manifests():
    error = None
    if request.method == "POST":
        text = request.form.get("manifests", "")
        upload = request.files.get("file")
        if upload and upload.filename:
            text = upload.read().decode("utf-8", errors="replace")
        with conn() as c:
            try:
                scan_id = scans.create_scan(
                    c, request.form.get("name", ""), text,
                    source="upload" if upload and upload.filename
                    else "paste")
                return redirect(url_for("scan_detail", scan_id=scan_id))
            except ValueError as exc:
                error = str(exc)
    return render_template("import.html", error=error)


@app.route("/scans/<int:scan_id>")
def scan_detail(scan_id):
    severity = request.args.get("severity") or None
    category = request.args.get("category") or None
    with conn() as c:
        if scans.get_scan(c, scan_id) is None:
            abort(404)
        summary = scans.scan_summary(c, scan_id)
        findings = scans.scan_findings(c, scan_id, severity=severity,
                                       category=category)
        resources = scans.scan_resources(c, scan_id)
    return render_template("scan_detail.html", summary=summary,
                           findings=findings, resources=resources,
                           severity=severity, category=category)


@app.route("/scans/<int:scan_id>/delete", methods=["POST"])
def scan_delete(scan_id):
    with conn() as c:
        try:
            scans.delete_scan(c, scan_id)
        except ValueError:
            abort(404)
    return redirect(url_for("scan_list"))


@app.route("/compare")
def compare():
    old_id = request.args.get("old", type=int)
    new_id = request.args.get("new", type=int)
    result, error = None, None
    with conn() as c:
        all_scans = scans.list_scans(c)
        if old_id and new_id:
            try:
                result = scans.compare_scans(c, old_id, new_id)
            except ValueError as exc:
                error = str(exc)
    return render_template("compare.html", scans=all_scans,
                           result=result, error=error,
                           old_id=old_id, new_id=new_id)


@app.route("/scans/<int:scan_id>/report.md")
def report_markdown(scan_id):
    with conn() as c:
        if scans.get_scan(c, scan_id) is None:
            abort(404)
        body = rep.markdown_report(c, scan_id)
    return Response(body, mimetype="text/markdown", headers={
        "Content-Disposition":
            f"attachment; filename=k8s-audit-{scan_id}.md"})


@app.route("/scans/<int:scan_id>/<kind>.csv")
def report_csv(scan_id, kind):
    with conn() as c:
        if scans.get_scan(c, scan_id) is None:
            abort(404)
        try:
            body = rep.export_csv(c, scan_id, kind)
        except ValueError:
            abort(404)
    return Response(body, mimetype="text/csv", headers={
        "Content-Disposition": f"attachment; filename={kind}.csv"})


@app.route("/history")
def history():
    with conn() as c:
        audit = dbmod.recent_audit(c, 100)
    return render_template("history.html", audit=audit)


if __name__ == "__main__":
    with conn() as c:
        if dbmod.is_empty(c):
            demo_data.load_demo(c)
    app.run(host="127.0.0.1", port=3131)
