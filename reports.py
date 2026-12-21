"""Markdown report + CSV exports for a scan (secrets already redacted)."""
import csv
import io

from scans import scan_findings, scan_resources, scan_summary

CSV_KINDS = ("findings", "resources")


def markdown_report(conn, scan_id):
    summary = scan_summary(conn, scan_id)
    scan = summary["scan"]
    lines = [
        f"# Kubernetes Security Audit — {scan['name']}",
        "",
        f"- Source: {scan['source']} (offline manifest import, "
        "no cluster connection)",
        f"- Created: {scan['created_at']}",
        f"- Resources audited: {scan['resource_count']}",
        f"- Findings: {summary['total_findings']}",
        f"- **Score: {summary['score']}/100 (grade {summary['grade']})**",
        "",
        "## Findings by severity",
        "",
    ]
    for severity, count in summary["severity_counts"].items():
        lines.append(f"- {severity}: {count}")
    lines += ["", "## Category scores", "",
              "| Category | Score | Grade | Findings |",
              "|---|---|---|---|"]
    for category, data in summary["category_scores"].items():
        lines.append(f"| {category} | {data['score']} | {data['grade']} "
                     f"| {data['findings']} |")
    lines += ["", "## Resources", ""]
    for kind, count in sorted(summary["resources"]["by_kind"].items()):
        lines.append(f"- {kind}: {count}")
    lines += ["", "## Findings", ""]
    if not summary["findings"]:
        lines.append("No findings. 🎉")
    for finding in summary["findings"]:
        lines += [
            f"### [{finding['severity'].upper()}] {finding['rule_id']} "
            f"{finding['title']}",
            "",
            f"- Resource: `{finding['resource_ref']}`",
            f"- Category: {finding['category']}",
            f"- Detail: {finding['detail']}",
            f"- Remediation: {finding['remediation']}",
            "",
        ]
    lines += ["---",
              "Generated offline by the Kubernetes Security Platform "
              "(KADIM Mohamed). Secret values are redacted. Audit only "
              "clusters/manifests you own or are authorised to assess."]
    return "\n".join(lines) + "\n"


def export_csv(conn, scan_id, kind):
    if kind not in CSV_KINDS:
        raise ValueError(f"Unknown CSV kind: {kind}")
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    if kind == "findings":
        writer.writerow(["rule_id", "severity", "category",
                         "resource_ref", "title", "detail",
                         "remediation"])
        for finding in scan_findings(conn, scan_id):
            writer.writerow([finding["rule_id"], finding["severity"],
                             finding["category"],
                             finding["resource_ref"], finding["title"],
                             finding["detail"],
                             finding["remediation"]])
    else:
        writer.writerow(["kind", "namespace", "name", "api_version"])
        for resource in scan_resources(conn, scan_id):
            writer.writerow([resource["kind"], resource["namespace"],
                             resource["name"], resource["api_version"]])
    return buffer.getvalue()
