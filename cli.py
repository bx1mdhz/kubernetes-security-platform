#!/usr/bin/env python3
"""CLI for the Kubernetes Security Platform.

Offline manifest audit for clusters you own; no cluster connection,
no kubectl, no network access.
"""
import argparse
import sys

import db as dbmod
import demo_data
import reports as rep
import scans


def cmd_demo(conn, args):
    summary = demo_data.load_demo(conn)
    print("DEMO data loaded:", ", ".join(
        f"{k}={v}" for k, v in summary.items()))
    return 0


def cmd_dashboard(conn, args):
    m = scans.dashboard_metrics(conn)
    if not m["latest"]:
        print("No scans yet. Run: python3 cli.py demo")
        return 0
    latest = m["latest"]
    print(f"Latest scan: {latest['name']} — score {latest['score']}/100 "
          f"(grade {latest['grade']}), {latest['resource_count']} "
          f"resources, {latest['finding_count']} findings")
    print("Severity:", ", ".join(
        f"{k}={v}" for k, v in m["severity_counts"].items()))
    for category, data in m["category_scores"].items():
        print(f"  {category}: {data['score']}/100 "
              f"({data['findings']} findings)")
    print(f"Scans stored: {m['scans']}  Average score: "
          f"{m['average_score']}")
    return 0


def cmd_import(conn, args):
    if args.file == "-":
        text = sys.stdin.read()
    else:
        with open(args.file, encoding="utf-8") as handle:
            text = handle.read()
    scan_id = scans.create_scan(conn, args.name, text, source="cli")
    scan = scans.get_scan(conn, scan_id)
    print(f"Scan {scan_id} '{scan['name']}': "
          f"{scan['resource_count']} resources, "
          f"{scan['finding_count']} findings, score {scan['score']}/100 "
          f"(grade {scan['grade']})")
    return 0


def cmd_scans(conn, args):
    for scan in scans.list_scans(conn):
        print(f"{scan['id']}\t{scan['name']}\t{scan['score']}/100 "
              f"({scan['grade']})\t{scan['resource_count']} resources\t"
              f"{scan['finding_count']} findings\t{scan['created_at']}")
    return 0


def cmd_findings(conn, args):
    scan_id = args.scan or _latest_id(conn)
    for finding in scans.scan_findings(conn, scan_id,
                                       severity=args.severity,
                                       category=args.category):
        print(f"[{finding['severity'].upper()}] {finding['rule_id']} "
              f"{finding['resource_ref']}: {finding['title']}")
    return 0


def cmd_resources(conn, args):
    scan_id = args.scan or _latest_id(conn)
    for resource in scans.scan_resources(conn, scan_id):
        print(f"{resource['kind']}\t{resource['namespace']}\t"
              f"{resource['name']}")
    return 0


def cmd_compare(conn, args):
    result = scans.compare_scans(conn, args.old, args.new)
    print(f"Score delta: {result['score_delta']:+} "
          f"({result['old']['score']} -> {result['new']['score']})")
    print(f"Introduced: {len(result['introduced'])}  "
          f"Fixed: {len(result['fixed'])}  "
          f"Persisting: {len(result['persisting'])}")
    for finding in result["introduced"]:
        print(f"  NEW   [{finding['severity']}] {finding['rule_id']} "
              f"{finding['resource_ref']}: {finding['title']}")
    for finding in result["fixed"]:
        print(f"  FIXED [{finding['severity']}] {finding['rule_id']} "
              f"{finding['resource_ref']}: {finding['title']}")
    return 0


def cmd_report(conn, args):
    scan_id = args.scan or _latest_id(conn)
    sys.stdout.write(rep.markdown_report(conn, scan_id))
    return 0


def cmd_export(conn, args):
    scan_id = args.scan or _latest_id(conn)
    sys.stdout.write(rep.export_csv(conn, scan_id, args.kind))
    return 0


def _latest_id(conn):
    all_scans = scans.list_scans(conn)
    if not all_scans:
        raise ValueError("No scans yet. Run: python3 cli.py demo")
    return all_scans[0]["id"]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline Kubernetes manifest security audit "
                    "(your own clusters only).")
    parser.add_argument("--db", default=None, help="SQLite database path")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="load DEMO manifests (replaces all)")
    sub.add_parser("dashboard", help="latest score + category scores")
    p_import = sub.add_parser("import", help="audit a YAML/JSON file")
    p_import.add_argument("name")
    p_import.add_argument("file", help="manifest file, or - for stdin")
    sub.add_parser("scans", help="list stored scans")
    p_findings = sub.add_parser("findings", help="list findings")
    p_findings.add_argument("--scan", type=int)
    p_findings.add_argument("--severity")
    p_findings.add_argument("--category")
    p_resources = sub.add_parser("resources", help="list resources")
    p_resources.add_argument("--scan", type=int)
    p_compare = sub.add_parser("compare", help="diff two scans")
    p_compare.add_argument("old", type=int)
    p_compare.add_argument("new", type=int)
    p_report = sub.add_parser("report", help="Markdown report")
    p_report.add_argument("--scan", type=int)
    p_export = sub.add_parser("export", help="CSV export")
    p_export.add_argument("kind", choices=rep.CSV_KINDS)
    p_export.add_argument("--scan", type=int)
    args = parser.parse_args(argv)
    handlers = {"demo": cmd_demo, "dashboard": cmd_dashboard,
                "import": cmd_import, "scans": cmd_scans,
                "findings": cmd_findings, "resources": cmd_resources,
                "compare": cmd_compare, "report": cmd_report,
                "export": cmd_export}
    conn = dbmod.get_db(args.db)
    try:
        return handlers[args.command](conn, args)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
