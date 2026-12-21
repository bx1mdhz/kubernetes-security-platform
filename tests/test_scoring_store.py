import pytest

import demo_data
import reports as rep
import scans
from scoring import (WEIGHTS, category_scores, grade_for, score_findings,
                     severity_counts, summarise_scan)


def finding(severity, category="rbac"):
    return {"severity": severity, "category": category}


def test_empty_findings_score_100():
    assert score_findings([]) == 100.0
    assert grade_for(100) == "A"


@pytest.mark.parametrize("score,grade", [(90, "A"), (89.9, "B"), (75, "B"),
                                         (60, "C"), (40, "D"), (39.9, "F"),
                                         (0, "F")])
def test_grade_bands(score, grade):
    assert grade_for(score) == grade


def test_score_deducts_by_severity():
    findings = [finding("critical"), finding("high"), finding("medium")]
    expected = 100 - WEIGHTS["critical"] - WEIGHTS["high"] \
        - WEIGHTS["medium"]
    assert score_findings(findings) == expected


def test_score_floors_at_zero():
    assert score_findings([finding("critical")] * 50) == 0.0


def test_severity_counts_complete():
    counts = severity_counts([finding("high"), finding("high"),
                              finding("low")])
    assert counts == {"critical": 0, "high": 2, "medium": 0, "low": 1,
                      "info": 0}


def test_category_scores_isolated():
    scores = category_scores([finding("critical", "rbac")])
    assert scores["rbac"]["findings"] == 1
    assert scores["rbac"]["score"] == 100 - WEIGHTS["critical"]
    assert scores["network"]["score"] == 100.0


def test_summarise_scan_shape():
    summary = summarise_scan([finding("high")])
    assert summary["total_findings"] == 1
    assert set(summary["category_scores"]) == {
        "rbac", "pod-security", "network", "secrets", "images",
        "workload", "exposure"}


def test_create_scan_persists(conn):
    scan_id = scans.create_scan(conn, "first", demo_data.DEMO_YAML)
    scan = scans.get_scan(conn, scan_id)
    assert scan["resource_count"] == 13
    assert scan["finding_count"] > 20
    assert scan["score"] < 40 and scan["grade"] == "F"


def test_create_scan_requires_name(conn):
    with pytest.raises(ValueError):
        scans.create_scan(conn, "  ", demo_data.DEMO_YAML)


def test_create_scan_rejects_bad_yaml(conn):
    with pytest.raises(ValueError):
        scans.create_scan(conn, "bad", "kind: [unclosed")


def test_stored_resources_are_redacted(conn):
    scan_id = scans.create_scan(conn, "demo", demo_data.DEMO_YAML)
    stored = " ".join(r["spec_json"]
                       for r in scans.scan_resources(conn, scan_id))
    assert "demo-password-not-real" not in stored
    assert "demo-secret-not-real" not in stored
    assert "demo-key-not-real" not in stored
    assert "***REDACTED***" in stored


def test_findings_filters(conn):
    scan_id = scans.create_scan(conn, "demo", demo_data.DEMO_YAML)
    critical = scans.scan_findings(conn, scan_id, severity="critical")
    assert critical and all(f["severity"] == "critical" for f in critical)
    rbac = scans.scan_findings(conn, scan_id, category="rbac")
    assert rbac and all(f["category"] == "rbac" for f in rbac)


def test_delete_scan(conn):
    scan_id = scans.create_scan(conn, "demo", demo_data.DEMO_YAML)
    scans.delete_scan(conn, scan_id)
    assert scans.get_scan(conn, scan_id) is None
    assert scans.scan_findings(conn, scan_id) == []
    with pytest.raises(ValueError):
        scans.delete_scan(conn, scan_id)


def test_scan_summary_unknown_raises(conn):
    with pytest.raises(ValueError):
        scans.scan_summary(conn, 999)


HARDENED_YAML = """
apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels: {pod-security.kubernetes.io/enforce: restricted}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny, namespace: prod}
spec: {podSelector: {}, policyTypes: [Ingress]}
"""


def test_compare_scans(conn):
    old_id = scans.create_scan(conn, "before", demo_data.DEMO_YAML)
    new_id = scans.create_scan(conn, "after", HARDENED_YAML)
    result = scans.compare_scans(conn, old_id, new_id)
    assert result["score_delta"] > 0
    assert result["fixed"] and not result["introduced"]


def test_compare_same_scan_all_persisting(conn):
    scan_id = scans.create_scan(conn, "demo", demo_data.DEMO_YAML)
    result = scans.compare_scans(conn, scan_id, scan_id)
    assert result["score_delta"] == 0
    assert not result["introduced"] and not result["fixed"]
    assert result["persisting"]


def test_dashboard_metrics_empty(conn):
    metrics = scans.dashboard_metrics(conn)
    assert metrics["scans"] == 0 and metrics["latest"] is None


def test_dashboard_metrics_demo(demo_conn):
    metrics = scans.dashboard_metrics(demo_conn)
    assert metrics["scans"] == 1
    assert metrics["severity_counts"]["critical"] == 3
    assert metrics["category_scores"]["rbac"]["findings"] > 0


def test_demo_load_is_idempotent_reset(conn):
    demo_data.load_demo(conn)
    summary = demo_data.load_demo(conn)
    assert len(scans.list_scans(conn)) == 1
    assert summary["resources"] == 13


def test_markdown_report(demo_conn):
    scan_id = scans.list_scans(demo_conn)[0]["id"]
    report = rep.markdown_report(demo_conn, scan_id)
    assert "Kubernetes Security Audit" in report
    assert "K8S001" in report and "Remediation" in report
    assert "demo-password-not-real" not in report
    assert "KADIM Mohamed" in report


def test_csv_exports(demo_conn):
    scan_id = scans.list_scans(demo_conn)[0]["id"]
    findings_csv = rep.export_csv(demo_conn, scan_id, "findings")
    assert findings_csv.splitlines()[0].startswith("rule_id,severity")
    assert "K8S019" in findings_csv
    resources_csv = rep.export_csv(demo_conn, scan_id, "resources")
    assert "Deployment,staging,api" in resources_csv
    with pytest.raises(ValueError):
        rep.export_csv(demo_conn, scan_id, "nope")
