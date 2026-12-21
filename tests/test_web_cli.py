import io
import os

import pytest

import app as webapp
import cli
import db as dbmod
import demo_data


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = str(tmp_path / "web.db")
    monkeypatch.setattr(dbmod, "DEFAULT_DB", db_path)
    connection = dbmod.get_db(db_path)
    demo_data.load_demo(connection)
    connection.close()
    webapp.app.config["TESTING"] = True
    with webapp.app.test_client() as test_client:
        yield test_client


def test_dashboard_shows_score(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Latest score" in response.data
    assert b"KADIM Mohamed" in response.data
    assert b"signature.svg" in response.data


def test_scans_page(client):
    response = client.get("/scans")
    assert b"DEMO cluster manifests" in response.data


def test_scan_detail_and_filters(client):
    response = client.get("/scans/1")
    assert b"K8S001" in response.data and b"Privileged container" \
        in response.data
    filtered = client.get("/scans/1?severity=critical")
    assert b"K8S019" in filtered.data
    assert b"K8S036" not in filtered.data  # low severity filtered out
    by_category = client.get("/scans/1?category=network")
    assert b"K8S026" in by_category.data


def test_scan_detail_404(client):
    assert client.get("/scans/999").status_code == 404


def test_import_paste_flow(client):
    response = client.post("/import", data={
        "name": "pasted", "manifests": demo_data.DEMO_YAML},
        follow_redirects=True)
    assert response.status_code == 200
    assert b"pasted" in response.data


def test_import_upload_flow(client):
    response = client.post("/import", data={
        "name": "uploaded",
        "file": (io.BytesIO(demo_data.DEMO_YAML.encode()), "m.yaml")},
        content_type="multipart/form-data", follow_redirects=True)
    assert b"uploaded" in response.data


def test_import_invalid_shows_error(client):
    response = client.post("/import", data={
        "name": "bad", "manifests": "kind: [unclosed"})
    assert response.status_code == 200
    assert b"Invalid YAML" in response.data


def test_demo_reset_and_delete(client):
    client.post("/import", data={"name": "extra",
                                 "manifests": demo_data.DEMO_YAML})
    client.post("/demo")
    scans_page = client.get("/scans")
    assert b"extra" not in scans_page.data
    client.post("/scans/3/delete")
    assert b"DEMO cluster manifests" not in client.get("/scans").data


def test_compare_page(client):
    client.post("/import", data={"name": "second",
                                 "manifests": demo_data.DEMO_YAML})
    response = client.get("/compare?old=1&new=2")
    assert b"Score delta" in response.data
    assert b"Persisting" in response.data


def test_report_and_csv_downloads(client):
    report = client.get("/scans/1/report.md")
    assert report.status_code == 200
    assert b"Kubernetes Security Audit" in report.data
    assert b"demo-secret-not-real" not in report.data
    findings = client.get("/scans/1/findings.csv")
    assert b"rule_id" in findings.data
    assert client.get("/scans/1/nope.csv").status_code == 404
    assert client.get("/scans/999/report.md").status_code == 404


def test_history_page(client):
    response = client.get("/history")
    assert b"scan.create" in response.data


def test_unknown_page_404(client):
    assert client.get("/nope").status_code == 404


@pytest.fixture()
def cli_db(tmp_path):
    return str(tmp_path / "cli.db")


def test_cli_demo_dashboard_scans(cli_db, capsys):
    assert cli.main(["--db", cli_db, "demo"]) == 0
    assert "DEMO data loaded" in capsys.readouterr().out
    assert cli.main(["--db", cli_db, "dashboard"]) == 0
    out = capsys.readouterr().out
    assert "score" in out and "rbac" in out
    assert cli.main(["--db", cli_db, "scans"]) == 0
    assert "DEMO cluster manifests" in capsys.readouterr().out


def test_cli_findings_filters(cli_db, capsys):
    cli.main(["--db", cli_db, "demo"])
    capsys.readouterr()
    assert cli.main(["--db", cli_db, "findings",
                     "--severity", "critical"]) == 0
    out = capsys.readouterr().out
    assert "K8S001" in out and "K8S036" not in out
    assert cli.main(["--db", cli_db, "resources"]) == 0
    assert "Deployment" in capsys.readouterr().out


def test_cli_import_file(cli_db, tmp_path, capsys):
    manifest = tmp_path / "m.yaml"
    manifest.write_text(demo_data.DEMO_YAML, encoding="utf-8")
    assert cli.main(["--db", cli_db, "import", "from-file",
                     str(manifest)]) == 0
    assert "13 resources" in capsys.readouterr().out


def test_cli_import_missing_file_errors(cli_db, capsys):
    assert cli.main(["--db", cli_db, "import", "x",
                     "/nonexistent/m.yaml"]) == 1
    assert "Error" in capsys.readouterr().err


def test_cli_compare_report_export(cli_db, capsys):
    cli.main(["--db", cli_db, "demo"])
    capsys.readouterr()
    assert cli.main(["--db", cli_db, "compare", "1", "1"]) == 0
    assert "Persisting" in capsys.readouterr().out
    assert cli.main(["--db", cli_db, "report"]) == 0
    assert "Kubernetes Security Audit" in capsys.readouterr().out
    assert cli.main(["--db", cli_db, "export", "findings"]) == 0
    assert "rule_id" in capsys.readouterr().out


def test_cli_dashboard_empty(cli_db, capsys):
    assert cli.main(["--db", cli_db, "dashboard"]) == 0
    assert "No scans yet" in capsys.readouterr().out


def test_app_uses_port_3131():
    source = open(os.path.join(os.path.dirname(__file__), "..", "app.py"),
                  encoding="utf-8").read()
    assert "port=3131" in source
