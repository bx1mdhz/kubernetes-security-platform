import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import db as dbmod  # noqa: E402
import demo_data  # noqa: E402


@pytest.fixture()
def conn(tmp_path):
    connection = dbmod.get_db(str(tmp_path / "test.db"))
    yield connection
    connection.close()


@pytest.fixture()
def demo_conn(conn):
    demo_data.load_demo(conn)
    return conn


def hardened_deployment(**overrides):
    """A deployment that passes every workload check except digest pin."""
    deployment = {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "prod"},
        "spec": {"template": {"spec": {
            "serviceAccountName": "web-sa",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True, "runAsUser": 10001,
                "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "web",
                "image": "registry.example.com/web:1.4.2@sha256:abc123",
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]}},
                "resources": {"requests": {"cpu": "100m"},
                              "limits": {"cpu": "500m"}},
                "livenessProbe": {"httpGet": {"path": "/h", "port": 80}},
                "readinessProbe": {"httpGet": {"path": "/r", "port": 80}},
            }]}}},
    }
    deployment.update(overrides)
    return deployment


def pod_spec(deployment):
    return deployment["spec"]["template"]["spec"]


def container(deployment):
    return pod_spec(deployment)["containers"][0]


@pytest.fixture()
def make_deployment():
    def _make(mutate=None):
        deployment = hardened_deployment()
        if mutate:
            mutate(deployment)
        return copy.deepcopy(deployment)
    return _make
