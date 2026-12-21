import json

import pytest

from conftest import container, hardened_deployment, pod_spec
from manifest import (REDACTED, containers_of, is_secret_like_name,
                      kind_of, labels_of, name_of, namespace_of,
                      parse_documents, pod_spec_of, redact_resource,
                      ref_of, summarise)

SIMPLE_YAML = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg
  namespace: prod
data: {A: "1"}
---
apiVersion: v1
kind: Secret
metadata: {name: s, namespace: prod}
stringData: {password: hunter2-demo}
"""


def test_parse_multi_document_yaml():
    resources = parse_documents(SIMPLE_YAML)
    assert [kind_of(r) for r in resources] == ["ConfigMap", "Secret"]


def test_parse_single_json_object():
    text = json.dumps({"kind": "Pod", "metadata": {"name": "p"},
                       "spec": {"containers": []}})
    assert len(parse_documents(text)) == 1


def test_parse_json_list():
    text = json.dumps([{"kind": "Pod", "metadata": {"name": "a"}},
                       {"kind": "Pod", "metadata": {"name": "b"}}])
    assert len(parse_documents(text)) == 2


def test_parse_kubernetes_list_kind():
    text = json.dumps({"kind": "List", "items": [
        {"kind": "Service", "metadata": {"name": "svc"}}]})
    resources = parse_documents(text)
    assert kind_of(resources[0]) == "Service"


def test_parse_skips_empty_documents():
    assert len(parse_documents("---\n" + SIMPLE_YAML + "\n---\n")) == 2


@pytest.mark.parametrize("bad", ["", "   ", None])
def test_parse_rejects_empty(bad):
    with pytest.raises(ValueError):
        parse_documents(bad)


def test_parse_rejects_invalid_yaml():
    with pytest.raises(ValueError):
        parse_documents("kind: [unclosed")


def test_parse_rejects_missing_kind():
    with pytest.raises(ValueError):
        parse_documents("metadata: {name: x}\n")


def test_parse_rejects_scalar_document():
    with pytest.raises(ValueError):
        parse_documents("just a string\n")


def test_parse_rejects_list_of_scalars():
    with pytest.raises(ValueError):
        parse_documents("- one\n- two\n")


def test_name_namespace_defaults():
    resource = {"kind": "Pod", "metadata": {}}
    assert name_of(resource) == "(unnamed)"
    assert namespace_of(resource) == "default"


def test_namespace_resource_has_no_namespace():
    resource = {"kind": "Namespace", "metadata": {"name": "prod"}}
    assert namespace_of(resource) == ""
    assert ref_of(resource) == "Namespace/prod"


def test_ref_formats():
    assert ref_of(hardened_deployment()) == "Deployment/prod/web"
    cluster_role = {"kind": "ClusterRole", "metadata": {"name": "admin"}}
    assert ref_of(cluster_role) == "ClusterRole/admin"


def test_labels_default_empty():
    assert labels_of({"kind": "Pod", "metadata": {}}) == {}
    labelled = {"kind": "Namespace",
                "metadata": {"name": "p", "labels": {"a": "b"}}}
    assert labels_of(labelled) == {"a": "b"}


@pytest.mark.parametrize("kind,path", [
    ("Pod", None), ("Deployment", None), ("StatefulSet", None),
    ("DaemonSet", None), ("Job", None),
])
def test_pod_spec_extraction(kind, path):
    pod = {"containers": [{"name": "c"}]}
    if kind == "Pod":
        resource = {"kind": kind, "spec": pod}
    else:
        resource = {"kind": kind,
                    "spec": {"template": {"spec": pod}}}
    assert pod_spec_of(resource) == pod


def test_pod_spec_cronjob():
    pod = {"containers": [{"name": "c"}]}
    resource = {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {
        "template": {"spec": pod}}}}}
    assert pod_spec_of(resource) == pod


def test_pod_spec_none_for_service():
    assert pod_spec_of({"kind": "Service", "spec": {}}) is None
    assert containers_of({"kind": "Service", "spec": {}}) == []


def test_containers_include_init_containers(make_deployment):
    def mutate(d):
        pod_spec(d)["initContainers"] = [{"name": "init"}]
    deployment = make_deployment(mutate)
    assert [c["name"] for c in containers_of(deployment)] == \
        ["web", "init"]


@pytest.mark.parametrize("name", ["DB_PASSWORD", "api_key", "API-KEY",
                                  "auth-token", "client_secret",
                                  "private_key", "aws_access_key_id"])
def test_secret_like_names(name):
    assert is_secret_like_name(name)


@pytest.mark.parametrize("name", ["LOG_LEVEL", "PORT", "FEATURE_FLAG", ""])
def test_non_secret_names(name):
    assert not is_secret_like_name(name)


def test_redact_secret_values():
    secret = {"kind": "Secret", "metadata": {"name": "s"},
              "data": {"tls.key": "abc"}, "stringData": {"pw": "xyz"}}
    redacted = redact_resource(secret)
    assert redacted["data"]["tls.key"] == REDACTED
    assert redacted["stringData"]["pw"] == REDACTED
    assert secret["data"]["tls.key"] == "abc"  # original untouched


def test_redact_configmap_secret_keys_only():
    config = {"kind": "ConfigMap", "metadata": {"name": "c"},
              "data": {"API_KEY": "k", "LOG_LEVEL": "debug"}}
    redacted = redact_resource(config)
    assert redacted["data"]["API_KEY"] == REDACTED
    assert redacted["data"]["LOG_LEVEL"] == "debug"


def test_redact_env_secret_values(make_deployment):
    def mutate(d):
        container(d)["env"] = [
            {"name": "DB_PASSWORD", "value": "hunter2-demo"},
            {"name": "LOG_LEVEL", "value": "debug"},
            {"name": "TOKEN", "valueFrom": {"secretKeyRef": {
                "name": "s", "key": "t"}}}]
    redacted = redact_resource(make_deployment(mutate))
    env = container(redacted)["env"]
    assert env[0]["value"] == REDACTED
    assert env[1]["value"] == "debug"
    assert "value" not in env[2]


def test_summarise_counts():
    resources = parse_documents(SIMPLE_YAML) + [hardened_deployment()]
    summary = summarise(resources)
    assert summary["total"] == 3
    assert summary["by_kind"]["Deployment"] == 1
    assert summary["by_namespace"]["prod"] == 3
