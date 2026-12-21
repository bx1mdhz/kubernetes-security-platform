"""Manifest parsing and secret redaction (offline, text in / dicts out).

Accepts multi-document YAML or JSON (a single object, a list, or a
Kubernetes ``List``). Nothing here contacts a cluster.
"""
import copy
import json
import re

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a declared dependency
    yaml = None

REDACTED = "***REDACTED***"
SECRET_NAME_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|"
    r"credential|access[_-]?key)", re.IGNORECASE)

WORKLOAD_KINDS = ("Pod", "Deployment", "StatefulSet", "DaemonSet",
                  "ReplicaSet", "Job", "CronJob")
SYSTEM_NAMESPACES = ("kube-system", "kube-public", "kube-node-lease")


def parse_documents(text):
    """Parse YAML/JSON text into a list of resource dicts.

    Raises ValueError with a human-readable message on bad input.
    """
    if text is None or not str(text).strip():
        raise ValueError("No manifest text provided.")
    text = str(text)
    docs = None
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            docs = [json.loads(text)]
        except json.JSONDecodeError:
            docs = None  # fall through to YAML (JSON is a YAML subset)
    if docs is None:
        if yaml is None:
            raise ValueError("PyYAML is required to parse YAML manifests.")
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML/JSON: {exc}") from exc
    resources = []
    for doc in docs:
        if doc is None:
            continue
        if isinstance(doc, list):
            items = doc
        elif isinstance(doc, dict) and doc.get("kind") == "List":
            items = doc.get("items") or []
        elif isinstance(doc, dict):
            items = [doc]
        else:
            raise ValueError("Each document must be a mapping/object.")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Each resource must be a mapping/object.")
            if not item.get("kind"):
                raise ValueError("Each resource needs a 'kind' field.")
            resources.append(item)
    if not resources:
        raise ValueError("No Kubernetes resources found in the input.")
    return resources


def kind_of(resource):
    return str(resource.get("kind") or "")


def name_of(resource):
    meta = resource.get("metadata") or {}
    return str(meta.get("name") or "(unnamed)")


def namespace_of(resource):
    meta = resource.get("metadata") or {}
    if kind_of(resource) == "Namespace":
        return ""
    return str(meta.get("namespace") or "default")


def labels_of(resource):
    meta = resource.get("metadata") or {}
    labels = meta.get("labels") or {}
    return labels if isinstance(labels, dict) else {}


def ref_of(resource):
    ns = namespace_of(resource)
    if kind_of(resource) in ("Namespace", "ClusterRole",
                             "ClusterRoleBinding", "Node",
                             "PersistentVolume"):
        return f"{kind_of(resource)}/{name_of(resource)}"
    return f"{kind_of(resource)}/{ns}/{name_of(resource)}"


def pod_spec_of(resource):
    """Return the embedded PodSpec dict for a workload, or None."""
    kind = kind_of(resource)
    spec = resource.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
                "Job"):
        template = spec.get("template") or {}
        return template.get("spec") or {}
    if kind == "CronJob":
        job = (spec.get("jobTemplate") or {}).get("spec") or {}
        template = job.get("template") or {}
        return template.get("spec") or {}
    return None


def containers_of(resource):
    """All containers (regular + init) of a workload as dicts."""
    pod = pod_spec_of(resource)
    if not pod:
        return []
    containers = []
    for key in ("containers", "initContainers"):
        for container in pod.get(key) or []:
            if isinstance(container, dict):
                containers.append(container)
    return containers


def is_secret_like_name(name):
    return bool(SECRET_NAME_RE.search(str(name or "")))


def redact_resource(resource):
    """Deep-copy a resource with every secret-looking value redacted."""
    redacted = copy.deepcopy(resource)
    kind = kind_of(redacted)
    if kind == "Secret":
        for field in ("data", "stringData"):
            values = redacted.get(field)
            if isinstance(values, dict):
                for key in values:
                    values[key] = REDACTED
    if kind == "ConfigMap":
        values = redacted.get("data")
        if isinstance(values, dict):
            for key in values:
                if is_secret_like_name(key):
                    values[key] = REDACTED
    for container in containers_of(redacted):
        for env in container.get("env") or []:
            if isinstance(env, dict) and "value" in env \
                    and is_secret_like_name(env.get("name")):
                env["value"] = REDACTED
    return redacted


def summarise(resources):
    """Counts by kind and namespace for a list of resources."""
    by_kind, by_namespace = {}, {}
    for resource in resources:
        by_kind[kind_of(resource)] = by_kind.get(kind_of(resource), 0) + 1
        ns = namespace_of(resource) or "(cluster)"
        by_namespace[ns] = by_namespace.get(ns, 0) + 1
    return {"total": len(resources), "by_kind": by_kind,
            "by_namespace": by_namespace}
