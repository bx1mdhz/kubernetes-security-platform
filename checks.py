"""Offline security checks over parsed Kubernetes manifests.

Every check is a pure function of the imported dicts: no cluster
connection, no kubectl, no network. Findings never embed secret values.
"""
from manifest import (SYSTEM_NAMESPACES, WORKLOAD_KINDS, containers_of,
                      is_secret_like_name, kind_of, labels_of, name_of,
                      namespace_of, pod_spec_of, ref_of)

SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("rbac", "pod-security", "network", "secrets", "images",
              "workload", "exposure")

DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE",
                  "DAC_OVERRIDE", "ALL", "NET_RAW", "SYS_TIME"}


def _finding(rule_id, severity, category, resource, title, detail,
             remediation):
    return {"rule_id": rule_id, "severity": severity,
            "category": category, "resource_ref": ref_of(resource),
            "title": title, "detail": detail, "remediation": remediation}


def _security_context(container):
    ctx = container.get("securityContext")
    return ctx if isinstance(ctx, dict) else {}


def _pod_security_context(pod):
    ctx = (pod or {}).get("securityContext")
    return ctx if isinstance(ctx, dict) else {}


def _image_tag(image):
    """Return (tag, has_digest) for an image reference."""
    image = str(image or "")
    has_digest = "@sha256:" in image
    ref = image.split("@")[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        return last.rsplit(":", 1)[-1], has_digest
    return "", has_digest


def check_workloads(resources):
    findings = []
    for resource in resources:
        if kind_of(resource) not in WORKLOAD_KINDS:
            continue
        pod = pod_spec_of(resource) or {}
        pod_ctx = _pod_security_context(pod)
        ref = ref_of(resource)

        if pod.get("hostNetwork"):
            findings.append(_finding(
                "K8S005", "high", "pod-security", resource,
                "hostNetwork enabled",
                f"{ref} shares the host network namespace.",
                "Remove hostNetwork unless the workload is a node agent."))
        if pod.get("hostPID"):
            findings.append(_finding(
                "K8S006", "high", "pod-security", resource,
                "hostPID enabled",
                f"{ref} shares the host PID namespace.",
                "Remove hostPID; it exposes every host process."))
        if pod.get("hostIPC"):
            findings.append(_finding(
                "K8S007", "high", "pod-security", resource,
                "hostIPC enabled",
                f"{ref} shares the host IPC namespace.",
                "Remove hostIPC unless strictly required."))
        for volume in pod.get("volumes") or []:
            if isinstance(volume, dict) and "hostPath" in volume:
                findings.append(_finding(
                    "K8S008", "high", "pod-security", resource,
                    "hostPath volume mounted",
                    f"{ref} mounts a host path "
                    f"({(volume.get('hostPath') or {}).get('path', '?')}).",
                    "Use a PersistentVolumeClaim or projected volume "
                    "instead of hostPath."))
        sa = pod.get("serviceAccountName") or pod.get("serviceAccount")
        if not sa or sa == "default":
            findings.append(_finding(
                "K8S014", "medium", "rbac", resource,
                "Default service account used",
                f"{ref} runs as the namespace default service account.",
                "Create a dedicated, least-privilege ServiceAccount."))
        if pod.get("automountServiceAccountToken") is not False:
            findings.append(_finding(
                "K8S015", "medium", "rbac", resource,
                "Service account token auto-mounted",
                f"{ref} does not set automountServiceAccountToken: false.",
                "Set automountServiceAccountToken: false unless the pod "
                "calls the Kubernetes API."))
        if namespace_of(resource) == "default":
            findings.append(_finding(
                "K8S034", "low", "workload", resource,
                "Workload in the default namespace",
                f"{ref} runs in 'default', which usually has no policies.",
                "Deploy into a dedicated namespace with NetworkPolicies "
                "and Pod Security labels."))
        if not (pod_ctx.get("seccompProfile") or {}).get("type"):
            findings.append(_finding(
                "K8S033", "low", "pod-security", resource,
                "No seccomp profile",
                f"{ref} sets no seccompProfile at pod level.",
                "Set securityContext.seccompProfile.type: RuntimeDefault."))

        for container in containers_of(resource):
            cname = container.get("name") or "(unnamed)"
            ctx = _security_context(container)
            where = f"{ref} container '{cname}'"
            if ctx.get("privileged"):
                findings.append(_finding(
                    "K8S001", "critical", "pod-security", resource,
                    "Privileged container",
                    f"{where} runs privileged (full host access).",
                    "Remove privileged: true; grant only the specific "
                    "capabilities the workload needs."))
            run_as_user = ctx.get("runAsUser", pod_ctx.get("runAsUser"))
            run_non_root = ctx.get("runAsNonRoot",
                                   pod_ctx.get("runAsNonRoot"))
            if run_as_user == 0 or run_non_root is False:
                findings.append(_finding(
                    "K8S002", "high", "pod-security", resource,
                    "Container may run as root",
                    f"{where} sets runAsUser 0 or runAsNonRoot: false.",
                    "Run as a non-root UID (e.g. runAsUser: 10001, "
                    "runAsNonRoot: true)."))
            elif run_non_root is not True:
                findings.append(_finding(
                    "K8S003", "medium", "pod-security", resource,
                    "runAsNonRoot not enforced",
                    f"{where} does not set runAsNonRoot: true.",
                    "Set runAsNonRoot: true at pod or container level."))
            ape = ctx.get("allowPrivilegeEscalation")
            if ape is True:
                findings.append(_finding(
                    "K8S004", "high", "pod-security", resource,
                    "Privilege escalation allowed",
                    f"{where} sets allowPrivilegeEscalation: true.",
                    "Set allowPrivilegeEscalation: false."))
            elif ape is not False:
                findings.append(_finding(
                    "K8S004", "medium", "pod-security", resource,
                    "allowPrivilegeEscalation not disabled",
                    f"{where} does not set allowPrivilegeEscalation: false.",
                    "Set allowPrivilegeEscalation: false."))
            caps = ctx.get("capabilities") or {}
            added = {str(c).upper() for c in caps.get("add") or []}
            dangerous = sorted(added & DANGEROUS_CAPS)
            if dangerous:
                findings.append(_finding(
                    "K8S009", "high", "pod-security", resource,
                    "Dangerous Linux capabilities added",
                    f"{where} adds {', '.join(dangerous)}.",
                    "Drop dangerous capabilities; keep only what the "
                    "process truly needs."))
            dropped = {str(c).upper() for c in caps.get("drop") or []}
            if "ALL" not in dropped:
                findings.append(_finding(
                    "K8S010", "low", "pod-security", resource,
                    "Capabilities not dropped",
                    f"{where} does not drop ALL capabilities.",
                    "Set capabilities.drop: [ALL] and add back only "
                    "what is required."))
            if ctx.get("readOnlyRootFilesystem") is not True:
                findings.append(_finding(
                    "K8S032", "low", "pod-security", resource,
                    "Writable root filesystem",
                    f"{where} does not set readOnlyRootFilesystem: true.",
                    "Set readOnlyRootFilesystem: true and mount tmpfs "
                    "where the app needs to write."))
            resources_spec = container.get("resources") or {}
            if not (resources_spec.get("limits") or {}):
                findings.append(_finding(
                    "K8S011", "medium", "workload", resource,
                    "No resource limits",
                    f"{where} sets no CPU/memory limits.",
                    "Set resources.limits cpu and memory."))
            if not (resources_spec.get("requests") or {}):
                findings.append(_finding(
                    "K8S012", "low", "workload", resource,
                    "No resource requests",
                    f"{where} sets no CPU/memory requests.",
                    "Set resources.requests so the scheduler can place "
                    "the pod safely."))
            if not container.get("livenessProbe") \
                    or not container.get("readinessProbe"):
                findings.append(_finding(
                    "K8S031", "low", "workload", resource,
                    "Missing health probes",
                    f"{where} lacks a liveness and/or readiness probe.",
                    "Add livenessProbe and readinessProbe."))
            image = container.get("image") or ""
            tag, has_digest = _image_tag(image)
            if not tag or tag == "latest":
                findings.append(_finding(
                    "K8S013", "medium", "images", resource,
                    "Unpinned image tag",
                    f"{where} uses image '{image}' with no fixed tag "
                    "(implicit/explicit latest).",
                    "Pin an immutable version tag (and ideally a digest)."))
            elif not has_digest:
                findings.append(_finding(
                    "K8S013B", "info", "images", resource,
                    "Image not pinned by digest",
                    f"{where} uses '{image}' without a sha256 digest.",
                    "Pin by digest (image@sha256:...) for full "
                    "reproducibility."))
            for env in container.get("env") or []:
                if isinstance(env, dict) and env.get("value") \
                        and is_secret_like_name(env.get("name")):
                    findings.append(_finding(
                        "K8S016", "critical", "secrets", resource,
                        "Plain-text secret in environment variable",
                        f"{where} sets env '{env.get('name')}' to a "
                        "literal value (redacted in this report).",
                        "Move the value into a Secret and reference it "
                        "with valueFrom.secretKeyRef; rotate the exposed "
                        "credential."))
    return findings


def check_secrets(resources):
    findings = []
    for resource in resources:
        kind = kind_of(resource)
        if kind == "Secret":
            keys = sorted(set((resource.get("data") or {}).keys())
                          | set((resource.get("stringData") or {}).keys()))
            if keys:
                findings.append(_finding(
                    "K8S017", "high", "secrets", resource,
                    "Secret values committed in manifest",
                    f"{ref_of(resource)} carries {len(keys)} value(s) "
                    f"({', '.join(keys)}); values are redacted here.",
                    "Keep secrets out of Git: use an external secrets "
                    "manager / sealed secrets and rotate exposed values."))
        elif kind == "ConfigMap":
            data = resource.get("data") or {}
            secret_keys = [k for k in data if is_secret_like_name(k)]
            if secret_keys:
                findings.append(_finding(
                    "K8S018", "medium", "secrets", resource,
                    "Secret-looking keys in ConfigMap",
                    f"{ref_of(resource)} stores {', '.join(secret_keys)} "
                    "in a ConfigMap (not protected like a Secret).",
                    "Move secret values to a Secret object."))
    return findings


def _rules_of(resource):
    return [r for r in resource.get("rules") or [] if isinstance(r, dict)]


def check_rbac(resources):
    findings = []
    for resource in resources:
        kind = kind_of(resource)
        if kind in ("Role", "ClusterRole"):
            for rule in _rules_of(resource):
                verbs = {str(v).lower() for v in rule.get("verbs") or []}
                objs = {str(o).lower()
                        for o in rule.get("resources") or []}
                if "*" in verbs or "*" in objs:
                    findings.append(_finding(
                        "K8S020", "high", "rbac", resource,
                        "Wildcard RBAC permissions",
                        f"{ref_of(resource)} grants wildcard verbs/"
                        "resources.",
                        "Enumerate exact verbs and resources "
                        "(least privilege)."))
                if "secrets" in objs and verbs & {"get", "list", "watch",
                                                  "*"}:
                    findings.append(_finding(
                        "K8S021", "high", "rbac", resource,
                        "Access to Secrets granted",
                        f"{ref_of(resource)} can read Secrets "
                        f"({', '.join(sorted(verbs))}).",
                        "Restrict secret access to named secrets via "
                        "resourceNames, or remove it."))
                escalating = verbs & {"bind", "escalate", "impersonate"}
                if escalating:
                    findings.append(_finding(
                        "K8S022", "high", "rbac", resource,
                        "Privilege-escalation verbs granted",
                        f"{ref_of(resource)} grants "
                        f"{', '.join(sorted(escalating))}.",
                        "Remove bind/escalate/impersonate unless this is "
                        "a break-glass admin role."))
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            role_ref = resource.get("roleRef") or {}
            subjects = [s for s in resource.get("subjects") or []
                        if isinstance(s, dict)]
            if role_ref.get("name") == "cluster-admin":
                findings.append(_finding(
                    "K8S019", "critical", "rbac", resource,
                    "cluster-admin binding",
                    f"{ref_of(resource)} binds cluster-admin to "
                    + ", ".join(str(s.get("name")) for s in subjects)
                    + ".",
                    "Replace cluster-admin with a scoped role; keep "
                    "cluster-admin for break-glass only."))
            for subject in subjects:
                sname = str(subject.get("name") or "")
                if sname in ("system:authenticated",
                             "system:unauthenticated",
                             "system:serviceaccounts"):
                    findings.append(_finding(
                        "K8S023", "high", "rbac", resource,
                        "Binding to a broad system group",
                        f"{ref_of(resource)} grants rights to "
                        f"'{sname}'.",
                        "Bind to named users/groups/service accounts "
                        "instead of broad system groups."))
                if subject.get("kind") == "ServiceAccount" \
                        and sname == "default":
                    findings.append(_finding(
                        "K8S024", "medium", "rbac", resource,
                        "Binding to the default service account",
                        f"{ref_of(resource)} grants rights to the "
                        "default service account.",
                        "Use a dedicated service account per workload."))
    return findings


def _allows_all(rule_list):
    """True if a NetworkPolicy ingress/egress list allows everything."""
    for rule in rule_list or []:
        if not isinstance(rule, dict):
            continue
        if not rule:  # {} allows all peers and ports
            return True
        for peer_key in ("from", "to"):
            for peer in rule.get(peer_key) or []:
                if isinstance(peer, dict):
                    ip_block = peer.get("ipBlock") or {}
                    if ip_block.get("cidr") in ("0.0.0.0/0", "::/0"):
                        return True
    return False


def check_network(resources):
    findings = []
    namespaces = set()
    for resource in resources:
        if kind_of(resource) == "Namespace":
            namespaces.add(name_of(resource))
            labels = labels_of(resource)
            if not any(k.startswith("pod-security.kubernetes.io/")
                       for k in labels):
                findings.append(_finding(
                    "K8S036", "low", "pod-security", resource,
                    "No Pod Security Standards labels",
                    f"Namespace/{name_of(resource)} has no "
                    "pod-security.kubernetes.io/enforce label.",
                    "Label the namespace, e.g. "
                    "pod-security.kubernetes.io/enforce: restricted."))
        elif namespace_of(resource):
            namespaces.add(namespace_of(resource))
    covered = {namespace_of(r) for r in resources
               if kind_of(r) == "NetworkPolicy"}
    for ns in sorted(namespaces):
        if ns in SYSTEM_NAMESPACES or ns in covered:
            continue
        if any(namespace_of(r) == ns and kind_of(r) in WORKLOAD_KINDS
               for r in resources):
            findings.append({
                "rule_id": "K8S025", "severity": "medium",
                "category": "network",
                "resource_ref": f"Namespace/{ns}",
                "title": "Namespace without NetworkPolicy",
                "detail": f"Namespace '{ns}' runs workloads but the "
                          "import contains no NetworkPolicy for it "
                          "(default allow-all pod traffic).",
                "remediation": "Add a default-deny NetworkPolicy plus "
                               "explicit allow rules."})
    for resource in resources:
        if kind_of(resource) != "NetworkPolicy":
            continue
        spec = resource.get("spec") or {}
        if _allows_all(spec.get("ingress")):
            findings.append(_finding(
                "K8S026", "high", "network", resource,
                "NetworkPolicy allows all ingress",
                f"{ref_of(resource)} permits ingress from anywhere.",
                "Restrict ingress to named namespaces/pods and ports."))
        if _allows_all(spec.get("egress")):
            findings.append(_finding(
                "K8S027", "medium", "network", resource,
                "NetworkPolicy allows all egress",
                f"{ref_of(resource)} permits egress to anywhere "
                "(0.0.0.0/0).",
                "Restrict egress to required destinations; block "
                "cloud metadata endpoints."))
    return findings


def check_exposure(resources):
    findings = []
    for resource in resources:
        kind = kind_of(resource)
        spec = resource.get("spec") or {}
        if kind == "Service":
            svc_type = spec.get("type") or "ClusterIP"
            if svc_type == "NodePort":
                findings.append(_finding(
                    "K8S028", "medium", "exposure", resource,
                    "NodePort service",
                    f"{ref_of(resource)} is exposed on every node.",
                    "Prefer ClusterIP behind an Ingress, or restrict "
                    "node firewall rules."))
            elif svc_type == "LoadBalancer":
                findings.append(_finding(
                    "K8S029", "low", "exposure", resource,
                    "LoadBalancer service",
                    f"{ref_of(resource)} requests a public load "
                    "balancer; confirm it must be internet-facing.",
                    "Use an internal load balancer annotation unless "
                    "public exposure is intended."))
        elif kind == "Ingress":
            if not spec.get("tls"):
                findings.append(_finding(
                    "K8S030", "medium", "exposure", resource,
                    "Ingress without TLS",
                    f"{ref_of(resource)} serves traffic without a TLS "
                    "section.",
                    "Terminate TLS (cert-manager) and redirect HTTP "
                    "to HTTPS."))
    return findings


CHECKS = (check_workloads, check_secrets, check_rbac, check_network,
          check_exposure)


def run_checks(resources):
    """Run every check; findings sorted critical-first, then by ref."""
    findings = []
    for check in CHECKS:
        findings.extend(check(resources))
    order = {sev: i for i, sev in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order[f["severity"]], f["resource_ref"],
                                 f["rule_id"]))
    return findings
