import pytest

from checks import run_checks
from conftest import container, pod_spec


def rule_ids(resources):
    return [f["rule_id"] for f in run_checks(resources)]


def findings_for(resources, rule_id):
    return [f for f in run_checks(resources) if f["rule_id"] == rule_id]


def test_hardened_deployment_has_no_findings(make_deployment):
    # prod namespace without NetworkPolicy still flags K8S025, so add one
    policy = {"kind": "NetworkPolicy",
              "metadata": {"name": "deny", "namespace": "prod"},
              "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}}
    assert run_checks([make_deployment(), policy]) == []


def test_privileged_container_critical(make_deployment):
    deployment = make_deployment(
        lambda d: container(d)["securityContext"].update(
            privileged=True))
    found = findings_for([deployment], "K8S001")
    assert len(found) == 1 and found[0]["severity"] == "critical"


@pytest.mark.parametrize("mutate", [
    lambda d: container(d)["securityContext"].update(runAsUser=0),
    lambda d: container(d)["securityContext"].update(runAsNonRoot=False),
])
def test_root_container_high(make_deployment, mutate):
    found = findings_for([make_deployment(mutate)], "K8S002")
    assert found and found[0]["severity"] == "high"


def test_missing_run_as_non_root_medium(make_deployment):
    def mutate(d):
        del pod_spec(d)["securityContext"]["runAsNonRoot"]
        del pod_spec(d)["securityContext"]["runAsUser"]
    found = findings_for([make_deployment(mutate)], "K8S003")
    assert found and found[0]["severity"] == "medium"


def test_privilege_escalation_true_high_missing_medium(make_deployment):
    true_dep = make_deployment(lambda d: container(d)["securityContext"]
                               .update(allowPrivilegeEscalation=True))
    assert findings_for([true_dep], "K8S004")[0]["severity"] == "high"
    missing = make_deployment(lambda d: container(d)["securityContext"]
                              .pop("allowPrivilegeEscalation"))
    assert findings_for([missing], "K8S004")[0]["severity"] == "medium"


@pytest.mark.parametrize("field,rule", [("hostNetwork", "K8S005"),
                                        ("hostPID", "K8S006"),
                                        ("hostIPC", "K8S007")])
def test_host_namespaces(make_deployment, field, rule):
    deployment = make_deployment(lambda d: pod_spec(d).update({field: True}))
    assert findings_for([deployment], rule)[0]["severity"] == "high"


def test_hostpath_volume(make_deployment):
    deployment = make_deployment(lambda d: pod_spec(d).update(
        volumes=[{"name": "h", "hostPath": {"path": "/"}}]))
    assert findings_for([deployment], "K8S008")


def test_dangerous_capabilities(make_deployment):
    deployment = make_deployment(lambda d: container(d)["securityContext"]
                                 .update(capabilities={
                                     "add": ["SYS_ADMIN", "CHOWN"],
                                     "drop": ["ALL"]}))
    found = findings_for([deployment], "K8S009")
    assert found and "SYS_ADMIN" in found[0]["detail"]


def test_capabilities_not_dropped(make_deployment):
    deployment = make_deployment(lambda d: container(d)["securityContext"]
                                 .update(capabilities={"drop": ["NET_RAW"]}))
    assert findings_for([deployment], "K8S010")


def test_missing_limits_and_requests(make_deployment):
    deployment = make_deployment(
        lambda d: container(d).pop("resources"))
    assert findings_for([deployment], "K8S011")
    assert findings_for([deployment], "K8S012")


def test_missing_probes(make_deployment):
    deployment = make_deployment(
        lambda d: container(d).pop("readinessProbe"))
    assert findings_for([deployment], "K8S031")


def test_writable_root_filesystem(make_deployment):
    deployment = make_deployment(lambda d: container(d)["securityContext"]
                                 .pop("readOnlyRootFilesystem"))
    assert findings_for([deployment], "K8S032")


def test_missing_seccomp(make_deployment):
    deployment = make_deployment(
        lambda d: pod_spec(d)["securityContext"].pop("seccompProfile"))
    assert findings_for([deployment], "K8S033")


@pytest.mark.parametrize("image", ["nginx", "nginx:latest",
                                   "registry.example.com/app"])
def test_unpinned_image(make_deployment, image):
    deployment = make_deployment(
        lambda d: container(d).update(image=image))
    assert findings_for([deployment], "K8S013")


def test_tagged_image_without_digest_is_info(make_deployment):
    deployment = make_deployment(
        lambda d: container(d).update(image="nginx:1.27"))
    found = findings_for([deployment], "K8S013B")
    assert found and found[0]["severity"] == "info"
    assert not findings_for([deployment], "K8S013")


def test_default_service_account(make_deployment):
    for mutate in (lambda d: pod_spec(d).pop("serviceAccountName"),
                   lambda d: pod_spec(d).update(
                       serviceAccountName="default")):
        assert findings_for([make_deployment(mutate)], "K8S014")


def test_automount_token(make_deployment):
    deployment = make_deployment(
        lambda d: pod_spec(d).pop("automountServiceAccountToken"))
    assert findings_for([deployment], "K8S015")


def test_default_namespace_workload(make_deployment):
    deployment = make_deployment(
        lambda d: d["metadata"].update(namespace="default"))
    assert findings_for([deployment], "K8S034")


def test_plaintext_env_secret_critical_and_redacted(make_deployment):
    deployment = make_deployment(lambda d: container(d).update(env=[
        {"name": "DB_PASSWORD", "value": "hunter2-demo"}]))
    found = findings_for([deployment], "K8S016")
    assert found and found[0]["severity"] == "critical"
    assert "hunter2-demo" not in str(found)


def test_env_secret_reference_is_fine(make_deployment):
    deployment = make_deployment(lambda d: container(d).update(env=[
        {"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {
            "name": "db", "key": "password"}}}]))
    assert not findings_for([deployment], "K8S016")


def test_secret_resource_values_flagged_without_leaking():
    secret = {"kind": "Secret",
              "metadata": {"name": "s", "namespace": "prod"},
              "stringData": {"password": "hunter2-demo"}}
    found = findings_for([secret], "K8S017")
    assert found and "hunter2-demo" not in str(found)
    assert "password" in found[0]["detail"]


def test_empty_secret_not_flagged():
    secret = {"kind": "Secret", "metadata": {"name": "s", "namespace": "p"}}
    assert not findings_for([secret], "K8S017")


def test_configmap_secret_keys():
    config = {"kind": "ConfigMap",
              "metadata": {"name": "c", "namespace": "prod"},
              "data": {"API_KEY": "k", "MODE": "prod"}}
    assert findings_for([config], "K8S018")


def test_cluster_admin_binding_critical():
    binding = {"kind": "ClusterRoleBinding", "metadata": {"name": "b"},
               "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
               "subjects": [{"kind": "User", "name": "alice"}]}
    found = findings_for([binding], "K8S019")
    assert found[0]["severity"] == "critical"
    assert "alice" in found[0]["detail"]


@pytest.mark.parametrize("rule", [
    {"verbs": ["*"], "resources": ["pods"]},
    {"verbs": ["get"], "resources": ["*"]},
])
def test_wildcard_rbac(rule):
    role = {"kind": "ClusterRole", "metadata": {"name": "r"},
            "rules": [rule]}
    assert findings_for([role], "K8S020")


def test_secret_access_rbac():
    role = {"kind": "Role", "metadata": {"name": "r", "namespace": "prod"},
            "rules": [{"verbs": ["get", "list"], "resources": ["secrets"]}]}
    assert findings_for([role], "K8S021")


def test_escalation_verbs_rbac():
    role = {"kind": "Role", "metadata": {"name": "r", "namespace": "prod"},
            "rules": [{"verbs": ["impersonate"], "resources": ["users"]}]}
    assert findings_for([role], "K8S022")


@pytest.mark.parametrize("group", ["system:authenticated",
                                   "system:unauthenticated",
                                   "system:serviceaccounts"])
def test_broad_system_group_binding(group):
    binding = {"kind": "RoleBinding",
               "metadata": {"name": "b", "namespace": "prod"},
               "roleRef": {"kind": "Role", "name": "viewer"},
               "subjects": [{"kind": "Group", "name": group}]}
    assert findings_for([binding], "K8S023")


def test_default_sa_binding():
    binding = {"kind": "RoleBinding",
               "metadata": {"name": "b", "namespace": "prod"},
               "roleRef": {"kind": "Role", "name": "viewer"},
               "subjects": [{"kind": "ServiceAccount", "name": "default"}]}
    assert findings_for([binding], "K8S024")


def test_namespace_without_network_policy(make_deployment):
    assert findings_for([make_deployment()], "K8S025")


def test_namespace_with_network_policy_ok(make_deployment):
    policy = {"kind": "NetworkPolicy",
              "metadata": {"name": "deny", "namespace": "prod"},
              "spec": {"podSelector": {}}}
    assert not findings_for([make_deployment(), policy], "K8S025")


def test_system_namespace_exempt_from_policy_rule(make_deployment):
    deployment = make_deployment(
        lambda d: d["metadata"].update(namespace="kube-system"))
    assert not findings_for([deployment], "K8S025")


def test_allow_all_ingress_and_egress():
    policy = {"kind": "NetworkPolicy",
              "metadata": {"name": "open", "namespace": "prod"},
              "spec": {"podSelector": {}, "ingress": [{}],
                       "egress": [{"to": [{"ipBlock": {
                           "cidr": "0.0.0.0/0"}}]}]}}
    assert findings_for([policy], "K8S026")
    assert findings_for([policy], "K8S027")


def test_restricted_policy_ok():
    policy = {"kind": "NetworkPolicy",
              "metadata": {"name": "web", "namespace": "prod"},
              "spec": {"podSelector": {"matchLabels": {"app": "web"}},
                       "ingress": [{"from": [{"podSelector": {
                           "matchLabels": {"app": "gw"}}}]}]}}
    assert not findings_for([policy], "K8S026")


@pytest.mark.parametrize("svc_type,rule", [("NodePort", "K8S028"),
                                           ("LoadBalancer", "K8S029")])
def test_exposed_services(svc_type, rule):
    service = {"kind": "Service",
               "metadata": {"name": "s", "namespace": "prod"},
               "spec": {"type": svc_type}}
    assert findings_for([service], rule)


def test_clusterip_service_ok():
    service = {"kind": "Service",
               "metadata": {"name": "s", "namespace": "prod"},
               "spec": {"type": "ClusterIP"}}
    assert run_checks([service]) == []


def test_ingress_without_tls():
    ingress = {"kind": "Ingress",
               "metadata": {"name": "i", "namespace": "prod"},
               "spec": {"rules": [{"host": "example.com"}]}}
    assert findings_for([ingress], "K8S030")


def test_ingress_with_tls_ok():
    ingress = {"kind": "Ingress",
               "metadata": {"name": "i", "namespace": "prod"},
               "spec": {"tls": [{"hosts": ["example.com"]}],
                        "rules": [{"host": "example.com"}]}}
    assert run_checks([ingress]) == []


def test_namespace_pss_labels():
    bare = {"kind": "Namespace", "metadata": {"name": "staging"}}
    assert findings_for([bare], "K8S036")
    labelled = {"kind": "Namespace", "metadata": {
        "name": "prod",
        "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}}
    assert not findings_for([labelled], "K8S036")


def test_findings_sorted_critical_first(make_deployment):
    deployment = make_deployment(lambda d: (
        container(d)["securityContext"].update(privileged=True),
        container(d).pop("resources")))
    severities = [f["severity"] for f in run_checks([deployment])]
    assert severities[0] == "critical"
    order = ["critical", "high", "medium", "low", "info"]
    assert severities == sorted(severities, key=order.index)


def test_every_finding_has_remediation(make_deployment):
    deployment = make_deployment(
        lambda d: container(d)["securityContext"].update(privileged=True))
    for finding in run_checks([deployment]):
        assert finding["remediation"] and finding["detail"]
        assert finding["category"] in (
            "rbac", "pod-security", "network", "secrets", "images",
            "workload", "exposure")
