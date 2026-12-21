"""Fictional DEMO manifests (no real cluster, no real secrets).

One hardened workload (web in prod) next to deliberately weak ones
(api in staging) so the dashboard shows a realistic spread of findings.
Every credential-looking value below is a fake demo string and is
redacted before storage anyway.
"""
import db as dbmod
import scans

DEMO_YAML = """
apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: Namespace
metadata:
  name: staging
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  replicas: 3
  template:
    metadata:
      labels: {app: web}
    spec:
      serviceAccountName: web-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: web
          image: registry.example.com/web:1.4.2
          ports: [{containerPort: 8080}]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          resources:
            requests: {cpu: 100m, memory: 128Mi}
            limits: {cpu: 500m, memory: 512Mi}
          livenessProbe: {httpGet: {path: /healthz, port: 8080}}
          readinessProbe: {httpGet: {path: /ready, port: 8080}}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: staging
spec:
  replicas: 1
  template:
    metadata:
      labels: {app: api}
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: registry.example.com/api:latest
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
            capabilities: {add: [SYS_ADMIN, NET_ADMIN]}
          env:
            - name: DB_PASSWORD
              value: demo-password-not-real
          volumeMounts:
            - {name: host-root, mountPath: /host}
      volumes:
        - name: host-root
          hostPath: {path: /}
---
apiVersion: v1
kind: Service
metadata:
  name: api-nodeport
  namespace: staging
spec:
  type: NodePort
  selector: {app: api}
  ports: [{port: 80, nodePort: 30080}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ingress
  namespace: prod
spec:
  rules:
    - host: demo.example.com
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all
  namespace: staging
spec:
  podSelector: {}
  ingress: [{}]
  egress:
    - to:
        - ipBlock: {cidr: 0.0.0.0/0}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-only
  namespace: prod
spec:
  podSelector: {matchLabels: {app: web}}
  ingress:
    - from:
        - namespaceSelector: {matchLabels: {name: prod}}
      ports: [{port: 8080}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: devs-are-admins
roleRef: {kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io}
subjects:
  - {kind: Group, name: developers, apiGroup: rbac.authorization.k8s.io}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: prod
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [get, list, watch]
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [roles]
    verbs: [bind, escalate]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: default-can-read-secrets
  namespace: prod
roleRef: {kind: Role, name: secret-reader, apiGroup: rbac.authorization.k8s.io}
subjects:
  - {kind: ServiceAccount, name: default, namespace: prod}
---
apiVersion: v1
kind: Secret
metadata:
  name: api-credentials
  namespace: staging
type: Opaque
stringData:
  username: demo-user
  password: demo-secret-not-real
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: api-config
  namespace: staging
data:
  LOG_LEVEL: debug
  API_KEY: demo-key-not-real
"""


def load_demo(conn, today=None):
    """Reset the database and load the DEMO scan. Returns a summary."""
    dbmod.clear_all(conn)
    scan_id = scans.create_scan(conn, "DEMO cluster manifests",
                                DEMO_YAML, source="demo")
    scan = scans.get_scan(conn, scan_id)
    return {"scan_id": scan_id, "resources": scan["resource_count"],
            "findings": scan["finding_count"], "score": scan["score"],
            "grade": scan["grade"]}
