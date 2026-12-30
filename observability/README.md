# observability/

Telemetry from `clavis-apps`. Both lanes carry their own OpenTelemetry SDK and
export OTLP over HTTP to `otel-collector.clavis-observability.svc:4318` (set in
each lane's `deploy/`). The Red Hat build of OpenTelemetry runs that collector;
it forwards traces, metrics and logs to `grafana/otel-lgtm`, one pod with
Grafana, Tempo, Loki and Prometheus. Grafana is reached only through the
OpenShift oauth-proxy, by users who may read Services in the namespace.

```bash
# a member of clavis-release-admins (the namespace policy refuses other cluster
# admins workloads here); the operator comes from ../operators/ (install-operators.sh)
oc apply --server-side --force-conflicts -f infrastructure/tektonconfig.yaml  # namespace sync skips this namespace
oc apply -k observability/
observability/grafana-proxy-session.sh       # the proxy's cookie secret, generated on the cluster
observability/verify-observability.sh
echo "https://$(oc get route grafana -n clavis-observability -o jsonpath='{.spec.host}')"
```

| File | What it does |
|---|---|
| `namespace.yaml` | `clavis-observability`, Pod Security `baseline` enforced (set by hand, label sync off) |
| `admission-observability.yaml` | Two policies. In this namespace, only release admins, the OpenTelemetry operator and kube-system controllers create or change workloads, and only release admins exec, attach, port-forward, proxy through the API server or add ephemeral containers. Cluster-wide, OpenTelemetry objects (every resource in the group) exist only in this namespace, and only release admins and the operator write their spec: the operator adds its CRDs to the default `edit` role, so without this Tekton's `pipeline` ServiceAccount could have the operator build a workload |
| `networkpolicy.yaml` | Default deny both ways. The collector takes OTLP (4317, 4318) from `clavis-apps` only and sends to the backend only. The backend takes OTLP from the collector and Grafana requests from the proxy. The proxy takes HTTPS from the router (by OpenShift's ingress policy-group label) and reaches the backend and port 6443 (the API server, on the host network, and the OAuth server). Every pod reaches cluster DNS |
| `collector.yaml` | `OpenTelemetryCollector` `otel` (Service `otel-collector`): OTLP in, `memory_limiter` and `batch`, OTLP HTTP out to the backend. `networkPolicy.enabled: false` turns off the operator's own NetworkPolicy, which admits OTLP and the metrics port from every namespace |
| `lgtm.yaml` | `grafana/otel-lgtm` 0.44.0 by index digest, with an `emptyDir` for data (lost on restart). Runs as UID 0 under `anyuid` through its own ServiceAccount, with every capability dropped, no privilege escalation and no ServiceAccount token. Grafana has no admin account, login form or basic auth: everyone past the proxy is the same anonymous Viewer, who can query and use Explore but not save, and whom Grafana refuses on the backends' write and admin APIs. Plugin downloads, update checks and usage reporting are off |
| `grafana-proxy.yaml` | The OpenShift oauth-proxy (`ose-oauth-proxy-rhel9` v4.22 by digest) under `restricted-v2`, behind a reencrypt Route. A browser user signs in with OpenShift and approves the `user:info` and `user:check-access` scopes; a script sends `oc whoami -t` as a bearer token. Both pass only if the user may `get` Services in `clavis-observability`. A browser session is not re-checked, so it lasts 15 minutes (signing in again is a redirect, with no prompt). Nothing that authenticates reaches Grafana: the proxy forwards no token and no Basic header. Its ServiceAccount is the OAuth client and holds `system:auth-delegator` for the token check; its root filesystem is read-only |
| `grafana-proxy-session.sh` | Creates the proxy's cookie Secret (32 random hex characters) through a pipe, so the value is never on disk or a command line; `--rotate` replaces it |
| `verify-observability.sh` | 22 checks: operator pin, the three pods, the operator NetworkPolicy absent, SCCs, Pod Security, no `pipeline` ServiceAccount or edit RoleBinding, ports blocked from outside `clavis-apps` and backend egress blocked (each with a control), both admission policies (counted only when the policy, not RBAC, refuses), the proxy's TLS and access decisions, Grafana's refusals, and traces, metrics and logs from the lanes. Run it as a release admin |

Limits:

- `grafana/otel-lgtm` is an upstream image for development and demos, not a
  Red Hat product, and it is not signed by the Chains key: the signed-only
  policy covers `clavis-apps`, not this namespace. A production cluster sends
  the collector's output to a supported backend (Tempo and Loki operators, or
  an external service); only `collector.yaml`'s exporter changes.
- OTLP inside the cluster is plain HTTP and unauthenticated: any pod in
  `clavis-apps` can send data under any `service.name`. The NetworkPolicies
  limit who can send, not what they claim.
- No pod here connects off the cluster directly. Two channels remain for a
  compromised pod: DNS queries, which the cluster resolver forwards upstream,
  and the proxy's port 6443, open to any address because the API server's
  address differs per cluster.
- clavis-python exports traces and metrics, not logs.
- Nothing here is synced by Argo CD. The namespace policy admits workload
  changes only from release admins, the operator and kube-system; an Argo CD
  instance syncing this directory would need adding to it.
- On a disconnected cluster, mirror the `otel-lgtm` and oauth-proxy images
  into the internal registry by digest (as `tools/` does for its base images)
  and point the manifests at the mirror.
