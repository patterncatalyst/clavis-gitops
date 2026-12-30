#!/usr/bin/env bash
# Prove the observability layer on a live cluster.
#
# Install:
#   1. the Red Hat build of OpenTelemetry operator runs at its pinned CSV,
#      Manual approval                                          -> Succeeded
#   2-4. the collector, the otel-lgtm backend and grafana-proxy are ready
#                                                               -> 1/1
# Containment:
#   5. the operator's own NetworkPolicy, which admits OTLP from every
#      namespace, is off                                        -> absent
#   6. SCCs: backend anyuid, collector and proxy restricted-v2 (every pod)
#                                                               -> anyuid restricted-v2 restricted-v2
#   7. Pod Security enforces baseline on the namespace          -> baseline
#   8. no `pipeline` ServiceAccount and no edit or admin RoleBinding in the
#      namespace (tektonconfig.yaml namespace sync)             -> none
#   9. a probe pod outside clavis-apps reaching the collector (4317, 4318,
#      8888), the backend (3000, 4318) or the proxy's pod port 8443; each name
#      must resolve, and the same probe reaching the API server is the
#      control                                                  -> blocked
#   10. the backend reaching the API server or a host off the cluster (SKIP
#       when the probe pod cannot reach that host either)       -> blocked
#   11. the pipeline ServiceAccount in clavis creates an OpenTelemetryCollector
#       there (admission-observability.yaml)                    -> denied
#   12. a cluster admin outside clavis-release-admins runs a pod, or execs, in
#       clavis-observability                                    -> denied denied
# Grafana, through the Route and grafana-proxy:
#   13. reencrypt TLS with an HTTP redirect                     -> reencrypt/Redirect
#   14. no credentials, a token whose user has no access here, your own token
#       on /api/health                                          -> 403 403 200
#   15. as the anonymous Viewer: create a folder; Loki push, Prometheus
#       remote write and admin API through the datasource proxy -> 403 403 403 403
#   16. the image's admin/admin through the login API           -> refused
# Telemetry from clavis-apps (one request to each lane first, then up to a
# minute for exporters to flush):
#   17-18. Tempo has a trace from clavis-java and clavis-python -> found
#   19-20. Prometheus has metrics from both lanes               -> found
#   21. Loki has logs from the running clavis-java pods (clavis-python
#       exports no logs)                                        -> found
#
# Usage: observability/verify-observability.sh   (oc logged in with a token, as
#        a member of clavis-release-admins: check 10 execs into the backend)
# Creates one short-lived probe pod in the default namespace and deletes it.
# Tokens reach curl through a file descriptor, never a command line.
set -euo pipefail

NS=clavis-observability
APPS_NS=clavis-apps
CSV=opentelemetry-operator.v0.158.0-202612181007
PROBE_POD="clavis-np-probe-$$"
OUTSIDER=(--as=clavis-verify-outsider --as-group=system:cluster-admins --as-group=system:authenticated)

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
for c in oc jq curl; do command -v "$c" >/dev/null || die "$c is required"; done
oc whoami >/dev/null || die "oc is not logged in"
oc whoami -t >/dev/null 2>&1 || die "oc has no token (log in with a password or token, not a client certificate)"

fail=0
check() {
  local label=$1 got=$2 want=$3
  if [[ "$got" == "$want" ]]; then
    printf 'PASS  %-58s (%s)\n' "$label" "$got"
  else
    printf 'FAIL  %-58s (%s, wanted %s)\n' "$label" "${got:-no result}" "$want"
    fail=1
  fi
}
skip() { printf 'SKIP  %-58s (%s)\n' "$1" "$2"; }
# retry <seconds> <want> <command...>: rerun until it prints want, then print it
retry() {
  local deadline=$((SECONDS + $1)) want=$2 got; shift 2
  while :; do
    got=$("$@") || got="error"
    [[ $got == "$want" ]] || (( SECONDS >= deadline )) || { sleep 10; continue; }
    printf '%s\n' "$got"; return 0
  done
}
# verdict <oc args...>: admitted, denied (by admission or RBAC) or the error
verdict() {
  local out
  if out=$(oc "$@" 2>&1); then echo admitted
  elif grep -qE 'denied request|forbidden' <<<"$out"; then echo denied
  else tail -1 <<<"$out"; fi
}

work=$(mktemp -d)
cleanup() {
  oc delete pod "$PROBE_POD" -n default --ignore-not-found --wait=false >/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 700 "$work"

# The router's CA, so curl checks the Route certificates instead of skipping it.
oc get configmap default-ingress-cert -n openshift-config-managed \
  -o jsonpath='{.data.ca-bundle\.crt}' >"$work/ingress-ca.crt" || die "cannot read the router CA"
[[ -s $work/ingress-ca.crt ]] || die "the router CA is empty"
host=$(oc get route grafana -n "$NS" -o jsonpath='{.spec.host}' || true)
[[ -n $host ]] || die "route grafana in $NS not found; apply observability/ first"
# grafana [token-command] <curl args...>: a request through the Route, with the
# bearer token that token-command prints ("-" for none)
grafana() {
  local token_cmd=$1; shift
  if [[ $token_cmd == - ]]; then
    curl -sS --max-time 15 --cacert "$work/ingress-ca.crt" "$@"
  else
    curl -sS --max-time 15 --cacert "$work/ingress-ca.crt" \
      -H @<(printf 'Authorization: Bearer %s\n' "$($token_cmd)") "$@"
  fi
}
me() { oc whoami -t; }
outsider_token() { oc create token default -n "$APPS_NS" --duration=10m; }
status() { grafana "$1" -o /dev/null -w '%{http_code}' "${@:2}" || echo error; }

# --- install -------------------------------------------------------------------
sub=$(oc get subscription opentelemetry-product -n openshift-operators \
  -o jsonpath='{.spec.installPlanApproval} {.status.installedCSV}' || true)
if [[ $sub == "Manual $CSV" ]]; then
  sub=$(oc get csv "$CSV" -n openshift-operators -o jsonpath='{.status.phase}' || true)
fi
check "operator at $CSV, Manual approval" "$sub" Succeeded
ready() { oc get deployment "$1" -n "$NS" -o jsonpath='{.status.readyReplicas}/{.spec.replicas}' || true; }
check "collector ready" "$(ready otel-collector)" 1/1
check "otel-lgtm backend ready" "$(ready lgtm)" 1/1
check "grafana-proxy ready" "$(ready grafana-proxy)" 1/1

# --- containment ---------------------------------------------------------------
operator_np=$(oc get networkpolicy otel-collector-networkpolicy -n "$NS" --ignore-not-found -o name)
check "operator NetworkPolicy for the collector" "$([[ -n $operator_np ]] && echo present || echo absent)" absent
scc() {  # <label selector>: the SCCs of its running pods, one word if they agree
  oc get pods -n "$NS" -l "$1" --field-selector=status.phase=Running \
    -o jsonpath='{range .items[*]}{.metadata.annotations.openshift\.io/scc}{"\n"}{end}' | sort -u | paste -sd/ -
}
check "SCC: backend, collector, proxy" \
  "$(scc app.kubernetes.io/name=lgtm) $(scc app.kubernetes.io/component=opentelemetry-collector) $(scc app.kubernetes.io/name=grafana-proxy)" \
  "anyuid restricted-v2 restricted-v2"
check "Pod Security enforce label" \
  "$(oc get namespace "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" baseline
if pipeline_sa=$(oc get serviceaccount pipeline -n "$NS" --ignore-not-found -o name) &&
   bindings=$(oc get rolebindings -n "$NS" -o json); then
  found=$( { printf '%s\n' "$pipeline_sa"
             jq -r '.items[] | select(.roleRef.kind == "ClusterRole" and (.roleRef.name | IN("edit", "admin"))) | .metadata.name' <<<"$bindings"
           } | sed '/^$/d' | paste -sd, -)
  check "pipeline ServiceAccount, edit or admin RoleBindings" "${found:-none}" none
else
  check "pipeline ServiceAccount, edit or admin RoleBindings" "lookup failed" none
fi

# One probe pod in default (outside clavis-apps), on the backend image, which is
# already on the node and has bash, getent and /dev/tcp. The API server is the
# control: reachable from default, it shows the probe can connect at all.
proxy_ip=$(oc get pods -n "$NS" -l app.kubernetes.io/name=grafana-proxy --field-selector=status.phase=Running \
  -o jsonpath='{.items[0].status.podIP}' || true)
image=$(oc get deployment lgtm -n "$NS" -o jsonpath='{.spec.template.spec.containers[0].image}')
targets="otel-collector.$NS.svc/4317 otel-collector.$NS.svc/4318 otel-collector-monitoring.$NS.svc/8888"
targets+=" lgtm.$NS.svc/3000 lgtm.$NS.svc/4318 ${proxy_ip:-no-proxy-pod}/8443"
probe_script='
reach() { timeout 5 bash -c "</dev/tcp/$1/$2" 2>/dev/null; }
reach kubernetes.default.svc 443 && echo "control open" || echo "control blocked"
reach 1.1.1.1 443 && echo "internet open" || echo "internet blocked"
for t in $TARGETS; do
  h=${t%/*} p=${t#*/}
  [[ $h =~ ^[0-9.]+$ ]] || getent hosts "$h" >/dev/null || { echo "nodns $t"; continue; }
  reach "$h" "$p" && echo "open $t"
done
echo done'
oc run "$PROBE_POD" -n default --restart=Never --image="$image" --labels=app=clavis-np-probe \
  --env="TARGETS=$targets" \
  --overrides='{"spec":{"automountServiceAccountToken":false}}' \
  --command -- bash -c "$probe_script" >/dev/null
oc wait pod "$PROBE_POD" -n default --for=jsonpath='{.status.phase}'=Succeeded --timeout=120s >/dev/null ||
  die "probe pod did not finish: $(oc get pod "$PROBE_POD" -n default -o jsonpath='{.status.phase}')"
probe_out=$(oc logs "$PROBE_POD" -n default)
if ! grep -q '^done$' <<<"$probe_out" || ! grep -q '^control open$' <<<"$probe_out"; then
  got="probe could not connect anywhere"
else
  got=$(grep -E '^(open|nodns) ' <<<"$probe_out" | paste -sd, - || true)
fi
check "from outside $APPS_NS: collector, backend, proxy ports" "${got:-blocked}" blocked
backend_probe=$(oc exec -n "$NS" deploy/lgtm -- bash -c '
  for t in kubernetes.default.svc/443 1.1.1.1/443; do
    timeout 5 bash -c "</dev/tcp/${t%/*}/${t#*/}" 2>/dev/null && echo "open $t"
  done; echo done' 2>&1) || backend_probe="exec failed: $backend_probe"
if grep -q '^internet open$' <<<"$probe_out"; then
  got=$(grep '^open ' <<<"$backend_probe" | paste -sd, - || true)
  grep -q '^done$' <<<"$backend_probe" || got=${backend_probe//$'\n'/ }
  check "from the backend: API server, a host off the cluster" "${got:-blocked}" blocked
else
  skip "from the backend: API server, a host off the cluster" "the probe pod cannot reach 1.1.1.1 either"
fi
check "pipeline ServiceAccount creates a collector in clavis" \
  "$(verdict create -n clavis --dry-run=server --as=system:serviceaccount:clavis:pipeline -f - <<'EOF'
apiVersion: opentelemetry.io/v1beta1
kind: OpenTelemetryCollector
metadata: {name: clavis-verify-probe}
spec:
  config:
    receivers: {otlp: {protocols: {http: {}}}}
    exporters: {debug: {}}
    service: {pipelines: {traces: {receivers: [otlp], exporters: [debug]}}}
EOF
)" denied
check "outsider cluster admin: pod, exec in this namespace" \
  "$(verdict run clavis-verify-probe -n "$NS" --image="$image" --dry-run=server "${OUTSIDER[@]}") $(verdict exec -n "$NS" deploy/lgtm "${OUTSIDER[@]}" -- true)" \
  "denied denied"

# --- Grafana -------------------------------------------------------------------
check "Route TLS" \
  "$(oc get route grafana -n "$NS" -o jsonpath='{.spec.tls.termination}/{.spec.tls.insecureEdgeTerminationPolicy}')" \
  reencrypt/Redirect
check "/api/health: no credentials, no access, your token" \
  "$(status - "https://$host/api/health") $(status outsider_token "https://$host/api/health") $(status me "https://$host/api/health")" \
  "403 403 200"
ds="https://$host/api/datasources/proxy/uid"
check "Viewer writes: folder, Loki push, Prom write, Prom admin" \
  "$(status me -X POST -H 'Content-Type: application/json' -d '{"title":"clavis-probe"}' "https://$host/api/folders") $(status me -X POST -H 'Content-Type: application/json' -d '{}' "$ds/loki/loki/api/v1/push") $(status me -X POST -d '' "$ds/prometheus/api/v1/write") $(status me -X POST "$ds/prometheus/api/v1/admin/tsdb/delete_series?match%5B%5D=up")" \
  "403 403 403 403"
# admin/admin is the image default, not a secret.
login=$(status me -X POST -H 'Content-Type: application/json' -d '{"user":"admin","password":"admin"}' "https://$host/login")
check "default admin/admin through the login API" "$([[ $login == 4?? ]] && echo refused || echo "$login")" refused

# --- telemetry -----------------------------------------------------------------
for lane in clavis-java clavis-python; do
  lane_host=$(oc get route "$lane" -n "$APPS_NS" -o jsonpath='{.spec.host}' || true)
  [[ -n $lane_host ]] || { printf 'WARN  no Route for %s in %s; its telemetry checks will fail\n' "$lane" "$APPS_NS"; continue; }
  curl -sS --max-time 15 --cacert "$work/ingress-ca.crt" -o /dev/null "https://$lane_host/crypto-selftest" ||
    printf 'WARN  request to %s failed\n' "$lane"
done
query() { grafana me -G "$ds/$1" "${@:2}"; }
since() { echo $(( $(date +%s) - 900 )); }
trace_found() {
  query tempo/api/search --data-urlencode "tags=service.name=$1" --data-urlencode "start=$(since)" \
    --data-urlencode "end=$(date +%s)" --data-urlencode limit=1 |
    jq -r 'if (.traces // [] | length) > 0 then "found" else "none" end'
}
metric_found() {
  query prometheus/api/v1/query --data-urlencode "query=count(target_info{job=\"$1\"})" |
    jq -r 'if (.data.result // [] | length) > 0 then "found" else "none" end'
}
# Logs since the lane's oldest running pod started: the lanes log at startup,
# not per request, so a fixed recent window misses a quiet lane.
pods_started() {
  oc get pods -n "$APPS_NS" -o json | jq -r --arg lane "$1" '
    [.items[] | select(.status.phase == "Running" and (.metadata.name | startswith($lane + "-")))
     | .status.startTime | fromdateiso8601] | min // empty'
}
log_found() {
  local start; start=$(pods_started "$1")
  [[ -n $start ]] || { echo "no running pod"; return; }
  query loki/loki/api/v1/query_range --data-urlencode "query={service_name=\"$1\"}" --data-urlencode limit=1 \
    --data-urlencode "start=${start}000000000" --data-urlencode "end=$(date +%s)000000000" |
    jq -r 'if (.data.result // [] | length) > 0 then "found" else "none" end'
}
check "Tempo: traces from clavis-java" "$(retry 60 found trace_found clavis-java)" found
check "Tempo: traces from clavis-python" "$(retry 60 found trace_found clavis-python)" found
check "Prometheus: metrics from clavis-java" "$(retry 60 found metric_found clavis/clavis-java)" found
check "Prometheus: metrics from clavis-python" "$(retry 60 found metric_found clavis-python)" found
check "Loki: logs from the running clavis-java pods" "$(retry 60 found log_found clavis-java)" found

exit "$fail"
