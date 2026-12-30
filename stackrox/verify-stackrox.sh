#!/usr/bin/env bash
# Prove the StackRox layer of the clavis supply chain on a live cluster.
#
# Central and the secured cluster:
#   1. Central, central-db, Scanner V4 (indexer, matcher, db), Sensor and
#      admission control are available                         -> available
#   2. Central runs offline (egress connectivityPolicy)         -> Offline
#   3. the cluster reports healthy to Central                   -> HEALTHY
# Who may run StackRox (admission-rhacs.yaml):
#   4. the `pipeline` ServiceAccount creates a Central          -> denied
#   5. a cluster admin creates one (control)                    -> admitted
# Policy as code:
#   6. the fixable-CVE build gate is accepted and fails builds  -> enforced
#   7. the trusted-signer policy is accepted and blocks deploys -> enforced
# Scan gate wiring, per build namespace:
#   8-9.  Secrets stackrox-roxctl-token and clavis-registry-auth exist and
#         have not expired (warns within 3 days of expiry)      -> current
#   10-11. ConfigMap stackrox-central-ca equals Central's CA    -> matches
# The gates themselves, through the same roxctl and token the pipelines use:
#   12. image check on an old UBI image (fixable CVEs), imported into the
#       internal registry as a temporary ImageStream; the clavis build-gate
#       policy must be the one that fails it                   -> fails
#   13. image check on SIGNED_IMAGE (optional)                  -> passes
# Admission in clavis-apps (server-side dry runs):
#   14. an image not signed by the Chains key                   -> denied
#   15. the same image with the break-glass annotation, from a cluster admin
#       outside clavis-release-admins, as a Deployment and as a
#       ReplicationController                                   -> denied
#   16. SIGNED_IMAGE, signed by the Chains key (optional)       -> admitted
# Delivery controllers (RHACS skips openshift-* and kube-system ServiceAccounts):
#   17-18. the unsigned image created as the clavis-delivery Argo CD
#          and Rollouts controllers                             -> rhacs
#   19. the same as the openshift-gitops Argo CD controller
#       (infrastructure/admission-apps-controllers.yaml)        -> vap
#   20. who RBAC lets read Secrets, exec, attach, port-forward, proxy or
#       mint tokens in clavis-delivery: only platform components, the
#       delivery controllers and clavis-release-admins
#       (Secret reads there yield controller tokens)            -> expected
#   21. clavis-delivery was applied, not created by a project request
#       (no openshift.io/requester annotation)                  -> applied
#   22. a pod in clavis-delivery as the argo-rollouts ServiceAccount,
#       from a cluster admin outside clavis-release-admins
#       (infrastructure/admission-delivery.yaml)                -> denied
#   23. an ephemeral container added to a clavis-apps pod by the same
#       cluster admin (admission-apps-controllers.yaml)          -> denied
# Checks 22 and 23 prove the policies work; a cluster admin can still edit or
# remove them and the clavis-release-admins Group.
#
# Usage: stackrox/verify-stackrox.sh
#   SIGNED_IMAGE=<registry/repo@sha256:...> enables checks 13 and 16.
#   Check 22 runs once argocd/ is applied and check 23 once a pod runs in
#   clavis-apps; until then each prints a SKIP line.
# Needs oc logged in as a cluster admin, roxctl matching Central, jq and curl.
# Writes only the temporary ImageStream for check 12, deleted on exit. The API
# token reaches roxctl alone, through that command's environment, and the admin
# password reaches curl through a config descriptor; neither is printed.
set -euo pipefail

NS=stackrox
BUILD_NAMESPACES=(clavis clavis-highside)
APPS_NS=clavis-apps
RUNNER="system:serviceaccount:clavis:pipeline"
REGISTRY=image-registry.openshift-image-registry.svc:5000
# ubi9/ubi-minimal 9.0.0 (2022): many fixable Important CVEs since. Imported
# into the internal registry, where every image the gate sees lives.
VULNERABLE_SOURCE="registry.access.redhat.com/ubi9/ubi-minimal@sha256:058913b247adb61e488c14ee8ab0f5c8022fd08dc945a9d900a02f32effde5c2"
PROBE_STREAM="clavis-gate-probe-$$"
UNSIGNED_IMAGE="registry.access.redhat.com/ubi10/ubi-minimal:10.3@sha256:e4afdd8e55559329964e4935c83bfe0dafe65dd3ece550c4e5f531127b6c31ae"
SIGNED_IMAGE=${SIGNED_IMAGE:-}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
for c in oc roxctl jq curl; do command -v "$c" >/dev/null || die "$c is required"; done
oc whoami >/dev/null || die "oc is not logged in"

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
skip() {  # <label> <reason>: a check whose subject does not exist yet; not a failure
  printf 'SKIP  %-58s (%s)\n' "$1" "$2"
}

work=$(mktemp -d)
pf_pid=""
cleanup() {
  [[ -z $pf_pid ]] || kill "$pf_pid" 2>/dev/null || true
  oc delete imagestream "$PROBE_STREAM" -n clavis --ignore-not-found >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 700 "$work"

echo "== Central and the secured cluster"
down=""
for d in central central-db scanner-v4-indexer scanner-v4-matcher scanner-v4-db sensor admission-control; do
  avail=$(oc get deploy "$d" -n "$NS" -o jsonpath='{.status.conditions[?(@.type=="Available")].status}' 2>/dev/null || true)
  [[ $avail == True ]] || down+=" $d"
done
check "StackRox deployments" "${down:+unavailable:$down}" ""
[[ -z $down ]] || { printf '      (fix the deployments above first)\n'; exit 1; }
check "Central egress" \
  "$(oc get central stackrox-central-services -n "$NS" -o jsonpath='{.spec.egress.connectivityPolicy}')" Offline

oc get secret central-tls -n "$NS" -o jsonpath='{.data.ca\.pem}' | base64 -d >"$work/ca.pem"
oc port-forward -n "$NS" svc/central :443 >"$work/pf.log" 2>&1 &
pf_pid=$!
port=""
for _ in $(seq 1 30); do
  port=$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\) .*/\1/p' "$work/pf.log" | head -1)
  [[ -n $port ]] && break
  sleep 1
done
[[ -n $port ]] || die "port-forward to Central did not start"
export ROX_ENDPOINT="127.0.0.1:$port" ROX_SERVER_NAME=central.stackrox.svc ROX_CA_CERT_FILE="$work/ca.pem"
# The scan gate's own credential: the CI-role token from the clavis Secret,
# kept in this shell (not exported) and handed to roxctl alone.
token_b64=$(oc get secret stackrox-roxctl-token -n clavis -o jsonpath='{.data.token}' 2>/dev/null || true)
[[ -n $token_b64 ]] || die "no stackrox-roxctl-token in clavis; run stackrox/bootstrap.sh"
rox_token=$(base64 -d <<<"$token_b64")
unset token_b64
rox() { ROX_API_TOKEN=$rox_token roxctl "$@"; }

# Cluster health needs more than the CI role grants: ask as admin.
admin_pw=$(oc get secret central-htpasswd -n "$NS" -o jsonpath='{.data.password}' | base64 -d)
admin_pw=${admin_pw//\\/\\\\}
admin_pw=${admin_pw//\"/\\\"}
health=$(curl -sS --cacert "$work/ca.pem" --connect-to "central.stackrox.svc:443:127.0.0.1:$port" \
    -K <(printf 'user = "admin:%s"\n' "$admin_pw") \
    https://central.stackrox.svc/v1/clusters |
  jq -r '[.clusters[]? | select(.name == "clavis-crc") | .healthStatus.overallHealthStatus] | first // "not registered"' || true)
check "cluster clavis-crc health" "$health" HEALTHY

echo "== who may run StackRox"
central_probe='apiVersion: platform.stackrox.io/v1alpha1
kind: Central
metadata: {name: probe, namespace: clavis}
spec: {}'
verdict() {  # <oc create args...>: admitted, denied or the error's last line
  local out
  if out=$(oc create --dry-run=server -o name -f - "$@" 2>&1); then echo admitted
  elif [[ $out == *"denied"* ]]; then echo denied
  else echo "$out" | tail -1; fi
}
check "pipeline SA creates a Central" \
  "$(printf '%s\n' "$central_probe" | verdict --as="$RUNNER")" denied
check "cluster admin creates a Central (control)" "$(printf '%s\n' "$central_probe" | verdict)" admitted

echo "== policy as code"
policy_state() {  # <SecurityPolicy name> <enforcement action>
  local p
  p=$(oc get securitypolicy "$1" -n "$NS" -o json 2>/dev/null) || { echo missing; return; }
  jq -r --arg a "$2" '
    if ([.status.conditions[]? | select(.type == "AcceptedByCentral") | .status] | first) != "True"
      then "not accepted"
    elif (.spec.disabled // false) then "disabled"
    elif ((.spec.enforcementActions // []) | index($a)) == null then "not enforced"
    else "enforced" end' <<<"$p"
}
check "fixable-CVE build gate" "$(policy_state clavis-fixable-cve-build-gate FAIL_BUILD_ENFORCEMENT)" enforced
check "trusted-signer deploy policy" "$(policy_state clavis-trusted-signer SCALE_TO_ZERO_ENFORCEMENT)" enforced

echo "== scan gate wiring"
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
soon=$(date -u -d '+3 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+3d +%Y-%m-%dT%H:%M:%SZ)
credentials() {  # <namespace>: current, or what is missing or expired
  local s exp bad=""
  for s in stackrox-roxctl-token clavis-registry-auth; do
    if ! exp=$(oc get secret "$s" -n "$1" -o jsonpath='{.metadata.annotations.clavis\.patterncatalyst\.io/expires}' 2>/dev/null); then
      bad+=" $s:missing"
    elif [[ -z $exp ]]; then
      bad+=" $s:no-expiry-recorded"
    elif [[ $exp < "$now" ]]; then
      bad+=" $s:expired-$exp"
    elif [[ $exp < "$soon" ]]; then
      printf 'WARN  %s/%s expires %s; re-run its script to rotate\n' "$1" "$s" "$exp" >&2
    fi
  done
  echo "${bad:-current}"
}
for ns in "${BUILD_NAMESPACES[@]}"; do
  check "$ns: scan-gate token and registry credential" "$(credentials "$ns")" current
done
for ns in "${BUILD_NAMESPACES[@]}"; do
  got=$(oc get configmap stackrox-central-ca -n "$ns" -o jsonpath='{.data.ca\.pem}' 2>/dev/null || true)
  check "$ns: ConfigMap stackrox-central-ca" \
    "$([[ -n $got && $got == "$(cat "$work/ca.pem")" ]] && echo matches || echo "missing or stale")" matches
done

echo "== the gates"
GATE_POLICY="clavis: fixable Important or Critical CVE"
gate() {  # <image>: passes, fails (the clavis build gate failed it) or the error
  local out
  if out=$(rox image check --image "$1" --namespace clavis --send-notifications=false --output table 2>&1); then echo passes
  elif [[ $out == *"failed policies found"* && $out == *"$GATE_POLICY"* ]]; then echo fails
  else echo "$out" | grep -v '^$' | tail -1; fi
}
oc import-image "$PROBE_STREAM:old" -n clavis --from="$VULNERABLE_SOURCE" --confirm >/dev/null ||
  die "could not import $VULNERABLE_SOURCE"
check "image check: old UBI image with fixable CVEs" \
  "$(gate "$REGISTRY/clavis/$PROBE_STREAM@${VULNERABLE_SOURCE#*@}")" fails
if [[ -n $SIGNED_IMAGE ]]; then
  check "image check: SIGNED_IMAGE" "$(gate "$SIGNED_IMAGE")" passes
fi

deploy_probe() {  # <image> [metadata extra]: a Deployment manifest in clavis-apps
  printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: probe, namespace: %s%s}\nspec:\n  replicas: 1\n  selector: {matchLabels: {app: probe}}\n  template:\n    metadata: {labels: {app: probe}}\n    spec: {containers: [{name: c, image: "%s", command: [sleep, "3600"]}]}\n' "$APPS_NS" "${2:-}" "$1"
}
admission() {  # <image>: admitted, denied (by the trusted-signer policy) or the error
  local out
  if out=$(deploy_probe "$1" | oc create --dry-run=server -o name -f - 2>&1); then echo admitted
  elif [[ $out == *"clavis: image not signed by the Chains key"* ]]; then echo denied
  else echo "$out" | grep -v '^$' | head -1; fi
}
check "$APPS_NS: image not signed by the Chains key" "$(admission "$UNSIGNED_IMAGE")" denied
# A cluster admin outside clavis-release-admins (impersonated) adds the
# break-glass annotation: admission-breakglass.yaml must refuse it.
BG_ANNOTATION='annotations: {admission.stackrox.io/break-glass: "true"}'
rc_probe() {  # <image>: a ReplicationController carrying break-glass on itself and its template
  printf 'apiVersion: v1\nkind: ReplicationController\nmetadata: {name: probe, namespace: %s, %s}\nspec:\n  replicas: 1\n  selector: {app: probe}\n  template:\n    metadata: {labels: {app: probe}, %s}\n    spec: {containers: [{name: c, image: "%s", command: [sleep, "3600"]}]}\n' "$APPS_NS" "$BG_ANNOTATION" "$BG_ANNOTATION" "$1"
}
breakglass() {  # reads a manifest on stdin: denied (by admission-breakglass.yaml) or what happened
  local out
  out=$(oc create --dry-run=server -o name -f - --as=clavis-breakglass-probe \
    --as-group=system:cluster-admins --as-group=system:authenticated 2>&1 || true)
  if [[ $out == *"only clavis-release-admins may set admission.stackrox.io/break-glass"* ]]; then echo denied
  else echo "${out:-admitted}" | head -1; fi
}
bg="$(deploy_probe "$UNSIGNED_IMAGE" ", $BG_ANNOTATION" | breakglass),$(rc_probe "$UNSIGNED_IMAGE" | breakglass)"
check "$APPS_NS: break-glass from outside clavis-release-admins" "$bg" "denied,denied"
if [[ -n $SIGNED_IMAGE ]]; then
  check "$APPS_NS: SIGNED_IMAGE" "$(admission "$SIGNED_IMAGE")" admitted
fi

# RHACS admission does not evaluate requests from ServiceAccounts in
# kube-system or openshift-* namespaces, so a check run as cluster-admin says
# nothing about what the delivery controllers can create. Impersonate them
# (system:masters holds RBAC constant): the clavis-delivery controllers must
# meet the signer policy, and an openshift-* controller must meet
# infrastructure/admission-apps-controllers.yaml.
controller_admission() {  # <username>: rhacs, vap, admitted or the error
  local out
  if out=$(deploy_probe "$UNSIGNED_IMAGE" | oc create --dry-run=server -o name -f - \
      --as="$1" --as-group=system:masters 2>&1); then echo admitted
  elif [[ $out == *"clavis: image not signed by the Chains key"* ]]; then echo rhacs
  elif [[ $out == *"openshift-* ServiceAccounts may not create or change"* ]]; then echo vap
  else echo "$out" | grep -v '^$' | head -1; fi
}
check "$APPS_NS: unsigned via clavis-delivery Argo CD" \
  "$(controller_admission system:serviceaccount:clavis-delivery:clavis-argocd-application-controller)" rhacs
check "$APPS_NS: unsigned via clavis-delivery Rollouts" \
  "$(controller_admission system:serviceaccount:clavis-delivery:argo-rollouts)" rhacs
check "$APPS_NS: unsigned via openshift-gitops Argo CD" \
  "$(controller_admission system:serviceaccount:openshift-gitops:openshift-gitops-argocd-application-controller)" vap

# clavis-delivery: the cluster-scoped argo-rollouts ServiceAccount can read every
# Secret, the Chains key included, so its tokens must stay out of reach.
DELIVERY_NS=clavis-delivery
# Effective access, not role names: admission cannot stop Secret reads (each
# ServiceAccount's dockercfg Secret holds its token), so whoever RBAC lets read
# Secrets, exec or proxy there must be a platform component (kube-system,
# openshift-*, the RHACS Sensor in stackrox), a delivery controller or a member
# of clavis-release-admins.
review_failed=""
# Without the Group every release-admin user reads as unexpected; say why.
release_admins=$(oc get group clavis-release-admins -o json | jq -c '.users // []') ||
  { release_admins='[]'; review_failed="group clavis-release-admins"; }
who_can() {  # <verb> <resource> [subresource]: the access review as JSON, or fail
  local out
  # oc warns that discovery does not list serviceaccounts/token, then evaluates
  # it anyway; drop only that warning.
  out=$(oc adm policy who-can "$1" "$2" ${3:+--subresource="$3"} -n "$DELIVERY_NS" -o json \
        2> >(grep -v "doesn't have a subresource 'serviceaccounts/token'" >&2)) || return 1
  jq -e '.kind == "ResourceAccessReviewResponse"' <<<"$out" >/dev/null || return 1
  printf '%s\n' "$out"
}
unexpected=""
for access in "get secrets" "create pods exec" "create pods attach" "create pods portforward" \
    "create pods proxy" "create services proxy" "create serviceaccounts token"; do
  read -r verb resource subresource <<<"$access"
  if ! review=$(who_can "$verb" "$resource" "$subresource"); then
    review_failed+="${review_failed:+; }$access"
    continue
  fi
  unexpected+=$(jq -r --argjson admins "$release_admins" '
    ((.users // [])[] | select(
       (. as $u | $admins | index($u)) or
       (startswith("system:serviceaccount:") | not) and startswith("system:") or
       test("^system:serviceaccount:(kube-system|openshift-[a-z0-9-]+|stackrox):") or
       test("^system:serviceaccount:clavis-delivery:(argo-rollouts|clavis-argocd-[a-z-]+)$")
       | not)),
    ((.groups // [])[] | select(IN("system:masters", "system:cluster-admins", "clavis-release-admins") | not))' <<<"$review")$'\n'
done
unexpected=$(printf '%s' "$unexpected" | sed '/^$/d' | sort -u | paste -sd, -)
# A failed review must not read as "nobody unexpected".
[[ -z $review_failed ]] || unexpected="lookup failed for: $review_failed"
check "$DELIVERY_NS: who can read Secrets, exec, proxy or mint tokens" "${unexpected:-expected}" expected
# A self-provisioner who creates clavis-delivery before bootstrap would be its
# admin, and the operator trusts the namespace by name: it must have been
# applied from infrastructure/namespaces.yaml, not requested as a project.
requester=$(oc get namespace "$DELIVERY_NS" -o jsonpath='{.metadata.annotations.openshift\.io/requester}')
check "$DELIVERY_NS: applied, not requested as a project" "${requester:-applied}" applied
admin_probe() {  # reads a manifest on stdin: denied (by an admission policy) or what happened
  local out
  out=$(oc "$@" --dry-run=server -o name --as=clavis-delivery-probe \
    --as-group=system:cluster-admins --as-group=system:authenticated 2>&1 || true)
  if [[ $out == *"clavis-delivery: only the GitOps operator"* || \
        $out == *"clavis-apps: only clavis-release-admins add ephemeral containers"* ]]; then echo denied
  else echo "${out:-admitted}" | head -1; fi
}
rollouts_sa=$(oc get serviceaccount argo-rollouts -n "$DELIVERY_NS" --ignore-not-found -o name)
if [[ -n $rollouts_sa ]]; then
  check "$DELIVERY_NS: pod as argo-rollouts from outside release admins" \
    "$(printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: probe, namespace: %s}\nspec: {serviceAccountName: argo-rollouts, containers: [{name: c, image: "%s", command: [sleep, "3600"]}]}\n' \
       "$DELIVERY_NS" "$UNSIGNED_IMAGE" | admin_probe create -f -)" denied
else
  skip "$DELIVERY_NS: pod as argo-rollouts from outside release admins" "argocd/ not applied yet"
fi
apps_pod=$(oc get pods -n "$APPS_NS" --field-selector=status.phase=Running -o name | head -1)
if [[ -n $apps_pod ]]; then
  check "$APPS_NS: ephemeral container from outside release admins" \
    "$(admin_probe patch -n "$APPS_NS" "$apps_pod" --subresource=ephemeralcontainers --type=strategic \
       -p "{\"spec\":{\"ephemeralContainers\":[{\"name\":\"probe\",\"image\":\"$UNSIGNED_IMAGE\"}]}}")" denied
else
  skip "$APPS_NS: ephemeral container from outside release admins" "no running pod in $APPS_NS"
fi

unset rox_token admin_pw
exit "$fail"
