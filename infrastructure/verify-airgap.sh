#!/usr/bin/env bash
# Prove the high-side air gap from inside the cluster.
#
# Network (probe pods running curl):
#   1. low side (clavis) reaches the public index        -> control, must PASS
#   2. high side (clavis-highside) reaches the mirror    -> must PASS
#   3. high side reaches the Kubernetes API              -> must PASS
#   4. high side reaches the public index                -> must be BLOCKED
#   5. low side reaches an external host on :6443        -> control, must PASS
#   6. high side reaches the same external host on :6443 -> must be BLOCKED
#   7. the mirror refuses an anonymous upload            -> must be REFUSED
# Identity (oc auth can-i as the high-side build SA, clavis-builder):
#   8. may create BuildRuns                              -> yes
#   9. may NOT delete NetworkPolicies                    -> no
#  10. may NOT patch NetworkPolicies                     -> no
#  11. may NOT exec into pods (would bypass the gate)    -> no
#
# Checks 5-6 prove the apiserver rule is scoped to the apiserver, not the port.
# The controls (1, 5) need outbound internet from the low side: pypi.org and
# portquiz.net, which answers HTTP on every TCP port. A 000 on checks 4 and 6
# counts as blocked only because 1, 2, 3 and 5 show DNS and routing work.
#
# Not covered: DNS tunnelling and registry pull-through (see the comments in
# networkpolicy-highside.yaml).
#
# Exits non-zero if any expectation fails. Needs `oc` logged in as an admin
# who may impersonate ServiceAccounts.
set -euo pipefail

# ubi10/ubi-minimal 10.3, pinned by digest (ships curl).
PROBE_IMAGE="registry.access.redhat.com/ubi10/ubi-minimal:10.3@sha256:e4afdd8e55559329964e4935c83bfe0dafe65dd3ece550c4e5f531127b6c31ae"
PUBLIC_URL="https://pypi.org/simple/"
MIRROR_URL="http://pypi-mirror.clavis-highside.svc:8080"
API_URL="https://kubernetes.default.svc/version"
EXTERNAL_6443="http://portquiz.net:6443/"
PROBE_LABEL="clavis.patterncatalyst.io/probe=airgap"
BUILDER="system:serviceaccount:clavis-highside:clavis-builder"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
oc whoami >/dev/null || die "oc is not logged in"
for ns in clavis clavis-highside; do
  oc get namespace "$ns" >/dev/null || die "namespace $ns is missing; apply infrastructure/ first"
done

cleanup() {
  oc delete pod -n clavis -l "$PROBE_LABEL" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  oc delete pod -n clavis-highside -l "$PROBE_LABEL" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

fail=0

# probe <namespace> <curl args...>: prints the HTTP status, 000 when curl
# cannot connect, or nothing when the probe pod never ran (which fails the check).
probe() {
  local ns=$1; shift
  oc -n "$ns" run "airgap-probe-$RANDOM" --image="$PROBE_IMAGE" --restart=Never \
    --labels="$PROBE_LABEL" --rm -i --quiet --command -- \
    curl -sS -o /dev/null -w '%{http_code}' --max-time 8 "$@" || true
}

# can_i <verb> <resource>: prints yes/no for the high-side build SA.
can_i() {
  oc auth can-i "$1" "$2" --as="$BUILDER" -n clavis-highside 2>/dev/null || true
}

check() {
  local label=$1 got=$2 want=$3
  if [[ "$got" =~ ^($want)$ ]]; then
    printf 'PASS  %-48s (%s)\n' "$label" "$got"
  else
    printf 'FAIL  %-48s (%s, wanted %s)\n' "$label" "${got:-no result}" "$want"
    fail=1
  fi
}

check "low side reaches pypi.org (control)"       "$(probe clavis "$PUBLIC_URL")"                '200'
check "high side reaches the in-cluster mirror"   "$(probe clavis-highside "$MIRROR_URL/simple/")" '200'
check "high side reaches the Kubernetes API"      "$(probe clavis-highside -k "$API_URL")"       '200|401|403'
check "high side blocked from pypi.org"           "$(probe clavis-highside "$PUBLIC_URL")"       '000'
check "low side reaches external :6443 (control)" "$(probe clavis "$EXTERNAL_6443")"             '200'
check "high side blocked from external :6443"     "$(probe clavis-highside "$EXTERNAL_6443")"    '000'
check "mirror refuses anonymous upload"           "$(probe clavis-highside -X POST -F ':action=file_upload' "$MIRROR_URL/")" '401|403'
check "builder SA may create BuildRuns"           "$(can_i create buildruns.shipwright.io)"      'yes'
check "builder SA may not delete NetworkPolicies" "$(can_i delete networkpolicies.networking.k8s.io)" 'no'
check "builder SA may not patch NetworkPolicies"  "$(can_i patch networkpolicies.networking.k8s.io)"  'no'
check "builder SA may not exec into pods"         "$(can_i create pods/exec)"                    'no'

exit "$fail"
