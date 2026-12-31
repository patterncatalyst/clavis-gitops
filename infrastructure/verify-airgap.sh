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
#   8. low side reaches the high-side mirror             -> must be BLOCKED
# Identity (oc auth can-i as the high-side build SA, clavis-builder):
#   9. may create BuildRuns                              -> yes
#  10. may NOT delete NetworkPolicies                    -> no
#  11. may NOT patch NetworkPolicies                     -> no
#  12. may NOT exec into pods (would bypass the gate)    -> no
#  13. may pull the verified inputs in clavis-transfer   -> yes
#  14. may NOT push to clavis-transfer (would replace
#      the source bundle or a base image)                -> no
# Admission (server-side dry runs against admission-highside.yaml):
#  15. a BuildRun that only names the Build              -> admitted
#  16. a BuildRun overriding approved-base-images        -> denied
#  17. a Build using a strategy other than buildah-airgap -> denied
# Pre-flight: the egress policy's apiserver ipBlock equals the live apiserver
# endpoints, so a cluster other than CRC fails loudly instead of half-working.
#
# Checks 5-6 prove the apiserver rule is scoped to the apiserver, not the port.
# The controls (1, 5) need outbound internet from the low side: pypi.org and
# portquiz.net, which answers HTTP on every TCP port. A 000 on checks 4 and 6
# counts as blocked only because 1, 2, 3 and 5 show DNS and routing work.
#
# Not covered: DNS tunnelling, and a real build (see the comments in
# networkpolicy-highside.yaml and the base-image gate in clavis-python).
#
# Exits non-zero if any expectation fails. Needs `jq` and `oc` logged in as an
# admin who may impersonate ServiceAccounts. Assumes IPv4 apiserver endpoints.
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
command -v jq >/dev/null || die "jq is required"
oc whoami >/dev/null || die "oc is not logged in"
for ns in clavis clavis-highside clavis-transfer; do
  oc get namespace "$ns" >/dev/null || die "namespace $ns is missing; apply infrastructure/ first"
done

# The apiserver rule names IPs; they must match this cluster's endpoints.
want_cidrs=$(oc get endpointslice -n default -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{range .items[*].endpoints[*].addresses[*]}{@}/32{"\n"}{end}' | sort -u)
have_cidrs=$(oc get networkpolicy deny-egress-except-internal -n clavis-highside -o json |
  jq -r '.spec.egress[] | select(any(.ports[]?; .port == 6443)) | .to[]?.ipBlock.cidr' | sort -u)
[[ -n "$want_cidrs" && "$want_cidrs" == "$have_cidrs" ]] ||
  die "apiserver ipBlock in networkpolicy-highside.yaml ($(echo $have_cidrs)) does not match the live endpoints ($(echo $want_cidrs))"

cleanup() {
  oc delete pod -n clavis -l "$PROBE_LABEL" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  oc delete pod -n clavis-highside -l "$PROBE_LABEL" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT    # exit runs the EXIT trap; a bare INT trap would carry on
trap 'exit 143' TERM

fail=0

# probe <namespace> <curl args...>: prints the HTTP status, 000 when curl
# cannot connect, or nothing when the probe pod never ran (which fails the check).
# `oc run --rm -i` can replay the pod's output when it re-attaches, so curl
# ends the status code with a newline and only the last line counts.
probe() {
  local ns=$1; shift
  { oc -n "$ns" run "airgap-probe-$RANDOM" --image="$PROBE_IMAGE" --restart=Never \
      --labels="$PROBE_LABEL" --rm -i --quiet --command -- \
      curl -sS -o /dev/null -w '%{http_code}\n' --max-time 8 "$@" || true; } | tail -n 1
}

# yes_no: read `oc auth can-i` output (stdout and stderr) and print yes or no,
# or the last line when there is neither, so an error shows in the FAIL line.
yes_no() {
  local out
  out=$(cat)
  grep -xE 'yes|no' <<<"$out" || tail -n 1 <<<"$out"
}
# can_i <verb> <resource> [namespace]: yes/no for the high-side build SA.
can_i() {
  { oc auth can-i "$1" "$2" --as="$BUILDER" -n "${3:-clavis-highside}" 2>&1 || true; } | yes_no
}
# can_i_layers <verb> <namespace>: image pull (get) or push (update) rights.
can_i_layers() {
  { oc auth can-i "$1" imagestreams.image.openshift.io --subresource=layers \
      --as="$BUILDER" -n "$2" 2>&1 || true; } | yes_no
}

# admit <as-user|-> <manifest>: prints admitted, denied (by a clavis policy) or
# the error, from a server-side dry run that writes nothing.
admit() {
  local as=() out
  [[ $1 == - ]] || as=(--as="$1")
  # ${as[@]+...} keeps an empty array legal under set -u on bash 3.2 (macOS).
  if out=$(printf '%s\n' "$2" | oc create --dry-run=server -n clavis-highside ${as[@]+"${as[@]}"} -o name -f - 2>&1); then
    echo admitted
  elif [[ $out == *"ValidatingAdmissionPolicy 'clavis-highside-"* ]]; then
    echo denied
  else
    echo "$out" | tail -1
  fi
}

BUILDRUN='apiVersion: shipwright.io/v1beta1
kind: BuildRun
metadata: {generateName: airgap-probe-}
spec:
  build: {name: clavis-python}
  serviceAccount: clavis-builder'
OVERRIDE="$BUILDRUN
  paramValues: [{name: approved-base-images, value: quay.io/evil/x@sha256:$(printf '0%.0s' {1..64})}]"
UNGATED='apiVersion: shipwright.io/v1beta1
kind: Build
metadata: {name: airgap-probe-ungated}
spec:
  source: {type: Git, git: {url: https://git.internal.example/x.git}}
  strategy: {kind: ClusterBuildStrategy, name: buildah}
  output: {image: registry.internal.example/x}'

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
check "low side blocked from the high-side mirror" "$(probe clavis "$MIRROR_URL/simple/")"       '000'
check "builder SA may create BuildRuns"           "$(can_i create buildruns.shipwright.io)"      'yes'
check "builder SA may not delete NetworkPolicies" "$(can_i delete networkpolicies.networking.k8s.io)" 'no'
check "builder SA may not patch NetworkPolicies"  "$(can_i patch networkpolicies.networking.k8s.io)"  'no'
check "builder SA may not exec into pods"         "$(can_i create pods/exec)"                    'no'
check "builder SA may pull from clavis-transfer"  "$(can_i_layers get clavis-transfer)"         'yes'
check "builder SA may not push to clavis-transfer" "$(can_i_layers update clavis-transfer)"      'no'
check "plain BuildRun is admitted"                "$(admit "$BUILDER" "$BUILDRUN")"              'admitted'
check "BuildRun overriding the base list denied"  "$(admit "$BUILDER" "$OVERRIDE")"              'denied'
check "Build with an ungated strategy denied"     "$(admit - "$UNGATED")"                        'denied'

exit "$fail"
