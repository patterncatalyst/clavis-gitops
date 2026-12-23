#!/usr/bin/env bash
# Prove the two tool-image admission policies with server-side dry runs.
#
# clavis-tool-images-recorded (infrastructure/admission-tool-images.yaml), in
# the clavis namespaces, as an identity that passes RBAC and the
# pipeline-definition policy, so only this policy can refuse:
#   1. a Pod with no clavis-tools image                          -> admitted
#   2. a Pod running clavis-tools/syft by tag                     -> denied
#   3. a Pod running an unrecorded clavis-tools digest            -> denied
#   4. a Pod with the tool in an init container                   -> denied
#   5. a Deployment running clavis-tools/syft by tag              -> denied
#   6. a Task step running clavis-tools/syft by tag               -> denied
#   7. a Task sidecar running it                                  -> denied
#   8. a Task stepTemplate naming it                              -> denied
#   9. a StepAction running it                                    -> denied
#  10. clavis-highside: a Pod running it by tag                   -> denied
#  11. namespace default (outside the binding): the same Pod      -> admitted
#  12. a Pod running each digest recorded in the ConfigMap        -> admitted
#      (skipped until tools/build-tools.sh has recorded one)
# clavis-tools-writers (tools/admission-tools.yaml), in clavis-tools, as a
# cluster admin who is not in clavis-release-admins:
#  13. update ConfigMap clavis-tool-images                        -> denied
#  14. create a Build                                             -> denied
#  15. create a BuildRun                                          -> denied
#  16. create any other ConfigMap                                 -> admitted
#  17. the same admin in clavis-release-admins updates the record -> admitted
#  18. ... and creates a Build                                    -> admitted
#  19. the namespace controller deletes the record                -> admitted
#  20. the Shipwright controller updates a BuildRun               -> admitted
#  21. the cluster admin updates the same BuildRun                -> denied
#      (20 and 21 are skipped until a BuildRun exists)
#
# A denial passes only with the exact message of the policy under test.
# Nothing is written. Needs `jq`, and `oc` logged in as an admin who may
# impersonate users, groups and ServiceAccounts. Exits 1 if a check fails.
set -euo pipefail

# shellcheck source=tools/common.sh
. "$(dirname "$0")/common.sh"   # NS, CM, REGISTRY, TOOLS
POLICIES=(clavis-tool-images-recorded clavis-tools-writers)
OTHER="registry.access.redhat.com/ubi10/ubi-minimal:10.3@sha256:e4afdd8e55559329964e4935c83bfe0dafe65dd3ece550c4e5f531127b6c31ae"
TAG="$REGISTRY/$NS/syft:latest"
UNRECORDED="$REGISTRY/$NS/syft@sha256:$(printf '0%.0s' {1..64})"
# Passes RBAC everywhere; only the policies decide.
ADMIN=(--as=clavis-verify-probe --as-group=system:cluster-admins --as-group=system:authenticated)
RELEASE_ADMIN=("${ADMIN[@]}" --as-group=clavis-release-admins)
SHIPWRIGHT=system:serviceaccount:openshift-pipelines:shipwright-build-controller
NS_CONTROLLER=system:serviceaccount:kube-system:namespace-controller

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v jq >/dev/null || die "jq is required"
oc whoami >/dev/null || die "oc is not logged in"
for p in "${POLICIES[@]}"; do
  if ! oc get validatingadmissionpolicy "$p" >/dev/null 2>&1 ||
     ! oc get validatingadmissionpolicybinding "$p" >/dev/null 2>&1; then
    die "policy or binding $p is missing; apply tools/ and infrastructure/ first"
  fi
done
data=$(oc get configmap "$CM" -n "$NS" -o json | jq -c '.data // {}') ||
  die "no ConfigMap $CM in $NS; apply tools/ first"

fail=0
check() {
  local label=$1 got=$2 want=$3
  if [[ "$got" == "$want" ]]; then
    printf 'PASS  %-58s (%s)\n' "$label" "${got%%:*}"
  else
    printf 'FAIL  %-58s (%s, wanted %s)\n' "$label" "${got:-no result}" "$want"
    fail=1
  fi
}
skip() { printf 'SKIP  %-58s (%s)\n' "$1" "$2"; }

# outcome <oc args...>: admitted, "denied: <message>" (by a clavis policy) or the
# error's last line.
outcome() {
  local out
  if out=$(oc "$@" 2>&1); then
    echo admitted
  elif [[ $out == *"ValidatingAdmissionPolicy 'clavis-"*"denied request: "* ]]; then
    out=${out##*denied request: }
    printf 'denied: %s\n' "${out%%$'\n'*}"
  else
    echo "$out" | tail -1
  fi
}
verdict() { outcome "$@" --dry-run=server; }
create() { local ns=$1 manifest=$2; shift 2; printf '%s\n' "$manifest" | verdict create -n "$ns" -o name -f - "$@"; }
m_tool() { printf 'denied: clavis-tools images must be a digest recorded in %s/%s (apply through tools/with-tool-images.sh); not recorded: %s' "$NS" "$CM" "$1"; }
m_write() { printf 'denied: only clavis-release-admins may %s in %s' "$1" "$NS"; }

SC='securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}'
pod() { # pod <image> [init image]
  local init=""
  [[ -z ${2-} ]] || init="initContainers: [{name: i, image: \"$2\", $SC}]"
  printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: probe-tool-image}\nspec: {%s%s containers: [{name: c, image: "%s", %s}]}\n' \
    "$init" "${init:+,}" "$1" "$SC"
}
deployment() {
  printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: probe-tool-image}\nspec: {selector: {matchLabels: {app: p}}, template: {metadata: {labels: {app: p}}, spec: {containers: [{name: c, image: "%s", %s}]}}}\n' "$1" "$SC"
}
task() { # task <spec body>
  printf 'apiVersion: tekton.dev/v1\nkind: Task\nmetadata: {name: probe-tool-image}\nspec: {%s}\n' "$1"
}

check "Pod with no clavis-tools image" "$(create clavis "$(pod "$OTHER")" "${RELEASE_ADMIN[@]}")" admitted
check "Pod running syft by tag" "$(create clavis "$(pod "$TAG")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "Pod running an unrecorded digest" "$(create clavis "$(pod "$UNRECORDED")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$UNRECORDED")"
check "Pod with the tool in an init container" "$(create clavis "$(pod "$OTHER" "$TAG")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "Deployment running syft by tag" "$(create clavis "$(deployment "$TAG")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "Task step running syft by tag" \
  "$(create clavis "$(task "steps: [{name: s, image: \"$TAG\", script: \"true\"}]")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "Task sidecar running syft by tag" \
  "$(create clavis "$(task "steps: [{name: s, image: \"$OTHER\", script: \"true\"}], sidecars: [{name: x, image: \"$TAG\"}]")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "Task stepTemplate naming syft by tag" \
  "$(create clavis "$(task "stepTemplate: {image: \"$TAG\"}, steps: [{name: s, script: \"true\"}]")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "StepAction running syft by tag" \
  "$(create clavis "$(printf 'apiVersion: tekton.dev/v1beta1\nkind: StepAction\nmetadata: {name: probe-tool-image}\nspec: {image: "%s", script: "true"}\n' "$TAG")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "clavis-highside: Pod running syft by tag" "$(create clavis-highside "$(pod "$TAG")" "${RELEASE_ADMIN[@]}")" "$(m_tool "$TAG")"
check "default (outside the binding): the same Pod" "$(create default "$(pod "$TAG")" "${RELEASE_ADMIN[@]}")" admitted

recorded=$(jq -r 'to_entries[] | select(.key | endswith("-commit") | not) | .value' <<<"$data")
if [[ -z $recorded ]]; then
  skip "Pod running a recorded digest" "nothing recorded yet; run tools/build-tools.sh"
else
  while IFS= read -r ref; do
    check "Pod running recorded ${ref##*/}" "$(create clavis "$(pod "$ref")" "${RELEASE_ADMIN[@]}")" admitted
  done <<<"$recorded"
fi

RECORD_PATCH='{"metadata":{"annotations":{"clavis.verify/probe":"yes"}}}'
BUILD="apiVersion: shipwright.io/v1beta1
kind: Build
metadata: {name: probe-tool-image}
spec: {source: {type: Git, git: {url: \"$GIT_URL\"}, contextDir: tools/syft},
  strategy: {name: $STRATEGY, kind: ClusterBuildStrategy}, output: {image: \"$REGISTRY/$NS/probe\"}}"
BUILDRUN="apiVersion: shipwright.io/v1beta1
kind: BuildRun
metadata: {name: probe-tool-image}
spec: {build: {name: probe-tool-image}}"
check "admin, not a release admin: update the record" \
  "$(verdict patch configmap "$CM" -n "$NS" --type=merge -p "$RECORD_PATCH" "${ADMIN[@]}")" "$(m_write "update the tool-image record")"
check "admin, not a release admin: create a Build" "$(create "$NS" "$BUILD" "${ADMIN[@]}")" "$(m_write "create a Build")"
check "admin, not a release admin: create a BuildRun" "$(create "$NS" "$BUILDRUN" "${ADMIN[@]}")" "$(m_write "create a BuildRun")"
check "admin, not a release admin: create another ConfigMap" \
  "$(create "$NS" "$(printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: probe-other}\n')" "${ADMIN[@]}")" admitted
check "release admin: update the record" \
  "$(verdict patch configmap "$CM" -n "$NS" --type=merge -p "$RECORD_PATCH" "${RELEASE_ADMIN[@]}")" admitted
check "release admin: create a Build" "$(create "$NS" "$BUILD" "${RELEASE_ADMIN[@]}")" admitted
check "namespace controller: delete the record" \
  "$(verdict delete configmap "$CM" -n "$NS" --as="$NS_CONTROLLER")" admitted

br=$(oc get buildrun -n "$NS" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
if [[ -z $br ]]; then
  skip "Shipwright controller: update a BuildRun" "no BuildRun yet; run tools/build-tools.sh"
  skip "admin, not a release admin: update a BuildRun" "no BuildRun yet"
else
  check "Shipwright controller: update a BuildRun" \
    "$(verdict label buildrun "$br" -n "$NS" clavis.verify/probe=yes --as="$SHIPWRIGHT")" admitted
  check "admin, not a release admin: update a BuildRun" \
    "$(verdict label buildrun "$br" -n "$NS" clavis.verify/probe=yes "${ADMIN[@]}")" "$(m_write "update a BuildRun")"
fi

exit "$fail"
