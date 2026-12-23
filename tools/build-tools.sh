#!/usr/bin/env bash
# Build the pipeline tool images (syft, oras, pypiserver) in-cluster with
# Shipwright, from tools/<name>/Containerfile at one commit of this repository,
# print the digest of each, and record it in ConfigMap clavis-tool-images.
# Nothing references the tags: with-tool-images.sh puts the recorded digests
# into the lanes' tasks and the PyPI mirror when they are applied.
#
# Usage: tools/build-tools.sh <commit-sha> [tool...]   (default: all three)
# The commit must be the one checked out here, so the Containerfiles you
# reviewed are the ones the cluster builds, and it must be pushed to the
# repository below.
# Needs oc logged in as a member of clavis-release-admins (tools/admission-tools.yaml),
# `oc apply -k tools/` done,
# the clavis-buildah ClusterBuildStrategy (clavis-java/shipwright/), git and jq.
set -euo pipefail

# shellcheck source=tools/common.sh
. "$(dirname "$0")/common.sh"   # NS, CM, REGISTRY, GIT_URL, STRATEGY, TOOL_LABEL, TOOLS
SA="tools-builder"
TIMEOUT_SECONDS=1200

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
for c in oc jq git; do command -v "$c" >/dev/null || die "$c is required"; done
oc whoami >/dev/null || die "oc is not logged in"

rev=${1:-}
[[ $rev =~ ^[0-9a-f]{40}$ ]] || die "usage: $0 <40-hex commit sha> [tool...]"
shift
here=$(git -C "$(dirname "$0")" rev-parse HEAD)
[[ $here == "$rev" ]] || die "checked-out commit is $here, not $rev; build what you reviewed"
git -C "$(dirname "$0")" diff --quiet HEAD -- . || die "tools/ has uncommitted changes; commit and push them first"
tools=("${TOOLS[@]}")
if [[ $# -gt 0 ]]; then
  for t in "$@"; do
    [[ " ${TOOLS[*]} " == *" $t "* ]] || die "unknown tool '$t' (one of: ${TOOLS[*]})"
  done
  tools=("$@")
fi
oc get serviceaccount "$SA" -n "$NS" >/dev/null 2>&1 || die "run oc apply -k tools/ first"
# Read the record now, so a missing one stops the run before any build.
current=$(oc get configmap "$CM" -n "$NS" -o json | jq -c '.data // {}') ||
  die "no ConfigMap $CM in $NS; run oc apply -k tools/ first"
echo "building ${tools[*]} from $GIT_URL at $rev"

runs=()   # BuildRun names, in the same order as tools
for t in "${tools[@]}"; do
  name=$(jq -n --arg t "$t" --arg url "$GIT_URL" --arg rev "$rev" --arg sa "$SA" \
      --arg strategy "$STRATEGY" --arg label "$TOOL_LABEL" \
      --arg out "$REGISTRY/$NS/$t:${rev:0:12}" '
    {apiVersion: "shipwright.io/v1beta1", kind: "BuildRun",
     metadata: {generateName: "\($t)-", labels: {($label): $t}},
     spec: {serviceAccount: $sa,
       build: {spec: {
         source: {type: "Git", git: {url: $url, revision: $rev}, contextDir: "tools/\($t)"},
         strategy: {name: $strategy, kind: "ClusterBuildStrategy"},
         paramValues: [{name: "dockerfile", value: "Containerfile"}],
         output: {image: $out}, timeout: "20m"}}}}' |
    oc create -n "$NS" -f - -o jsonpath='{.metadata.name}')
  runs+=("$name")
  echo "buildrun/$name ($t)"
done

# Poll until every BuildRun has finished, success or failure, so a fast failure
# (a checksum mismatch after a version bump) returns at once.
status() {  # <buildrun>: True, False or Unknown
  local s
  s=$(oc get buildrun "$1" -n "$NS" -o jsonpath='{.status.conditions[?(@.type=="Succeeded")].status}')
  echo "${s:-Unknown}"
}
deadline=$((SECONDS + TIMEOUT_SECONDS))
while :; do
  pending=0
  for r in "${runs[@]}"; do [[ $(status "$r") == Unknown ]] && pending=1; done
  [[ $pending == 0 ]] && break
  [[ $SECONDS -lt $deadline ]] || die "timed out after ${TIMEOUT_SECONDS}s"
  sleep 10
done

fail=0
built=()   # "<tool><TAB><ref>" for each tool that succeeded (bash 3.2: no associative arrays)
for i in "${!tools[@]}"; do
  t=${tools[$i]} r=${runs[$i]}
  br=$(oc get buildrun "$r" -n "$NS" -o json)
  if [[ $(jq -r '.status.conditions[]? | select(.type == "Succeeded") | .status' <<<"$br") != True ]]; then
    printf 'FAIL  %-11s %s\n' "$t" "$(jq -r '.status.conditions[]? | select(.type == "Succeeded") | .message' <<<"$br")"
    fail=1
    continue
  fi
  digest=$(jq -r '.status.output.digest // empty' <<<"$br")
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { printf 'FAIL  %-11s no digest\n' "$t"; fail=1; continue; }
  printf 'OK    %-11s %s/%s/%s@%s\n' "$t" "$REGISTRY" "$NS" "$t" "$digest"
  built+=("$t"$'\t'"$REGISTRY/$NS/$t@$digest")
done

# Record what was built, for with-tool-images.sh. Only tools that succeeded are
# written; a failed tool keeps its previous digest, if any. A replaced digest
# moves to <tool>-previous, which the admission policy still accepts, so a pod
# of the old digest that restarts before the re-apply is not refused.
if [[ ${#built[@]} -gt 0 ]]; then
  patch=$(printf '%s\n' "${built[@]}" |
    jq -Rn --arg rev "$rev" --argjson cur "$current" --arg prefix "$REGISTRY/$NS/" '
      [inputs | split("\t") | .[0] as $t | .[1] as $ref |
        {($t): $ref, ($t + "-commit"): $rev} +
        (if ($cur[$t] // "") != $ref and (($cur[$t] // "") | startswith($prefix + $t + "@")) and (($cur[$t] // "") | test("@sha256:[0-9a-f]{64}$"))
         then {($t + "-previous"): $cur[$t]} else {} end)]
      | add | {data: .}')
  # The ConfigMap ships (empty) with `oc apply -k tools/`.
  oc patch configmap "$CM" -n "$NS" --type merge -p "$patch" >/dev/null
  echo "recorded in configmap/$CM: $(printf '%s\n' "${built[@]}" | cut -f1 | tr '\n' ' ')"
fi
exit "$fail"
