#!/usr/bin/env bash
# Prove admission-pipelines.yaml and the resolver settings in tektonconfig.yaml.
#
# Release admins (the Group created at install time, see README.md):
#   1. clavis-release-admins exists and has members (equals RELEASE_ADMINS if set)
# Definitions in clavis, as the `pipeline` ServiceAccount every run uses (it holds
# ClusterRole edit there), and as other identities:
#   2. pipeline SA changes the gated Pipeline's spec          -> denied
#   3. pipeline SA creates a Task                             -> denied
#   4. pipeline SA creates a StepAction                       -> denied
#   5. pipeline SA creates a Shipwright Build                 -> denied
#   6. pipeline SA deletes a gate Task                        -> denied
#   7. pipeline SA adds a finalizer to the Pipeline           -> denied
#   8. pipeline SA adds an owner reference to the Pipeline    -> denied
#   9. pipeline SA adds a label (metadata only)               -> admitted
#  10. the same SA in clavis-release-admins changes the spec  -> admitted
#  11. the namespace controller deletes a gate Task           -> admitted
# Reserved names, as the current admin in namespace default:
#  12. a Pipeline named clavis-java-build                     -> denied
#  13. a Pipeline with any other name                         -> admitted (control)
# PipelineRuns:
#  14. default: inline spec, named clavis-java-build          -> denied
#  15. default: inline spec, generateName clavis-java-build-  -> denied
#  16. default: the same as tekton.dev/v1beta1                -> denied
#  17. clavis: inline spec, named clavis-java-build           -> denied
#  18. clavis: cluster resolver, generateName clavis-java-... -> denied
#  19. default: any name, resolves a Pipeline from clavis     -> denied
#  20. default: any name, resolves from its own namespace     -> admitted (control)
#  21. default: sets label tekton.dev/pipeline=clavis-...     -> denied
#  22. clavis: by name, but sets a different pipeline label   -> denied
#  23. clavis: scan gate pointed at another Central           -> denied
#  24. clavis: pushes to another namespace's repository       -> denied
#  25. clavis: overrides the pod template                     -> denied
#  26. clavis: overrides a task's spec (taskRunSpecs)         -> denied
#  27. clavis: hands the run to another controller (managedBy) -> denied
#  28. clavis: runs as another ServiceAccount                 -> denied
#  29. clavis: pipelineRef clavis-java-build by name          -> admitted
#  30. clavis-highside: a clavis-* run left on the default SA -> denied
#  31. clavis-highside: the same run as clavis-builder        -> admitted
#  32. default: another tenant's own label and pipeline       -> admitted (control)
#  33. default: inline spec, unrelated name                   -> admitted (control)
#  34. pipeline SA relabels an existing run (a real, pending
#      PipelineRun created and deleted by this script)        -> denied
# Remote resolution (live settings):
#  35. git, hub, bundles and http resolvers                   -> off
#  36. the cluster resolver's blocked namespaces              -> clavis, clavis-highside
#
# A denial passes only when the rule under test produced it: the check compares
# the exact message of the first validation that failed.
# Everything except check 34 is a server-side dry run that writes nothing.
# Needs `jq`, and `oc` logged in as an admin who may impersonate ServiceAccounts
# and groups. Exits non-zero if any expectation fails.
set -euo pipefail

PIPELINE=${PIPELINE:-clavis-java-build}
CENTRAL=central.stackrox.svc:443
RUNNER="system:serviceaccount:clavis:pipeline"
NS_CONTROLLER="system:serviceaccount:kube-system:namespace-controller"
POLICIES=(clavis-build-definitions clavis-reserved-pipeline-names clavis-pipelinerun-identity)
IMAGE="registry.access.redhat.com/ubi10/ubi-minimal:10.3@sha256:e4afdd8e55559329964e4935c83bfe0dafe65dd3ece550c4e5f531127b6c31ae"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v jq >/dev/null || die "jq is required"
oc whoami >/dev/null || die "oc is not logged in"
for p in "${POLICIES[@]}"; do
  oc get validatingadmissionpolicy "$p" >/dev/null 2>&1 &&
    oc get validatingadmissionpolicybinding "$p" >/dev/null 2>&1 ||
    die "policy or binding $p is missing; apply infrastructure/ first"
done
for o in "pipeline/$PIPELINE" task/clavis-scan-gate; do
  oc get "$o" -n clavis >/dev/null 2>&1 || die "$o is missing from clavis; apply the clavis-java tekton/ first"
done

# The pending probe run carries a label unique to this invocation, so cleanup
# finds it even when an interrupt lands before its name is known.
PROBE_ID="verify-$$-$RANDOM"
cleanup() { oc delete pipelinerun -n clavis -l "clavis.verify/probe=$PROBE_ID" --ignore-not-found >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail=0
check() {
  local label=$1 got=$2 want=$3
  if [[ "$got" == "$want" ]]; then
    printf 'PASS  %-54s (%s)\n' "$label" "${got%%:*}"
  else
    printf 'FAIL  %-54s (%s, wanted %s)\n' "$label" "${got:-no result}" "$want"
    fail=1
  fi
}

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
denied() { printf 'denied: %s' "$1"; }

# The messages admission-pipelines.yaml returns, one per rule.
m_def() { denied "only clavis-release-admins or Argo CD may $1 a $2 in a clavis build namespace"; }
M_RESERVED=$(denied "Pipeline names starting with clavis- are reserved for the clavis build namespaces")
M_NS=$(denied "a PipelineRun of a clavis-* pipeline must run in a clavis build namespace")
M_REF=$(denied "a PipelineRun of a clavis-* pipeline must reference the Pipeline by name: no inline pipelineSpec, no resolver")
M_LABEL=$(denied "a PipelineRun may not set the tekton.dev/pipeline label to anything but its pipelineRef name")
M_CENTRAL=$(denied "the scan gate of a clavis-* pipeline must use the cluster's Central, $CENTRAL")
M_REGISTRY=$(denied "a clavis-* pipeline pushes only to its own namespace in the internal registry")
M_OVERRIDE=$(denied "a PipelineRun of a clavis-* pipeline may not override the pod template or per-task specs, or hand the run to another controller (managedBy)")
M_RESOLVE=$(denied "a PipelineRun may not resolve a Pipeline from a clavis build namespace")
M_SA=$(denied "a PipelineRun of a clavis-* pipeline runs as its lane's build identity (pipeline in clavis, clavis-builder in clavis-highside)")
M_RELABEL=$(denied "only the Tekton controller may change a PipelineRun's tekton.dev/pipeline label")
verdict() { outcome "$@" --dry-run=server; }
create() { local ns=$1 manifest=$2; shift 2; printf '%s\n' "$manifest" | verdict create -n "$ns" -o name -f - "$@"; }

STEP="{name: s, image: \"$IMAGE\", script: \"true\"}"
TASK="apiVersion: tekton.dev/v1
kind: Task
metadata: {name: probe-task}
spec: {steps: [$STEP]}"
STEPACTION="apiVersion: tekton.dev/v1beta1
kind: StepAction
metadata: {name: probe-step}
spec: {image: \"$IMAGE\", script: \"true\"}"
BUILD='apiVersion: shipwright.io/v1beta1
kind: Build
metadata: {name: probe-build}
spec:
  source: {type: Git, git: {url: "https://github.com/patterncatalyst/clavis-java"}}
  strategy: {kind: ClusterBuildStrategy, name: buildah}
  output: {image: "image-registry.openshift-image-registry.svc:5000/clavis/probe"}'
pipeline_named() {
  printf 'apiVersion: tekton.dev/v1\nkind: Pipeline\nmetadata: {name: %s}\nspec: {tasks: [{name: t, taskSpec: {steps: [%s]}}]}\n' "$1" "$STEP"
}
INLINE="spec: {pipelineSpec: {tasks: [{name: scan-gate, taskSpec: {steps: [$STEP]}}]}}"
run_manifest() {  # <metadata yaml> <spec yaml> [apiVersion]
  printf 'apiVersion: %s\nkind: PipelineRun\nmetadata: %s\n%s\n' "${3:-tekton.dev/v1}" "$1" "$2"
}
# A run of the gated pipeline with valid inputs; extra spec fields are appended.
gated_spec() {
  printf 'spec: {pipelineRef: {name: %s}, params: [{name: git-revision, value: main}, {name: central-endpoint, value: "%s"}%s], workspaces: [{name: sbom, emptyDir: {}}]%s}' \
    "$PIPELINE" "${2:-$CENTRAL}" "${3:-}" "${1:-}"
}
GATED_META="{generateName: $PIPELINE-run-}"
cluster_ref() {  # <namespace>: a pipelineRef through the cluster resolver
  printf 'spec: {pipelineRef: {resolver: cluster, params: [{name: kind, value: pipeline}, {name: name, value: %s}, {name: namespace, value: %s}]}}' "$PIPELINE" "$1"
}

echo "== release admins"
members=$(oc get group clavis-release-admins -o json 2>/dev/null | jq -r '(.users // []) | sort | join(" ")') || members=""
if [[ -z $members ]]; then
  got="missing or empty"
elif [[ -n ${RELEASE_ADMINS:-} ]]; then
  # shellcheck disable=SC2086  # split the space-separated list on purpose
  want=$(printf '%s\n' $RELEASE_ADMINS | sort | tr '\n' ' ' | sed 's/ $//')
  [[ $members == "$want" ]] && got=matches || got="members differ from RELEASE_ADMINS"
else
  got="has members"
fi
check "clavis-release-admins Group" "$got" "$([[ -n ${RELEASE_ADMINS:-} ]] && echo matches || echo 'has members')"
[[ -z $members ]] || echo "      members: $members"

echo "== definitions in clavis"
check "pipeline SA changes the Pipeline spec" \
  "$(verdict patch pipeline "$PIPELINE" -n clavis --as="$RUNNER" --type=merge -p '{"spec":{"description":"changed"}}')" "$(m_def update Pipeline)"
check "pipeline SA creates a Task" "$(create clavis "$TASK" --as="$RUNNER")" "$(m_def create Task)"
check "pipeline SA creates a StepAction" "$(create clavis "$STEPACTION" --as="$RUNNER")" "$(m_def create StepAction)"
check "pipeline SA creates a Build" "$(create clavis "$BUILD" --as="$RUNNER")" "$(m_def create Build)"
check "pipeline SA deletes a gate Task" \
  "$(verdict delete task clavis-scan-gate -n clavis --as="$RUNNER")" "$(m_def delete Task)"
check "pipeline SA adds a finalizer" \
  "$(verdict patch pipeline "$PIPELINE" -n clavis --as="$RUNNER" --type=merge -p '{"metadata":{"finalizers":["example.com/hold"]}}')" "$(m_def update Pipeline)"
check "pipeline SA adds an owner reference" \
  "$(verdict patch pipeline "$PIPELINE" -n clavis --as="$RUNNER" --type=merge \
      -p '{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"x","uid":"00000000-0000-0000-0000-000000000000"}]}}')" "$(m_def update Pipeline)"
check "pipeline SA adds a label (metadata only)" \
  "$(verdict label pipeline "$PIPELINE" -n clavis --as="$RUNNER" probe=yes)" admitted
check "release admin changes the Pipeline spec" \
  "$(verdict patch pipeline "$PIPELINE" -n clavis --as="$RUNNER" --as-group=clavis-release-admins \
      --as-group=system:authenticated --type=merge -p '{"spec":{"description":"changed"}}')" admitted
check "namespace controller deletes a gate Task" \
  "$(verdict delete task clavis-scan-gate -n clavis --as="$NS_CONTROLLER")" admitted

echo "== reserved names outside the clavis namespaces"
check "Pipeline named $PIPELINE in default" "$(create default "$(pipeline_named "$PIPELINE")")" "$M_RESERVED"
check "Pipeline with another name in default" "$(create default "$(pipeline_named probe-pipeline)")" admitted

echo "== PipelineRuns"
check "default: inline spec named $PIPELINE" \
  "$(create default "$(run_manifest "{name: $PIPELINE}" "$INLINE")")" "$M_NS"
check "default: inline spec, generateName $PIPELINE-" \
  "$(create default "$(run_manifest "{generateName: $PIPELINE-}" "$INLINE")")" "$M_NS"
check "default: the same as tekton.dev/v1beta1" \
  "$(create default "$(run_manifest "{generateName: $PIPELINE-}" "$INLINE" tekton.dev/v1beta1)")" "$M_NS"
check "clavis: inline spec named $PIPELINE" \
  "$(create clavis "$(run_manifest "{name: $PIPELINE}" "$INLINE")")" "$M_REF"
check "clavis: cluster resolver, generateName $PIPELINE-" \
  "$(create clavis "$(run_manifest "{generateName: $PIPELINE-}" \
      "spec: {pipelineRef: {resolver: cluster, params: [{name: kind, value: pipeline}, {name: name, value: $PIPELINE}, {name: namespace, value: clavis}]}}")")" "$M_REF"
check "default: any name, resolves a Pipeline from clavis" \
  "$(create default "$(run_manifest "{name: probe-run}" "$(cluster_ref clavis)")")" "$M_RESOLVE"
check "default: any name, resolves from its own namespace (control)" \
  "$(create default "$(run_manifest "{name: probe-run}" "$(cluster_ref default)")")" admitted
check "default: sets label tekton.dev/pipeline=$PIPELINE" \
  "$(create default "$(run_manifest "{name: probe-run, labels: {tekton.dev/pipeline: $PIPELINE}}" \
      "spec: {pipelineRef: {name: probe-pipeline}}")")" "$M_NS"
check "clavis: by name, sets a different pipeline label" \
  "$(create clavis "$(run_manifest "{generateName: $PIPELINE-run-, labels: {tekton.dev/pipeline: other}}" "$(gated_spec)")")" "$M_LABEL"
check "clavis: scan gate pointed at another Central" \
  "$(create clavis "$(run_manifest "$GATED_META" "$(gated_spec "" central.example.com:443)")")" "$M_CENTRAL"
check "clavis: pushes to another namespace's repository" \
  "$(create clavis "$(run_manifest "$GATED_META" "$(gated_spec "" "" \
      ', {name: image-repository, value: "image-registry.openshift-image-registry.svc:5000/default/x"}')")")" "$M_REGISTRY"
check "clavis: overrides the pod template" \
  "$(create clavis "$(run_manifest "$GATED_META" "$(gated_spec \
      ', taskRunTemplate: {podTemplate: {hostAliases: [{ip: "10.0.0.1", hostnames: ["central.stackrox.svc"]}]}}')")")" "$M_OVERRIDE"
check "clavis: overrides a task's spec (taskRunSpecs)" \
  "$(create clavis "$(run_manifest "$GATED_META" "$(gated_spec \
      ', taskRunSpecs: [{pipelineTaskName: scan-gate, serviceAccountName: default}]')")")" "$M_OVERRIDE"
check "clavis: hands the run to another controller" \
  "$(create clavis "$(run_manifest "$GATED_META" "$(gated_spec ', managedBy: example.com/controller')")")" "$M_OVERRIDE"
check "clavis: runs as another ServiceAccount" \
  "$(create clavis "$(run_manifest "$GATED_META" "$(gated_spec ', taskRunTemplate: {serviceAccountName: default}')")")" "$M_SA"
check "clavis: pipelineRef $PIPELINE by name" \
  "$(create clavis "$(run_manifest "$GATED_META" "$(gated_spec)")")" admitted
HIGH_SPEC="spec: {pipelineRef: {name: clavis-python}, params: [{name: central-endpoint, value: \"$CENTRAL\"}], workspaces: [{name: sbom, emptyDir: {}}]%s}"
# shellcheck disable=SC2059  # HIGH_SPEC is the format on purpose
check "clavis-highside: run left on the default ServiceAccount" \
  "$(create clavis-highside "$(run_manifest "{generateName: clavis-python-run-}" "$(printf "$HIGH_SPEC" "")")")" "$M_SA"
# shellcheck disable=SC2059
check "clavis-highside: the same run as clavis-builder" \
  "$(create clavis-highside "$(run_manifest "{generateName: clavis-python-run-}" \
      "$(printf "$HIGH_SPEC" ", taskRunTemplate: {serviceAccountName: clavis-builder}")")")" admitted
check "default: another tenant's own label (control)" \
  "$(create default "$(run_manifest "{name: probe-run, labels: {tekton.dev/pipeline: tenant-pipeline}}" \
      "spec: {pipelineRef: {name: tenant-pipeline}}")")" admitted
check "default: inline spec, unrelated name (control)" \
  "$(create default "$(run_manifest "{name: probe-run}" "$INLINE")")" admitted

# A real PipelineRun, held pending so nothing runs, to test the UPDATE rule.
probe_run=$(run_manifest "{generateName: $PIPELINE-run-, labels: {clavis.verify/probe: $PROBE_ID}}" \
    "$(gated_spec ', status: PipelineRunPending')" |
  oc create -n clavis -o jsonpath='{.metadata.name}' -f -) || die "could not create the pending probe PipelineRun"
check "pipeline SA relabels an existing run" \
  "$(outcome label pipelinerun "$probe_run" -n clavis --as="$RUNNER" --overwrite tekton.dev/pipeline=other)" "$M_RELABEL"

echo "== remote resolution"
flags=$(oc get configmap resolvers-feature-flags -n openshift-pipelines -o json | jq -r '
  [.data["enable-git-resolver"], .data["enable-hub-resolver"],
   .data["enable-bundles-resolver"], .data["enable-http-resolver"]]
  | if all(. == "false") then "off" else "on: " + (map(. // "unset") | join(",")) end')
check "git, hub, bundles and http resolvers" "$flags" off
blocked=$(oc get configmap cluster-resolver-config -n openshift-pipelines -o json | jq -r '
  (.data["blocked-namespaces"] // "") | split(",") | map(gsub("^ +| +$"; ""))
  | if (index("clavis") != null and index("clavis-highside") != null)
    then "clavis, clavis-highside" else "blocks: " + join(",") end')
check "cluster resolver blocks the clavis namespaces" "$blocked" "clavis, clavis-highside"

exit "$fail"
