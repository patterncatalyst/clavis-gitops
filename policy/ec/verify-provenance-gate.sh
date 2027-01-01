#!/usr/bin/env bash
# Prove the Conforma provenance rules on the live cluster.
#
#   policy/ec/verify-provenance-gate.sh
#
#   1. the newest signed clavis-java digest passes ec       -> pass
#   2. the newest signed clavis-python digest passes ec     -> pass
#   3. an unsigned image fails ec on its signature          -> rejected
#   4. a PipelineRun outside the clavis namespaces gets
#      that image signed by Chains                          -> signed
#      (admission refuses clavis-* Pipelines and PipelineRuns
#      there, so it cannot borrow a lane's name)
#   5. RHACS admission admits it in clavis-apps (it checks
#      the signature only; this is the gap ec closes)       -> admitted
#   6. ec rejects it: not built by a clavis lane            -> rejected
#   7. admission refuses runs that borrow a lane's identity  -> refused
#      outside the build namespaces: a clavis-* Pipeline, a
#      clavis-* PipelineRun, a forged tekton.dev/pipeline label
#      (server-side dry runs; nothing is created)
#
# Works in a throwaway namespace, clavis-provenance-probe, deleted on exit.
# Needs cluster-admin (it creates a namespace) and ec on PATH.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NS=clavis-provenance-probe
REG=image-registry.openshift-image-registry.svc:5000
# UBI 10 minimal, by digest; nothing signs it in this repository.
SRC=registry.access.redhat.com/ubi10/ubi-minimal:10.3@sha256:e4afdd8e55559329964e4935c83bfe0dafe65dd3ece550c4e5f531127b6c31ae

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v ec >/dev/null || die "ec (Conforma CLI) is required"
command -v jq >/dev/null || die "jq is required"
oc whoami >/dev/null || die "oc is not logged in"
oc get namespace "$NS" >/dev/null 2>&1 && die "namespace $NS exists; delete it first"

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

cleanup() {
  oc delete namespace "$NS" --ignore-not-found --wait=false >/dev/null && return
  printf '\nWARNING: could not delete namespace %s. It holds an image Chains signed;\n' "$NS" >&2
  printf 'WARNING: delete it by hand:  oc delete namespace %s\n' "$NS" >&2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# newest Succeeded, Chains-signed PipelineRun's IMAGE_DIGEST in a namespace
signed_digest() {
  oc get pipelinerun -n "$1" -o json | jq -r '
    [.items[] | select(.status.conditions[0].reason == "Succeeded")
              | select(.metadata.annotations["chains.tekton.dev/signed"] == "true")]
    | sort_by(.metadata.creationTimestamp) | last
    | .status.results[]? | select(.name == "IMAGE_DIGEST") | .value'
}

# ec verdict: "pass", or the failing rule codes joined with commas
verdict() {
  local out codes
  if out=$("$here/validate.sh" "$1" 2>&1); then echo pass; return; fi
  codes=$(grep -oE '\[Violation\] [a-z_.]+' <<<"$out" | awk '{print $2}' | sort -u | paste -sd, -)
  echo "${codes:-error: $(tail -n 1 <<<"$out")}"
}

for lane in clavis:clavis-java clavis-highside:clavis-python; do
  ns=${lane%%:*} repo=${lane#*:}
  d=$(signed_digest "$ns")
  [[ $d =~ ^sha256:[0-9a-f]{64}$ ]] || die "no signed $repo PipelineRun in $ns"
  check "$repo (newest signed digest) passes ec" "$(verdict "$ns/$repo@$d")" pass
done

oc create namespace "$NS" >/dev/null
oc import-image "app:v1" -n "$NS" --from="$SRC" --confirm >/dev/null
# the platform manifest the image stream stored (SRC names the multi-arch index)
digest=$(oc get istag app:v1 -n "$NS" -o jsonpath='{.image.metadata.name}')
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || die "image stream $NS/app:v1 has no image"
v=$(verdict "$NS/app@$digest")
case "$v" in *signature*) v=rejected ;; esac
check "unsigned image fails ec on its signature" "$v" rejected

# A run Chains will sign: its results name the image.
for _ in $(seq 30); do oc get serviceaccount pipeline -n "$NS" >/dev/null 2>&1 && break; sleep 2; done
oc create -n "$NS" -f - >/dev/null <<YAML
apiVersion: tekton.dev/v1
kind: PipelineRun
metadata:
  name: probe-build
spec:
  pipelineSpec:
    results:
      - {name: IMAGE_URL, value: \$(tasks.emit.results.IMAGE_URL)}
      - {name: IMAGE_DIGEST, value: \$(tasks.emit.results.IMAGE_DIGEST)}
    tasks:
      - name: emit
        taskSpec:
          results: [{name: IMAGE_URL}, {name: IMAGE_DIGEST}]
          steps:
            - name: emit
              image: $SRC
              script: |
                printf '%s' "$REG/$NS/app" > \$(results.IMAGE_URL.path)
                printf '%s' "$digest" > \$(results.IMAGE_DIGEST.path)
YAML
signed=""
for _ in $(seq 60); do
  signed=$(oc get pipelinerun probe-build -n "$NS" -o jsonpath='{.metadata.annotations.chains\.tekton\.dev/signed}')
  [[ $signed == true || $signed == failed ]] && break
  sleep 3
done
check "Chains signed the image named by the probe run" "${signed:-unsigned}" true

# Whoever owns a namespace can let clavis-apps pull from it, which is all
# RHACS needs to read the signature.
oc create rolebinding probe-pull -n "$NS" --clusterrole=system:image-puller --group=system:serviceaccounts:clavis-apps >/dev/null
a=refused
for _ in $(seq 10); do
  if out=$(oc create deployment provenance-probe -n clavis-apps --image="$REG/$NS/app@$digest" --dry-run=server 2>&1); then
    a=admitted; break
  fi
  sleep 6
done
check "RHACS admission admits it (signature only)" "$a" admitted
[[ $a == admitted ]] || grep -E 'denied|Policy:|^ *- ' <<<"$out" | sed 's/^/      /' | head -6

check "ec rejects it: not built by a clavis lane" "$(verdict "$NS/app@$digest")" clavis_provenance.known_pipeline

# Admission keeps the lane identities in the build namespaces. Each dry run
# must be refused by the named ValidatingAdmissionPolicy.
refused_by() {
  local policy=$1 out
  if out=$(oc create -n "$NS" --dry-run=server -f - 2>&1); then echo admitted; return; fi
  if grep -q "$policy" <<<"$out"; then echo refused; else echo "error: $(tail -n 1 <<<"$out")"; fi
}
emit_task='tasks: [{name: t, taskSpec: {steps: [{name: s, image: '"$SRC"', script: "true"}]}}]'
check "admission refuses a clavis-* Pipeline here" "$(refused_by clavis-reserved-pipeline-names <<YAML
apiVersion: tekton.dev/v1
kind: Pipeline
metadata: {name: clavis-java-build}
spec: {$emit_task}
YAML
)" refused
check "admission refuses a clavis-* PipelineRun here" "$(refused_by clavis-pipelinerun-identity <<YAML
apiVersion: tekton.dev/v1
kind: PipelineRun
metadata: {name: clavis-java-build-probe}
spec: {pipelineSpec: {$emit_task}}
YAML
)" refused
check "admission refuses a forged tekton.dev/pipeline label" "$(refused_by clavis-pipelinerun-identity <<YAML
apiVersion: tekton.dev/v1
kind: PipelineRun
metadata: {name: probe-forged, labels: {tekton.dev/pipeline: clavis-java-build}}
spec: {pipelineSpec: {$emit_task}}
YAML
)" refused

exit "$fail"
