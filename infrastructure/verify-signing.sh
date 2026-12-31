#!/usr/bin/env bash
# Prove Tekton Chains signs with the cluster's key, that the key is out
# of reach of the build identities, and (given an image) that the image carries
# provenance from the gated pipeline, not only a signature.
#
# Settings and key custody:
#   1. image signatures and PipelineRun provenance use the x509 key signer
#   2. signatures and provenance are stored in the OCI registry
#   3. TaskRun attestations are off, so a bare TaskRun leaves no provenance
#   4. the transparency log is off (an air-gapped cluster has no route to one)
#   5. signing-secrets holds x509.pem and cosign.pub (signing-key.sh) and no
#      cosign.key, so Chains has one key to sign with
#   6-8. each build ServiceAccount cannot get, list or watch signing-secrets
# With an image argument:
#   9. `cosign verify --key` accepts the image's signature
#  10. one of its verified SLSA provenance attestations comes from a PipelineRun
#      of $PIPELINE in which syft-sbom, scan-gate and emit-image succeeded,
#      with the image's digest as the subject
#  11. a throwaway key made for this run is rejected with a signature mismatch
#
# Why check 10 matters: Chains signs every TaskRun or PipelineRun whose results
# name an image (IMAGE_URL / IMAGE_DIGEST), so a signature alone proves only
# that some run on the cluster named the image. The provenance records which
# pipeline ran and which tasks succeeded. It does not record the namespace, so
# a look-alike pipeline in another namespace passes check 10: restrict who may
# create Pipelines, Tasks and PipelineRuns.
#
# Usage: infrastructure/verify-signing.sh [--key <cosign.pub>] [<namespace>/<repo>@sha256:<digest>]
#   --key   verify against a public key file you hold, instead of reading
#           cosign.pub from the cluster under test
#   PIPELINE (env) the gated pipeline's name, default clavis-java-build
# The image is read through the registry's default route, trusting the
# cluster's ingress CA for this run (Linux: SSL_CERT_FILE; on macOS Go ignores
# it, so add the ingress CA to the keychain). No TLS check is skipped;
# --insecure-ignore-tlog skips only the transparency-log lookup.
#
# Exits 1 if any check fails, 2 on a usage or environment problem. Needs `jq`,
# `cosign`, `openssl` and `oc` logged in as an admin who may impersonate ServiceAccounts.
# Prints Secret key names only, never values.
set -euo pipefail

CHAINS_NS=openshift-pipelines
PIPELINE=${PIPELINE:-clavis-java-build}
GATED_TASKS=(syft-sbom scan-gate emit-image)
BUILD_SAS=(
  system:serviceaccount:clavis:pipeline
  system:serviceaccount:clavis-highside:pipeline
  system:serviceaccount:clavis-highside:clavis-builder
)
# Inherited cosign settings could redirect where signatures are read from.
unset COSIGN_REPOSITORY COSIGN_KEY COSIGN_PASSWORD COSIGN_DOCKER_MEDIA_TYPES

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v jq >/dev/null || die "jq is required"
command -v cosign >/dev/null || die "cosign is required"
command -v openssl >/dev/null || die "openssl is required"
oc whoami >/dev/null || die "oc is not logged in"

key_ref="k8s://$CHAINS_NS/signing-secrets"
if [[ ${1-} == --key ]]; then
  [[ -s ${2-} ]] || die "--key needs a readable public key file"
  key_ref=$2; shift 2
fi
image=${1-}
if [[ -n "$image" && ! "$image" =~ ^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9._-]*@sha256:[0-9a-f]{64}$ ]]; then
  die "image must look like <namespace>/<repo>@sha256:<digest>, got '$image'"
fi

fail=0
check() {
  local label=$1 got=$2 want=$3
  if [[ "$got" =~ ^($want)$ ]]; then
    printf 'PASS  %-56s (%s)\n' "$label" "$got"
  else
    printf 'FAIL  %-56s (%s, wanted %s)\n' "$label" "${got:-no result}" "$want"
    fail=1
  fi
}
# yes_no: read `oc auth can-i` output (stdout and stderr) and print yes or no,
# or the last line when there is neither, so an error shows in the FAIL line.
yes_no() {
  local out
  out=$(cat)
  grep -xE 'yes|no' <<<"$out" || tail -n 1 <<<"$out"
}

cfg=$(oc get configmap chains-config -n "$CHAINS_NS" -o json) || die "configmap $CHAINS_NS/chains-config not found; is Tekton Chains installed?"
cfg=$(jq -c '.data' <<<"$cfg")
field() { jq -r --arg k "$1" '.[$k] // "unset"' <<<"$cfg"; }
check "signers: image, PipelineRun provenance" "$(field artifacts.oci.signer),$(field artifacts.pipelinerun.signer)" 'x509,x509'
check "storage: image, PipelineRun provenance" "$(field artifacts.oci.storage),$(field artifacts.pipelinerun.storage)" 'oci,oci'
check "TaskRun attestations off" "$(field artifacts.taskrun.storage)" ''
check "transparency log off" "$(field transparency.enabled)" 'false'
keys=$(oc get secret signing-secrets -n "$CHAINS_NS" -o go-template='{{range $k, $v := .data}}{{$k}},{{end}}') ||
  die "secret $CHAINS_NS/signing-secrets not found"
check "signing-secrets holds the key pair" "${keys%,}" 'cosign.pub,x509.pem'
for sa in "${BUILD_SAS[@]}"; do
  # can-i answers "no" for an account that does not exist, so check it exists first.
  sa_ns=${sa#system:serviceaccount:}; sa_ns=${sa_ns%%:*}
  if oc get serviceaccount "${sa##*:}" -n "$sa_ns" >/dev/null 2>&1; then e=exists; else e=missing; fi
  check "${sa##*:serviceaccount:} exists" "$e" 'exists'
  got=()
  for verb in get list watch; do
    got+=("$( { oc auth can-i "$verb" secret/signing-secrets -n "$CHAINS_NS" --as="$sa" 2>&1 || true; } | yes_no)")
  done
  check "${sa##*:serviceaccount:} cannot get/list/watch the key" "$(IFS=,; echo "${got[*]}")" 'no,no,no'
done

if [[ -n "$image" ]]; then
  umask 077
  # Memory-backed temp space where available, so the registry token stays off disk.
  base=${XDG_RUNTIME_DIR:-}
  [[ -d $base && -w $base ]] || base=$([[ -d /dev/shm && -w /dev/shm ]] && echo /dev/shm || echo "${TMPDIR:-/tmp}")
  tmp=""
  trap '[[ -z $tmp ]] || rm -rf -- "$tmp"' EXIT
  trap 'exit 130' INT    # exit runs the EXIT trap; a bare INT trap would carry on
  trap 'exit 143' TERM
  tmp=$(mktemp -d "$base/verify-signing.XXXXXX")
  host=$(oc get route default-route -n openshift-image-registry -o jsonpath='{.spec.host}' 2>/dev/null) && [[ -n $host ]] ||
    die "the image registry has no default route (oc patch configs.imageregistry.operator.openshift.io/cluster --type=merge -p '{\"spec\":{\"defaultRoute\":true}}')"
  oc get configmap default-ingress-cert -n openshift-config-managed -o jsonpath='{.data.ca-bundle\.crt}' >"$tmp/ca.pem" && [[ -s $tmp/ca.pem ]] ||
    die "configmap openshift-config-managed/default-ingress-cert not found"
  mkdir "$tmp/docker"
  oc registry login --registry="$host" --to="$tmp/docker/config.json" >/dev/null || die "registry login to $host failed"
  ref="$host/$image"
  digest=${image##*@sha256:}
  run_cosign() { SSL_CERT_FILE="$tmp/ca.pem" DOCKER_CONFIG="$tmp/docker" cosign "$@"; }

  if run_cosign verify --key "$key_ref" --insecure-ignore-tlog "$ref" >"$tmp/verify.out" 2>&1; then v=verified; else v=rejected; fi
  check "cosign verify --key" "$v" 'verified'
  [[ $v == verified ]] || sed 's/^/      /' "$tmp/verify.out" | tail -3

  gated=missing
  if run_cosign verify-attestation --key "$key_ref" --insecure-ignore-tlog --type slsaprovenance "$ref" >"$tmp/att.out" 2>"$tmp/att.err"; then
    tasks_json=$(printf '%s\n' "${GATED_TASKS[@]}" | jq -R . | jq -sc .)
    if jq -e -s --arg p "$PIPELINE" --arg d "$digest" --argjson want "$tasks_json" '
        map(.payload | @base64d | fromjson
            | select(.predicateType == "https://slsa.dev/provenance/v0.2")
            | select(.predicate.buildType | endswith("/PipelineRun"))
            | select(.predicate.invocation.environment.labels["tekton.dev/pipeline"] == $p)
            | select(any(.subject[]; .digest.sha256 == $d))
            | select([.predicate.buildConfig.tasks[] | select(.status == "Succeeded") | .name] as $ok
                     | all($want[]; . as $t | $ok | index($t))))
        | length > 0' "$tmp/att.out" >/dev/null; then
      gated=gated
    else
      gated=ungated
    fi
  else
    sed 's/^/      /' "$tmp/att.err" | tail -3
  fi
  check "provenance from a gated $PIPELINE run" "$gated" 'gated'

  # Public half of a throwaway P-256 key; the private half is never kept.
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 2>"$tmp/gen.out" |
    openssl pkey -pubout >"$tmp/cosign.pub" 2>>"$tmp/gen.out" && [[ -s "$tmp/cosign.pub" ]] || {
    sed 's/^/      /' "$tmp/gen.out" | tail -3
    die "could not generate the throwaway key"
  }
  if run_cosign verify --key "$tmp/cosign.pub" --insecure-ignore-tlog "$ref" >"$tmp/wrong.out" 2>&1; then
    w=verified
  elif grep -qi 'no matching signatures' "$tmp/wrong.out"; then
    w=mismatch
  else
    w=error
    sed 's/^/      /' "$tmp/wrong.out" | tail -3
  fi
  check "a different key is rejected" "$w" 'mismatch'
fi

exit "$fail"
