#!/usr/bin/env bash
# Validate an image's signature and provenance with Conforma (`ec`), using
# the clavis rules in this directory and the Chains public key.
#
#   policy/ec/validate.sh <namespace>/<repo>@sha256:<digest> [--key <cosign.pub>]
#
# The trust anchor is read from the cluster being checked: the Chains public
# key from openshift-pipelines/signing-secrets (public half only), unless
# --key names a copy held elsewhere, which is the stronger check. The internal
# registry is reached through its public route with the `oc registry login`
# credential of the current session (valid as long as that token), written to
# a private temp directory and removed on exit. Exit status is ec's: 0 when
# every rule passes.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The path goes into YAML below as a single-quoted scalar; a newline is the
# one character that cannot be written there.
[[ $here != *$'\n'* ]] || { printf 'ERROR: a newline in %s\n' "$here" >&2; exit 2; }
yaml_quote() { printf "'%s'" "${1//\'/\'\'}"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v ec >/dev/null || die "ec (Conforma CLI) is required"

image=${1-}
[[ "$image" =~ ^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9._-]*@sha256:[0-9a-f]{64}$ ]] ||
  die "usage: $0 <namespace>/<repo>@sha256:<digest> [--key <cosign.pub>]"
shift
key=""
if [[ ${1-} == --key ]]; then
  [[ -s ${2-} ]] || die "--key needs a readable public key file"
  key=$2
  shift 2
fi
[[ $# -eq 0 ]] || die "unknown argument: $1 (usage: $0 <namespace>/<repo>@sha256:<digest> [--key <cosign.pub>])"
oc whoami >/dev/null || die "oc is not logged in"

umask 077
base=${XDG_RUNTIME_DIR:-}
[[ -d $base && -w $base ]] || base=$([[ -d /dev/shm && -w /dev/shm ]] && echo /dev/shm || echo "${TMPDIR:-/tmp}")
tmp=""
trap '[[ -z $tmp ]] || rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
tmp=$(mktemp -d "$base/ec-validate.XXXXXX")

if [[ -z $key ]]; then
  key=$tmp/cosign.pub
  oc get secret signing-secrets -n openshift-pipelines -o jsonpath='{.data.cosign\.pub}' | base64 -d >"$key"
  [[ -s $key ]] || die "no cosign.pub in openshift-pipelines/signing-secrets"
fi
oc get configmap default-ingress-cert -n openshift-config-managed -o jsonpath='{.data.ca-bundle\.crt}' >"$tmp/ca.pem"
host=$(oc get route default-route -n openshift-image-registry -o jsonpath='{.spec.host}') && [[ -n $host ]] ||
  die "the image registry has no default route"
oc registry login --registry="$host" --to="$tmp/config.json" >/dev/null

cat >"$tmp/policy.yaml" <<YAML
sources:
  - name: clavis
    policy:
      - $(yaml_quote "$here/rules")
    data:
      - $(yaml_quote "$here/data")
YAML

SSL_CERT_FILE="$tmp/ca.pem" DOCKER_CONFIG="$tmp" ec validate image \
  --image "$host/$image" --public-key "$key" --ignore-rekor \
  --policy "$tmp/policy.yaml" --info --output text
