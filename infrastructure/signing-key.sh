#!/usr/bin/env bash
# Create the key Tekton Chains signs with: an ECDSA P-256 key made by openssl,
# stored in Secret openshift-pipelines/signing-secrets as x509.pem (the private
# key, unencrypted PKCS8, which is the form the x509 signer reads) and
# cosign.pub (the public key, which bootstrap.sh gives StackRox and
# `cosign verify --key k8s://openshift-pipelines/signing-secrets` reads).
#
# The private key lives only in this shell's memory: it reaches oc through a
# pipe and never touches disk, the terminal or a command line. Nobody needs a
# password for it; access to the Secret is the boundary, so limit who can read
# Secrets in openshift-pipelines and encrypt etcd (or use a KMS-backed signer)
# in production. On a FIPS host openssl generates the key in its FIPS provider.
#
# The Pipelines operator manages the Chains Deployment and reverts
# `oc rollout restart`, so the controller pod is deleted instead, and the
# script waits until a Ready pod sees x509.pem in its mounted Secret.
#
# Usage: infrastructure/signing-key.sh [--replace]
#   --replace  replace an existing key. Images signed with the old key no
#              longer verify; re-run stackrox/bootstrap.sh so StackRox trusts
#              the new public key.
# Needs OpenSSL 3 (on macOS, Homebrew's openssl@3 ahead of the system LibreSSL),
# jq, and oc logged in as a cluster admin. Exits 2 on any problem.
set -euo pipefail

NS=openshift-pipelines
SECRET=signing-secrets
SELECTOR=app=tekton-chains-controller

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
for c in oc openssl jq; do command -v "$c" >/dev/null || die "$c is required"; done

replace=false
case ${1-} in
  "") ;;
  --replace) replace=true ;;
  *) die "usage: $0 [--replace]" ;;
esac

keys=$(oc get secret "$SECRET" -n "$NS" -o go-template='{{range $k, $v := .data}}{{$k}} {{end}}') ||
  die "secret $NS/$SECRET not found; install OpenShift Pipelines with Chains first"
remove=()
for k in $keys; do
  case $k in
    x509.pem | cosign.key | cosign.password)
      $replace || die "$NS/$SECRET already holds a key ($k); pass --replace to replace it"
      [[ $k == x509.pem ]] || remove+=("$k-")   # one signing key only
      ;;
  esac
done

key=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256) || die "openssl could not generate the key"
[[ $key == "-----BEGIN PRIVATE KEY-----"* ]] || { unset key; die "openssl did not write a PKCS8 key"; }
pub=$(printf '%s\n' "$key" | openssl pkey -pubout) || { unset key; die "openssl could not derive the public key"; }

oc set data secret/"$SECRET" -n "$NS" \
  --from-file=x509.pem=<(printf '%s\n' "$key") \
  --from-file=cosign.pub=<(printf '%s\n' "$pub") \
  ${remove[@]+"${remove[@]}"} >/dev/null || { unset key; die "could not write $NS/$SECRET"; }
unset key
echo "wrote x509.pem and cosign.pub to $NS/$SECRET"

# From here the key is written: on failure, recreate the pod by hand rather
# than run --replace, which would make another key.
restart_hint="the key is written; recreate the controller with: oc delete pod -n $NS -l $SELECTOR"
oc delete pod -n "$NS" -l "$SELECTOR" --wait=false >/dev/null || die "could not delete the Chains controller pod; $restart_hint"
for _ in $(seq 1 60); do
  pod=$(oc get pod -n "$NS" -l "$SELECTOR" -o json | jq -r '
    [.items[] | select(.metadata.deletionTimestamp == null) |
      select(any(.status.conditions[]?; .type == "Ready" and .status == "True")) |
      .metadata.name][0] // empty')
  mounted=""
  [[ -z $pod ]] || mounted=$(oc exec -n "$NS" "$pod" -- ls /etc/signing-secrets 2>/dev/null) || mounted=""
  if [[ $'\n'$mounted$'\n' == *$'\nx509.pem\n'* ]]; then
    echo "Chains controller $pod has the key"
    printf '%s\n' "$pub"
    echo "Next: stackrox/bootstrap.sh <scanner bundle> so StackRox trusts this public key."
    exit 0
  fi
  sleep 2
done
die "no Ready Chains controller pod shows x509.pem after 120 s; $restart_hint"
