#!/usr/bin/env bash
# Wire RHACS Central into the clavis supply chain after `oc apply -k stackrox/`
# has created Central. Each step is skipped when its result already exists.
#   1. load the offline vulnerability bundle, after checking its SHA-256
#      against the checksum file written on the connected side
#   2. register this cluster: a cluster registration secret valid for one
#      cluster and one hour, applied straight into the stackrox namespace,
#      then the SecuredCluster
#   3. delegate scans of the internal registry to this cluster's Sensor, which
#      reads it with the pull secrets of the namespace the scan gate names
#   4. publish Central's CA (public) as ConfigMap stackrox-central-ca in the
#      build namespaces, so the scan gate verifies TLS
#   5. create one API token per build namespace, with the built-in "Continuous
#      Integration" role and a 90-day expiry, written straight into Secret
#      stackrox-roxctl-token there (ROTATE_TOKEN=1 replaces them and revokes
#      the tokens they replace)
#   6. register the Tekton Chains public key as signature integration
#      clavis-chains, or update it when the key has changed, then apply
#      policies/trusted-signer.yaml.tmpl with the integration's ID (Central
#      accepts only the ID it generated)
#
# Usage: stackrox/bootstrap.sh <bundle.zip>   (bundle.zip.sha256 beside it)
# The checksum file detects a damaged copy, not a swapped one: carry the
# checksum across the transfer gate separately from the bundle.
# Needs oc logged in as a cluster admin, roxctl matching Central, jq, curl and
# sha256sum (or shasum).
# No secret is printed or passed on a command line: the admin password reaches
# roxctl through that one command's environment and curl through a config file
# descriptor, and generated secrets go from stdout straight into `oc apply`.
set -euo pipefail

NS=stackrox
BUILD_NAMESPACES=(clavis clavis-highside)
CLUSTER_NAME=clavis-crc
INTERNAL_REGISTRY=image-registry.openshift-image-registry.svc:5000
SIGNATURE_INTEGRATION=clavis-chains
CHAINS_NS=${CHAINS_NS:-openshift-pipelines}
TOKEN_DAYS=90

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
step() { printf '== %s\n' "$*"; }
sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'
}
in_days() {  # <n>: UTC timestamp n days from now (GNU date, then BSD date)
  date -u -d "+$1 days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+"$1"d +%Y-%m-%dT%H:%M:%SZ
}

bundle=${1:-}
[[ -n $bundle ]] || die "usage: $0 <scanner-vuln-updates.zip>"
[[ -f $bundle && -f $bundle.sha256 ]] || die "need $bundle and $bundle.sha256"
for c in oc roxctl jq curl; do command -v "$c" >/dev/null || die "$c is required"; done
command -v sha256sum >/dev/null || command -v shasum >/dev/null || die "sha256sum or shasum is required"
oc whoami >/dev/null || die "oc is not logged in"

# The operator creates deploy/central a moment after `oc apply -k stackrox/`;
# waiting for Available on a Deployment that does not exist yet fails at once.
oc wait -n "$NS" --for=create deploy/central --timeout=600s >/dev/null ||
  die "the RHACS operator has not created deploy/central; check the Central CR in $NS"
oc wait -n "$NS" --for=condition=Available deploy/central --timeout=900s >/dev/null ||
  die "Central is not available"
work=$(mktemp -d)
pf_pid=""
trap '[[ -z $pf_pid ]] || kill "$pf_pid" 2>/dev/null; rm -rf "$work"' EXIT
chmod 700 "$work"
oc get secret central-tls -n "$NS" -o jsonpath='{.data.ca\.pem}' | base64 -d >"$work/ca.pem"
[[ -s $work/ca.pem ]] || die "could not read Central's CA"

# Reach Central through a port-forward to its service, so TLS can be verified
# against the service name its certificate carries (the Route's passthrough
# needs the Route host as SNI, which the certificate does not name).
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

# The admin password stays in this shell: not exported, so oc, jq and sed never
# inherit it. rox() hands it to roxctl alone; api() hands it to curl on a file
# descriptor.
admin_pw=$(oc get secret central-htpasswd -n "$NS" -o jsonpath='{.data.password}' | base64 -d)
[[ -n $admin_pw ]] || die "could not read the Central admin password"
[[ $admin_pw != *$'\n'* ]] || die "the Central admin password contains a newline"
curl_pw=${admin_pw//\\/\\\\}
curl_pw=${curl_pw//\"/\\\"}
rox() { ROX_ADMIN_PASSWORD=$admin_pw roxctl "$@"; }

# api <method> <path> [body]: Central REST call as admin.
api() {
  local method=$1 path=$2 body=${3:-}
  local args=(--fail-with-body -sS -X "$method"
    --cacert "$work/ca.pem" --connect-to "central.stackrox.svc:443:127.0.0.1:$port"
    -H 'Content-Type: application/json')
  if [[ -n $body ]]; then args+=(--data-binary "$body"); fi
  curl "${args[@]}" -K <(printf 'user = "admin:%s"\n' "$curl_pw") \
    "https://central.stackrox.svc$path"
}

# roxctl must match Central. `roxctl version --json` reports only the client,
# so read Central's own version from its metadata endpoint.
server=$(api GET /v1/metadata | jq -r '.version // empty') || server=""
client=$(roxctl version) || die "roxctl version failed"
[[ -n $server ]] || die "could not read Central's version from /v1/metadata"
[[ $server == "$client" ]] || die "roxctl $client does not match Central $server"
echo "roxctl $client matches Central"

step "offline vulnerability data"
want=$(awk '{print $1}' "$bundle.sha256")
got=$(sha256 "$bundle")
[[ -n $want && $want == "$got" ]] || die "bundle checksum mismatch (want $want, got $got)"
echo "checksum ok: $got"
# The matcher reloads its whole store after an upload (tens of minutes on one
# node), so record what was loaded and skip a repeat; FORCE_DB_UPLOAD=1 reloads.
loaded=$(oc get configmap clavis-vuln-bundle -n "$NS" -o jsonpath='{.data.sha256}' 2>/dev/null || true)
if [[ $loaded == "$got" && ${FORCE_DB_UPLOAD:-0} != 1 ]]; then
  echo "bundle $got already loaded; set FORCE_DB_UPLOAD=1 to reload"
else
  rox scanner upload-db --scanner-db-file "$bundle"
  oc create configmap clavis-vuln-bundle -n "$NS" --from-literal=sha256="$got" \
    --from-literal=file="$(basename "$bundle")" --dry-run=client -o yaml |
    oc apply --server-side --force-conflicts -f - >/dev/null
fi

step "cluster registration"
if oc get securedcluster -n "$NS" stackrox-secured-cluster-services >/dev/null 2>&1; then
  echo "SecuredCluster exists; skipping registration"
else
  rox central crs generate "$CLUSTER_NAME-$(date -u +%Y%m%d%H%M%S)" \
    --max-clusters 1 --valid-for 1h --output - | oc apply -n "$NS" -f - >/dev/null
  oc apply --server-side -f "$(dirname "$0")/secured-cluster.yaml"
fi
for d in sensor admission-control; do
  oc wait -n "$NS" --for=create "deploy/$d" --timeout=600s >/dev/null
  oc wait -n "$NS" --for=condition=Available "deploy/$d" --timeout=600s >/dev/null
done
echo "sensor and admission control are available"

step "delegated scanning for the internal registry"
# This script owns Central's delegated-registry config: the PUT replaces it.
# Central cannot read the internal registry itself; Sensor can, with the pull
# secrets of the namespace the scan gate names (roxctl image check --namespace).
# A newly registered cluster takes a moment to become a valid target.
cluster_id=""
for _ in $(seq 1 30); do
  cluster_id=$(api GET /v1/delegatedregistryconfig/clusters 2>/dev/null |
    jq -r --arg n "$CLUSTER_NAME" '[.clusters[]? | select(.name == $n and .isValid) | .id] | first // empty' || true)
  [[ -n $cluster_id ]] && break
  sleep 5
done
[[ -n $cluster_id ]] || die "cluster $CLUSTER_NAME did not become a valid delegation target"
body=$(jq -n --arg c "$cluster_id" --arg r "$INTERNAL_REGISTRY" \
  '{enabledFor: "SPECIFIC", defaultClusterId: $c, registries: [{path: $r, clusterId: $c}]}')
api PUT /v1/delegatedregistryconfig "$body" | jq -r '"delegating \(.registries[].path) to \(.defaultClusterId)"'

step "Central CA for the scan gate"
for ns in "${BUILD_NAMESPACES[@]}"; do
  oc create configmap stackrox-central-ca -n "$ns" --from-file=ca.pem="$work/ca.pem" \
    --dry-run=client -o yaml | oc apply --server-side -f - >/dev/null
  echo "configmap/stackrox-central-ca in $ns"
done

step "scan-gate API tokens (one per build namespace)"
for ns in "${BUILD_NAMESPACES[@]}"; do
  if oc get secret stackrox-roxctl-token -n "$ns" >/dev/null 2>&1 && [[ ${ROTATE_TOKEN:-0} != 1 ]]; then
    echo "$ns: token Secret exists; set ROTATE_TOKEN=1 to replace it"
    continue
  fi
  # Namespace names cannot contain dots, so "clavis-scan-gate.clavis." never
  # matches the clavis-highside tokens.
  prefix="clavis-scan-gate.$ns."
  name="$prefix$(date -u +%Y%m%d%H%M%S)"
  expiry=$(in_days "$TOKEN_DAYS")
  body=$(jq -n --arg n "$name" --arg e "$expiry" \
    '{name: $n, roles: ["Continuous Integration"], expiration: $e}')
  token=$(api POST /v1/apitokens/generate "$body" | jq -r '.token // empty')
  [[ -n $token ]] || die "Central returned no token for $ns"
  printf '%s' "$token" | oc create secret generic stackrox-roxctl-token -n "$ns" \
    --from-file=token=/dev/stdin --dry-run=client -o json |
    jq --arg e "$expiry" --arg n "$name" \
      '.metadata.annotations = {"clavis.patterncatalyst.io/expires": $e, "clavis.patterncatalyst.io/token-name": $n}' |
    oc apply --server-side --force-conflicts -f - >/dev/null
  unset token
  echo "secret/stackrox-roxctl-token in $ns ($name, expires $expiry)"
  # Revoke the tokens this one replaces, so a rotated-out token stops working
  # now rather than at its expiry.
  api GET '/v1/apitokens?revoked=false' |
    jq -r --arg p "$prefix" --arg n "$name" '.tokens[]? | select((.name | startswith($p)) and .name != $n) | .id' |
    while read -r old; do
      [[ $old =~ ^[0-9a-f-]{36}$ ]] || continue
      api PATCH "/v1/apitokens/revoke/$old" >/dev/null || die "could not revoke previous $ns token $old"
      echo "revoked previous $ns token $old"
    done
done

step "signature integration"
pub=$(oc get secret signing-secrets -n "$CHAINS_NS" -o jsonpath='{.data.cosign\.pub}' | base64 -d)
[[ $pub == *"PUBLIC KEY"* ]] || die "no cosign.pub in $CHAINS_NS/signing-secrets"
current=$(api GET /v1/signatureintegrations | jq -c --arg n "$SIGNATURE_INTEGRATION" \
  '[.integrations[]? | select(.name == $n)] | first // empty')
want_keys=$(jq -cn --arg k "$pub" '[{name: "tekton-chains", publicKeyPemEnc: $k}]')
if [[ -z $current ]]; then
  body=$(jq -n --arg n "$SIGNATURE_INTEGRATION" --argjson keys "$want_keys" '{name: $n, cosign: {publicKeys: $keys}}')
  api POST /v1/signatureintegrations "$body" | jq -r '"created \(.name) (\(.id))"'
elif [[ $(jq -r '[.cosign.publicKeys[]?.publicKeyPemEnc | rtrimstr("\n")] | join("|")' <<<"$current") == "${pub%$'\n'}" ]]; then
  echo "$SIGNATURE_INTEGRATION exists and trusts the current Chains key"
else
  # The Chains key changed: trust only the current key, so signatures made
  # with the replaced key stop passing the deploy policy.
  body=$(jq -c --argjson keys "$want_keys" '.cosign = {publicKeys: $keys}' <<<"$current")
  api PUT "/v1/signatureintegrations/$(jq -r .id <<<"$current")" "$body" >/dev/null
  echo "$SIGNATURE_INTEGRATION updated to the current Chains key"
fi
sig_id=$(api GET /v1/signatureintegrations | jq -r --arg n "$SIGNATURE_INTEGRATION" \
  '[.integrations[]? | select(.name == $n) | .id] | first // empty')
[[ $sig_id =~ ^io\.stackrox\.signatureintegration\.[0-9a-f-]{36}$ ]] || die "unexpected signature integration ID '$sig_id'"

step "trusted-signer policy"
# --force-conflicts: Central's config controller also writes .spec.scope; this
# file is the source of truth for the policy.
sed "s/\${SIGNATURE_INTEGRATION_ID}/$sig_id/" "$(dirname "$0")/policies/trusted-signer.yaml.tmpl" |
  oc apply --server-side --force-conflicts -f - >/dev/null
accepted=""
for _ in $(seq 1 30); do
  accepted=$(oc get securitypolicy clavis-trusted-signer -n "$NS" \
    -o jsonpath='{.status.conditions[?(@.type=="AcceptedByCentral")].status}' 2>/dev/null || true)
  [[ $accepted == True ]] && break
  sleep 2
done
[[ $accepted == True ]] || die "Central did not accept clavis-trusted-signer: $(oc get securitypolicy clavis-trusted-signer -n "$NS" -o jsonpath='{.status.conditions[?(@.type=="AcceptedByCentral")].message}' 2>/dev/null || true)"
echo "clavis-trusted-signer accepted (integration $sig_id)"
unset admin_pw curl_pw
