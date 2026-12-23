#!/usr/bin/env bash
# Create Secret clavis-registry-auth (type dockerconfigjson) in each build
# namespace: the internal-registry credential the pipeline's `dockerconfig`
# (Java) or `registry-auth` (Python) workspace mounts, so syft can read the
# image and oras can push the SBOM.
# Each holds a bound token for a registry-scoped ServiceAccount:
#   clavis           clavis-registry  (rbac-registry.yaml: system:image-builder only)
#   clavis-highside  clavis-builder   (rbac-highside.yaml: the lane's build identity)
# The token expires after REGISTRY_TOKEN_DAYS (default 7) and the Secret records
# when, in annotation clavis.patterncatalyst.io/expires; verify-stackrox.sh warns
# as it nears. Re-run to rotate. A bound token is revoked by deleting its
# ServiceAccount, not the Secret. Nothing is printed: the token goes from
# `oc create token` through jq into `oc apply`.
# Run after infrastructure/ is applied (tools/with-tool-images.sh infrastructure/ | oc apply ...).
# Needs oc logged in as an admin, and jq.
set -euo pipefail

REGISTRY=image-registry.openshift-image-registry.svc:5000
DAYS=${REGISTRY_TOKEN_DAYS:-7}
LANES=(clavis:clavis-registry clavis-highside:clavis-builder)

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v jq >/dev/null || die "jq is required"
[[ $DAYS =~ ^[0-9]+$ && $DAYS -ge 1 && $DAYS -le 90 ]] || die "REGISTRY_TOKEN_DAYS must be 1-90"
oc whoami >/dev/null || die "oc is not logged in"

expires=$(date -u -d "+$DAYS days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null ||
  date -u -v+"$DAYS"d +%Y-%m-%dT%H:%M:%SZ)

for lane in "${LANES[@]}"; do
  ns=${lane%%:*} sa=${lane#*:}
  oc get serviceaccount "$sa" -n "$ns" >/dev/null 2>&1 ||
    die "serviceaccount $ns/$sa is missing; apply infrastructure/ first"
  # Both keys hold the same config: `.dockerconfigjson` for the Secret type and
  # for workspaces that map it with items, `config.json` for a plain secret
  # workspace binding, where the tools read config.json.
  oc create token "$sa" -n "$ns" --duration="$((DAYS * 24))h" |
    jq -R --arg r "$REGISTRY" --arg sa "$sa" --arg ns "$ns" --arg exp "$expires" '
      ({auths: {($r): {auth: ("\($sa):\(.)" | @base64)}}} | tostring | @base64) as $cfg
      | {apiVersion: "v1", kind: "Secret", type: "kubernetes.io/dockerconfigjson",
         metadata: {name: "clavis-registry-auth", namespace: $ns,
                    annotations: {"clavis.patterncatalyst.io/expires": $exp,
                                  "clavis.patterncatalyst.io/serviceaccount": $sa}},
         data: {".dockerconfigjson": $cfg, "config.json": $cfg}}' |
    oc apply --server-side --force-conflicts -f - >/dev/null
  echo "secret/clavis-registry-auth in $ns ($sa, expires $expires)"
done
