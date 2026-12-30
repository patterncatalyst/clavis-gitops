#!/usr/bin/env bash
# Create the cookie secret for grafana-proxy.yaml: 32 random characters (an
# AES-256 key, should cookie refresh ever be turned on), generated
# into the Secret through a pipe, never written to disk, printed or passed on a
# command line. Leaves an existing Secret alone; --rotate replaces it and
# restarts grafana-proxy (every session then signs in again).
#
# Usage: observability/grafana-proxy-session.sh [--rotate]   (cluster admin)
set -euo pipefail

NS=clavis-observability
NAME=grafana-proxy-session

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
for c in oc openssl; do command -v "$c" >/dev/null || die "$c is required"; done
case ${1:-} in
  "") rotate=0 ;;
  --rotate) rotate=1 ;;
  *) die "usage: $0 [--rotate]" ;;
esac
oc get namespace "$NS" -o name >/dev/null

existing=$(oc get secret "$NAME" -n "$NS" --ignore-not-found -o name) || die "cannot read secret/$NAME in $NS"
if (( ! rotate )) && [[ -n $existing ]]; then
  echo "secret/$NAME exists in $NS; --rotate replaces it"
  exit 0
fi
# --dry-run renders the Secret from stdin; server-side apply stores it without
# a last-applied annotation that would repeat the value.
openssl rand -hex 16 | tr -d '\n' |
  oc create secret generic "$NAME" -n "$NS" --from-file=session_secret=/dev/stdin \
    --dry-run=client -o json |
  oc apply --server-side --force-conflicts -f -
if (( rotate )); then
  oc rollout restart deployment/grafana-proxy -n "$NS"
fi
