#!/usr/bin/env bash
# Install the pinned operators in ../operators/ with Manual approval.
#
# For each Subscription manifest: check that the named catalog serves the
# pinned CSV in the pinned channel, apply the Subscription, approve the
# InstallPlan that installs the pinned startingCSV, then wait for that CSV to
# reach Succeeded. Upgrade InstallPlans that OLM proposes later are never
# approved by this script.
#
# All Subscriptions share openshift-operators, and OLM resolves a namespace as
# one unit: a plan for one operator can carry a pending upgrade of another.
# A plan is approved only if EVERY CSV it lists is a pinned startingCSV and
# every catalog it draws from is the pinned source. Otherwise the script stops
# and names the offending CSV; resolve the pending upgrade by hand first.
#
# Moving a pin: OLM reads startingCSV only when a Subscription is created, so
# editing the pin of an installed operator does nothing on its own. The script
# detects the mismatch and stops. To move it, edit startingCSV in the manifest,
# then delete the Subscription and the old CSV and re-run:
#   oc delete subscription <name> -n openshift-operators
#   oc delete csv <old-csv> -n openshift-operators
# The operator's CRDs and operands survive the delete.
#
# Re-running on an installed cluster checks the live Subscriptions still match
# the manifests (Manual approval, same startingCSV) and changes nothing.
#
# Usage: bootstrap/install-operators.sh   (needs `oc` logged in as cluster admin)
#   TIMEOUT_S  seconds to wait for each step (default 600)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
ops_dir="$here/../operators"
timeout_s=${TIMEOUT_S:-600}

log() { printf '==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ "$timeout_s" =~ ^[0-9]+$ ]] || die "TIMEOUT_S must be a whole number of seconds"

# fd 3 = the real stderr, for messages raised inside a wait_for probe (whose
# stderr is captured to a temp file).
exec 3>&2
umask 077
err_file=$(mktemp)
trap 'rm -f "$err_file"' EXIT

# field <manifest> <jsonpath>: read a field from a local manifest without yq.
field() { oc create --dry-run=client -o "jsonpath=$2" -f "$1"; }

# wait_for <description> <diagnose-fn> <command...>: poll until the command
# succeeds. On timeout, print the last probe error and run the diagnose function.
wait_for() {
  local what=$1 diagnose=$2; shift 2
  local deadline=$((SECONDS + timeout_s))
  until "$@" >/dev/null 2>"$err_file"; do
    if (( SECONDS >= deadline )); then
      printf 'ERROR: timed out after %ss waiting for %s\n' "$timeout_s" "$what" >&2
      [[ -s "$err_file" ]] && { printf 'last error:\n' >&2; cat "$err_file" >&2; }
      "$diagnose" >&2 || true
      exit 1
    fi
    sleep 5
  done
}

# csv_succeeded <ns> <csv>: errors (NotFound, Forbidden) reach stderr, which
# wait_for captures and prints on timeout.
csv_succeeded() {
  [[ "$(oc get csv "$2" -n "$1" -o jsonpath='{.status.phase}')" == "Succeeded" ]]
}

# catalog_has_pin <pkg> <src_ns> <source> <channel> <csv>: the packagemanifest
# comes from the named catalog and the channel lists the pinned CSV.
catalog_has_pin() {
  oc get packagemanifest "$1" -n "$2" -o json |
    jq -e --arg src "$3" --arg ch "$4" --arg csv "$5" '
      .status.catalogSource == $src and
      any(.status.channels[]; .name == $ch and
        (.currentCSV == $csv or any(.entries[]?; .name == $csv)))' >/dev/null
}

# refuse <plan> <reason>: stop the whole run. Called inside a wait_for probe,
# so it writes to fd 3 and exits directly.
refuse() {
  printf 'ERROR: refusing to approve InstallPlan %s: %s\n' "$1" "$2" >&3
  printf 'Resolve the pending upgrade by hand, or pin the CSV in operators/.\n' >&3
  exit 1
}

# approve_named_plan <ns> <csv> <source>: find the live (not Failed) plan that
# lists <csv>; approve it only when every CSV it lists is pinned and every
# catalog it resolves from is <source>. Returns 1 while no such plan exists or
# its resolution is not yet populated. Any jq failure refuses (fails closed).
approve_named_plan() {
  local ns=$1 csv=$2 source=$3 plan_json name extra foreign approved
  plan_json=$(oc get installplan -n "$ns" -o json |
    jq -c --arg csv "$csv" '[.items[]
      | select(.status.phase != "Failed")
      | select(.spec.clusterServiceVersionNames | index($csv))] | first // empty') || return 1
  [[ -n "$plan_json" ]] || return 1
  name=$(jq -re '.metadata.name' <<<"$plan_json") || refuse "?" "cannot read the plan name"
  # Wait until OLM has resolved the plan's catalog sources.
  jq -e '.status.catalogSources | length > 0' <<<"$plan_json" >/dev/null || return 1
  extra=$(jq -r --argjson pinned "$pinned_json" \
    '.spec.clusterServiceVersionNames - $pinned | join(", ")' <<<"$plan_json") ||
    refuse "$name" "cannot compare its CSVs with the pins"
  [[ -z "$extra" ]] || refuse "$name" "it also carries unpinned CSV(s): $extra"
  foreign=$(jq -r --arg src "$source" '.status.catalogSources - [$src] | join(", ")' <<<"$plan_json") ||
    refuse "$name" "cannot read its catalog sources"
  [[ -z "$foreign" ]] || refuse "$name" "it resolves from catalog(s) other than $source: $foreign"
  approved=$(jq -r '.spec.approved' <<<"$plan_json") || refuse "$name" "cannot read its approval"
  if [[ "$approved" != "true" ]]; then
    log "approving InstallPlan $name for $csv" >&3
    oc patch installplan "$name" -n "$ns" --type merge -p '{"spec":{"approved":true}}' >/dev/null
  fi
}

diag_catalog() {
  oc get packagemanifest "$pkg" -n "$src_ns" -o json 2>&1 |
    jq -r '"catalog: \(.status.catalogSource)", (.status.channels[]? | "channel \(.name): \(.currentCSV)")' 2>/dev/null ||
    printf 'packagemanifest %s not found in %s\n' "$pkg" "$src_ns"
}
diag_subscription() {
  oc get subscription "$sub" -n "$ns" -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
  oc get installplan -n "$ns"
}
diag_csv() { oc get csv "$csv" -n "$ns" -o jsonpath='{.status.phase} {.status.reason}: {.status.message}{"\n"}'; }

main() {
  command -v oc >/dev/null || die "oc not found on PATH"
  command -v jq >/dev/null || die "jq not found on PATH"
  oc whoami >/dev/null || die "oc is not logged in"

  manifests=("$ops_dir"/subscription-*.yaml)
  [[ -e "${manifests[0]}" ]] || die "no subscription-*.yaml manifests in $ops_dir"

  pins=()
  for m in "${manifests[@]}"; do
    pin=$(field "$m" '{.spec.startingCSV}') || die "$m: cannot be parsed"
    [[ -n "$pin" ]] || die "$m: startingCSV is not set"
    pins+=("$pin")
  done
  pinned_json=$(printf '%s\n' "${pins[@]}" | jq -R . | jq -sc .)

  for manifest in "${manifests[@]}"; do
    ns=$(field "$manifest" '{.metadata.namespace}')
    sub=$(field "$manifest" '{.metadata.name}')
    pkg=$(field "$manifest" '{.spec.name}')
    channel=$(field "$manifest" '{.spec.channel}')
    source=$(field "$manifest" '{.spec.source}')
    src_ns=$(field "$manifest" '{.spec.sourceNamespace}')
    csv=$(field "$manifest" '{.spec.startingCSV}')
    approval=$(field "$manifest" '{.spec.installPlanApproval}')
    [[ "$approval" == "Manual" ]] || die "$manifest: installPlanApproval must be Manual"

    # An existing Subscription must still match the manifest.
    if live=$(oc get subscription "$sub" -n "$ns" -o json 2>/dev/null); then
      live_approval=$(jq -r '.spec.installPlanApproval' <<<"$live")
      live_csv=$(jq -r '.spec.startingCSV // ""' <<<"$live")
      [[ "$live_approval" == "Manual" ]] ||
        die "live Subscription $sub has installPlanApproval=$live_approval; set it to Manual"
      [[ "$live_csv" == "$csv" ]] ||
        die "live Subscription $sub is pinned at '$live_csv' but the manifest says $csv; see 'Moving a pin' in this script"
    fi

    if csv_succeeded "$ns" "$csv" 2>/dev/null; then
      log "$csv already Succeeded in $ns"
      continue
    fi

    log "waiting for $source to serve $csv in channel $channel"
    wait_for "$source to serve $csv in $channel" diag_catalog \
      catalog_has_pin "$pkg" "$src_ns" "$source" "$channel" "$csv"

    log "subscribing to $pkg pinned at $csv"
    oc apply -f "$manifest" >/dev/null

    wait_for "the InstallPlan for $csv" diag_subscription approve_named_plan "$ns" "$csv" "$source"
    wait_for "$csv to reach Succeeded" diag_csv csv_succeeded "$ns" "$csv"
    log "$csv Succeeded"
  done

  log "all pinned operators installed"
}

# Run only when executed; bootstrap/test-install-operators.sh sources the functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
