#!/usr/bin/env bash
# Offline tests for the InstallPlan approval gate in install-operators.sh.
# `oc` is replaced by a shell function that serves canned InstallPlan JSON and
# records patch calls, so no cluster is needed. Run: bootstrap/test-install-operators.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=install-operators.sh
source "$here/install-operators.sh"

# shellcheck disable=SC2034  # read by the sourced approve_named_plan
pinned_json='["a.v1","b.v2"]'
PLANS=''      # JSON list served for `oc get installplan`
PATCHED=''    # set by the fake `oc patch`

oc() {
  case "$1" in
    get) printf '{"items":%s}\n' "$PLANS" ;;
    patch) PATCHED=$3 ;;
    *) echo "unexpected oc $*" >&2; return 2 ;;
  esac
}

plan() { # plan <name> <phase> <approved> <csvs-json> <sources-json>
  printf '{"metadata":{"name":"%s"},"spec":{"approved":%s,"clusterServiceVersionNames":%s},"status":{"phase":"%s","catalogSources":%s}}' \
    "$1" "$3" "$4" "$2" "$5"
}

fails=0
# expect <label> <want: approved|waiting|refused|unchanged> <plans-json>
expect() {
  local label=$1 want=$2 got rc=0
  PLANS=$3
  got=$( PATCHED=''; approve_named_plan ns a.v1 redhat-operators 3>/dev/null && echo "rc0:$PATCHED" ) || rc=$?
  case "$want:$rc:$got" in
    approved:0:rc0:p1|unchanged:0:rc0:|waiting:1:|refused:1:) printf 'PASS  %s\n' "$label" ;;
    *) printf 'FAIL  %s (want %s, rc=%s out=%s)\n' "$label" "$want" "$rc" "$got"; fails=1 ;;
  esac
}

expect "pinned-only plan is approved"            approved  "[$(plan p1 RequiresApproval false '["a.v1"]' '["redhat-operators"]')]"
expect "bundled pinned plan is approved"         approved  "[$(plan p1 RequiresApproval false '["a.v1","b.v2"]' '["redhat-operators"]')]"
expect "already-approved plan is left alone"     unchanged "[$(plan p1 Complete true '["a.v1"]' '["redhat-operators"]')]"
expect "plan with an unpinned CSV is refused"    refused   "[$(plan p1 RequiresApproval false '["a.v1","b.v3"]' '["redhat-operators"]')]"
expect "plan from a foreign catalog is refused"  refused   "[$(plan p1 RequiresApproval false '["a.v1"]' '["redhat-operators","evil"]')]"
expect "no plan yet keeps waiting"               waiting   "[]"
expect "plan for another CSV keeps waiting"      waiting   "[$(plan p1 RequiresApproval false '["b.v2"]' '["redhat-operators"]')]"
expect "Failed plan is ignored"                  waiting   "[$(plan p1 Failed false '["a.v1"]' '["redhat-operators"]')]"
expect "unresolved plan keeps waiting"           waiting   "[$(plan p1 RequiresApproval false '["a.v1"]' '[]')]"

# Fail-closed: if the pin list cannot be parsed, the gate refuses.
# shellcheck disable=SC2034
pinned_json='not-json'
expect "unparseable pin list refuses"            refused   "[$(plan p1 RequiresApproval false '["a.v1"]' '["redhat-operators"]')]"

exit "$fails"
