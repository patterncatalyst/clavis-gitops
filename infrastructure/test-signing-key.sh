#!/usr/bin/env bash
# Offline cases for signing-key.sh. A stub `oc` answers from $FAKE_KEYS (the
# Secret's key names, or "missing"), records every command line in argv.log,
# and keeps what `oc set data` writes under out/. openssl is real.
# Usage: infrastructure/test-signing-key.sh   (needs openssl and jq; no cluster)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/oc" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$STATE/argv.log"
case "$1 $2" in
  "get secret")
    [[ $FAKE_KEYS != missing ]] || { echo 'Error from server (NotFound)' >&2; exit 1; }
    printf '%s' "$FAKE_KEYS"; exit 0 ;;
  "set data")
    for a in "$@"; do
      case $a in
        --from-file=*) spec=${a#--from-file=}; cat "${spec#*=}" >"$STATE/out/${spec%%=*}" ;;
        *-) [[ $a == -* ]] || printf '%s\n' "${a%-}" >>"$STATE/removed" ;;
      esac
    done
    exit 0 ;;
  "delete pod") [[ -z ${FAIL_DELETE:-} ]] || exit 1; exit 0 ;;
  "get pod")
    echo '{"items":[{"metadata":{"name":"old","deletionTimestamp":"x"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},
                    {"metadata":{"name":"new"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}'; exit 0 ;;
  "exec -n")
    [[ $4 == new ]] || exit 1
    printf 'cosign.pub\nx509.pem\n'; exit 0 ;;
esac
echo "stub oc: unexpected: $*" >&2; exit 1
EOF
chmod +x "$work/bin/oc"

failures=0
# run <name> <FAKE_KEYS> [args...]: fresh state, then the script's output in $out
run() {
  local name=$1 keys=$2; shift 2
  STATE=$work/$name; mkdir -p "$STATE/out"; : >"$STATE/argv.log"
  if out=$(STATE=$STATE FAKE_KEYS=$keys PATH="$work/bin:$PATH" "$here/signing-key.sh" "$@" 2>&1); then rc=0; else rc=$?; fi
}
# expect <name> <condition text> <test command...>
expect() {
  local name=$1 what=$2; shift 2
  if "$@"; then printf 'ok    %-34s %s\n' "$name" "$what"
  else printf 'FAIL  %-34s %s\n%s\n' "$name" "$what" "$out"; failures=$((failures + 1)); fi
}
contains() { grep -qF -- "$2" <<<"$1"; }
not() { ! "$@"; }

run empty ""
S=$work/empty
expect empty "exits 0"                          test "$rc" -eq 0
expect empty "x509.pem is an unencrypted PKCS8 key" contains "$(head -1 "$S/out/x509.pem")" "-----BEGIN PRIVATE KEY-----"
expect empty "x509.pem is ECDSA P-256"          contains "$(openssl pkey -in "$S/out/x509.pem" -noout -text 2>&1)" "prime256v1"
expect empty "cosign.pub is its public half"    test "$(openssl pkey -in "$S/out/x509.pem" -pubout)" == "$(cat "$S/out/cosign.pub")"
expect empty "prints the public key"            contains "$out" "-----BEGIN PUBLIC KEY-----"
expect empty "never prints the private key"     not contains "$out" "PRIVATE KEY"
expect empty "no command line holds the key"    not grep -qF "PRIVATE KEY" "$S/argv.log"
expect empty "deletes the controller pod"       grep -qF "delete pod -n openshift-pipelines -l app=tekton-chains-controller" "$S/argv.log"
expect empty "waits for the new pod's mount"    contains "$out" "Chains controller new has the key"
expect empty "removes nothing"                  test ! -e "$S/removed"

for k in x509.pem cosign.key cosign.password; do
  run "keep-$k" "cosign.pub $k "
  expect "keep-$k" "refuses without --replace"  test "$rc" -eq 2
  expect "keep-$k" "says why"                   contains "$out" "already holds a key ($k)"
  expect "keep-$k" "writes nothing"             not grep -q "^set data" "$work/keep-$k/argv.log"
done

run replace "cosign.key cosign.password cosign.pub " --replace
expect replace "exits 0"                        test "$rc" -eq 0
expect replace "writes a new x509.pem"          test -s "$work/replace/out/x509.pem"
expect replace "drops the cosign key and password" test "$(sort "$work/replace/removed" | tr '\n' ' ')" == "cosign.key cosign.password "

run missing missing
expect missing "fails without the Secret"       test "$rc" -eq 2
expect missing "says to install Chains"         contains "$out" "install OpenShift Pipelines with Chains first"

FAIL_DELETE=1 run nodelete ""
expect nodelete "fails when the pod cannot be deleted" test "$rc" -eq 2
expect nodelete "says the key is already written"  contains "$out" "the key is written; recreate the controller with: oc delete pod"

run badarg "" --force
expect badarg "rejects an unknown argument"     test "$rc" -eq 2

[[ $failures -eq 0 ]] || { echo "$failures case(s) failed" >&2; exit 1; }
echo "all cases passed"
