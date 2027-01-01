#!/usr/bin/env bash
# Run the clavis policy (policy/rego, data in policy/data) over files and
# kustomize directories. The PR gate in clavis-gitops, clavis-java and
# clavis-python calls this.
#
#   policy/check.sh <path>...
#
# Each path is one of:
#   a directory with kustomization.yaml   rendered with kubectl kustomize
#   Containerfile or Dockerfile           checked as a Containerfile
#   uv.lock                               checked as a lock file
#   *.yaml / *.yml                        checked as manifests
# CLAVIS_POLICY_DIR points at another copy of this directory (the lanes pull
# it from clavis-gitops at a pinned commit). Exit status: 0 when every check
# passes, 1 when a rule denies, 2 on a usage or tool error.
#
# A kustomization that names a remote base fails before it is rendered, so
# the render never fetches anything. check-repo.sh finds every path to check.
set -euo pipefail

policy=${CLAVIS_POLICY_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}
die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v conftest >/dev/null || die "conftest is required"
[[ -d $policy/rego && -d $policy/data ]] || die "no policy at $policy (rego/ and data/)"
[[ $# -gt 0 ]] || die "usage: $0 <path>..."

tmp=""
trap '[[ -z $tmp ]] || rm -rf -- "$tmp"' EXIT
tmp=$(mktemp -d)

# The rules without their *_test.rego files.
mkdir -p "$tmp/rego"
(cd "$policy/rego" && find . -name '*.rego' ! -name '*_test.rego' -print0 |
  while IFS= read -r -d '' f; do
    mkdir -p "$tmp/rego/$(dirname "$f")"
    cp "$f" "$tmp/rego/$f"
  done)
find "$tmp/rego" -name '*.rego' >"$tmp/rules"
[[ -s $tmp/rules ]] || die "no rules in $policy/rego"

# One rule set per file type, so each file meets only the rules for its kind.
# conftest passes a file when no rule in the namespace ran; that is an error.
run() {
  local ns=$1 parser=$2 file=$3 out status
  set +e
  out=$(conftest test --no-color --namespace "clavis.$ns" --parser "$parser" \
    -p "$tmp/rego" -d "$policy/data" -- "$file" 2>&1)
  status=$?
  set -e
  printf '%s\n' "$out"
  if [[ $status -eq 0 ]] && grep -qE '^0 tests?,' <<<"$out"; then
    die "$file: no rule in clavis.$ns ran"
  fi
  return "$status"
}

# kustomize fetches remote bases at render time, which the gate cannot pin.
remote_bases() {
  local k found=1
  while IFS= read -r -d '' k; do
    while IFS= read -r ref; do
      [[ -n $ref ]] || continue
      printf 'FAIL - %s - remote kustomize base %s; vendor it into the repository\n' "$k" "$ref"
      found=0
    done < <(yq '(.resources // []) + (.bases // []) + (.components // []) | .[] | select(test("://|^git@|^github\\.com/|\\?ref="))' "$k")
  done < <(find "$1" \( -name 'kustomization.yaml' -o -name 'kustomization.yml' -o -name 'Kustomization' \) -print0)
  return "$found"
}

rc=0
n=0
for path in "$@"; do
  if [[ -d $path ]]; then
    [[ -f $path/kustomization.yaml || -f $path/kustomization.yml || -f $path/Kustomization ]] ||
      die "$path: a directory without a kustomization"
    command -v kubectl >/dev/null || die "kubectl is required to render $path"
    command -v yq >/dev/null || die "yq is required to check $path"
    echo "== $path (rendered)"
    if remote_bases "$path"; then rc=1; continue; fi
    n=$((n + 1))
    out=$tmp/rendered-$n.yaml
    kubectl kustomize "$path" >"$out" || die "$path: kustomize build failed"
    run manifests yaml "$out" || rc=1
  else
    [[ -f $path ]] || die "$path: no such file"
    echo "== $path"
    case "${path##*/}" in
      Containerfile | Dockerfile | Containerfile.* | Dockerfile.* | *.Containerfile | *.Dockerfile)
        # A syntax directive makes BuildKit pull a frontend image first.
        if head -n 5 -- "$path" | grep -qiE '^#[[:space:]]*syntax[[:space:]]*='; then
          printf 'FAIL - %s - a # syntax= directive pulls a frontend image\n' "$path"
          rc=1
        fi
        run containerfile dockerfile "$path" || rc=1 ;;
      uv.lock) run uvlock toml "$path" || rc=1 ;;
      kustomization.yaml | kustomization.yml | Kustomization) die "$path: pass the directory, so it is checked rendered" ;;
      *.yaml | *.yml) run manifests yaml "$path" || rc=1 ;;
      *) die "$path: not a Containerfile, uv.lock or YAML file" ;;
    esac
  fi
done
exit "$rc"
