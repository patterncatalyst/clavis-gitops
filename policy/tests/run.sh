#!/usr/bin/env bash
# End-to-end check of policy/check.sh: every fixture under deny/ must fail
# (exit 1) with the text on its "# expect:" line in the output, and every
# fixture under pass/ must pass (exit 0). A fixture is a YAML file, or a
# directory holding a Containerfile, a uv.lock or a kustomization.yaml. This runs the rules through conftest and each parser
# (dockerfile, toml, yaml, kustomize), which the opa unit tests do not.
#
#   policy/tests/run.sh
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
check=$here/../check.sh
fail=0

expect() {
  local want=$1 path=$2 text="" file out rc
  file=$path
  [[ -d $path ]] && file=$path/kustomization.yaml
  [[ $want -eq 1 && -f $file ]] && text=$(sed -n 's/^# expect: //p' "$file" | head -n 1)
  if [[ $want -eq 1 && -z $text ]]; then
    printf 'FAIL  %s has no "# expect:" line\n' "${path#"$here"/}"
    fail=1
    return
  fi
  out=$("$check" "$path" 2>&1)
  rc=$?
  if [[ $rc -eq $want ]] && { [[ -z $text ]] || grep -qF -- "$text" <<<"$out"; }; then
    printf 'ok    exit %d  %s\n' "$rc" "${path#"$here"/}"
  else
    printf 'FAIL  exit %d, want %d %s %s\n%s\n' "$rc" "$want" "${text:+(and \"$text\")}" "${path#"$here"/}" "$out"
    fail=1
  fi
}

# The file to check for a fixture: a YAML file as is, a directory by what it holds.
target() {
  local f=$1
  if [[ -d $f ]]; then
    if [[ -f $f/kustomization.yaml ]]; then echo "$f"
    elif [[ -f $f/Containerfile ]]; then echo "$f/Containerfile"
    elif [[ -f $f/uv.lock ]]; then echo "$f/uv.lock"
    else echo "$f/(empty fixture)"
    fi
  else
    echo "$f"
  fi
}

for want in 1:deny 0:pass; do
  code=${want%%:*} dir=$here/${want#*:}
  for f in "$dir"/*; do
    expect "$code" "$(target "$f")"
  done
done
# check-repo.sh, in a throwaway git repository built from the fixtures. The
# setup runs after the first commit stage, so the files it adds are untracked.
repo_case() {
  local want=$1 label=$2 setup=$3 dir rc out
  dir=$(mktemp -d)
  (
    cd "$dir" && git init -q . &&
      mkdir -p deploy && cp "$here/pass/kustomize/"* deploy/ &&
      git add -A && eval "$setup"
  ) || { printf 'FAIL  setup for %s\n' "$label"; fail=1; rm -rf -- "$dir"; return; }
  out=$("$here/../check-repo.sh" "$dir" 2>&1)
  rc=$?
  rm -rf -- "$dir"
  if [[ $rc -eq $want ]]; then
    printf 'ok    exit %d  check-repo: %s\n' "$rc" "$label"
  else
    printf 'FAIL  exit %d, want %d  check-repo: %s\n%s\n' "$rc" "$want" "$label" "$out"
    fail=1
  fi
}

repo_case 0 "a clean repository" "true"
repo_case 1 "a Containerfile under .github/" "mkdir -p .github/evil && printf 'FROM evil.io/x:latest\n' > .github/evil/Containerfile"
repo_case 2 "an ignore pattern over a kustomize directory" "printf 'deploy/*\n' > .policy-ignore"
repo_case 0 "an ignore pattern over a local compose file" "mkdir -p observability && printf 'services: {}\n' > observability/compose.yaml && printf 'observability/*\n' > .policy-ignore"
repo_case 1 "a capital-K Kustomization" "git mv deploy/kustomization.yaml deploy/Kustomization && printf 'images:\n  - {name: app, newName: evil.io/x, newTag: latest}\nresources: [deployment.yaml]\n' > deploy/Kustomization"
repo_case 1 "an untracked manifest" "printf 'kind: Pod\nmetadata: {name: p}\nspec: {hostNetwork: true, containers: []}\n' > extra.yaml"

expect 2 "$here/no-such-file.yaml"
expect 2 "$here/deny/kustomize/kustomization.yaml"

exit "$fail"
