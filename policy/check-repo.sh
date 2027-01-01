#!/usr/bin/env bash
# Run policy/check.sh over everything a repository holds that the gate
# covers, so a new directory or file is checked without editing CI:
#   every directory with a kustomization      rendered
#   every other *.yaml / *.yml                as manifests, unless a
#                                             kustomization lists it (it is
#                                             checked rendered)
#   Containerfile*, Dockerfile*, uv.lock      by type
# Files come from git: tracked ones, plus untracked ones not ignored by
# .gitignore, so a local run also sees a file not yet added.
#
#   policy/check-repo.sh [<repo-root>]
#
# Skipped: .github/workflows/, this policy directory itself, and the glob
# patterns in <repo-root>/.policy-ignore (one per line; # starts a comment)
# for files that never reach the cluster, such as a local compose stack. An
# ignore pattern may not cover a Containerfile, a uv.lock, or anything in a
# kustomize, tekton or shipwright directory.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "${1:-.}" && pwd)
die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
command -v git >/dev/null || die "git is required"
command -v yq >/dev/null || die "yq is required"
git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "$root is not a git work tree"

# This policy directory (its data, Conforma rules and test fixtures), when
# the repository checked is the one holding it.
own_policy=""
case "$here" in "$root"/*) own_policy=${here#"$root"/} ;; esac

ignores=()
if [[ -f $root/.policy-ignore ]]; then
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}
    line=${line#"${line%%[![:space:]]*}"}
    line=${line%"${line##*[![:space:]]}"}
    [[ -n $line ]] && ignores+=("$line")
  done <"$root/.policy-ignore"
fi

is_kustomization() {
  case "${1##*/}" in kustomization.yaml | kustomization.yml | Kustomization) return 0 ;; esac
  return 1
}

files=()
while IFS= read -r -d '' f; do
  [[ -e $root/$f ]] && files+=("$f")
done < <(git -C "$root" ls-files -z --cached --others --exclude-standard)

# Directories (repo-relative) that hold a kustomization.
kdirs=()
for f in "${files[@]}"; do is_kustomization "$f" && kdirs+=("$(dirname "$f")"); done

# May this file be ignored? Not if it is built or rendered.
protected() {
  local f=$1 d
  case "${f##*/}" in Containerfile* | Dockerfile* | *.Containerfile | *.Dockerfile | uv.lock) return 0 ;; esac
  is_kustomization "$f" && return 0
  case "/$f" in */tekton/* | */shipwright/*) return 0 ;; esac
  for d in "${kdirs[@]+"${kdirs[@]}"}"; do
    [[ $d == . || $f == "$d"/* ]] && return 0
  done
  return 1
}

skipped() {
  local f=$1 g
  case "$f" in .github/workflows/*) return 0 ;; esac
  [[ -n $own_policy && $f == "$own_policy"/* ]] && return 0
  for g in "${ignores[@]+"${ignores[@]}"}"; do
    # shellcheck disable=SC2053 # $g is a glob on purpose
    if [[ $f == $g ]]; then
      protected "$f" && die ".policy-ignore pattern '$g' covers $f, which the gate must check"
      return 0
    fi
  done
  return 1
}

# dir/ref with ./ and ../ resolved, as a repo-relative path (portable: no
# GNU realpath).
normalize() {
  local part out=() parts
  IFS=/ read -ra parts <<<"$1"
  for part in "${parts[@]}"; do
    case "$part" in
      "" | .) ;;
      ..) [[ ${#out[@]} -gt 0 ]] && unset 'out[${#out[@]}-1]' ;;
      *) out+=("$part") ;;
    esac
  done
  (IFS=/; printf '%s\n' "${out[*]}")
}

# Files a kustomization lists as a resource or patch, repo-relative.
listed=()
for f in "${files[@]}"; do
  is_kustomization "$f" || continue
  skipped "$f" && continue
  d=$(dirname "$f")
  while IFS= read -r r; do
    [[ -n $r ]] && listed+=("$(normalize "$d/$r")")
  done < <(yq '(.resources // []) + (.patches // [] | map(.path // "")) | .[] | select(. != "")' "$root/$f")
done

is_listed() {
  local f=$1 l
  for l in "${listed[@]+"${listed[@]}"}"; do [[ $l == "$f" ]] && return 0; done
  return 1
}

paths=()
for f in "${files[@]}"; do
  skipped "$f" && continue
  if is_kustomization "$f"; then
    paths+=("$root/$(dirname "$f")")
    continue
  fi
  case "${f##*/}" in
    Containerfile | Dockerfile | Containerfile.* | Dockerfile.* | *.Containerfile | *.Dockerfile | uv.lock) paths+=("$root/$f") ;;
    *.yaml | *.yml) is_listed "$f" || paths+=("$root/$f") ;;
  esac
done

[[ ${#paths[@]} -gt 0 ]] || die "nothing to check under $root"
exec "$here/check.sh" "${paths[@]}"
