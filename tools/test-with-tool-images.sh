#!/usr/bin/env bash
# Offline cases for with-tool-images.sh. A stub `oc` answers the ConfigMap read
# from $FAKE_CM and the BuildRun list from $FAKE_BR, and hands `oc kustomize`
# to the real oc, or to kubectl.
# Usage: tools/test-with-tool-images.sh   (needs oc or kubectl, and jq; no cluster)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
real_oc=$(command -v oc || command -v kubectl) || { echo "oc or kubectl is required" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/oc" <<EOF
#!/usr/bin/env bash
if [[ \$1 == get && \$2 == configmap ]]; then
  [[ -n \${FAKE_CM:-} ]] || { echo 'Error from server (NotFound)' >&2; exit 1; }
  printf '%s\n' "\$FAKE_CM"; exit 0
fi
if [[ \$1 == get && \$2 == buildrun ]]; then
  args="\$*"; tool=\${args##*clavis.patterncatalyst.io/tool=}; tool=\${tool%% *}
  jq -c --arg t "\$tool" '{items: [.[] | select(.tool == \$t) | .br]}' <<<"\${FAKE_BR:-[]}"; exit 0
fi
exec "$real_oc" "\$@"
EOF
chmod +x "$work/bin/oc"

R=image-registry.openshift-image-registry.svc:5000/clavis-tools
D1=sha256:$(printf 'a%.0s' {1..64})
D2=sha256:$(printf 'b%.0s' {1..64})
REV=$(printf '1%.0s' {1..40})
REV2=$(printf '2%.0s' {1..40})

# A fixture with every kind the helper rewrites.
mkdir -p "$work/k"
printf 'resources: [task.yaml, deploy.yaml]\n' >"$work/k/kustomization.yaml"
cat >"$work/k/task.yaml" <<EOF
apiVersion: tekton.dev/v1
kind: Task
metadata: {name: sbom}
spec:
  steps:
    - name: syft
      image: $R/syft
    - name: attach
      image: $R/oras
    - name: other
      image: registry.access.redhat.com/ubi10/ubi-minimal@$D1
EOF
cat >"$work/k/deploy.yaml" <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: mirror}
spec:
  selector: {matchLabels: {app: m}}
  template:
    metadata: {labels: {app: m}}
    spec:
      containers:
        - name: m
          image: $R/pypiserver
EOF
# variant <name> <sed expression on task.yaml>: a copy of the fixture
variant() {
  cp -R "$work/k" "$work/$1"
  sed -e "$2" "$work/k/task.yaml" >"$work/$1/task.yaml"
}
variant tagged "s|image: $R/syft\$|image: $R/syft:1.0|"
variant stale "s|image: $R/syft\$|image: $R/syft@$D2|"
cp -R "$work/k" "$work/sidecar"
cat >>"$work/sidecar/task.yaml" <<EOF
  sidecars:
    - name: s
      image: $R/syft@$D2
EOF
mkdir -p "$work/syft-only"
printf 'resources: [task.yaml]\n' >"$work/syft-only/kustomization.yaml"
printf 'apiVersion: tekton.dev/v1\nkind: Task\nmetadata: {name: s}\nspec:\n  steps:\n    - name: syft\n      image: %s/syft\n' "$R" \
  >"$work/syft-only/task.yaml"
cp -R "$work/k" "$work/outside"
printf '# comment with ../ is fine\nresources: [task.yaml, deploy.yaml, ../k/task.yaml]\n' >"$work/outside/kustomization.yaml"
cp -R "$work/k" "$work/url"
printf 'resources: [task.yaml, deploy.yaml, https://example.invalid/cm.yaml]\n' >"$work/url/kustomization.yaml"
# kustomize also reads a file named Kustomization.
cp -R "$work/k" "$work/capital"; rm "$work/capital/kustomization.yaml"
printf 'resources: [task.yaml, deploy.yaml, ../k/task.yaml]\n' >"$work/capital/Kustomization"
# A symlink to a directory with its own kustomization, outside the tree.
mkdir -p "$work/elsewhere"
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: from-outside}\n' >"$work/elsewhere/cm.yaml"
printf 'resources: [cm.yaml]\n' >"$work/elsewhere/kustomization.yaml"
cp -R "$work/k" "$work/linked"; ln -s "$work/elsewhere" "$work/linked/extdir"
printf 'resources: [task.yaml, deploy.yaml, extdir]\n' >"$work/linked/kustomization.yaml"
# A YAML escape spells :// without the characters.
cp -R "$work/k" "$work/escaped"
printf 'resources: [task.yaml, deploy.yaml, "https:\\/\\/example.invalid/cm.yaml"]\n' >"$work/escaped/kustomization.yaml"
# A remote base with no scheme passes the text check; the render has no route out.
cp -R "$work/k" "$work/remote"
printf 'resources: [task.yaml, deploy.yaml, "github.com/example/repo//dir?ref=v1"]\n' >"$work/remote/kustomization.yaml"

# cm <tool=digest>...: a record whose commits are all $REV
cm() {
  local out='{}' kv
  for kv in "$@"; do
    out=$(jq -c --arg t "${kv%%=*}" --arg d "${kv#*=}" --arg r "$R" --arg rev "$REV" \
      '. + {($t): "\($r)/\($t)@\($d)", ($t + "-commit"): $rev}' <<<"$out")
  done
  jq -c '{data: .}' <<<"$out"
}
# br <tool> <digest> <revision> <True|False> [jq edit]: one BuildRun as
# build-tools.sh creates it, optionally edited; pipe several into brs
br() {
  jq -nc --arg t "$1" --arg d "$2" --arg rev "$3" --arg ok "$4" \
    '{tool: $t, br: {metadata: {labels: {"clavis.patterncatalyst.io/tool": $t}},
      spec: {build: {spec: {
        source: {type: "Git", git: {url: "https://github.com/patterncatalyst/clavis-gitops", revision: $rev},
                 contextDir: "tools/\($t)"},
        strategy: {name: "clavis-buildah", kind: "ClusterBuildStrategy"}}}},
      status: {output: {digest: $d}, conditions: [{type: "Succeeded", status: $ok}]}}} | .br |= ('"${5:-.}"')'
}
brs() { jq -sc .; }
ALL_CM=$(cm "syft=$D1" "oras=$D2" "pypiserver=$D1")
ALL_BR=$( { br syft "$D1" "$REV" True; br oras "$D2" "$REV" True; br pypiserver "$D1" "$REV" True; } | brs)
with_syft() { { br syft "$@"; br oras "$D2" "$REV" True; br pypiserver "$D1" "$REV" True; } | brs; }

failures=0
# check <name> <pass|fail> <dir> <cm JSON or ""> <BuildRuns JSON> <text the output must contain>
check() {
  local name=$1 want=$2 dir=$3 cmj=$4 brj=$5 pattern=$6 out got
  if out=$(FAKE_CM=$cmj FAKE_BR=$brj PATH="$work/bin:$PATH" "$here/with-tool-images.sh" "$dir" 2>&1); then got=pass; else got=fail; fi
  grep -qF -- "$pattern" <<<"$out" || got="$got without '$pattern'"
  if [[ $got == "$want" ]]; then
    printf 'ok    %-44s %s\n' "$name" "$want"
  else
    printf 'FAIL  %-44s want %s, got %s\n%s\n' "$name" "$want" "$got" "$out"
    failures=$((failures + 1))
  fi
}
K=$work/k
NOBR="no Succeeded BuildRun in clavis-tools built syft"
check "recorded: Task step"                    pass "$K" "$ALL_CM" "$ALL_BR" "image: $R/syft@$D1"
check "recorded: second step"                  pass "$K" "$ALL_CM" "$ALL_BR" "image: $R/oras@$D2"
check "recorded: Deployment"                   pass "$K" "$ALL_CM" "$ALL_BR" "image: $R/pypiserver@$D1"
check "other images untouched"                 pass "$K" "$ALL_CM" "$ALL_BR" "ubi-minimal@$D1"
check "partial record, unused tool missing"    pass "$work/syft-only" "$(cm "syft=$D1")" "$ALL_BR" "image: $R/syft@$D1"
check "no ConfigMap"                           fail "$K" "" "$ALL_BR" "run tools/build-tools.sh first"
check "a used tool not recorded"               fail "$K" "$(cm "syft=$D1" "pypiserver=$D1")" "$ALL_BR" "not a recorded digest: clavis-tools/oras"
check "a tag recorded instead of a digest"     fail "$K" "$(jq -c --arg r "$R" '.data.syft = "\($r)/syft:latest"' <<<"$ALL_CM")" "$ALL_BR" "is not image-registry"
check "another tool's repository recorded"     fail "$K" "$(jq -c --arg r "$R" --arg a "$D1" '.data.syft = "\($r)/oras@\($a)"' <<<"$ALL_CM")" "$ALL_BR" "is not image-registry"
check "an outside registry recorded"           fail "$K" "$(jq -c --arg a "$D1" '.data.syft = "quay.io/x/syft@\($a)"' <<<"$ALL_CM")" "$ALL_BR" "is not image-registry"
check "a short digest recorded"                fail "$K" "$(jq -c --arg r "$R" '.data.syft = "\($r)/syft@sha256:abc"' <<<"$ALL_CM")" "$ALL_BR" "is not image-registry"
check "no commit recorded"                     fail "$K" "$(jq -c 'del(.data["syft-commit"])' <<<"$ALL_CM")" "$ALL_BR" "has no 40-hex syft-commit"
check "no BuildRun for the digest"             fail "$K" "$ALL_CM" "$( { br oras "$D2" "$REV" True; br pypiserver "$D1" "$REV" True; } | brs)" "$NOBR"
check "BuildRun produced another digest"       fail "$K" "$ALL_CM" "$(with_syft "$D2" "$REV" True)" "$NOBR"
check "BuildRun from another commit"           fail "$K" "$ALL_CM" "$(with_syft "$D1" "$REV2" True)" "$NOBR"
check "BuildRun that failed"                   fail "$K" "$ALL_CM" "$(with_syft "$D1" "$REV" False)" "$NOBR"
check "BuildRun from a fork"                   fail "$K" "$ALL_CM" "$(with_syft "$D1" "$REV" True '.spec.build.spec.source.git.url = "https://github.com/someone/clavis-gitops"')" "$NOBR"
check "BuildRun of another directory"          fail "$K" "$ALL_CM" "$(with_syft "$D1" "$REV" True '.spec.build.spec.source.contextDir = "tools/oras"')" "$NOBR"
check "BuildRun with another strategy"         fail "$K" "$ALL_CM" "$(with_syft "$D1" "$REV" True '.spec.build.spec.strategy.name = "buildah"')" "$NOBR"
check "BuildRun with a namespaced strategy"     fail "$K" "$ALL_CM" "$(with_syft "$D1" "$REV" True '.spec.build.spec.strategy.kind = "BuildStrategy"')" "$NOBR"
check "BuildRun labelled as another tool"      fail "$K" "$ALL_CM" "$(with_syft "$D1" "$REV" True '.metadata.labels["clavis.patterncatalyst.io/tool"] = "oras"')" "$NOBR"
# The transformer replaces whatever tag or digest a matching image carries.
check "manifest tag replaced by the record"    pass "$work/tagged" "$ALL_CM" "$ALL_BR" "image: $R/syft@$D1"
check "stale digest replaced by the record"    pass "$work/stale" "$ALL_CM" "$ALL_BR" "image: $R/syft@$D1"
check "a sidecar the transformer cannot reach" fail "$work/sidecar" "$ALL_CM" "$ALL_BR" "not a recorded digest: clavis-tools/syft@$D2"
check "a directory that reaches outside"       fail "$work/outside" "$ALL_CM" "$ALL_BR" "refers outside itself"
check "a remote resource by URL"               fail "$work/url" "$ALL_CM" "$ALL_BR" "refers to a remote resource"
check "a Kustomization file that reaches outside" fail "$work/capital" "$ALL_CM" "$ALL_BR" "refers outside itself"
check "a symlink to a directory outside"       fail "$work/linked" "$ALL_CM" "$ALL_BR" "contains a symlink"
check "a URL written with YAML escapes"        fail "$work/escaped" "$ALL_CM" "$ALL_BR" "backslash escape"
check "a remote base with no scheme"           fail "$work/remote" "$ALL_CM" "$ALL_BR" "transport 'https' not allowed"
check "the real infrastructure/"               pass "$here/../infrastructure" "$ALL_CM" "$ALL_BR" "image: $R/pypiserver@$D1"

[[ $failures -eq 0 ]] || { echo "$failures case(s) failed" >&2; exit 1; }
echo "all cases passed"
