#!/usr/bin/env bash
# Render a kustomize directory with this cluster's tool images, by digest.
#
# The manifests in git name the tool images without a digest
# (image-registry.openshift-image-registry.svc:5000/clavis-tools/syft), because
# every cluster builds its own: the builds are not byte-reproducible, so a
# digest from one cluster does not exist on another. build-tools.sh records the
# digests it built in ConfigMap clavis-tool-images (namespace clavis-tools);
# this script substitutes them in Task steps and Deployment containers and
# prints the result for `oc apply`. It fails if any clavis-tools image would be
# left without a digest, so an image the cluster has not built cannot run by tag.
#
# Usage: tools/with-tool-images.sh <kustomize-dir> | oc apply --server-side -f -
set -euo pipefail

# shellcheck source=tools/common.sh
. "$(dirname "$0")/common.sh"   # NS, CM, REGISTRY, GIT_URL, STRATEGY, TOOL_LABEL, TOOLS

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
for c in oc jq; do command -v "$c" >/dev/null || die "$c is required"; done

dir=${1:-}
[[ -n $dir && -d $dir ]] || die "usage: $0 <kustomize-dir>"
abs=$(cd "$dir" && pwd)

data=$(oc get configmap "$CM" -n "$NS" -o json | jq -ce '.data // {}') ||
  die "no ConfigMap $CM in $NS; run tools/build-tools.sh first"

# Kustomize refuses an absolute resource path, so the directory is copied
# beside a temporary overlay that refers to it as ../base. The directory must
# be self-contained (no ../ references), as the lanes' tekton/ and
# infrastructure/ are; nothing is written into the checkout.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$abs" "$work/base"
mkdir "$work/overlay"

# What renders is the copy, so the copy is what gets checked: it must not
# reach outside itself, and nothing is fetched (the render also runs with no
# route out). cp -R keeps symlinks as links, and a link to a directory would
# bring in a kustomization from anywhere on disk, so no symlink is allowed.
[[ -z $(find "$work/base" -type l -print) ]] || die "$dir contains a symlink; render a plain directory"
# Every file kustomize reads as a kustomization: all three names it accepts.
kfiles=$(find "$work/base" -type f \( -name kustomization.yaml -o -name kustomization.yml -o -name Kustomization \))
refs=""
while IFS= read -r f; do
  [[ -n $f ]] || continue
  refs+=$(grep -v '^[[:space:]]*#' "$f" || true)$'\n'
done <<<"$kfiles"
[[ $refs != *../* ]] || die "$dir refers outside itself (../); render a self-contained directory"
[[ $refs != *://* ]] || die "$dir refers to a remote resource (://); render a self-contained directory"
# A YAML escape (\/, \x2f) could spell :// without the characters above.
[[ $refs != *\\* ]] || die "$dir has a backslash escape in a kustomization; write paths plainly"

# Kustomize rewrites Deployment containers by default; Tekton steps need a field spec.
cat >"$work/overlay/tekton-images.yaml" <<'EOF'
images:
  - path: spec/steps/image
    kind: Task
EOF
verified=()   # clavis-tools/<tool>@<digest> for each recorded, BuildRun-backed tool
{
  printf 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n'
  printf 'resources:\n  - ../base\n'
  printf 'configurations:\n  - tekton-images.yaml\nimages:\n'
  for t in "${TOOLS[@]}"; do
    ref=$(jq -r --arg t "$t" '.[$t] // empty' <<<"$data")
    [[ -n $ref ]] || continue
    [[ $ref =~ ^${REGISTRY//./\\.}/$NS/$t@(sha256:[0-9a-f]{64})$ ]] ||
      die "$(printf '%s key %s is not %s/%s/%s@sha256:<64 hex>: %q' "$CM" "$t" "$REGISTRY" "$NS" "$t" "$ref")"
    digest=${BASH_REMATCH[1]}
    # Identity, not only shape: a Succeeded BuildRun here must have produced
    # this digest from the recorded commit of this repository, with the tool's
    # own context directory and the clavis strategy. An image pushed by hand,
    # or built from another repository URL or directory, has no such BuildRun.
    # This catches operator error. It does not stop a release admin (the only
    # identity clavis-tools-writers lets create BuildRuns) from building a
    # commit GitHub serves under this URL from a fork: review the commit.
    commit=$(jq -r --arg k "$t-commit" '.[$k] // empty' <<<"$data")
    [[ $commit =~ ^[0-9a-f]{40}$ ]] || die "$CM has no 40-hex $t-commit"
    oc get buildrun -n "$NS" -l "$TOOL_LABEL=$t" -o json |
      jq -e --arg d "$digest" --arg rev "$commit" --arg url "$GIT_URL" \
        --arg ctx "tools/$t" --arg strategy "$STRATEGY" --arg label "$TOOL_LABEL" --arg t "$t" '
        any(.items[];
          .status.output.digest == $d and
          .metadata.labels[$label] == $t and
          .spec.build.spec.source.git.url == $url and
          .spec.build.spec.source.git.revision == $rev and
          .spec.build.spec.source.contextDir == $ctx and
          .spec.build.spec.strategy.name == $strategy and
          .spec.build.spec.strategy.kind == "ClusterBuildStrategy" and
          any(.status.conditions[]?; .type == "Succeeded" and .status == "True"))' >/dev/null ||
      die "no Succeeded BuildRun in $NS built $t $digest from $GIT_URL $commit (tools/$t, $STRATEGY); rebuild with tools/build-tools.sh"
    printf '  - name: %s/%s/%s\n    digest: %s\n' "$REGISTRY" "$NS" "$t" "$digest"
    verified+=("$NS/$t@$digest")
  done
} >"$work/overlay/kustomization.yaml"

# No route out: kustomize fetches remote bases over HTTPS or git, so HTTP goes
# to a dead proxy (env -u, because Go falls back to no_proxy when NO_PROXY is
# empty) and git may use no transport at all, not even file://. Go skips the
# proxy for loopback hosts; the text checks above refuse every URL spelling.
out=$(env -u NO_PROXY -u no_proxy HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 \
  https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 GIT_ALLOW_PROTOCOL=none \
  oc kustomize "$work/overlay") || die "kustomize failed for $dir"

# Every clavis-tools reference in the output must be one verified above: this
# catches a tool with no record, a tag, and a digest already written into a
# manifest (or a field the transformer does not reach, such as a sidecar).
# Only image fields count (kustomize prints each as `image: <ref>`), so a
# policy message or annotation that names the namespace is not an image.
unverified=$(grep -E '^[[:space:]-]*image:[[:space:]]' <<<"$out" |
  grep -oE "$NS/[a-z0-9-]+[^[:space:]\"']*" | sort -u |
  grep -vxF -f <(printf '%s\n' "${verified[@]:-}") || true)
[[ -z $unverified ]] ||
  die "not a recorded digest: $(tr '\n' ' ' <<<"$unverified")- build it with tools/build-tools.sh"
printf '%s\n' "$out"
