# shellcheck shell=bash disable=SC2034  # constants for the scripts that source this file
# Shared by build-tools.sh, which builds and records the tool images, and
# with-tool-images.sh, which trusts a recorded digest only if a BuildRun with
# exactly these source, strategy and label values produced it.
NS=clavis-tools
CM=clavis-tool-images
REGISTRY=image-registry.openshift-image-registry.svc:5000
GIT_URL=https://github.com/patterncatalyst/clavis-gitops
STRATEGY=clavis-buildah
TOOL_LABEL=clavis.patterncatalyst.io/tool
TOOLS=(syft oras pypiserver)
