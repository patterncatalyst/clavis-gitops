# tools/

UBI-based images for the tools the pipelines run, built on the cluster from
the Containerfiles here, to be pinned by digest in the tasks. Each one starts
from a Red Hat base, adds one upstream release whose checksum or hash is in the
Containerfile, and applies the RPM errata released since the base was built.

| Image | Base | Adds | For |
|---|---|---|---|
| `syft/` | `ubi10/ubi-minimal` | Syft release binary, SHA-256 checked against the release's checksums file | SBOM step of both lanes |
| `oras/` | `ubi10/ubi-minimal` | ORAS release binary, SHA-256 checked the same way | SBOM push of both lanes |
| `pypiserver/` | `ubi10/python-314-minimal` | pypiserver and its four dependencies, all pure-Python wheels installed with `--require-hashes --only-binary=:all: --no-deps` | the high side's PyPI mirror |

`roxctl` needs no image here: Red Hat publishes it on a UBI base. `oc` comes
from Red Hat's `ose-cli` image.

```bash
oc apply -k tools/                      # namespace clavis-tools, builder and pull RBAC
tools/build-tools.sh <commit-sha>       # all three; or name some: ... <sha> syft oras
```

The SBOM tasks in both lanes and `infrastructure/pypi-mirror.yaml` name these
images by digest. Renovate cannot see the internal registry, so a version bump
is a Containerfile change, a rebuild, and a new digest in four places: the
`syft-image` and `oras-image` defaults in clavis-java, the syft step in
clavis-python, and the PyPI mirror.

`build-tools.sh` creates one Shipwright BuildRun per tool with the
`clavis-buildah` strategy (from clavis-java), building `tools/<name>` at the
given commit of this repository on GitHub (the commit must be the one checked
out, so what you reviewed is what is built), and prints `image-registry.openshift-image-registry.svc:5000/clavis-tools/<name>@sha256:...`
for each. Put those digests in the task defaults and in
`infrastructure/pypi-mirror.yaml`.

| File | What it does |
|---|---|
| `rbac.yaml` | Namespace `clavis-tools`; ServiceAccount `tools-builder` (buildah under `pipelines-scc`, push to this namespace only); pull-only access for the `clavis` and `clavis-highside` ServiceAccounts |
| `build-tools.sh` | Builds the tools at one commit and prints their digests |
| `*/Containerfile` | One image each; bump the version and its checksum or hash together |

The pull-only binding means a build lane can run a tool image but cannot
overwrite it. Whoever else holds `edit` in `clavis-tools` could push a new
image under a tool's tag; the tasks name each image by digest, so a replaced
tag changes nothing they run. The syft and oras images are linux/amd64 only.

On a disconnected cluster these images come across the transfer gate with the
rest of the mirrored content instead of being built there; the Containerfiles
are the record of what they contain.
