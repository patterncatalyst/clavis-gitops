# tools/

UBI-based images for the tools the pipelines run, built on the cluster from
the Containerfiles here and run by the digest each cluster built. Each one starts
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

`build-tools.sh` creates one Shipwright BuildRun per tool with the
`clavis-buildah` strategy (from clavis-java), building `tools/<name>` at the
given commit of this repository on GitHub (the commit must be the one checked
out, so what you reviewed is what is built). It prints
`image-registry.openshift-image-registry.svc:5000/clavis-tools/<name>@sha256:...`
for each and records the digests in ConfigMap `clavis-tool-images`, keeping
the digest it replaces as `<name>-previous` so pods still running it are
admitted until the next apply. To stop admitting a replaced digest at once (a
vulnerable or suspect build), delete that key. New pods of that digest are
then refused; running ones keep running until you restart them:

```bash
oc patch configmap clavis-tool-images -n clavis-tools --type merge -p '{"data":{"syft-previous":null}}'
```

The manifests in git name these images without a digest. The builds are not
byte-identical (each applies the RPM errata of the day), so a digest from one
cluster does not exist on another. Apply anything that uses a tool image
through `with-tool-images.sh`, which adds the recorded digests and refuses to
render a `clavis-tools` image it has none for:

```bash
tools/with-tool-images.sh infrastructure/ | oc apply --server-side --force-conflicts -f -
tools/with-tool-images.sh ../clavis-java/tekton/ | oc apply -f -
```

Only members of `clavis-release-admins` or `system:masters` can change the
ConfigMap or create Builds and BuildRuns in `clavis-tools`
(`admission-tools.yaml`); the build lanes can pull from the namespace but not
write to it. `with-tool-images.sh` trusts a digest only if a Succeeded BuildRun
built it from this repository at the recorded commit, from `tools/<name>`, with
the `clavis-buildah` strategy, and it renders with no network route, so a
remote kustomize base cannot be pulled in. For the same reason it refuses any
`://`, `../` or backslash escape in a kustomization file, even in a patch or
annotation. The values both scripts share are in
`common.sh`.

| File | What it does |
|---|---|
| `rbac.yaml` | Namespace `clavis-tools`; ServiceAccount `tools-builder` (buildah under `pipelines-scc`, push to this namespace only); pull-only access for the `clavis` and `clavis-highside` ServiceAccounts |
| `build-tools.sh` | Builds the tools at one commit, prints their digests and records them in ConfigMap `clavis-tool-images` |
| `with-tool-images.sh` | Renders a kustomize directory with the recorded digests, for `oc apply` |
| `admission-tools.yaml` | Admission policy: only release admins write the record, Builds and BuildRuns; the Shipwright controller may update and prune BuildRuns |
| `tool-images-configmap.yaml` | The record, empty until the first build: the policy in `infrastructure/admission-tool-images.yaml` reads it, and refuses every pod while it is missing |
| `common.sh` | Values shared by `build-tools.sh` and `with-tool-images.sh` |
| `verify-tool-images.sh` | Live checks of both admission policies with server-side dry runs |
| `test-with-tool-images.sh` | Offline cases for `with-tool-images.sh` (stub `oc`, no cluster) |
| `*/Containerfile` | One image each; bump the version and its checksum or hash together |

The pull-only binding means a build lane can run a tool image but cannot
overwrite it. Whoever else holds `edit` in `clavis-tools` could push a new
image under a tool's tag; the tasks name each image by digest, so a replaced
tag changes nothing they run. The syft and oras images are linux/amd64 only.

On a disconnected cluster these images come across the transfer gate with the
rest of the mirrored content instead of being built there; the Containerfiles
are the record of what they contain.
