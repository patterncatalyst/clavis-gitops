# infrastructure/

Cluster scaffolding the two build lanes run on. Apply it after the operators:

```bash
bootstrap/install-operators.sh
oc apply --server-side --force-conflicts -k infrastructure/   # Chains settings take over operator defaults
infrastructure/verify-airgap.sh
infrastructure/verify-signing.sh     # after the signing key exists; add an image to verify it
```

| File | What it creates |
|---|---|
| `namespaces.yaml` | `clavis` (low side, Java lane) and `clavis-highside` (high side, Python lane) |
| `rbac-highside.yaml` | `clavis-builder`, the least-privilege ServiceAccount high-side PipelineRuns and BuildRuns run as (see below) |
| `pypi-mirror.yaml` | pypiserver serving a curated wheelhouse from a PVC, with a Service and an edge-TLS Route |
| `networkpolicy-highside.yaml` | Denies all egress from `clavis-highside` except same-namespace, DNS, the internal registry, StackRox Central and the Kubernetes API |
| `networkpolicy-highside-ingress.yaml` | Denies ingress to `clavis-highside` except from the same namespace, and lets the router reach only the mirror pod |
| `admission-highside.yaml` | Admission policies: a high-side BuildRun names a Build, runs as `clavis-builder` and overrides nothing; a high-side Build uses the gated `buildah-airgap` strategy |
| `tektonconfig-chains.yaml` | Tekton Chains settings, applied server-side so only `spec.chain` is owned here: cosign key signer (x509), image signatures and PipelineRun provenance stored in the OCI registry, no TaskRun attestations, no transparency log |
| `verify-signing.sh` | 8 checks on the Chains settings, the key Secret (names only) and that build ServiceAccounts cannot get, list or watch it; given an image, 3 more: `cosign verify --key`, signed provenance from a PipelineRun of the gated pipeline in which the scan gate succeeded, and a throwaway key rejected. `--key <file>` verifies against a public key you hold |
| `verify-airgap.sh` | 15 checks: probe pods show the high side reaches the mirror and the Kubernetes API but not the internet, the low side cannot reach the mirror, and the mirror refuses uploads; `clavis-builder` cannot change the NetworkPolicy or exec into pods; server-side dry runs show the admission policies deny a BuildRun override and an ungated Build. A pre-flight fails if the policy's apiserver IP does not match the cluster |

`verify-airgap.sh` needs outbound internet from the low side for its two
controls (pypi.org, and portquiz.net, which answers on every TCP port).

Both lanes push to the built-in registry at
`image-registry.openshift-image-registry.svc:5000/<namespace>/<image>`, so no
registry is deployed here.

## The high-side build identity

OpenShift Pipelines gives every namespace a `pipeline` ServiceAccount bound to
ClusterRole `edit`. On the high side, `edit` could delete the deny-egress
NetworkPolicy or exec into the mirror pod and skip the transfer gate. High-side
runs use `clavis-builder` instead (the Python lane's PipelineRun and BuildRun
name it), which can only create BuildRuns, use the build SCC, and push to the
namespace's registry. The `pipeline` SA still exists; do not run high-side
work as it.

Creating a BuildRun is still a lever: Shipwright lets a BuildRun override the
Build's parameters, env, source and output, which would let whoever starts a
build replace the approved base images. `admission-highside.yaml` denies those
overrides in `clavis-highside`, so the Build, applied by someone with rights in
the namespace, is the only source of those values.

## What the gap does not close

- **DNS.** Cluster DNS resolves external names, so a hostile build step could
  tunnel data out in DNS queries. A real high side restricts the CoreDNS
  forwarders.
- **Registry pull-through.** The internal registry fetches upstream content for
  ImageStreams with `referencePolicy: Local`, such as the `openshift` sample
  streams on CRC. The Python lane's build strategy (in clavis-python) pulls
  only the Build's approved images by digest and builds with `--pull=never`,
  so content arriving that way is used only if it was approved. The gate is
  tested offline with the strategy's pinned buildah image; no BuildRun has run
  on a cluster yet. The Java lane's strategy has no gate and builds on the low
  side. A disconnected cluster's registry has no upstream at all.
- **Allowed destinations.** `ADD <url>` and `RUN curl` in a build can reach
  every destination the egress policy allows: the mirror, the internal
  registry, StackRox Central and the Kubernetes API.
- **The transfer gate is procedural.** Anyone with `pods/exec` in
  `clavis-highside` (namespace admins, cluster admins) can write to the mirror.
  `--require-hashes` rejects a wheel that is not in `uv.lock`, but the
  `Containerfile` applies it, not the strategy, so it holds only while the
  `Containerfile` keeps it.

A hermetic build is planned for the Python lane to close DNS and the gate:
inputs prefetched from verified bundles, and `buildah` run with
`--network=none`.

## The mirror

pypiserver runs with `--disable-fallback`, so a missing package is a 404 and
never a redirect to the public index. It has no password file, so uploads are
refused. A wheelhouse reaches it only after it passes the transfer gate:

```bash
pod=$(oc -n clavis-highside get pod -l app.kubernetes.io/name=pypi-mirror \
  --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
oc -n clavis-highside rsync ./wheelhouse/ "$pod":/data/packages/
```

The image has no `rsync` binary, so `oc rsync` warns and copies with `tar`.
pypiserver lists the new files on the next request; no restart is needed.

Builds read `http://pypi-mirror.clavis-highside.svc:8080/simple/` as an index,
or `.../packages/` as a flat find-links page.

## Secrets

No Secret is defined in this repository. Each one is created from your own
shell in the step that produces its value:

| Secret | Namespace | Created by |
|---|---|---|
| `signing-secrets` | `openshift-pipelines` | `cosign generate-key-pair k8s://openshift-pipelines/signing-secrets` when Tekton Chains is configured |
| `stackrox-roxctl-token` (key `token`) | each lane namespace | an API token generated in StackRox Central with image-check permission |

A registry pull/push Secret is needed only if an external registry replaces the
built-in one.

The Pipelines operator creates `signing-secrets` empty, and cosign fills it in.
cosign prompts for a password that encrypts the private key; keep it in your
password manager. cosign also stores that password in the Secret as
`cosign.password`, so anyone who can read Secrets in `openshift-pipelines`, or
read etcd, holds the key: encrypt etcd, or use a KMS-backed signer, in
production. The Chains controller does not reload the key on its own, so
restart it afterwards:

```bash
oc rollout restart deploy/tekton-chains-controller -n openshift-pipelines
```

## What a signature proves

Chains signs the image named in the results of any TaskRun or PipelineRun on
the cluster, whatever namespace it runs in. A valid signature therefore means
some run named the image, not that it passed the scan gate. The PipelineRun
provenance, signed with the same key, records the pipeline name and every
task's status, and `verify-signing.sh` checks it. It does not record the
namespace, so limit who may create Pipelines, Tasks and PipelineRuns, and make
deploy-time admission check the provenance rather than only the signature.
