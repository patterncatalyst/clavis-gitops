# infrastructure/

Cluster scaffolding the two build lanes run on. Apply it after the operators:

```bash
bootstrap/install-operators.sh
oc apply --server-side -k infrastructure/
infrastructure/verify-airgap.sh
```

| File | What it creates |
|---|---|
| `namespaces.yaml` | `clavis` (low side, Java lane) and `clavis-highside` (high side, Python lane) |
| `rbac-highside.yaml` | `clavis-builder`, the least-privilege ServiceAccount high-side PipelineRuns and BuildRuns run as (see below) |
| `pypi-mirror.yaml` | pypiserver serving a curated wheelhouse from a PVC, with a Service and an edge-TLS Route |
| `networkpolicy-highside.yaml` | Denies all egress from `clavis-highside` except same-namespace, DNS, the internal registry, StackRox Central and the Kubernetes API |
| `verify-airgap.sh` | 11 checks: probe pods show the high side reaches the mirror and the Kubernetes API but not the internet, the mirror refuses uploads, and `clavis-builder` cannot change the NetworkPolicy or exec into pods |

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

## What the gap does not close

- **DNS.** Cluster DNS resolves external names, so a hostile build step could
  tunnel data out in DNS queries. A real high side restricts the CoreDNS
  forwarders.
- **Registry pull-through.** The internal registry fetches upstream content for
  ImageStreams with `referencePolicy: Local`, such as the `openshift` sample
  streams on CRC. A disconnected cluster's registry has no upstream; on CRC,
  build only FROM digests mirrored into `clavis-highside`.
- **The transfer gate is procedural.** Anyone with `pods/exec` in
  `clavis-highside` can write to the mirror. `--require-hashes` in the build is
  what rejects a wheel that did not come through the gate.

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
