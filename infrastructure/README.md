# infrastructure/

Cluster scaffolding the two build lanes run on. Apply it after the operators:

```bash
oc apply --server-side -f stackrox/admission-rhacs.yaml     # before the RHACS operator, see stackrox/README.md
bootstrap/install-operators.sh
oc adm groups new clavis-release-admins "$(oc whoami)"         # who may change a gated pipeline
oc apply -f ../clavis-java/shipwright/clusterbuildstrategy-buildah.yaml  # the build strategy
oc apply -k tools/                                              # the tool namespace and builder
tools/build-tools.sh "$(git rev-parse HEAD)"                   # syft, oras, pypiserver; records their digests
tools/with-tool-images.sh infrastructure/ |
  oc apply --server-side --force-conflicts -f -               # Chains settings take over operator defaults
infrastructure/registry-auth.sh       # registry credentials for the SBOM push
infrastructure/verify-airgap.sh
infrastructure/verify-pipeline-identity.sh
infrastructure/verify-signing.sh     # after the signing key exists; add an image to verify it
```

| File | What it creates |
|---|---|
| `namespaces.yaml` | `clavis` (low side, Java lane), `clavis-highside` (high side, Python lane), `clavis-transfer` (the high side's verified inputs: mirrored base images and source bundles), `clavis-apps` (delivery: only images signed by the Chains key are admitted, see `stackrox/`) and `clavis-delivery` (the clavis Argo CD instance and Rollouts controller; not openshift-* so RHACS checks what they create) |
| `rbac-apps.yaml` | `clavis-apps` ServiceAccounts may pull from the two build namespaces' image streams (`system:image-puller`), which StackRox also uses to read signatures. The grant is to the namespace's ServiceAccount group: pull is the least a workload needs, and the signer policy, not the pull right, decides what runs |
| `rbac-registry.yaml` | ServiceAccount `clavis-registry` in `clavis`, holding only `system:image-builder`: the identity behind the Java lane's registry credential |
| `rbac-highside.yaml` | `clavis-builder`, the least-privilege ServiceAccount high-side PipelineRuns and BuildRuns run as (see below) |
| `rbac-transfer.yaml` | `clavis-builder` may pull from `clavis-transfer` (`system:image-puller`) and holds no other right there. Only cluster admins push, by running the clavis-python transfer ingest after the bundle verifies, so a build cannot replace its own source or base images |
| `buildah-airgap.yaml` | Two ConfigMaps in `clavis-highside` that the clavis-python `buildah-airgap` strategy mounts: a `registries.conf` mapping each approved `registry.access.redhat.com` image to its mirror in `clavis-transfer` (digest-only), and the service CA bundle so buildah verifies the internal registry |
| `pypi-mirror.yaml` | pypiserver serving a curated wheelhouse from a PVC, with a Service and an edge-TLS Route |
| `networkpolicy-highside.yaml` | Denies all egress from `clavis-highside` except same-namespace, DNS, the internal registry, StackRox Central and the Kubernetes API |
| `networkpolicy-highside-ingress.yaml` | Denies ingress to `clavis-highside` except from the same namespace, and lets the router reach only the mirror pod |
| `admission-highside.yaml` | Admission policies: a high-side BuildRun names a Build, runs as `clavis-builder` and overrides nothing; a high-side Build uses the gated `buildah-airgap` strategy |
| `admission-apps-controllers.yaml` | RHACS admission skips requests from ServiceAccounts in kube-system and openshift-* namespaces. In `clavis-apps`, this policy refuses workload creates and spec changes (Pods, ReplicaSets, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, ReplicationControllers, DeploymentConfigs, Rollouts) from any openshift-* ServiceAccount, so no platform controller can bypass the signer policy; delivery runs from `clavis-delivery` |
| `admission-delivery.yaml` | `clavis-delivery` holds the Argo CD and Rollouts controllers; the cluster-scoped Rollouts ServiceAccount can read every Secret, the Chains key included. Only the GitOps operator, kube-system controllers and `clavis-release-admins` create or change workloads there; only release admins exec, attach, port-forward or add ephemeral containers; ServiceAccount tokens go only to the kubelet and platform controllers; Argo CD and Rollouts objects are written by release admins and the operator. RBAC is the first control: no `edit`, `admin` or `view` RoleBinding there for anyone else (`tektonconfig.yaml` keeps Tekton's `pipeline` ServiceAccount out) |
| `admission-pipelines.yaml` | Admission policies: in the clavis namespaces only `clavis-release-admins` or `system:masters` write Pipelines, Tasks, StepActions, Builds and BuildStrategies; `clavis-*` Pipeline names are reserved for those namespaces; a run of a `clavis-*` pipeline must be in one, reference the Pipeline by name, use the cluster's Central and registry, and override no pod template, task spec, `managedBy` or ServiceAccount; no run may resolve a Pipeline out of a clavis namespace |
| `tektonconfig.yaml` | TektonConfig settings, applied server-side so only these fields are owned here. Chains: key signer (x509), image signatures and PipelineRun provenance stored in the OCI registry, no TaskRun attestations, no transparency log. Resolvers: git, hub, bundles and http off for the whole cluster; the cluster resolver may not read from the clavis namespaces. Namespace sync skips `clavis-apps`, `clavis-delivery` and `clavis-observability`, so Tekton's `pipeline` ServiceAccount never gets `edit` beside the delivery controllers or the telemetry backend; apply this file once on its own before the rest of the directory, so the selector is in place before those namespaces exist. Keep every TektonConfig setting in this file: a second server-side apply under the same field manager drops the fields this one owns |
| `signing-key.sh` | The key Chains signs with: an ECDSA P-256 key made by openssl, written to `openshift-pipelines/signing-secrets` as `x509.pem` with its public half as `cosign.pub`, then the Chains controller pod is recreated and checked for the key. Refuses to replace a key without `--replace`. `test-signing-key.sh` runs its cases offline |
| `registry-auth.sh` | Secret `clavis-registry-auth` in each build namespace: a bound token for a registry-scoped ServiceAccount (`clavis-registry` in `clavis`, `clavis-builder` in `clavis-highside`), 7 days by default (`REGISTRY_TOKEN_DAYS`), as `.dockerconfigjson` and `config.json`, so syft can read the image and oras can push the SBOM. The expiry is in annotation `clavis.patterncatalyst.io/expires`. Re-run to rotate; deleting the ServiceAccount revokes a token early |
| `verify-pipeline-identity.sh` | 36 checks: the release-admins Group has members (or equals `RELEASE_ADMINS`); server-side dry runs show the `pipeline` ServiceAccount cannot change, add or delete definitions or their owner references and finalizers while a release admin and the namespace controller can; a `clavis-*` Pipeline cannot be created elsewhere; a run cannot claim a `clavis-*` pipeline through an inline spec, a resolver, its name, a label or v1beta1, and cannot redirect the scan gate, the image push, its pods, its controller (`managedBy`) or its ServiceAccount, and a high-side run must name `clavis-builder`; no run resolves a Pipeline from a clavis namespace; a pending run cannot be relabelled; the live resolver settings are off and blocked. Each denial must carry the message of the rule under test |
| `verify-signing.sh` | 8 checks on the Chains settings, the key Secret (names only) and that build ServiceAccounts cannot get, list or watch it; given an image, 3 more: `cosign verify --key`, signed provenance from a PipelineRun of the gated pipeline in which the scan gate succeeded, and a throwaway key rejected. `--key <file>` verifies against a public key you hold |
| `verify-airgap.sh` | 17 checks: probe pods show the high side reaches the mirror and the Kubernetes API but not the internet, the low side cannot reach the mirror, and the mirror refuses uploads; `clavis-builder` cannot change the NetworkPolicy or exec into pods, and may pull from `clavis-transfer` but not push to it; server-side dry runs show the admission policies deny a BuildRun override and an ungated Build. A pre-flight fails if the policy's apiserver IP does not match the cluster |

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
| `signing-secrets` | `openshift-pipelines` | `infrastructure/signing-key.sh` when Tekton Chains is configured |
| `stackrox-roxctl-token` (key `token`) | each lane namespace | `stackrox/bootstrap.sh`: one Central API token per lane, "Continuous Integration" role, 90 days |
| `clavis-registry-auth` | each lane namespace | `infrastructure/registry-auth.sh`: a bound ServiceAccount token for the internal registry, 7 days |

The Pipelines operator creates `signing-secrets` empty, and `signing-key.sh`
fills it in:

```bash
infrastructure/signing-key.sh
```

The private key is held in the script's memory and reaches `oc` through a
pipe, so it never lands on disk or on a command line. Chains reads it
unencrypted, so there is no password to keep: anyone who can read Secrets in
`openshift-pipelines`, or read etcd, holds the key. Encrypt etcd, or use a
KMS-backed signer, in production. Chains loads the key only at startup, and
the Pipelines operator reverts `oc rollout restart` on its Deployment, so the
script deletes the controller pod and waits until the new one has the key.

## What a signature proves

Chains signs the image named in the results of any TaskRun or PipelineRun on
the cluster, whatever namespace it runs in. A valid signature therefore means
some run named the image, not that it passed the scan gate. The PipelineRun
provenance, signed with the same key, records the pipeline name and every
task's status, and `verify-signing.sh` checks it. It does not record the
namespace, or where a remotely resolved Pipeline came from (a run through the
cluster resolver and a local run produced identical attestations), so the name
is only as trustworthy as the rules about who can produce it:

- `admission-pipelines.yaml`: only members of `clavis-release-admins` (or
  `system:masters`) change a Pipeline, Task, StepAction, Build or
  BuildStrategy in the clavis namespaces. The `pipeline` ServiceAccount every
  run uses holds `edit` there and could otherwise rewrite the gate it runs. A
  `clavis-*` Pipeline cannot exist elsewhere, and a run carrying a `clavis-*`
  pipeline name must reference the real Pipeline by name. Tekton names an
  inline-spec run's pipeline after the run itself, so a run named
  `clavis-java-build` in any namespace would otherwise carry the label the
  check reads.
- The same policy fixes the run's inputs that decide what "gated" means: the
  scan gate talks to `central.stackrox.svc:443`, the image goes to the run's own
  namespace in the internal registry, and no pod template, per-task spec,
  `managedBy` controller or other ServiceAccount is allowed. Otherwise a run of the real Pipeline could
  send the scan to a Central that approves everything, and hand it the API
  token.
- `tektonconfig.yaml`: the git, hub, bundles and http resolvers are off, and the
  cluster resolver cannot read from the clavis namespaces. Admission also
  refuses any run that asks a resolver for a clavis namespace, but it cannot see
  the name a resolver will fetch. The switch is cluster-wide, which suits a
  cluster dedicated to this supply chain. On a shared cluster other teams'
  remote pipelines would stop resolving; there, leave the resolvers on and
  accept that the label can be claimed through them.

The clavis namespaces are matched by `kubernetes.io/metadata.name`, which the
apiserver sets, not by a label someone could add to their own namespace. After
creation, the `tekton.dev/pipeline` label is held by Tekton's own webhook
(immutable once set) and by the policy, which lets only the Tekton controller
change it.

The Group is created at install time rather than kept here: who may change the
gate is a site decision, and an apply would reset a list kept in the
repository. Add release owners with `oc adm groups add-users
clavis-release-admins <user>`, and keep the list short. Membership reaches an
OAuth token's identity only after the authenticator's cache refreshes: on
OpenShift Local a new member waited about 80 seconds before a write was
admitted. On a cluster where the bootstrap admin signs in as `kube:admin`, add
real named users instead.

Argo CD does not sync this directory: a release admin applies it with
`tools/with-tool-images.sh`, and the clavis Argo CD instance in
`clavis-delivery` delivers only the applications (`../argocd/`). The default
`openshift-gitops` instance is disabled (`../operators/subscription-gitops.yaml`):
RHACS admission skips openshift-* ServiceAccounts, so a cluster-admin Argo CD
there could remove these policies and deliver unsigned images.

Deploy-time admission checks the signature only: RHACS has no field for the
provenance, so `verify-signing.sh` checks it (see "What admission proves" in
[`../stackrox/README.md`](../stackrox/README.md)).
