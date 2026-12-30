# stackrox/

Red Hat Advanced Cluster Security (RHACS), the product built from the
open-source StackRox project: Central, the secured cluster and the clavis
policies, on the cluster the builds run on. The operator comes from
`operators/` (rhacs-operator v5.0.2); roxctl must be the same version.

```bash
# connected side: fetch and checksum the vulnerability bundle
roxctl scanner download-db --version 5.0.2 --skip-central --skip-variants \
  --scanner-db-file scanner-vuln-updates-5.0.2.zip
sha256sum scanner-vuln-updates-5.0.2.zip > scanner-vuln-updates-5.0.2.zip.sha256

# cluster admin
oc apply --server-side -f stackrox/admission-rhacs.yaml       # first: guards IGNORE_UNSAFE_RBAC
oc apply --server-side -f operators/subscription-rhacs.yaml   # IGNORE_UNSAFE_RBAC, see below
oc apply --server-side -k stackrox/
stackrox/bootstrap.sh scanner-vuln-updates-5.0.2.zip
stackrox/verify-stackrox.sh
SIGNED_IMAGE=<registry>/<ns>/<repo>@sha256:<digest> stackrox/verify-stackrox.sh
```

| File | What it does |
|---|---|
| `namespace.yaml` | `stackrox` |
| `admission-rhacs.yaml` | Only identities that may list Secrets and update Deployments cluster-wide create or change a Central or SecuredCluster. Applied on its own before the operator, and kept in the kustomization |
| `admission-breakglass.yaml` | In `clavis-apps`, only `clavis-release-admins` (or `system:masters`) may set the break-glass annotation, on a workload or its Pod template |
| `central.yaml` | Central with egress `Offline`, Scanner V4 only, config-as-code on, single replicas, trimmed requests and a 20Gi database claim |
| `secured-cluster.yaml` | Sensor, Collector and an admission controller that enforces deploy-time policies and fails closed, with the break-glass bypass kept for release admins; applied by `bootstrap.sh` after registration |
| `policies/fixable-cve-build-gate.yaml` | Build stage, fail the build: an image with a fixable Important or Critical vulnerability |
| `policies/trusted-signer.yaml.tmpl` | Deploy stage, scale to zero (refused at admission) in `clavis-apps`: an image without a signature from the Tekton Chains key. A template; `bootstrap.sh` applies it |
| `bootstrap.sh` | Loads the bundle after checking its checksum (once per bundle; `FORCE_DB_UPLOAD=1` reloads), registers the cluster with a one-cluster, one-hour registration secret, delegates internal-registry scans to Sensor, publishes Central's CA and one CI-role API token per build namespace (90 days; `ROTATE_TOKEN=1` replaces them and revokes the old ones), and registers the Chains public key (updating it when the key has changed) |
| `verify-stackrox.sh` | 21 checks, 23 with `SIGNED_IMAGE`: components available, Central offline, cluster healthy, who may create a Central, both policies accepted and enforced, scan-gate token and registry credential present and unexpired and the CA current in both build namespaces, the clavis build gate fails an old UBI image and passes the signed one, admission refuses an unsigned image in `clavis-apps`, refuses break-glass from outside `clavis-release-admins`, refuses it when the clavis-delivery Argo CD or Rollouts controller creates it (RHACS) or the openshift-gitops Argo CD does (`admission-apps-controllers.yaml`), admits the signed one, finds only platform components, the delivery controllers and release admins able to read Secrets, exec, proxy or mint tokens in `clavis-delivery` (and that the namespace was applied, not requested), and refuses a pod there as `argo-rollouts` and an ephemeral container in `clavis-apps` from a cluster admin outside `clavis-release-admins`. Those last two print `SKIP` until `argocd/` is applied and a pod runs in `clavis-apps` |

## Why the operator runs with IGNORE_UNSAFE_RBAC

OLM adds every operator API to the cluster's default `edit` and `admin` roles
(CVE-2026-133354, Red Hat bulletin RHSB-2026-022). Anyone with `edit` in a
namespace, including the `pipeline` ServiceAccount in `clavis`, could then
create a Central there, and the operator would deploy it with its own
privileges. The 5.0.2 operator detects this and refuses every Central.

The general fix is OLMConfig `spec.features.roleAggregation.disable: true`.
OpenShift 4.22.14, the OpenShift Local release this project runs on, predates
that field. The RHACS mitigation for such clusters (KCS 7151037) is what this
directory applies: `admission-rhacs.yaml` limits Central and SecuredCluster
writes to cluster administrators, and the operator's `IGNORE_UNSAFE_RBAC=true`
stops it refusing Centrals. A Central created before the policy existed is
marked tainted; delete it and apply `central.yaml` again. On a cluster whose
OLM has the field, disable aggregation instead. The same aggregation still lets
namespace editors create Argo CD Applications and Argo Rollouts; the delivery
layer has to account for that.

## Reaching Central

- Pipeline runs use the service, `central.stackrox.svc:443`, and verify it
  with ConfigMap `stackrox-central-ca`. The certificate names only
  `central.stackrox` and `central.stackrox.svc`.
- `roxctl` on an operator's machine can use the Route with `--ca`: it checks
  the certificate's StackRox service identity, not the host name.
- `bootstrap.sh` and `verify-stackrox.sh` also call the REST API with curl,
  which checks host names, so they port-forward to the service instead.

## Scanning the internal registry

Central cannot read OpenShift's internal registry, and the integration Sensor
generates for it lacks access to the build namespaces. Scans of
`image-registry.openshift-image-registry.svc:5000` are delegated to the
secured cluster: Sensor reads the image with the pull secrets of the namespace
the scan gate passes (`roxctl image check --namespace`, which the task takes
from its own TaskRun).

After a bundle upload the Scanner V4 matcher reloads its whole vulnerability
store before it answers; on one OpenShift Local node that takes about half an
hour, and image checks fail with "the matcher is not initialized" until then.

## What admission proves

The trusted-signer policy says the Tekton Chains key signed the digest. Chains
signs an image from any TaskRun that names it, so a signature alone does not
prove the scan gate passed; `infrastructure/verify-signing.sh` checks the
signed provenance for that.

## Rotation and residual risks

- **Chains key.** After `infrastructure/signing-key.sh --replace` replaces the
  key, re-run `bootstrap.sh`: it sees the new `cosign.pub`, points
  `clavis-chains` at it, and images signed with the old key stop being
  admitted.
- **API tokens.** `ROTATE_TOKEN=1 stackrox/bootstrap.sh` mints a new token per
  lane and revokes the ones it replaces. Each Secret records its expiry in
  annotation `clavis.patterncatalyst.io/expires`; `verify-stackrox.sh` warns
  three days ahead. The "Continuous Integration" role can write image records
  in Central as well as check them; a narrower custom role is the next step.
- **Vulnerability bundle.** The `.sha256` beside the bundle detects a damaged
  copy, not a swapped one. Carry the checksum across the transfer gate apart
  from the bundle, so whoever can replace one cannot quietly replace both.
- **Two advisories, one mitigation.** CVE-2026-133354 (RHSB-2026-022) is OLM
  adding operator APIs to `edit` and `admin`; CVE-2026-127925 is the RHACS
  operator's check that refuses a Central while that is so. KCS 7151037 is the
  mitigation this directory applies.
- **SecurityPolicy objects outside `stackrox`.** The same aggregation lets a
  namespace editor create a `SecurityPolicy` in their own namespace. The
  config controller reconciles only its own namespace (an object created in
  `clavis` gets no status and never reaches Central), so the object has no
  effect.
