# clavis-gitops

The shared delivery repository: pinned operators, the cluster bootstrap, Tekton Chains signing settings, Red Hat Advanced Cluster Security (StackRox) policies, admission and network policies, the tool images the pipelines run, and the telemetry backend. Argo CD and Argo Rollouts deliver the signed lane images into `clavis-apps`.

Part of [clavis](https://github.com/patterncatalyst/clavis); the hands-on site is at https://patterncatalyst.github.io/clavis/.

clavis is a reference build for a FIPS OpenShift vulnerability-remediation supply chain. A CVE found in a running image is remediated in a connected (low-side) Java build, carried across an air gap to a Python build on the high side, and delivered to OpenShift through a signed, scanned, GitOps-driven pipeline. The loop closes when the fixed image is running and the scanner confirms it.

This repository is the delivery side of clavis. Both build repositories, [clavis-java](https://github.com/patterncatalyst/clavis-java) and [clavis-python](https://github.com/patterncatalyst/clavis-python), run on the cluster this repository configures, and their images are deployed from here.

## Layout

| Path | Contents |
|---|---|
| [`operators/`](operators/) | Pinned operator Subscriptions (Manual approval) |
| [`bootstrap/`](bootstrap/) | `install-operators.sh`, which approves only the pinned InstallPlans, and its offline test |
| [`tools/`](tools/) | UBI tool images built on the cluster, and `with-tool-images.sh`, which applies manifests with their recorded digests |
| [`infrastructure/`](infrastructure/) | Namespaces, the high-side build identity, the `clavis-transfer` input store and the high-side build's mirror config, the in-cluster PyPI mirror, the high-side NetworkPolicies, the admission policies (build definitions, `clavis-apps` platform controllers, `clavis-delivery` controllers), the Tekton Chains settings and signing key, `verify-airgap.sh`, `verify-pipeline-identity.sh` and `verify-signing.sh` |
| [`stackrox/`](stackrox/) | RHACS Central (offline) and the secured cluster, the fixable-CVE build gate and trusted-signer policies, the break-glass admission policy, `bootstrap.sh` and `verify-stackrox.sh` |
| [`argocd/`](argocd/) | Delivery: the clavis Argo CD instance and the cluster-scoped Argo Rollouts controller in `clavis-delivery` (not openshift-*, so RHACS checks what they create), the `clavis` AppProject, and one Application per lane pinning the lane commit and the signed digest. Promotion is a commit to `applications/`; `git revert` is the rollback |
| [`observability/`](observability/) | The Red Hat build of OpenTelemetry collector the lanes export to, the `grafana/otel-lgtm` backend, Grafana behind the OpenShift oauth-proxy, admission and NetworkPolicies for the namespace, and `verify-observability.sh` |
| [`policy/`](policy/) | Policy as code: the Rego rules of the PR gate (`policy-ok`, in this repository's CI and to be adopted by the two lanes), and the Conforma rules that check a built image's Chains provenance, with `verify-provenance-gate.sh` |
| [`docs/`](docs/) | `SURVEY.md`: tool, operator and base-image pins |

Bring-up on OpenShift Local, in outline (the full order, including the release-admins group, the build strategy, the signing key and registry credentials, is in [`infrastructure/README.md`](infrastructure/README.md) and [`stackrox/README.md`](stackrox/README.md)):

```bash
oc apply --server-side -f stackrox/admission-rhacs.yaml
bootstrap/install-operators.sh
oc apply -k tools/ && tools/build-tools.sh "$(git rev-parse HEAD)"
oc apply --server-side --force-conflicts -f infrastructure/tektonconfig.yaml
tools/with-tool-images.sh infrastructure/ | oc apply --server-side --force-conflicts -f -
infrastructure/signing-key.sh && infrastructure/registry-auth.sh
oc apply --server-side -k stackrox/ && stackrox/bootstrap.sh <scanner-bundle.zip>
infrastructure/verify-airgap.sh && stackrox/verify-stackrox.sh
oc apply -k argocd/
oc apply -k observability/ && observability/grafana-proxy-session.sh && observability/verify-observability.sh
```

## Status

The operators, tool images, infrastructure and RHACS layers ran on OpenShift Local 4.22.14, and their verify scripts pass (the clavis site's module 3 quotes the output). Signing and signed-only admission ran with the Java lane. The air-gapped Python lane ran its first hermetic build from a verified transfer bundle in `clavis-transfer`, passed the scan gate after a base-image fix, and was signed (the site's module 12). Argo CD and Argo Rollouts deliver from `clavis-delivery` (`argocd/`: a dedicated Argo CD instance, an AppProject, one Application per lane and a RolloutManager): a signed Java digest was promoted through a paused canary, and an unsigned one was refused at sync and rolled back with `git revert`. They do not run in `openshift-gitops`, because RHACS admission skips requests from openshift-* ServiceAccounts. Traces, metrics and logs from both lanes reach Grafana through the collector in `clavis-observability`. The Conforma provenance rules in `policy/ec/` pass on both lanes' signed digests and reject an image a non-clavis pipeline got signed, which RHACS admission alone admits (run by hand; not yet enforced before an Argo CD sync).

## Pinned versions

[`docs/SURVEY.md`](docs/SURVEY.md) records the tool, operator, and base-image pins this build uses.

## License

Code is licensed under the Apache License 2.0; see [LICENSE](LICENSE).
Written content is licensed under CC BY 4.0; see [LICENSE-docs.md](LICENSE-docs.md).
