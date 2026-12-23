# clavis-gitops

The shared delivery repo: CRC bootstrap, Shipwright builds with Tekton Chains signing, StackRox scanning, Argo CD and Argo Rollouts delivery, observability, and the project documentation.

clavis is a reference build for a FIPS OpenShift vulnerability-remediation supply chain. A CVE found in a running image is remediated in a connected (low-side) Java build, carried across an air gap to a Python build on the high side, and delivered to OpenShift through a signed, scanned, GitOps-driven pipeline. The loop closes when the fixed image is running and the scanner confirms it.

This repo is the delivery side of clavis. Both build repos, [clavis-java](https://github.com/patterncatalyst/clavis-java) and [clavis-python](https://github.com/patterncatalyst/clavis-python), are deployed from here.

## Layout

| Path | Contents |
|---|---|
| [`operators/`](operators/) | Pinned operator Subscriptions (Manual approval) |
| [`bootstrap/`](bootstrap/) | `install-operators.sh`, which approves only the pinned InstallPlans, and its offline test |
| [`tools/`](tools/) | UBI tool images built on the cluster, and `with-tool-images.sh`, which applies manifests with their recorded digests |
| [`infrastructure/`](infrastructure/) | Namespaces, the high-side build identity, the in-cluster PyPI mirror, the high-side NetworkPolicies and admission policies, the Tekton Chains settings, `verify-airgap.sh` and `verify-signing.sh` |

Bring-up on OpenShift Local:

```bash
bootstrap/install-operators.sh
oc apply -k tools/ && tools/build-tools.sh "$(git rev-parse HEAD)"
tools/with-tool-images.sh infrastructure/ | oc apply --server-side --force-conflicts -f -
infrastructure/verify-airgap.sh
```

## Pinned versions

[`docs/SURVEY.md`](docs/SURVEY.md) records the tool, operator, and base-image pins this build uses.

## License

Code is licensed under the Apache License 2.0; see [LICENSE](LICENSE).
Written content is licensed under CC BY 4.0; see [LICENSE-docs.md](LICENSE-docs.md).
