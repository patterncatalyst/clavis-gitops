# clavis r00 pin survey

Target environment (pins surveyed and tools installed 2026-12-16):
- CRC 2.65.0 / OpenShift 5.0.0 / Kubernetes 1.36 / RHCOS = RHEL 10.2 (GA 2026-11-09)
- Live runs so far: OpenShift Local 4.22.14 (Kubernetes 1.35, classic OLM), from the cached CRC bundle. The OpenShift 5.0.0 pins above are the target; differences found on 5.0 are recorded where they matter.
- oc 5.0.4 | tkn 0.31.1 | opc 1.11.0 | argocd 3.6.7 | shp 0.20.0
- roxctl 5.0.2, matched to the rhacs-operator 5.0.2 pin (StackRox Central must run the same version)

Scanner / build engine:
- Scanner: upstream StackRox 5.0.2 (public walkthrough); RHACS/ACS = documented production swap. Scanner V4 ONLY (legacy Scanner V2 removed in 5.0). Language scanning: Python dist-info/egg-info, Java MANIFEST.MF.
- Build: upstream Shipwright Builds operator + shp CLI v0.20.0. OpenShift Builds operator = documented production swap.

Image pins (by digest):
- Build base: registry.access.redhat.com/ubi10/ubi:10.3 @sha256:ed981255cbea5a1bab30f599846805f28e16c15eb56a8c3d780978cf2fa0c552
- Python runtime: registry.access.redhat.com/ubi10/python-314-minimal:10.3 @sha256:8503e24454194aafb23003a8f6898b8a93cca93f9bcb4fb5324d47918057f3f3
- OpenJDK builder: registry.access.redhat.com/ubi10/openjdk-25:1.24 @sha256:9b2952a5c28173a7017aeeb78ee69f97846f8d0967d1fe704362b254913d91b6
- OpenJDK runtime: registry.access.redhat.com/ubi10/openjdk-25-runtime:1.24 @sha256:21c2251e4f3a405eaed17b50a4d844b4d8603bd56c6ccd4023bea844a0048827

Notes:
- Python 3.14 is GA on UBI 10.2/10.3 (ubi10/python-314-minimal). The original "UBI 10.1" target is superseded: the python-314 image tracks the 10.2/10.3 stream, which also matches the RHEL 10.2 base of OpenShift 5.0. Python 3.14 availability is resolved, so no fallback to 3.12 is needed.
- uv: installed locally (pin exact version in each repo's lockfile).

Operator CSVs, installed on the live cluster and pinned in operators/ (Manual approval, startingCSV):
- OpenShift Pipelines 1.25.0 (with Tekton Chains 0.30 and Shipwright 0.20), OpenShift GitOps 1.23.1 (Argo CD 3.x and Argo Rollouts 1.11 through its RolloutManager), RHACS 5.0.2, Red Hat build of OpenTelemetry 0.158.0 (opentelemetry-operator.v0.158.0-202612181007)
- kubectl-argo-rollouts 1.11.0 (the `oc argo rollouts` plugin)
- Telemetry backend: docker.io/grafana/otel-lgtm:0.44.0 @sha256:9fe7517699e00adb1573b52f5c6217813b1360090629e1f115e2d9f5721a53a2 (index; Grafana 13.4, Tempo 3.1, Loki 3.7, Prometheus 3.17)
- Grafana sign-in: registry.redhat.io/openshift4/ose-oauth-proxy-rhel9:v4.22 @sha256:ecdcee3b48b1aaa83ade9ad70736b04eef5375b5d878d7af97026468de482c9c (index)

Policy tools (pinned 2026-12-31; `policy/install-tools.sh` verifies the checksums):
- conftest 0.71.1, OPA 1.23.3 (the PR gate, `policy-ok`)
- Conforma CLI (`ec`, the open-source Enterprise Contract) v0.10.99 (the provenance rules in `policy/ec/`)
