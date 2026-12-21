# r01 — Band 2: the delivery layer, built and run live on CRC

Band 2 of the original plan (S7-S10) was deferred at r00: the demo scripts and
tutorial chapters 12-16 were written in anticipation of a delivery layer that was
never built. This iteration builds it, runs it live on CRC, and captures the
output into the workshop modules and chapters 12-16.

## Cluster

CRC **OpenShift 4.22.14** (cached bundle), K8s 1.35, classic grpc OLM
(redhat-operators). Pins target 5.0.0 / 1.36 / OLM v1; everything here is
honestly "verified on CRC 4.22.14". Sizing: 12 CPU / 32 GiB / 100 GB.

## Reuse (from the pattern-catalog survey)

- Operator install: lgtm-crc `install_operator` (Manual + startingCSV + approve
  only the named InstallPlan + wait CSV Succeeded). NOT the Automatic style in the
  sibling reference repos.
- Argo AppProject/Application, MinIO, anyuid Role pattern, edge-TLS Route,
  grafana/otel-lgtm all-in-one, OTel Collector CR: adapt from lgtm-crc + the
  reference repos.
- StackRox Central/SecuredCluster CRs, init-bundle wiring, policies-as-code
  (fixable-CVE build gate), image-integration: adapt from the hummingbird showroom.
- Tekton Chains cosign key Secret + digest-sign/verify: adapt from hummingbird.

## Build fresh (no reusable template exists)

- **Digest pinning** in Argo Applications (reference repos are tag-based).
- **Tekton Chains config** (TektonConfig `chain:` block: `transparency.enabled=false`,
  `artifacts.oci.storage=oci`, x509 signer, `signing-secrets` in openshift-pipelines).
- **Offline StackRox vuln-DB** flow (download-db low-side, checksum, upload-db).
- **In-cluster PyPI mirror** (pypiserver Deployment+Service+PVC+edge-Route).
- **Trusted-signers admission by digest** policy JSON.

## Status / sequence

- [x] S7a — operators installed live and formalized in `operators/`:
  openshift-pipelines-operator-rh v1.25.0, openshift-gitops-operator v1.23.0,
  rhacs-operator v5.0.2 — all CSV Succeeded. TektonConfig Ready. Argo CD up in
  openshift-gitops. roxctl 5.0.2 installed (matches Central).
  - [ ] `bootstrap/install-operators.sh` (apply -k operators/ + approve named
    InstallPlans + wait Succeeded) — codify what was done by hand.
  - [ ] OTel operator Subscription (opentelemetry-product v0.165.0) — added in the
    observability phase.
- [ ] S7b — `infrastructure/`: namespaces clavis + clavis-highside (idempotent),
  use the built-in registry `image-registry.openshift-image-registry.svc:5000`,
  in-cluster PyPI mirror, MinIO object store, deny-egress NetworkPolicy (proves
  the air gap), SA + anyuid Role scaffolding, the two Secrets (signing-secrets in
  openshift-pipelines, stackrox-roxctl-token, clavis-registry-auth).
- [ ] S8 — Tekton Chains config + cosign key in signing-secrets; run the Java
  pipeline; confirm Chains signs the gated IMAGE_DIGEST; `cosign verify --key`.
- [ ] S9 — StackRox Central + SecuredCluster; offline DB; policies-as-code
  (fixable-CVE build gate, trusted-signers admission); image-integration; prove
  gate fails a vulnerable image and admission blocks an unsigned one.
- [ ] S10 — Argo AppProject + Application (by digest); Rollouts canary promote +
  rollback; in-cluster OTel collector + grafana/otel-lgtm + edge-TLS Routes.
- [ ] Air-gap Python lane: shipwright/tekton kustomizations (done), transfer gate,
  `--no-index --require-hashes` build on the high side.
- [ ] Fix the cluster-dependent items in `../_plans/` (crc5-bringup-checklist) as
  each is exercised; confirm reconciliation-plan claims.
- [ ] Fill chapters 12-16 and the workshop modules with captured output; flip the
  "needs a cluster" banners to verified-on-4.22.14.

## Resource watch (R-CRC, top risk)

One 32 GiB node runs Pipelines+Chains+Argo+Rollouts+StackRox(Central+Scanner
V4)+registry+PyPI+MinIO+LGTM+builds. Phase the bring-up; tear down heavy operands
between phases. Watch `oc get pods -A | grep -vE 'Running|Completed'` and
`oc adm top nodes`.

## Shipping

Per-repo house flow (lgtm-github): `release/r01` branch -> PR -> squash-merge ->
`r01.x` tag -> notes-only release. clavis-gitops (delivery layer), clavis-java +
clavis-python (gap fixes), clavis (workshop + chapters).
