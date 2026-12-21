# r01: the delivery layer, built and run live on CRC

The delivery layer was deferred at r00: the demo scripts and tutorial chapters
12-16 were written in anticipation of it. This iteration builds it, runs it live
on CRC, and captures the output into the workshop modules and chapters 12-16.

## Cluster

CRC **OpenShift 4.22.14** (cached bundle), K8s 1.35, classic grpc OLM
(redhat-operators). Pins target 5.0.0 / 1.36 / OLM v1; everything here is
"verified on CRC 4.22.14". Sizing: 12 CPU / 32 GiB / 100 GB.

## Reuse

- Operator install: Manual approval + startingCSV + approve only the named
  InstallPlan + wait for CSV Succeeded (never Automatic).
- Argo AppProject/Application, anyuid Role pattern, edge-TLS Route,
  grafana/otel-lgtm all-in-one, OTel Collector CR: adapt from the house CRC
  patterns.
- StackRox Central/SecuredCluster CRs, init-bundle wiring, policies-as-code
  (fixable-CVE build gate), image-integration, Chains cosign key Secret: adapt
  from the sibling supply-chain showroom.

## Build fresh (no reusable template exists)

- Digest pinning in Argo Applications.
- Tekton Chains config (TektonConfig `chain:` block: `transparency.enabled=false`,
  `artifacts.oci.storage=oci`, x509 signer, `signing-secrets` in openshift-pipelines).
- Offline StackRox vuln-DB flow (download-db low side, checksum, upload-db).
- In-cluster PyPI mirror.
- Trusted-signers admission-by-digest policy JSON.

## Status / sequence

- [x] **Operators**: installed live and formalized in `operators/`:
  openshift-pipelines-operator-rh v1.25.0 (bundles Shipwright),
  openshift-gitops-operator v1.23.0, rhacs-operator v5.0.2, all CSV Succeeded.
  TektonConfig Ready. Argo CD up in openshift-gitops. roxctl 5.0.2 installed.
  - [x] `bootstrap/install-operators.sh`: reads pins from the manifests,
    checks the named catalog serves the pinned CSV in the pinned channel,
    approves a plan only when every CSV it lists is pinned and every catalog it
    resolves from is the pinned source (OLM bundled the rhacs and gitops
    installs into one plan on this cluster), checks live Subscriptions still
    match (Manual, same startingCSV) and stops on a pin bump with instructions.
    Idempotent path verified live. The approval gate has 10 offline cases in
    `bootstrap/test-install-operators.sh` (mutation-checked); the fresh-install
    path itself has not run end to end.
  - [ ] OTel operator Subscription: added in the observability phase.
- [x] **Infrastructure** (`infrastructure/`), applied live:
  - namespaces `clavis` (low side) and `clavis-highside` (high side);
  - `clavis-builder` SA for high-side runs: BuildRun driver Role, pipelines-scc,
    system:image-builder. The Pipelines-created `pipeline` SA holds ClusterRole
    `edit` (could delete the NetworkPolicy, exec into the mirror), so the
    Python lane's PipelineRun/BuildRun now name `clavis-builder`;
  - pypiserver v2.4.3 mirror (PVC, Deployment under restricted-v2, Service,
    edge Route), `--disable-fallback`, anonymous upload refused;
  - deny-egress NetworkPolicy on the high side (allows same-namespace, DNS,
    registry :5000, StackRox :8443, and :6443 to the apiserver endpoint IP only,
    192.168.126.11 on CRC);
  - pypiserver: read-only root filesystem, no SA token, sized /tmp emptyDir;
  - `infrastructure/verify-airgap.sh`: 11/11 PASS live (7 network probes, 4
    `can-i` checks on `clavis-builder`). Negative tests: policy deleted -> the
    pypi.org check fails; 6443 rule widened to port-only -> the external-:6443
    check fails; `edit` bound to the builder -> can-i flips to yes.
  - Residual, documented not closed: DNS tunnelling through cluster DNS;
    internal-registry pull-through for `referencePolicy: Local` ImageStreams on
    CRC; the transfer gate is procedural (`--require-hashes` is the backstop).
  - Deferred until a consumer exists: MinIO (transfer-gate bundle store) and the
    anyuid Role (otel-lgtm, observability phase).
  - Secrets are created in the phase that produces them, never committed:
    `signing-secrets` (Chains), `stackrox-roxctl-token` (StackRox), registry
    auth (only if an external registry replaces the built-in one).
- [ ] **Signing**: Tekton Chains config + cosign key in signing-secrets; run the
  Java pipeline; confirm Chains signs the gated IMAGE_DIGEST; `cosign verify --key`.
- [ ] **StackRox**: Central + SecuredCluster; offline DB; policies-as-code
  (fixable-CVE build gate, trusted-signers admission); image-integration; prove
  the gate fails a vulnerable image and admission blocks an unsigned one.
- [ ] **Delivery and observability**: Argo AppProject + Application (by digest);
  Rollouts canary promote + rollback; in-cluster OTel collector +
  grafana/otel-lgtm + edge-TLS Routes.
- [ ] **Air-gap Python lane**: load the curated wheelhouse into the mirror via
  the transfer gate; `--no-index --require-hashes` build in `clavis-highside`.
  The deny-egress policy blocks pulls made inside the build pod, so this needs:
  the ubi10 base images mirrored into the internal registry plus an
  ImageDigestMirrorSet, and the source in an in-cluster Git or a source bundle.
- [ ] Fix the cluster-dependent items in the umbrella repo's
  crc5-bringup-checklist as each is exercised.
- [ ] Fill chapters 12-16 and the workshop modules with captured output.

## Gaps found in the lanes

- [x] clavis-java `tekton/README.md` named the token Secret `stackrox-api-token`;
  the scan-gate task defaults to `stackrox-roxctl-token`. README fixed.
- [x] clavis-python `create-buildrun` interpolated BUILD_NAME into YAML
  unvalidated and set no ServiceAccount; now validated and runs as
  `clavis-builder`.
- Lane `ubi10/ubi-minimal:10.3` digest pin is behind the current 10.3 release
  (Renovate should raise it).

## Resource watch (top risk)

One 32 GiB node runs Pipelines+Chains+Argo+Rollouts+StackRox(Central+Scanner
V4)+registry+PyPI+LGTM+builds. Phase the bring-up; tear down heavy operands
between phases. Watch `oc get pods -A | grep -vE 'Running|Completed'`.
(`oc adm top` is unavailable: CRC ships without the metrics API.)

## Shipping

`release/r01` branch -> PR -> squash-merge -> `r01.x` tag -> notes-only release,
per repo: clavis-gitops (delivery layer), clavis-java + clavis-python (gap
fixes), clavis (workshop + chapters).
