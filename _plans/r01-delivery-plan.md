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
  - default-deny ingress on the high side (same-namespace; router to the
    mirror pod only); the low
    side can no longer reach the mirror. On CRC the host-networked router is
    admitted as node traffic either way.
  - `infrastructure/verify-airgap.sh`: 15/15 PASS live (8 network probes, 4
    `can-i` checks on `clavis-builder`, 3 admission dry runs) plus a pre-flight that the policy's
    apiserver ipBlock equals the live endpoints (negative-tested). Negative tests: policy deleted -> the
    pypi.org check fails; 6443 rule widened to port-only -> the external-:6443
    check fails; `edit` bound to the builder -> can-i flips to yes.
  - Registry pull-through: closed for the Python lane only, verified offline.
    clavis-python's buildah-airgap strategy checks its storage starts empty,
    pulls only the Build's `approved-base-images` (by digest), then builds with
    `--pull=never` and a reject-all signature policy, so buildah itself
    refuses anything else. A first version parsed the Containerfile in bash;
    three adversarial review passes found parser differentials
    (comment-backslash, trailing whitespace, NUL, form feed, BOM, quoted mount
    keys, continuation joining, indented escape directive, stage-name case),
    so the parser was dropped. `tests/test_base_gate.sh` runs the block in the
    strategy's pinned buildah image (35 cases incl. every earlier bypass, an
    open-policy control and a pre-populated-storage case; mutation-checked:
    dropping --pull=never, the reject policy or the empty-storage check each
    fails cases). CI runs it in that image. The Java lane's strategy has no
    gate (it builds on the low side).
  - BuildRun override closed: a BuildRun could override `approved-base-images`
    (confirmed live with a server-side dry run as `clavis-builder`).
    `infrastructure/admission-highside.yaml` (ValidatingAdmissionPolicy) denies
    BuildRun paramValues/env/source/output/volumes/scheduling overrides and
    inline build specs, pins the SA to `clavis-builder`, and requires
    high-side Builds to use `buildah-airgap`. v1alpha1 requests are converted
    and denied too.
  - The strategy's buildah pin had been garbage-collected on quay.io (the
    floating `v1.46.1` tag is rebuilt nightly). Re-pinned to the
    `v1.46.1-immutable` tag's digest. All other pinned digests resolve.
  - Not yet run on a cluster: the gate's pull runs inside the build pod and
    uses the step image's registries.conf, not node mirrors/IDMS, so under the
    egress policy it reaches only the internal registry.
  - Residual: `ADD <url>` / `RUN curl` reach every allowed destination (mirror,
    internal registry, StackRox, apiserver); `--require-hashes` and
    `--no-index` are enforced by the Containerfile, not the strategy.
  - Residual, moved to the Python lane: DNS tunnelling and the procedural
    transfer gate. Fix = hermetic build (prefetch from verified bundles,
    `buildah --network=none`).
  - Deferred until a consumer exists: MinIO (transfer-gate bundle store) and the
    anyuid Role (otel-lgtm, observability phase).
  - Secrets are created in the phase that produces them, never committed:
    `signing-secrets` (Chains), `stackrox-roxctl-token` (StackRox), registry
    auth (only if an external registry replaces the built-in one).
- [~] **Signing**: Chains config in `infrastructure/tektonconfig.yaml`
  (x509 key signer, image signatures + PipelineRun provenance in OCI, TaskRun
  attestations off, in-toto/SLSA v0.2, transparency off), applied live
  (first apply needs --force-conflicts). Key generated from the operator's own
  shell into signing-secrets (cosign prompts for a password). Chains did not
  load the key until `oc rollout restart deploy/tekton-chains-controller`
  ("no valid private key found"); documented in the infra README.
  - Trust-model finding (live): Chains signs the image from ANY TaskRun or
    PipelineRun whose results name it; running `clavis-emit-image` alone got
    sha256:09a26492... signed. TaskRun storage "" stops TaskRun attestations
    but NOT TaskRun image signatures (confirmed). So signature != gated.
    ch10, ch13 scope, the deck notes and the presenter guide corrected.
  - `verify-signing.sh` now checks provenance: a verified SLSA attestation
    from a PipelineRun of `$PIPELINE` (default clavis-java-build) with
    syft-sbom, scan-gate, emit-image Succeeded and the image digest as subject.
    Format taken from a real PipelineRun attestation; policy positive/negative
    controls pass. On the bare-TaskRun image: signature verifies, provenance
    FAILS (correct). 8 settings/custody checks + 3 image checks.
  - Provenance has no namespace field (only spoofable Results annotations), so
    a same-named pipeline elsewhere would pass.
  - [x] Pipeline identity closed (`admission-pipelines.yaml`, the
    install-time Group `clavis-release-admins`, resolver block in
    `tektonconfig.yaml`, `verify-pipeline-identity.sh` 36/36 live; every rule
    mutation-tested by applying a weakened copy, each caught by its own check).
    A dual review added: namespace-controller/GC deletes allowed (namespace
    removal would hang), owner references and finalizers pinned, StepActions
    covered, namespaces matched by kubernetes.io/metadata.name, run inputs
    pinned (Central `central.stackrox.svc:443`, own-namespace registry, no
    podTemplate/taskRunSpecs/foreign SA, high-side runs must name clavis-builder), label rule scoped to clavis runs, an
    UPDATE rule on the label, and the Group moved out of the kustomization.
    The delta re-review added: `managedBy` denied on gated runs, a VAP guard
    against resolving from a clavis namespace (beside blocked-namespaces),
    exact-message matching in the verify script (a denial by the wrong rule
    now fails), and interrupt-safe probe cleanup by label.
    Findings: (1) the `pipeline` SA holds `edit` in `clavis`, so a run could
    rewrite its own Pipeline, Tasks or Build; only clavis-release-admins / Argo
    CD write them now. (2) An inline-spec PipelineRun gets tekton.dev/pipeline =
    its own name, so a run named clavis-java-build anywhere spoofed the label.
    (3) A resolver run takes the label from the fetched document and Chains
    records no configSource (live: a cluster-resolver and a local run gave
    identical attestations), so git/hub/bundles/http resolvers are off and the
    cluster resolver cannot read from the clavis namespaces (live probes:
    "enable-git-resolver feature flag not true", "blocked"). (4) Applying a
    second TektonConfig manifest server-side under the same field manager
    dropped every spec.chain field (taskrun storage reverted to oci); fixed by
    one TektonConfig file owning both blocks, Chains re-verified with the
    signing key. (5) A new Group member reached the OAuth identity after ~80 s.
  - For the StackRox phase: admission now requires `central-endpoint` =
    `central.stackrox.svc:443`; the scan-gate task verifies TLS, so roxctl needs
    Central's CA (mount it, or pass `--ca`). If Central lands elsewhere, change
    the policy and the demo default together. StackRox "trusted signers"
    admission checks signatures only, so deploy-time admission also needs a
    provenance-aware check (decide in the StackRox phase: e.g. a VAP-backed
    or policy-controller check on the attestation).
  - Remaining: full `clavis-java-build` run (needs StackRox Central) from the
    pushed branch, its provenance passing check 10, and a failing-gate run
    leaving no pipeline signature.
  - The deck's speaker note is fixed in deck.js; the committed r00.0 pptx is
    rebuilt with the r01 deck (decks last).
- [x] Base pins bumped (ubi10/ubi 7494c76b, python-314-minimal a855d755,
  openjdk-25 9b2952a5, openjdk-25-runtime 21c2251e) in both Containerfiles, the
  Python Build's approved list, the SURVEYs and the pins chapter.
- [ ] **StackRox**: Central + SecuredCluster; offline DB; policies-as-code
  (fixable-CVE build gate, trusted-signers admission); image-integration; prove
  the gate fails a vulnerable image and admission blocks an unsigned one.
- [ ] **Delivery and observability**: Argo AppProject + Application (by digest);
  a dedicated AppProject limited to the clavis repos and namespaces (the
  admission exemption trusts the default instance's application controller),
  `ServerSideApply=true` on any Application that syncs `infrastructure/`;
  Rollouts canary promote + rollback; in-cluster OTel collector +
  grafana/otel-lgtm + edge-TLS Routes.
- [ ] **Air-gap Python lane**: first on-cluster BuildRun. Mirror the approved
  bases into the internal registry and mount a registries.conf (ConfigMap) in
  the strategy step that maps `registry.access.redhat.com` to it
  (mirror-by-digest-only), so the gate's in-pod pull works under the egress
  policy. Then a hermetic build. Transfer tooling (signed
  bundle, verify on ingest, load mirror) replaces the manual `oc rsync`; a
  prefetch step pulls wheels, crates and RPMs from verified bundles into the
  workspace and `buildah` runs with `--network=none`, which closes DNS
  tunnelling for build steps. `--no-index --require-hashes` stays.
  The deny-egress policy blocks pulls made inside the build pod, so this needs:
  the ubi10 base images mirrored into the internal registry plus an
  ImageDigestMirrorSet, and the source in an in-cluster Git or a source bundle.
- [ ] Fix the cluster-dependent items in the umbrella repo's
  crc5-bringup-checklist as each is exercised.
- [ ] Fill chapters 12-16 and the workshop modules with captured output.
- [ ] **Walkthrough demo, end to end (final deliverable, with the deck).** The
  six scripted steps in the umbrella repo's `demo/` and the presenter guide map
  to the deck's closing section. They were written ahead of the delivery layer;
  once the phases above are live, run all six on CRC, fix what breaks, capture
  the output into the demo pages, then rebuild the deck so its demo section
  matches what ran. Steps 2, 3 and 6 start runs with the in-cluster Central
  that admission requires; the laptop-side `roxctl` calls keep the Route.

## Gaps found in the lanes

- [x] clavis-java `tekton/README.md` named the token Secret `stackrox-api-token`;
  the scan-gate task defaults to `stackrox-roxctl-token`. README fixed.
- [x] clavis-python `create-buildrun` interpolated BUILD_NAME into YAML
  unvalidated and set no ServiceAccount; now validated and runs as
  `clavis-builder`.
- [x] Lane `ubi10/ubi-minimal:10.3` digest pin was behind; bumped.
- [x] All Containerfile base pins bumped (see Signing).

## Resource watch (top risk)

One 32 GiB node runs Pipelines+Chains+Argo+Rollouts+StackRox(Central+Scanner
V4)+registry+PyPI+LGTM+builds. Phase the bring-up; tear down heavy operands
between phases. Watch `oc get pods -A | grep -vE 'Running|Completed'`.
(`oc adm top` is unavailable: CRC ships without the metrics API.)

## Shipping

`release/r01` branch -> PR -> squash-merge -> `r01.x` tag -> notes-only release,
per repo: clavis-gitops (delivery layer), clavis-java + clavis-python (gap
fixes), clavis (workshop + chapters).
