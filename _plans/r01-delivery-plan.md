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
  openshift-gitops-operator v1.23.1 (moved from v1.23.0 on 2026-12-23), rhacs-operator v5.0.2, all CSV Succeeded.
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
  - [x] Fresh-install path run end to end (2026-12-23, new CRC 4.22.14):
    gitops installed at v1.23.0, then the pipelines plan also carried a
    pending gitops v1.23.1 (the catalog head had moved) and the script
    refused it as designed. Pin moved to v1.23.1 by the script's "Moving a
    pin" steps (delete Subscription + old CSV); the re-run approved one plan
    holding gitops v1.23.1 + pipelines v1.25.0 (both pinned), then rhacs.
  - [x] OTel operator Subscription: added in the observability phase (#11).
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
  (first apply needs --force-conflicts). Key: 2026-12-23 owner chose an
  openssl ECDSA P-256 key (`infrastructure/signing-key.sh`, x509.pem +
  cosign.pub) over `cosign generate-key-pair`: workshop users have no
  password manager, one fewer tool for setup, and cosign's key encryption
  (scrypt + NaCl secretbox) is not FIPS-approved. Proven live: Chains signs,
  `cosign verify` accepts, bootstrap.sh trusts the new key. Chains loads the
  key only at startup and the operator reverts `oc rollout restart` (same pod
  hash, empty mount, "no valid private key found"), so the script deletes the
  pod.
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
- [~] **StackRox** (`stackrox/`, branch feature/r01-stackrox): Central
  (egress Offline, Scanner V4 only, 20Gi db claim) + SecuredCluster (admission
  enforce, fail closed) live; offline bundle 5.0.2 loaded after checksum;
  fixable-CVE build gate + trusted-signer (clavis-apps) policies as
  SecurityPolicy CRs, accepted; bootstrap.sh + verify-stackrox.sh.
  Live: unsigned image denied in clavis-apps (Deployment and bare pod); the
  Chains-signed Java digest admitted, Central records VERIFIED by clavis-chains.
  Findings:
  (1) rhacs-operator 5.0.2 refuses every Central while OLM aggregates its APIs
      into edit/admin (CVE-2026-133354, RHSB-2026-022); OLMConfig
      roleAggregation.disable is not in OCP 4.22.14's OLM, so KCS 7151037:
      VAP admission-rhacs.yaml + IGNORE_UNSAFE_RBAC on the Subscription +
      delete/recreate the tainted Central. Same aggregation lets namespace
      editors (incl. the pipeline SA) create Argo Applications/Rollouts: handle
      in the delivery phase.
  (2) default 100Gi central-db claim > CRC disk; hostpath refuses it.
  (3) Central's cert names only central.stackrox(.svc); passthrough Route
      routes by SNI, so curl needs a port-forward; roxctl via Route + --ca works
      (service-identity check).
  (4) "Image Signature Verified By" takes only the generated integration ID:
      trusted-signer policy is a template applied by bootstrap.
  (5) Central cannot read the internal registry (autogenerated integration
      401): delegated scanning to the cluster + `roxctl image check --namespace
      $(context.taskRun.namespace)` in both lanes' gate tasks.
  (6) scan gate needed Central's CA: ConfigMap stackrox-central-ca mounted,
      ROX_CA_CERT_FILE; insecure-skip-tls-verify param removed (both lanes).
  (7) SBOM push: `oras attach` falls back to a tag index the OpenShift registry
      rejects (image stream needs a platform per index entry) -> `oras push`
      to `<repo>:sha256-<hex>.sbom` (cosign tag convention).
  (8) registry credentials for syft/oras: infrastructure/registry-auth.sh mints
      bound SA tokens (30 days) into clavis-registry-auth with both
      `.dockerconfigjson` and `config.json`.
  (9) matcher reloads the whole store after each upload (~30 min on CRC);
      bootstrap records the loaded checksum and skips a repeat.
  (10) delivery namespace clavis-apps (signed-only); build namespaces run
      unsigned tool images and cannot carry the signer policy.
  (11) every Java image failed the gate: the newest openjdk-25-runtime base
      (2026-12-19) still ships sqlite-libs 3.46.1-7 (CVE-2026-154739/154740,
      fixed in -8); r00 also glibc + shadow-utils. Owner chose RPM upgrade in
      the runtime stage (`microdnf -y upgrade --refresh`); FROM lines now carry
      `:1.24@sha256:` so Renovate's UBI regex matches (it never did before).
  (12) CRC disk: OpenShift Virtualization + apa leftovers removed (owner: CRC
      holds only the current project); /var 23G -> 38G free.
  (13) UBI tool images (owner: no Ubuntu/Alpine): tools/ syft 1.58.0, oras
      1.5.0 (checksum-verified release binaries on ubi10-minimal), pypiserver
      2.4.3 (hashed wheels on python-314-minimal); namespace clavis-tools,
      lanes pull-only; build-tools.sh builds them with Shipwright at a commit.
      Smoke-tested locally; in-cluster build waits on this branch being pushed.
  LIVE 2026-12-22, clavis-java 82b30cd (branch feature/r01-scan-gate-ca,
  pushed, no PR): clavis-java-build-run-bwbsl green, digest
  sha256:f838a602...; gate passed (only the LOW rpm-in-image policy), Chains
  signed (.sig/.att), SBOM at sha256-<hex>.sbom; verify-stackrox 15/15;
  verify-signing 11/11 incl. check 10 (gated provenance).
  Negative LIVE: clavis-java-build-run-hdlfk at cf2fff0 (no RPM upgrade):
  scan-gate Failed on sqlite-libs (clavis policy + default policy), emit-image
  skipped, no .sig/.att for sha256:4d24c8a4..., and a Deployment of that digest
  in clavis-apps is denied "clavis: image not signed by the Chains key".
  Remaining: tool images
  built in-cluster and pinned in the tasks + pypi-mirror (ose-cli for oc);
  Python lane gate on clavis-highside; chapter 14 written (RHACS operator vs
  "upstream StackRox" wording to settle with the owner).
- [x] **Delivery and observability** (done: #8-#12): Argo AppProject + Application (by digest);
  a dedicated AppProject limited to the clavis repos and namespaces (the
  admission exemption trusts the default instance's application controller),
  `ServerSideApply=true` on any Application that syncs `infrastructure/`;
  Rollouts canary promote + rollback; in-cluster OTel collector +
  grafana/otel-lgtm + edge-TLS Routes.
- [x] **Air-gap Python lane** (2026-12-28, owner chose hermetic): first
  on-cluster run green and signed (PipelineRun clavis-python-zczlb, verify-signing
  gated). clavis-python transfer/ builds a signed bundle on the low side (source,
  hashed wheels/sdists, RPM closure resolved in the pinned base, cargo-vendored
  crates, base images by digest, SHA256SUMS + ECDSA P-256 sig), ingest verifies
  (signature, path safety, completeness, checksums; tests/test_transfer.sh),
  publish pushes the base images and an OCI source bundle to clavis-transfer
  (builder pull-only, verify-airgap 13-14) and loads the mirror. The strategy
  pulls the bases through a digest-only registries.conf (buildah-airgap.yaml),
  builds inside `unshare --user --net --mount` (chroot isolation refuses
  --network=none), pushes itself (managed push needs DAC_OVERRIDE). The first
  gate run failed on sqlite-libs CVE-2026-154739/154740 in python-314-minimal;
  bumped base, re-bundled, passed. Python SBOM now pushed with ORAS like Java.
  After merge: rebuild tools (pypiserver base bump) with build-tools.sh.
- [x] Fix the cluster-dependent items in the umbrella repo's
  crc5-bringup-checklist as each is exercised.
- [x] Fill chapters 12-16 and the workshop modules with captured output.
- [x] **Walkthrough demo, end to end** (done 2026-12-31: clavis #20, here #13/#14; the deck is slice E). The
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
- [x] Tool images pinned (2026-12-22): syft/oras/pypiserver from `tools/` at
  7b9cbd7, Red Hat ose-cli 4.22 and roxctl 5.0.2 by index digest. Java run
  7mlv8 green and signed with all of them; pypi-mirror rolled out on UBI.
- [ ] Renovate: regex managers for the `tools/*/Containerfile` ARG versions and
  checksums and `ARG UBI_MINIMAL`; a manager for the registry.redhat.io digests
  in both lanes' tasks; exclude `image-registry.*` from the Tekton image regex.
- [ ] Provenance for tool images: sign or attest the `tools-builder` BuildRuns
  and verify before a digest may be pinned.
- [x] Tool images per cluster (owner decision 2026-12-23): the fresh cluster
  showed the committed syft/oras/pypiserver digests existed only in the old
  cluster's registry, and builds are not byte-reproducible (RPM errata), so a
  reader's cluster could never match git. Git now names them without a
  digest; `build-tools.sh` records each built digest in ConfigMap
  `clavis-tool-images` (clavis-tools, lanes pull-only), and
  `tools/with-tool-images.sh <dir> | oc apply -f -` renders the lanes' tekton/
  and infrastructure/ with those digests, failing closed on any clavis-tools
  image left without one (10 offline cases, mutation-checked, in CI). The run
  still cannot choose its tool image: it stays in the Task, which only
  release admins write. Replaces the verify-tools preflight.
- [x] `stackrox/bootstrap.sh` roxctl/Central version check never ran:
  `roxctl version --json` reports only the client (no CentralVersion key), so
  it always fell through to a warning. Now reads Central's version from
  `/v1/metadata` and stops on a mismatch or an unreadable version.
- [ ] Air gap: an ImageDigestMirrorSet for the registry.redhat.io tool images.
- [ ] Renovate is configured (renovate.json in all four repos, CI checks it
  parses) but not running: no workflow, no app, no Renovate PR ever. Every pin
  bump so far was by hand. Decide hosted app versus self-hosted (Action, or a
  CronJob on the cluster for the air-gap story) when slice E is planned.
- [ ] Python scan-gate: the same `roxctl version` check as Java (needs a
  script step). `ROXCTL_EXPECTED` sits next to the image digest in the Java
  task; bump both together (Renovate group or a CI check).
- [x] Demos: `|| true` after `--showlog` in the negative run (java_build in demo/lib.sh) in case a newer
  tkn starts exiting non-zero on a failed run.
- [x] 2026-12-23 dual delta review (secops 0 BLOCK, devops 6 FIX), owner chose
  all FIX + all TRACK: crypto.py OverflowError on offsets past 2**63;
  verify-image.sh case-insensitive FROM and stage-only `--from`/`from=`
  (labelled a lint; the Python lane's buildah gate is the enforcement);
  with-tool-images.sh binds a digest to the BuildRun's repo URL, contextDir,
  strategy and label (shared `tools/common.sh`), refuses `://` resources and
  renders with no network route; build-tools.sh keeps `<tool>-previous`;
  `tools/verify-tool-images.sh` proves both policies live (19 pass, 3 skip
  until the tools are built); demo-01 creates clavis-release-admins.
- [ ] Delivery: Argo CD cannot render `infrastructure/` or the lanes'
  `tekton/` without with-tool-images.sh (the policy refuses an undigested
  tool image). Decide in the delivery phase: a config-management plugin that
  runs the helper, or Argo syncing a rendered branch.
- [ ] clavis-python Containerfile: add `:tag` hints before the two base
  digests (as clavis-java has) so Renovate's UBI regex tracks them; today it
  matches neither line. Extend `verify-image.sh`-style checks to Python too.
- [ ] clavis-python shutdown: with no reachable collector the OTLP exporter
  retries past SIGTERM (podman stop needed SIGKILL after 10 s once spans
  existed). Set `OTEL_EXPORTER_OTLP_TIMEOUT` and/or a shorter export timeout
  so a pod with a down collector still stops inside its grace period.
- [x] clavis-java `verify-image.sh` accepted only `name@sha256:` and failed on
  the `:1.24@sha256:` hints added for Renovate (CI would have failed on the
  PR); regex now allows an optional tag before the required digest.

## Resource watch (top risk)

One 32 GiB node runs Pipelines+Chains+Argo+Rollouts+StackRox(Central+Scanner
V4)+registry+PyPI+LGTM+builds. Phase the bring-up; tear down heavy operands
between phases. Watch `oc get pods -A | grep -vE 'Running|Completed'`.
(`oc adm top` is unavailable: CRC ships without the metrics API.)

## Shipping

`release/r01` branch -> PR -> squash-merge -> `r01.x` tag -> notes-only release,
per repo: clavis-gitops (delivery layer), clavis-java + clavis-python (gap
fixes), clavis (workshop + chapters).


## Slice D plan (2026-12-28)

Decisions (recorded here; revisit with the owner if wrong):

- **Argo delivers the applications only.** `infrastructure/`, `tools/` and the
  lanes' `tekton/` stay applied by `with-tool-images.sh` from a release admin's
  session. This resolves the CMP-vs-rendered-branch question: neither. The
  tool-image digests are per cluster and admission already pins them; putting
  them in Argo would need a plugin that runs cluster reads inside repo-server.
- **Promotion is one commit in clavis-gitops.** `argocd/applications/<lane>.yaml`
  holds the signed digest in `spec.source.kustomize.images`; the base
  manifests stay in each lane repo's `deploy/`. A revert of that commit is
  the rollback.
- **Rollouts canary without a mesh:** each lane's Deployment becomes a Rollout
  with 2 replicas (workloadRef to the Deployment, scaleDown progressively),
  steps setWeight 50 -> pause -> 100. One cluster-scoped RolloutManager in
  openshift-gitops (the operator only allows cluster scope there by default).
- **AppProject `clavis`:** source repos = the two lane repos; destination =
  clavis-apps only; namespaced kinds Deployment, Rollout, Service, Route; no
  cluster kinds.
- **Admission stays RHACS:** an unsigned digest promoted by mistake must stop
  at the canary's ReplicaSet; `abort` + git revert recovers.
- **Observability:** Red Hat build of OpenTelemetry (pinned CSV, Manual), one
  collector in `clavis-observability`, grafana/otel-lgtm pinned by digest,
  edge-TLS Route to Grafana; lanes export OTLP to the collector.

Steps: D1 AppProject + Applications + RolloutManager + Rollout bases;
D2 promote both lanes' signed digests, canary promote, unsigned-digest
denial + rollback (module 13); D3 OTel operator, collector, otel-lgtm;
D4 module 14 CVE -> fix -> rebuild -> promote -> re-scan clean, MTTR.

D1 review follow-ups (2026-12-29):

- Applications pin `targetRevision` to a lane commit, bumped with the digest,
  so one gitops commit (and its revert) moves base and image together. During
  the live check they tracked the lane branch `feat/r01-rollout`; they now pin
  the lane merge commits (clavis-java #7, clavis-python #7). Merge order was
  clavis-java, clavis-python, then clavis-gitops.
- Live check 2026-12-29 on CRC 4.22.14: both Applications Synced + Healthy,
  Rollouts 2/2 on the signed digests, Deployments 0/0, no extra pod on sync.
- Deployments render `replicas: 0`; the Rollout owns the count.
- Known: clavis-python's OTLP exporter can hang at shutdown with no collector;
  until D3 lands the collector, expect slow pod termination in clavis-apps.

## D2 live run and admission finding (2026-12-29)

- Fresh Java build clavis-java-build-run-zx8rz at 2d91fa5: gate passed,
  Chains signed sha256:a3383132...; verify-signing all PASS.
- Promotion commit -> `oc apply -k argocd/` -> canary 50% paused (one pod per
  digest) -> canary /q/health/ready UP -> `kubectl argo rollouts promote` ->
  100%, Application Synced + Healthy.
- Mistaken promotion of an unsigned digest (podman FROM the signed image +
  LABEL, sha256:20dcdd87...): **the canary pod was admitted and ran.** Abort +
  `git revert` + apply restored both pods to a3383132 (rollback path works).
- **Root cause:** RHACS admission does not evaluate requests whose user is a
  ServiceAccount in kube-system or any openshift-* namespace. Server dry-run of
  an unsigned ReplicaSet with RBAC held constant (--as-group system:masters):
  openshift-gitops:argo-rollouts, openshift-foo:bar, kube-system:bar admitted;
  clavis-apps:bar and a user denied. The Rollouts controller and the default
  Argo CD application controller both run in openshift-gitops, so nothing Argo
  delivers into clavis-apps is signature-checked. verify-stackrox missed it
  because it tests as cluster-admin.
- (Side note: `oc image append` onto an OCI image yields a v2s2 manifest with
  OCI layers that CRI-O refuses; use podman build for test images.)
- Fix options (owner to choose): (a) namespace-scoped RolloutManager in
  clavis-apps + a dedicated Argo CD instance in a non-openshift namespace
  (e.g. clavis-delivery), and update the Argo exemption in
  admission-pipelines; (b) OpenShift ImagePolicy (CRI-O sigstore check at pull,
  any requester), likely blocked on CRC by the disabled MCO; (c) both.
  verify-stackrox gains a check that impersonates the delivery controllers.

Fix applied (owner chose: move controllers), 2026-12-29:

- Dedicated namespace-scoped Argo CD `clavis` and a cluster-scoped
  RolloutManager in `clavis-delivery` (Subscription env
  CLUSTER_SCOPED_ARGO_ROLLOUTS_NAMESPACES=clavis-delivery). Not a
  namespace-scoped RolloutManager in clavis-apps: its controller image would
  sit inside the signed-only namespace and violate the signer policy.
- `infrastructure/admission-apps-controllers.yaml`: refuse workload creates and
  spec changes in clavis-apps from any openshift-* ServiceAccount (Tekton,
  the default Argo CD instance, and any other platform controller).
- Migration: clear the old Applications' finalizers and delete them (workloads
  orphaned, no pod restarts), delete the old AppProject and RolloutManager,
  apply operators/, infrastructure/, argocd/; the new instance adopted both
  apps.
- Re-run: unsigned promotion now fails at the Argo sync (the Deployment patch
  is denied by "clavis: image not signed by the Chains key"); no canary is
  created and the running pods stay on a3383132. `git revert` + `oc apply -k
  argocd/` returned the Application to Synced in ~3s.
- verify-stackrox gains three impersonation checks (clavis-delivery Argo CD and
  Rollouts -> RHACS denial; openshift-gitops Argo CD -> VAP denial); all pass.
- Open: the break-glass VAP still exempts only kube-system/openshift-infra
  controllers, so a release admin's break-glass on a Rollout stalls (fails
  closed); the Argo exemption in admission-pipelines still names the
  openshift-gitops controller (Argo here delivers only apps). Revisit in E.

Dual review round 1 (2026-12-30), fixes applied and live-verified:

- BLOCK (secops M1, verified live): Tekton's namespace sync gave the `pipeline`
  SA `edit` in clavis-delivery; a pod there could run as the cluster-scoped
  argo-rollouts SA, which can read every Secret (the Chains key). Fixed:
  TektonConfig namespaceSync.namespaceSelector excludes the delivery
  namespaces (pipeline SA + bindings deleted by hand, not recreated);
  infrastructure/admission-delivery.yaml limits workloads, exec/attach/
  port-forward/ephemeral containers, TokenRequests, SA-token Secrets and Argo
  objects in clavis-delivery. Secret reads (each SA's dockercfg token) can
  only be closed by RBAC: verify-stackrox checks no edit/admin/view bindings.
- Default openshift-gitops instance disabled (DISABLE_DEFAULT_ARGOCD_INSTANCE);
  its exemption in admission-pipelines removed.
- clavis-apps: ephemeral containers only for clavis-release-admins.
- ArgoCD disableAdmin; doc fixes (README layout + apply order, kustomization
  header with teardown order, infrastructure README, verify header).
- Gotcha: in VAP CEL, `request.subResource` is ABSENT (not "") on a request for
  the object itself; `has()` guard needed, or every pod create fails closed.
- Live: verify-stackrox 20/20, verify-pipeline-identity 36/36; non-admin
  cluster admin denied `oc exec` and `oc create token` in clavis-delivery.
- Still open (pre-existing): Chains signs images named by ANY TaskRun, and the
  RHACS signer policy checks signature not provenance, so admission trusts any
  namespace that can run Tekton. Slice E: `policy/ec/` provenance rules
  (proved live by `policy/ec/verify-provenance-gate.sh`); enforcing them on
  the sync path is slice E3.

Delta secops review (2026-12-30): 0 BLOCK. Fixed: (1) the Argo exemption in
admission-delivery.yaml now covers only Application status/operation writes by
the exact application-controller and server SAs (spec unchanged); RolloutManager,
ArgoCD and AppProject specs are admin/operator only (a changed RolloutManager
image would run as the SA that reads the key). (2) verify-stackrox check 20 uses
effective access (who-can: Secrets, exec, attach, port-forward, proxy, token)
with an allowlist (platform SAs, the RHACS Sensor, delivery controllers,
release admins); negative-tested with a temporary edit binding. (3) check 23:
clavis-delivery has no openshift.io/requester (not squatted by a
self-provisioner). Noted, not fixed: cluster admins can edit the policies
(accountability boundary); annotated dockercfg Secret creation needs secrets
create RBAC, which check 20 now guards; kube-system trust is by username prefix.

## D3 observability (2026-12-30)

- Operator opentelemetry-product pinned at opentelemetry-operator.v0.158.0-202612181007
  (stable, AllNamespaces only), installed by install-operators.sh.
- observability/: namespace (PSA baseline enforced, label sync off),
  NetworkPolicies, OpenTelemetryCollector `otel` (Service otel-collector, the
  endpoint already in both lanes' deploy/), grafana/otel-lgtm 0.44.0 by index
  digest under anyuid, edge Route to Grafana.
- Findings, all fixed before commit:
  - The operator creates its own `otel-collector-networkpolicy` admitting 4317,
    4318 and 8888 from every namespace; it overrode the clavis policy (a probe
    pod in `default` reached 4318). `spec.networkPolicy.enabled: false`.
  - otel-lgtm defaults anonymous visitors to Admin and keeps admin/admin with
    the login form; set anonymous Viewer (+ viewers_can_edit for Explore),
    login form and basic auth off. Plugin preinstall from grafana.com off
    (egress is closed anyway).
  - Pipelines namespace sync gave `pipeline` edit in the new namespace again;
    added `observability` to the TektonConfig NotIn list, deleted SA + RBs.
- clavis-java startup logs were lost (exported before the collector existed);
  `oc argo rollouts restart` re-exported them. clavis-python exports no logs.
- verify-observability.sh 17/17 on CRC 4.22.14; negative test (operator
  NetworkPolicy re-enabled) failed checks 4 and 8 as expected.

### D3 dual review round (2026-12-30)

0 BLOCK; fixed all TRACK + NIT (owner: "Fix all, oauth-proxy"):

- Grafana behind ose-oauth-proxy (separate restricted-v2 Deployment, SA as
  OAuth client, reencrypt Route, `--openshift-sar` get services in ns,
  `--openshift-delegate-urls` for bearer tokens + system:auth-delegator).
  Gotchas: (1) API server is host network, so NetworkPolicy namespace
  selectors cannot reach it; proxy egress = TCP 6443 anywhere. (2) The OAuth
  code exchange used the public Route via the router on 443; `--redeem-url` =
  internal oauth-openshift Service (pods on 6443) + service-CA. (3)
  `--openshift-group` is accepted but NOT enforced by the openshift provider
  (a non-member got in): never rely on it. (4) My curl harness lost the
  second scope because the login form escapes `+` as `&#43;`; a browser is
  fine. Browser flow tested headless as CRC developer: no access 403, view
  RoleBinding 200; test OAuth tokens revoked.
- Grafana: DISABLE_INITIAL_ADMIN_CREATION, anonymous explicit; Viewer write
  and admin APIs through the datasource proxy all 403 (checked).
- otel-lgtm runs with drop ALL + no privilege escalation (works under anyuid).
- admission-observability.yaml: workloads/exec/tokens in the namespace
  (operator SA exempt, verified it still reconciles) + OTel CRs only in
  clavis-observability, release admins only. Negative test: without the
  binding the clavis pipeline SA could create a collector.
- verify-observability.sh rewritten: 21 checks, controls for the network
  probes, retries for all telemetry, no empty-to-pass paths, tokens via fd.
  21/21 live. Loki wiped by backend restarts (emptyDir) until the lane logs
  again: restart the lane (oc argo rollouts restart) before the Loki check.

### D3 delta re-review (2026-12-30)

0 BLOCK, 3 TRACK, 8 NIT, all fixed (owner: "Fix all + live checks"):
- Live: bearer tokens are NOT forwarded upstream (proxy swaps Authorization
  for Basic `user:`); now `--pass-basic-auth=false` too. Header echo pod
  showed scheme and length only.
- Live: a cookie session survives losing access (not re-checked). Set
  `--cookie-expire=15m`; tested with 30s: 200 then 403 after view removed.
- verdict() counts only VAP denials; tokens held in variables (die if empty);
  check 10 split (API server always, internet with control); outsider check
  adds API-server proxy and SA token; pods/proxy + services/proxy in the VAP;
  OTel VAP covers `opentelemetry.io/*` and exempts the operator on spec;
  router selector = policy-group label; proxy readOnlyRootFilesystem; cookie
  secret hex 16. verify-observability.sh 22/22.
