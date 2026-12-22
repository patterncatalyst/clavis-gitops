# clavis — UPDATED Implementation Plan (iteration r00 + roadmap)

Plan of record for r00.
Status: shipped as r00.0 (2026-12-18). The delivery layer continues in r01-delivery-plan.md.

---

## What changed from the prior plan

- **Build engine: Shipwright, not raw Buildah/Tekton.** Each build repo ships Shipwright CRs (`Build`, `ClusterBuildStrategy`, `BuildRun`). The Tekton pipeline creates+awaits a BuildRun, then Syft → scan gate → Chains signing around it. Pinned to upstream Shipwright **v0.20.0** (operator + `shp`). Downstream OpenShift Builds operator documented as the productized swap.
- **Target: CRC 2.65.0 / OpenShift 5.0.0** (GA 2026-11-09, Kubernetes 1.36 / RHCOS 10.2 = RHEL 10.2), superseding OCP 4.22. Forces a **Band-0 `lgtm-crc` OCP-5 update** before any CRC work.
- **Scanner: BOTH.** Upstream **StackRox 4.11.0** for the public walkthrough; RHACS/ACS documented as the production swap. OCP 5 / StackRox 4.11 **removed the legacy Scanner V2 — Scanner V4 only** (the language-scanning mechanism we rely on).
- **Observability promoted into r00.** Both apps get OpenTelemetry/OTLP; local dev LGTM (lgtm-podman-stack) + in-cluster OTel collector + `grafana/otel-lgtm` on CRC. Enlarges the CRC footprint (now the top risk).
- **Pins refreshed.** Installed: crc 2.65.0/OCP 5.0.0, oc 5.0.4, tkn 0.31.1, opc 1.11.0, argocd 3.6.7. Still-to-pin: UBI 10.1 digest; python3.14 UBI10 AppStream (risk python314 stop-and-ask); OpenJDK 25.0.5+ UBI10; Shipwright v0.20.0 + shp; StackRox 4.11.0 + matched roxctl; Argo Rollouts CSV; Strimzi (optional); uv. roxctl + shp installed during the survey.
- **Operator subscriptions re-pointed at OCP-5 channels** (OLM v1 ClusterCatalogs / `:v5.0` index tags; survey re-reads `oc get packagemanifest` on the live 5.0 cluster).

---

## Approach

Keep the three-repo, remote-first, banded structure; ground every band on two sibling repos. Reuse, don't reinvent:
- Build/sign/scan from a sibling supply-chain showroom (Tekton tasks/pipelines, OpenShift Builds operator wiring, ACS image-integration + python-mirror scripts, Renovate customManagers).
- GitOps/delivery from a sibling GitOps reference repo (appproject + envs/{dev,prod}/application.yaml, pinned-CSV subscriptions, helm infra for minio/tekton/observability/kafka, extras/nexus, 3-chart operators→secrets→infra phasing).

Two build versions + one shared GitOps layer: `clavis-java` (connected/low, Quarkus), `clavis-python` (air-gapped/high, FastAPI), `clavis-gitops` (CRC bootstrap, Shipwright/Chains, StackRox, Argo+Rollouts, observability). Shipwright owns the build; Tekton sequences SBOM → scan-gate → Chains signing around the BuildRun. Scanner and build-engine each have a vendor-neutral-upstream default + documented productized swap (StackRox→RHACS, Shipwright→OpenShift Builds). FIPS claims split CRC-provable vs needs-FIPS-cluster (CRC 5 cannot run `fips:true`).

Alternatives rejected: raw Buildah task (→ Shipwright); s2i default for FIPS repos (bundles crypto → CMVP risk; buildah+UBI Containerfile instead); keyless cosign (no Rekor air-gapped); distributed LGTM on CRC (→ grafana/otel-lgtm all-in-one); Quay on CRC (→ internal registry + PyPI proxy); S3/GCS + oc-mirror v1 (→ MinIO + oc-mirror v2).

---

## Steps

### Phase 0 — survey, skill-update, repos (serial; gates everything)
- **Step 0 (NEW) — Update `lgtm-crc` for OpenShift 5.** Edit the `lgtm-crc` skill (SKILL.md verified-on banner; references/versions.md pin table; references/operators.md channels + OLM v1 vs classic CatalogSource + `:v5.0` tags; prerequisites-and-sizing.md sizing bump; known-issues.md OCP-5 breakers; image-builds.md DeploymentConfig/Cluster-Samples deprecation; platform-tier.md OTel/Route-vs-Gateway; templates subscriptions), then `install-all.sh`. OCP-5 deltas to verify: OLM v1 default + `:v5.0` catalogs (classic Subscription+startingCSV+Manual-InstallPlan still honored?), DeploymentConfig deprecated, Cluster Samples Operator deprecated, runC→crun, cgroup v1 removed, image manifest v1 removed (digests only), restricted-v2 PSA under K8s 1.36, Route supported but Gateway API pushed, RHACS Scanner V2 removed (V4 only), oc-mirror v1→v2, ubi10/openjdk-25 + ubi10/python-314-minimal availability on UBI 10.1. Blocks Step 7–Step 10; overlaps Step 1.
- **Step 1 — Pin survey.** Record installed facts; install+pin shp 0.20.0 + roxctl (match StackRox 4.11.0); pin UBI 10.1 digest, OpenJDK 25.0.5+ UBI10, Shipwright/StackRox/Argo Rollouts/Pipelines CSVs, uv, Renovate. **risk python314 gate: verify python3.14 in UBI10 AppStream; STOP+ASK if absent (no fallback to 3.12).** Skew checks: shp↔operator, roxctl↔Central, opc/tkn↔Pipelines operator. Parallel with Step 0.
- **Step 2 — Create 3 public GitHub repos remote-first.** `clavis-java`, `clavis-python`, `clavis-gitops`; seed README + docs/SURVEY.md + LICENSE + renovate.json. `lgtm-github`. Dep Step 1.

### Phase 1 — build repos, parallel lanes
- **Step 3 (Lane A) — clavis-java Quarkus app + UBI-only Containerfile.** `/crypto-selftest`, `/tls-selftest`; multi-stage FROM ubi10/openjdk-25; `jdk.tls.namedGroups` excludes X25519MLKEM768 (+ MANDREL-414 note); no in-app PQC. OTel: quarkus-opentelemetry OTLP + Micrometer; local LGTM podman compose + docs/OBSERVABILITY.md. `lgtm-quarkus`. Dep Step 2.
- **Step 4 (Lane A) — Shipwright CRs + Tekton pipeline + Chains hooks (Java).** shipwright/{clusterbuildstrategy-buildah,build,buildrun}.yaml (UBI-only, output by digest); tekton create-buildrun → await-buildrun (extract digest) → syft-sbom → scan-gate (roxctl, fail on fixable) → emit IMAGE_URL/DIGEST for Chains. Dep Step 3.
- **Step 5 (Lane B) — clavis-python FastAPI app + UBI-only Containerfile (air-gap crypto).** FROM ubi10/python-314-minimal; cryptography+crypto wheels `--no-binary` vs system OpenSSL (or distro RPM); FIPS-clean code; uv.lock fully hashed, build `--no-index --require-hashes`. OTel SDK + FastAPI auto-instrument + OTLP; local LGTM. `lgtm-python`. Dep Step 2.
- **Step 6 (Lane B) — Air-gap Shipwright + Tekton + Chains (Python).** shipwright buildah strategy pulling base+wheels from internal mirror with `--no-index --require-hashes`; tekton mirrors Step 4 with offline scan-gate; verified-transfer-gate stub (curate-low → checksum+sig verify on ingest → build-high); internal PyPI + oc mirror v2. Dep Step 5.

### Phase 2 — clavis-gitops (serial; one cluster)
- **Step 7 — CRC bootstrap + pinned operators (OCP-5 channels) + air-gap sim.** 3-chart phasing (operators→secrets→infra): subscriptions for Pipelines, Shipwright, Argo CD/GitOps, Argo Rollouts, StackRox, OTel (OCP-5 channels); minio/registry/pypi-mirror/tekton infra; StackRox OFFLINE DB flow. Operators installed serially, wait on CSV Succeeded. `lgtm-crc`. Dep Step 0, Step 1. Live CRC 5.
- **Step 8 — Key-based cosign + Tekton Chains.** Chains config OCI storage, cosign key signer, `transparency.enabled=false` (no Rekor); cosign key as Secret (never commit private key). Dep Step 7.
- **Step 9 — StackRox (upstream) policy-as-code + offline-DB gate + ACS swap doc.** Central/Scanner-V4/Sensor (4.11.0); policies fixable-cve + trusted-signers (admission, by digest); image-integration; offline-DB upload job; docs/ACS-PRODUCTION-SWAP.md. Dep Step 7 (+Step 8).
- **Step 10 — Argo Apps + Rollouts canary (by digest) + in-cluster OTel + LGTM.** appproject + envs/{dev,prod} Applications (by digest); Rollouts canary; in-cluster OTel collector + grafana/otel-lgtm (anyuid); Grafana datasources/dashboards; edge-TLS Routes. Phased bring-up/teardown for one node. Dep Step 8, Step 9.

### Phase 3 — docs + ship (serial)
- **Step 11 — CRC walkthrough + NEEDS-FIPS-CLUSTER.md + arch diagram.** `lgtm-professional-voice` + `lgtm-diagram-generator`. Dep Step 4, Step 6, Step 10.
- **Step 12 — Ship r00.** Squash-merge, r00.x tag, notes-only release, all 3 repos. `lgtm-github`. Dep Step 11.

**Parallelism:** Step 0‖Step 1; Lane A (Step 3→Step 4) ‖ Lane B (Step 5→Step 6); Phase 2 strictly serial (one CRC); Phase 3 serial. Phase 1 can proceed before Phase 2.

### Roadmap (deferred)
- r01 harden air-gap transfer gate (vetted bundle format, ingest verification)
- r02 Renovate self-hosted curate-on-low-side + air-gap import
- r03 real FIPS-cluster validation (burn down NEEDS-FIPS-CLUSTER); Mandrel native (MANDREL-414)
- r04 lgtm-tutorial/lgtm-jekyll docs site; lgtm-presentation decks (last)

---

## Acceptance criteria (tagged)

Toolchain/survey:
- crc 2.65.0/OCP 5.0.0, oc 5.0.4, tkn 0.31.1, opc 1.11.0, argocd 3.6.7, shp 0.20.0, roxctl==Central. **[CRC-provable]**
- python3.14 confirmed in UBI10 AppStream (or halted+asked). **[CRC-provable]**
- Every manifest image by digest, not tag. **[CRC-provable]**

Build/sign/scan/deliver:
- Shipwright BuildRun Succeeded=True; pipeline consumes `.status.output.digest`; Syft SBOM; image signed by Chains (cosign key, no Rekor; `cosign verify --key`). **[CRC-provable]**
- StackRox offline-DB gate: roxctl image check fails on a fixable CVE, passes clean; trusted-signers admission blocks unsigned. **[CRC-provable]**
- Argo syncs both apps; Rollouts canary promotes by digest; rollback on failed canary. **[CRC-provable]**
- lgtm-crc OCP-5 updates applied; helm lint/template pass; all Subscriptions resolve CSV Succeeded on live 5.0. **[CRC-provable]**

Observability:
- Both apps emit OTLP; traces+metrics reach LGTM (local podman Grafana + in-cluster collector→grafana/otel-lgtm); query returns app spans/metrics. **[CRC-provable]**

FIPS (real cluster):
- /crypto-selftest asserts FIPS provider active, no MD5/SHA-1-for-security reachable; cryptography --no-binary links system OpenSSL FIPS provider. **[needs-FIPS-cluster]**
- /tls-selftest: Java TLS-1.3 succeeds with namedGroups excluding X25519MLKEM768, reproducibly fails (NoSuchAlgorithmException at class-init) without it under RedHatFIPSFilter. **[needs-FIPS-cluster]**
- Image has no bundled crypto (CMVP). **[needs-FIPS-cluster]** (static "FROM UBI only, no vendored crypto wheels" check is **[CRC-provable]**).

---

## Risks

- **risk CRC (TOP) — single-node resource exhaustion.** Observability now rides with Shipwright+Tekton+Chains+Argo+Rollouts+StackRox(Central+Scanner V4)+registry+PyPI+MinIO+LGTM+2 builds. 6/20 and 12/32 GiB sizes insufficient. Mitigate: bump CRC ~12-14 CPU / 40-48 GiB / 100-120 GB disk; phase the walkthrough (build+sign → scan → deliver+observe, tearing down prior heavy operands); grafana/otel-lgtm all-in-one; internal registry not Quay. Detect: `oc get pods -A | grep -vE 'Running|Completed'`, `oc adm top nodes`.
- **risk OCP5-drift — operator-channel/API drift breaks lgtm-crc patterns.** OLM v1 + :v5.0 catalogs may not honor classic Subscription+startingCSV+Manual-InstallPlan; DeploymentConfig/Cluster-Samples deprecation; Route vs Gateway API. Detect: Step 0 re-reads packagemanifest/clustercatalog on live 5.0; install_operator waits on CSV Succeeded.
- **risk SHP-skew — Shipwright operator vs shp CLI.** Pin both v0.20.0; assert shp version vs CSV; await-buildrun fails explicitly on unknown status.
- **risk ROX-skew — roxctl↔Central mismatch.** Pin roxctl to 4.11.0; pipeline asserts roxctl version; offline upload-db verifies bundle checksum.
- **risk python314 — python3.14 absent from UBI10 AppStream.** Step 1 stop-and-ask; no fallback.
- **risk OTEL — collector/anyuid/OTLP misconfig; traces silently never arrive.** Step 10 acceptance must return real spans/metrics, not just Running pods.
- **risk CLIENT-skew (minor) — opc 1.11.0/tkn 0.31.1 vs newer Pipelines operator.** Step 1 records CSV line, flags if materially newer.

---

## Critical files to reuse
- `lgtm-crc` skill: versions.md (OCP-5 pin table — Step 0)
- `lgtm-crc` skill: operators.md (OCP-5 channels, OLM v1)
- the showroom's Renovate build-infra Tekton pipeline (BuildRun-sequencing pattern)
- `lgtm-crc` skill: prerequisites-and-sizing.md (CRC sizing bump — risk CRC)
