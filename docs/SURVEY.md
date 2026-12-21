# clavis r00 — pin survey

Environment (installed + verified 2026-12-16):
- CRC 2.65.0 / OpenShift 5.0.0 / Kubernetes 1.36 / RHCOS = RHEL 10.2 (GA 2026-11-09)
- oc 5.0.4 | tkn 0.31.1 | opc 1.11.0 | argocd 3.6.7 | shp 0.20.0
- roxctl: DEFERRED — install matched to StackRox Central 5.0.2 once a live cluster with StackRox is up

Scanner / build engine:
- Scanner: upstream StackRox 5.0.2 (public walkthrough); RHACS/ACS = documented production swap. Scanner V4 ONLY (legacy Scanner V2 removed in 5.0). Language scanning: Python dist-info/egg-info, Java MANIFEST.MF.
- Build: upstream Shipwright Builds operator + shp CLI v0.20.0. OpenShift Builds operator = documented production swap.

Image pins (by digest):
- Build base: registry.access.redhat.com/ubi10/ubi:10.3 @sha256:7494c76b006644073236523ae5c1f5fb45755746848438ea614460fab0094767
- Python runtime: registry.access.redhat.com/ubi10/python-314-minimal:10.3 @sha256:a855d75519bd86810b7ae14b12002388e300c14902a9355cac77dacfbd9635b7
- OpenJDK builder: registry.access.redhat.com/ubi10/openjdk-25:1.24 @sha256:9b2952a5c28173a7017aeeb78ee69f97846f8d0967d1fe704362b254913d91b6
- OpenJDK runtime: registry.access.redhat.com/ubi10/openjdk-25-runtime:1.24 @sha256:21c2251e4f3a405eaed17b50a4d844b4d8603bd56c6ccd4023bea844a0048827

Notes:
- Python 3.14 is GA on UBI 10.2/10.3 (ubi10/python-314-minimal). The user's "UBI 10.1" is superseded: the python-314 image tracks the 10.2/10.3 stream, which also matches OCP 5's RHEL-10.2-based RHCOS. R1 (python3.14 availability) is RESOLVED — no fallback to 3.12 needed.
- uv: installed locally (pin exact version in each repo's lockfile).

TODO(verify-on-cluster) — operator CSV channels (need a live cluster):
- OpenShift Pipelines, Shipwright, Argo CD/GitOps, Argo Rollouts, StackRox, OpenTelemetry — run `oc get packagemanifest <name> -o jsonpath='{.status.channels}'` on CRC 5 and record.
