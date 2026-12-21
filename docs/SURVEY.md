# clavis r00 — pin survey

Environment (installed + verified 2026-12-16):
- CRC 2.65.0 / OpenShift 5.0.0 / Kubernetes 1.36 / RHCOS = RHEL 10.2 (GA 2026-11-09)
- oc 5.0.4 | tkn 0.31.1 | opc 1.11.0 | argocd 3.6.7 | shp 0.20.0
- roxctl: DEFERRED — install matched to StackRox Central 5.0.2 once a live cluster with StackRox is up

Scanner / build engine:
- Scanner: upstream StackRox 5.0.2 (public walkthrough); RHACS/ACS = documented production swap. Scanner V4 ONLY (legacy Scanner V2 removed in 5.0). Language scanning: Python dist-info/egg-info, Java MANIFEST.MF.
- Build: upstream Shipwright Builds operator + shp CLI v0.20.0. OpenShift Builds operator = documented production swap.

Image pins (by digest):
- Build base: registry.access.redhat.com/ubi10/ubi:10.3 @sha256:0edef6e6b251ed736c36d5d323c8032feddda439a6159a68ff5e6400e04394b8
- Python runtime: registry.access.redhat.com/ubi10/python-314-minimal:10.3 @sha256:2663163ad0282a82cb989c3ae2d296fb01fe748ff2d65b257d31a78037eedd7f
- OpenJDK builder: registry.access.redhat.com/ubi10/openjdk-25:1.24 @sha256:1eaf1a950213ae887c8be41d3e698ab5d6f39ed3d6de67d27cba8387a2c55560
- OpenJDK runtime: registry.access.redhat.com/ubi10/openjdk-25-runtime:1.24 @sha256:bfc7f1a2b1d8f48e32f4cf1f9665e9eab63f1953c8776c3a70fe7112b011597f

Notes:
- Python 3.14 is GA on UBI 10.2/10.3 (ubi10/python-314-minimal). The user's "UBI 10.1" is superseded: the python-314 image tracks the 10.2/10.3 stream, which also matches OCP 5's RHEL-10.2-based RHCOS. R1 (python3.14 availability) is RESOLVED — no fallback to 3.12 needed.
- uv: installed locally (pin exact version in each repo's lockfile).

TODO(verify-on-cluster) — operator CSV channels (need a live cluster):
- OpenShift Pipelines, Shipwright, Argo CD/GitOps, Argo Rollouts, StackRox, OpenTelemetry — run `oc get packagemanifest <name> -o jsonpath='{.status.channels}'` on CRC 5 and record.
