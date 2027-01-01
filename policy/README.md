# policy/

The clavis policy as code. It is one source for two gates:

- **The PR gate** (`policy-ok`): conftest runs the Rego rules in `rego/` over
  manifests, Containerfiles and `uv.lock`. It runs in this repository's CI;
  clavis-java and clavis-python are to run it against this directory at a
  pinned commit.
- **The delivery gate:** Conforma (`ec`, the open-source Enterprise Contract)
  checks a built image's signature and its Chains provenance against the
  rules in `ec/`.

| Path | What it holds |
| --- | --- |
| `data/clavis.yaml` | The allowlists: kinds, image repositories, the package index and file host, tool and built repositories, objects that may run as UID 0 or add capabilities, ClusterRoles any RoleBinding may use, privileged bindings (binding, role and subjects), roles that may grant an SCC, build-args, and fields that name push targets |
| `rego/manifests.rego` | Only listed kinds. Every image an object pulls, by digest from an approved repository: container and Tekton step fields, image volumes, CatalogSources, ImageStream imports, Shipwright base-image lists, Argo CD `kustomize.images`, and any other string shaped like an image reference. A Tekton image from a parameter is checked at its default and every value passed for it; image parameters keep the `-image` suffix through every hop, so an override in another file is checked. No remote Tekton resolution, no Helm overrides in Applications, no image overrides in the Argo CD operator CRs. No privileged containers, privilege escalation, host namespaces, hostPath, hostPort, unconfined seccomp, SELinux types other than `container_t`, unmasked `/proc` or sysctls; UID 0 and added capabilities only where listed (by namespace). RoleBindings to a Role beside them, to a listed safe ClusterRole, or exactly as listed; every ClusterRoleBinding exactly as listed; no role that escalates, binds, impersonates or writes RBAC objects or `*`. Items of a `List` are checked one by one |
| `rego/containerfile.rego` | Every image the build pulls (`FROM`, `COPY --from`, `RUN --mount from=`) by digest from an approved repository, including bases given through an `ARG` default; no stage-level `ARG` that replaces such a base; a stage alias counts only after the stage that declares it; no `ADD` from a URL or git, no `ONBUILD` |
| `rego/uvlock.rego` | Every package in `uv.lock` comes from the approved index (no git, URL or path sources), downloads from the approved file host, and carries a SHA-256 hash |
| `rego/manifests_pins.rego` | Any field named `image`, `images` or `reference` is checked whatever its value looks like; no image transports (`docker://`), operator overlays or pod templates written as strings; no key that differs from a watched key only in case. Shipwright Builds take source only from the listed git URL or source-bundle repository, push only to a built or tool repository, build `Containerfile`, and take image parameters as literal values. Argo CD Applications deliver only the listed repository and path at a commit SHA, with nothing but `kustomize.images`; the AppProject, TektonConfig, Namespaces (labels and annotations) and Subscriptions (catalog, package, config, Manual approval with a `startingCSV`) match the data file exactly. Admission policies set `failurePolicy: Fail` and their bindings `Deny` (their expressions and selectors are not pinned). SCC roles grant only their listed SCC, to listed subjects; no binding names everyone; no role names secrets, service-account tokens, exec, attach or port-forward (a wildcard resource is caught by the RBAC-write rule only for write verbs); the ServiceAccounts in `privileged_service_accounts`, `pipeline` included, run only builds and pipeline runs. A Build's `contextDir` is the repository root |
| `rego/lib/image.rego` | Image reference parsing shared by the rules |
| `ec/rules/provenance.rego` | The image was built by `clavis-java-build` in `clavis` or `clavis-python` in `clavis-highside`, into that lane's repository; the SBOM, scan-gate and emit tasks ran the lane's Tasks on this digest and succeeded; the Java lane built its GitHub repository at a commit SHA |
| `ec/data/lanes.yaml` | The two lanes those rules accept |
| `check.sh` | Runs the Rego rules over paths: kustomize directories rendered (after refusing remote bases), Containerfiles (refusing a `# syntax=` directive), `uv.lock` and YAML, each with its own rule set; fails when no rule ran |
| `check-repo.sh` | Runs `check.sh` over every manifest, Containerfile and `uv.lock` in a repository, tracked or untracked (found with `git ls-files`), less this policy directory and the globs in its `.policy-ignore`, which may not cover a Containerfile, `uv.lock`, or a kustomize, tekton or shipwright directory |
| `tests/run.sh` | Runs `check.sh` over the fixtures in `tests/deny` (each must fail, with the text on its `# expect:` line) and `tests/pass` (each must pass), through every parser |
| `install-tools.sh` | Installs the pinned conftest and OPA, and with `--with-ec` the Conforma CLI, checksum-verified (Linux and macOS, x86_64 and arm64) |
| `ec/validate.sh` | Runs `ec validate image` on one image in the internal registry |
| `ec/verify-provenance-gate.sh` | Proves the delivery rules on the live cluster, including an image a non-clavis pipeline got signed |

## Run it

```bash
policy/install-tools.sh ~/.local/bin          # conftest + OPA, pinned
opa test policy/rego policy/data/clavis.yaml  # every rule has a failing case
opa test policy/ec/rules policy/ec/data
policy/tests/run.sh                           # the rules through conftest and each parser
policy/check-repo.sh .                        # everything this repository tracks
```

In a lane repository, with this repository checked out beside it and a
`.policy-ignore` that lists the lane's local compose stack (`observability/*`):

```bash
CLAVIS_POLICY_DIR=../clavis-gitops/policy ../clavis-gitops/policy/check-repo.sh .
```

On the cluster (needs `ec`, the Conforma CLI: `policy/install-tools.sh ~/.local/bin --with-ec`):

```bash
policy/ec/validate.sh clavis/clavis-java@sha256:<digest>
policy/ec/verify-provenance-gate.sh
```

## Why the delivery gate checks provenance

Chains signs whatever image a PipelineRun's results name, and the RHACS
admission policy checks only that the signature verifies with the Chains
key. A pipeline run in any namespace, whose owner lets `clavis-apps` pull
from it, can therefore get an image signed and admitted.
`verify-provenance-gate.sh` shows exactly that, then shows `ec` rejecting the
image because no clavis lane built it. Admission already refuses `clavis-*`
Pipelines and PipelineRuns outside the build namespaces, so a run cannot
borrow a lane's name. The provenance rules also check the namespace, the
image repository and the gated tasks, so the name alone is never trusted.
The namespace check reads an annotation a PipelineRun could set itself, so it
backs up the admission policy rather than replacing it;
`verify-provenance-gate.sh` also shows admission refusing a borrowed name and
a forged `tekton.dev/pipeline` label.

The delivery gate runs by hand today. Argo CD does not yet call it before a
sync.

## Changing an approved image

Add the repository to `data/clavis.yaml` in the same PR that starts using it.
The PR gate then shows the change to the approved list next to the code that
needs it. A new kind, safe role or privileged binding is added the same way.

## What the PR gate covers

`policy-ok` runs `check-repo.sh`, so a new directory, manifest, Containerfile
or `uv.lock` is checked without editing CI. A lane repository lists its
local-only files (a podman compose stack, say) in `.policy-ignore`, which the
owner reviews like the policy itself. Whatever
sets `CLAVIS_POLICY_DIR` chooses the policy, so a lane's CI pins the commit
it fetches. CI runs the unit tests with `--coverage --threshold 98` on the
OPA release `install-tools.sh` pins; conftest embeds its own OPA, which
`tests/run.sh` exercises. Changes to the policy, CI, `.policy-ignore`
and the manifest directories `.github/CODEOWNERS` lists need the owner's
review once the branch ruleset requires code-owner review; a new top-level
directory needs a line there too.

## Known limits

The PR gate reads the files in a pull request. What it cannot see is left to
the cluster: the admission policies in `infrastructure/`, RHACS signed-only
admission, and the Conforma provenance check.

| Limit | What covers it |
| --- | --- |
| Values chosen at run time: a PipelineRun created by hand or by a trigger, a BuildRun's results, a ConfigMap edited on the cluster | Admission (`clavis-pipelinerun-identity`, `clavis-build-definitions`) and the provenance rules |
| Images inside free-text strings (a script, a Helm values string, a JSON patch) that are not shaped like a registry reference | The image-string check catches registry-shaped references; admission and RHACS check what runs |
| What an operator does with its own CR fields, and the images its CSV installs | Subscriptions pinned to one catalog and package with Manual approval; RHACS scans the running images |
| Duplicate YAML keys (the last one wins, as in kubectl) | None in the gate |
| Builder behaviour inferred rather than tested (BuildKit and buildah handling of `ENV` over `ARG` in `--from`, mount-option case) | The Containerfile rules refuse the pattern regardless |
| Which ClusterRoles are safe is a judgement in the data file | Owner review of `policy/data/clavis.yaml` |
| Manifests written as JSON or Jsonnet are not collected; only YAML | Owner review; the Argo CD AppProject limits what the lanes can deliver |
| Kustomize can still fetch remote content through `patches[].path`, `transformers` and `generators` (remote `resources`, `bases` and `components` are refused) | Owner review of kustomizations; Argo CD renders from the pinned commit |
| RBAC is checked against a list of dangerous grants, not an allowlist per role: a wildcard resource with read verbs, an `aggregationRule`, or a Role that writes pods, Deployments or ConfigMaps passes | Owner review of `infrastructure/` and `tools/` (`.github/CODEOWNERS`) |
| The content of ValidatingAdmissionPolicies (expressions, selectors), SecuredCluster, SecurityPolicy, NetworkPolicy and the `clavis-tool-images` ConfigMap is not pinned; objects may name any namespace, `openshift-*` included; the `admission.stackrox.io/break-glass` annotation is not refused | Owner review; `admission-breakglass.yaml` refuses the annotation at admission; the release admin applies these directories |
| An Application's `project`, `destination` and `syncPolicy`, and the ArgoCD CR's build options, are not pinned | The `clavis` AppProject and owner review of `argocd/` |
| Keys that differ only in case are refused at the levels the rules watch, not for every child key (`Type` under `seLinuxOptions`, say) | Built-in kinds are case-sensitive at the API server |
| An image reference inside a longer string (`--base-image=registry/x:1`, `IMG=registry/x:1`) is not matched | Admission and RHACS check what runs |
| A BuildRun that names a Build can override its `dockerfile` parameter in its own `paramValues`; only the Build's value and an inline build spec are checked | Admission (`clavis-build-definitions`) limits who creates BuildRuns |
| `.policy-ignore` refuses patterns by path (Containerfiles, `uv.lock`, kustomize, tekton and shipwright directories), not by content, so a raw manifest in another directory can be ignored | Owner review of `.policy-ignore` (`.github/CODEOWNERS`); the lanes need their own CODEOWNERS |
| Containerfiles are found by name (`Containerfile`, `Dockerfile`, with a `.suffix` or prefix); other spellings are not checked | Shipwright builds `Containerfile`, which the Build rules require |
| YAML under `.github/` other than workflows (a `dependabot.yml`, say) is checked as a manifest and fails; list it in `.policy-ignore` | None needed |
| Submodule contents are not listed by `git ls-files` | Owner review |
| The gate enforces nothing until the branch ruleset requires `ci-ok` and code-owner review | The repository settings |
