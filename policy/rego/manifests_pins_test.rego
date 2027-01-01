package clavis.manifests_pins_test

import rego.v1

import data.clavis.manifests

d := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

ubi := concat("@", ["registry.access.redhat.com/ubi10/ubi-minimal", d])

reg := "image-registry.openshift-image-registry.svc:5000"

denied(doc, text) if {
	some m in manifests.deny with input as doc
	contains(m, text)
}

passes(doc) if count(manifests.deny) == 0 with input as doc

otel(spec) := {"kind": "OpenTelemetryCollector", "metadata": {"name": "c", "namespace": "n"}, "spec": spec}

# ---- image-named fields

test_image_field_two_segments_checked if denied(otel({"image": "evil.example.com/collector"}), "spec.image: evil.example.com/collector")

test_image_field_bare_name_checked if denied(otel({"image": "busybox"}), "busybox")

test_image_field_in_list_checked if denied(otel({"additionalImages": ["evil/app:1"]}), "evil/app:1")

test_image_field_substitution_denied if denied(otel({"image": "$(params.x)"}), "cannot resolve")

test_image_field_pinned_passes if passes(otel({"image": ubi}))

test_transport_prefix_denied if denied(otel({"config": "docker://evil.example.com/x:1"}), "image transport")

test_uppercase_host_checked if denied(otel({"config": "Quay.IO/evil/x:1"}), "Quay.IO/evil/x:1")

test_port_host_checked if denied(otel({"config": concat("@", ["reg:5000/evil/app", d])}), "reg:5000/evil/app")

test_overlays_denied if denied(
	{"kind": "SecuredCluster", "metadata": {"name": "s"}, "spec": {"overlays": [{"patches": [{"path": "x", "value": "{privileged: true}"}]}]}},
	"overlays are not allowed",
)

test_pod_template_string_denied if denied({"kind": "ConfigMap", "metadata": {"name": "config-defaults"}, "data": {"default-pod-template": "hostNetwork: true"}}, "pod template in a string")

test_case_variant_key_denied if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"steps": [{"name": "s", "image": ubi, "SecurityContext": {"Privileged": true}}]}},
	"differs from securityContext only in case",
)

# ---- Shipwright

test_config_map_value_denied if denied(
	{"kind": "BuildRun", "metadata": {"generateName": "r-"}, "spec": {"build": {"name": "b"}, "paramValues": [{"name": "approved-base-images", "configMapValue": {"name": "cm", "key": "k"}}]}},
	"give a literal value",
)

test_secret_value_in_build_args_denied if denied(
	{"kind": "BuildRun", "metadata": {"generateName": "r-"}, "spec": {"build": {"name": "b"}, "paramValues": [{"name": "build-args", "values": [{"secretValue": {"name": "s", "key": "k"}}]}]}},
	"give a literal value",
)

build(src, out) := {"kind": "Build", "metadata": {"name": "b"}, "spec": {"source": src, "output": {"image": out}, "paramValues": [{"name": "dockerfile", "value": "Containerfile"}]}}

java_src := {"type": "Git", "git": {"url": "https://github.com/patterncatalyst/clavis-java"}}

java_out := concat("/", [reg, "clavis/clavis-java:r00"])

test_build_from_listed_sources_passes if {
	passes(build(java_src, java_out))
	passes(build({"type": "OCI", "ociArtifact": {"image": concat("/", [reg, "clavis-transfer/clavis-python-source:ingested"])}}, concat("/", [reg, "clavis-highside/clavis-python:build"])))
}

test_build_from_other_git_denied if denied(build({"type": "Git", "git": {"url": "https://evil.example.com/r.git"}}, java_out), "only build_sources")

test_build_from_other_oci_denied if denied(build({"type": "OCI", "ociArtifact": {"image": "evil.example.com/src:latest"}}, java_out), "only build_sources")

test_build_push_elsewhere_denied if denied(build(java_src, "evil.example.com/out:1"), "pushes to evil.example.com/out:1")

test_build_other_dockerfile_denied if denied(
	json.patch(build(java_src, java_out), [{"op": "replace", "path": "/spec/paramValues/0/value", "value": "x/Containerfile"}]),
	"the gate checks Containerfile",
)

test_buildrun_inline_spec_checked if denied(
	{"kind": "BuildRun", "metadata": {"generateName": "r-"}, "spec": {"build": {"spec": {"source": java_src, "output": {"image": "evil.example.com/out:1"}}}}},
	"pushes to",
)

# ---- Argo CD

sha := "2d91fa55118b0fa202268928a696fd0736fc9f4a"

app(src) := {"kind": "Application", "metadata": {"name": "a"}, "spec": {"source": src}}

good_src := {"repoURL": "https://github.com/patterncatalyst/clavis-java", "path": "deploy", "targetRevision": sha}

test_application_listed_source_passes if passes(app(good_src))

test_application_other_repo_denied if denied(app(object.union(good_src, {"repoURL": "https://evil.example.com/x"})), "only argocd_sources")

test_application_other_path_denied if denied(app(object.union(good_src, {"path": "other"})), "only argocd_sources")

test_application_floating_revision_denied if denied(app(object.union(good_src, {"targetRevision": "main"})), "pin a commit SHA")

test_application_plugin_denied if denied(app(object.union(good_src, {"plugin": {"name": "x"}})), "source sets plugin")

test_application_kustomize_patches_denied if denied(app(object.union(good_src, {"kustomize": {"patches": [{"patch": "x"}]}})), "kustomize sets patches")

project(spec) := {"kind": "AppProject", "metadata": {"name": "clavis", "namespace": "clavis-delivery"}, "spec": spec}

test_appproject_pinned_passes if passes(project(data.clavis.appprojects["clavis-delivery/clavis"]))

test_appproject_widened_denied if denied(
	project(object.union(data.clavis.appprojects["clavis-delivery/clavis"], {"sourceRepos": ["*"]})),
	"differs from appprojects",
)

test_appproject_unlisted_denied if denied({"kind": "AppProject", "metadata": {"name": "other", "namespace": "x"}, "spec": {}}, "differs from appprojects")

# ---- platform configuration

test_tektonconfig_pinned_passes if passes({"kind": "TektonConfig", "metadata": {"name": "config"}, "spec": data.clavis.tektonconfig_spec})

test_tektonconfig_changed_denied if denied(
	{"kind": "TektonConfig", "metadata": {"name": "config"}, "spec": json.patch(data.clavis.tektonconfig_spec, [{"op": "replace", "path": "/pipeline/enable-git-resolver", "value": true}])},
	"differs from tektonconfig_spec",
)

ns_obj(name, labels) := {"kind": "Namespace", "metadata": {"name": name, "labels": labels}}

test_namespace_pinned_passes if passes(ns_obj("clavis-highside", {"clavis.patterncatalyst.io/side": "high"}))

test_namespace_relabel_denied if denied(ns_obj("clavis-highside", {"clavis.patterncatalyst.io/side": "none"}), "differ from namespaces")

test_namespace_pod_security_denied if denied(
	ns_obj("clavis-highside", {"clavis.patterncatalyst.io/side": "high", "pod-security.kubernetes.io/enforce": "privileged"}),
	"differ from namespaces",
)

test_namespace_annotation_denied if denied(
	{"kind": "Namespace", "metadata": {"name": "clavis", "labels": {"clavis.patterncatalyst.io/side": "low"}, "annotations": {"openshift.io/sa.scc.uid-range": "0/1"}}},
	"differ from namespaces",
)

test_namespace_unlisted_denied if denied(ns_obj("other", {}), "not in namespaces")

test_vap_ignore_denied if denied({"kind": "ValidatingAdmissionPolicy", "metadata": {"name": "v"}, "spec": {"failurePolicy": "Ignore"}}, "fail closed")

test_vapb_audit_denied if denied({"kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": "v"}, "spec": {"validationActions": ["Audit"]}}, "must include Deny")

sub(spec) := {"kind": "Subscription", "metadata": {"name": "s", "namespace": "openshift-operators"}, "spec": spec}

good_sub := {"name": "openshift-pipelines-operator-rh", "source": "redhat-operators", "installPlanApproval": "Manual", "startingCSV": "openshift-pipelines-operator-rh.v1.25.0"}

test_subscription_pinned_passes if passes(sub(good_sub))

test_subscription_other_catalog_denied if denied(sub(object.union(good_sub, {"source": "community-operators"})), "lists the allowed catalogs")

test_subscription_other_package_denied if denied(sub(object.union(good_sub, {"name": "evil-operator"})), "lists the allowed catalogs")

test_subscription_automatic_denied if denied(sub(object.union(good_sub, {"installPlanApproval": "Automatic"})), "must be Manual")

test_subscription_without_csv_denied if denied(sub(json.remove(good_sub, ["/startingCSV"])), "must be Manual")

test_subscription_config_denied if denied(
	sub(object.union(good_sub, {"config": {"env": [{"name": "RELATED_IMAGE_X", "value": ubi}]}})),
	"spec.config differs",
)

# ---- RBAC reach

scc_role(names) := {
	"kind": "Role", "metadata": {"name": "lgtm-anyuid", "namespace": "clavis-observability"},
	"rules": [{"apiGroups": ["security.openshift.io"], "resources": ["securitycontextconstraints"], "resourceNames": names, "verbs": ["use"]}],
}

test_scc_role_listed_scc_passes if passes(scc_role(["anyuid"]))

test_scc_role_other_scc_denied if denied(scc_role(["privileged"]), "scc_roles allows")

test_scc_role_all_sccs_denied if denied(json.remove(scc_role([]), ["/rules/0/resourceNames"]), "scc_roles allows")

scc_binding(subjects) := {
	"kind": "RoleBinding", "metadata": {"name": "lgtm-anyuid", "namespace": "clavis-observability"},
	"roleRef": {"kind": "Role", "name": "lgtm-anyuid"}, "subjects": subjects,
}

test_scc_binding_listed_passes if passes(scc_binding([{"kind": "ServiceAccount", "name": "lgtm", "namespace": "clavis-observability"}]))

test_scc_binding_other_subject_denied if denied(scc_binding([{"kind": "Group", "name": "system:serviceaccounts:clavis-observability"}]), "binds SCC role")

test_broad_subject_denied if denied(
	{"kind": "RoleBinding", "metadata": {"name": "x", "namespace": "clavis"}, "roleRef": {"kind": "ClusterRole", "name": "system:image-builder"}, "subjects": [{"kind": "Group", "name": "system:authenticated"}]},
	"no binding may",
)

test_sensitive_resource_denied if denied(
	{"kind": "Role", "metadata": {"name": "r", "namespace": "clavis"}, "rules": [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}]},
	"sensitive_resources",
)

test_privileged_sa_in_pod_denied if denied(
	{"kind": "Pod", "metadata": {"name": "p", "namespace": "clavis-highside"}, "spec": {"serviceAccountName": "clavis-builder", "containers": [{"name": "c", "image": ubi}]}},
	"holds an SCC",
)

test_privileged_sa_in_buildrun_passes if passes({"kind": "BuildRun", "metadata": {"generateName": "r-"}, "spec": {"build": {"name": "clavis-python"}, "serviceAccount": "clavis-builder"}})

test_cluster_role_read_only_passes if passes({"kind": "ClusterRole", "metadata": {"name": "reader"}, "rules": [{"apiGroups": ["tekton.dev"], "resources": ["pipelineruns"], "verbs": ["get", "list"]}]})

test_role_named_cluster_admin_is_a_role if passes({"kind": "RoleBinding", "metadata": {"name": "x", "namespace": "clavis"}, "roleRef": {"kind": "Role", "name": "admin"}, "subjects": [{"kind": "ServiceAccount", "name": "pipeline"}]})

test_build_other_context_dir_denied if denied(
	json.patch(build(java_src, java_out), [{"op": "add", "path": "/spec/source/contextDir", "value": ".github/evil"}]),
	"builds from contextDir .github/evil",
)

test_pipeline_sa_in_deployment_denied if denied(
	{"kind": "Deployment", "metadata": {"name": "d", "namespace": "clavis-tools"}, "spec": {"template": {"spec": {"serviceAccountName": "pipeline", "containers": [{"name": "c", "image": ubi}]}}}},
	"holds an SCC",
)

test_pin_message_names_difference if denied(
	{"kind": "TektonConfig", "metadata": {"name": "config"}, "spec": json.patch(data.clavis.tektonconfig_spec, [{"op": "replace", "path": "/pipeline/enable-git-resolver", "value": true}])},
	"pipeline.enable-git-resolver",
)
