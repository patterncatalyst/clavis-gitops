package clavis.manifests_test

import rego.v1

import data.clavis.manifests

d := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

ubi := concat("@", ["registry.access.redhat.com/ubi10/ubi-minimal", d])

deploy(container) := {
	"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "app"},
	"spec": {"template": {"spec": {"containers": [container]}}},
}

denied(doc, text) if {
	some m in manifests.deny with input as doc
	contains(m, text)
}

test_deployment_by_digest_passes if count(manifests.deny) == 0 with input as deploy({"name": "c", "image": ubi})

test_deployment_tag_denied if denied(deploy({"name": "c", "image": "registry.access.redhat.com/ubi10/ubi-minimal:10.3"}), "by digest")

test_init_container_checked if denied(
	{"kind": "Pod", "metadata": {"name": "p"}, "spec": {"initContainers": [{"name": "i", "image": "quay.io/x/y:1"}], "containers": [{"name": "c", "image": ubi}]}},
	"Pod/p quay.io/x/y:1",
)

test_task_step_checked if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"steps": [{"name": "s", "image": "docker.io/library/alpine:3"}]}},
	"Task/t docker.io/library/alpine:3",
)

test_task_sidecar_checked if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"steps": [{"name": "s", "image": ubi}], "sidecars": [{"name": "x", "image": "busybox"}]}},
	"Task/t busybox",
)

test_step_template_checked if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"stepTemplate": {"image": "busybox"}, "steps": [{"name": "s", "script": "true"}]}},
	"Task/t busybox",
)

test_step_action_checked if denied(
	{"kind": "StepAction", "metadata": {"name": "a"}, "spec": {"image": "busybox"}},
	"StepAction/a busybox",
)

param_task(img) := {
	"kind": "Task", "metadata": {"name": "t"},
	"spec": {"params": [{"name": "oc-image", "default": img}], "steps": [{"name": "s", "image": "$(params.oc-image)"}]},
}

test_param_default_by_digest_passes if count(manifests.deny) == 0 with input as param_task(ubi)

test_param_default_tag_denied if denied(param_task("registry.access.redhat.com/ubi10/ubi-minimal:10.3"), "by digest")

test_param_without_default_denied if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"params": [{"name": "img"}], "steps": [{"name": "s", "image": "$(params.img)"}]}},
	"no image the policy can check",
)

test_pipeline_image_param_checked if denied(
	{"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {"tasks": [{"name": "scan", "params": [{"name": "roxctl-image", "value": "quay.io/x/roxctl:latest"}]}]}},
	"param roxctl-image",
)

test_shipwright_source_image_not_a_container if count(manifests.deny) == 0 with input as {
	"kind": "Build", "metadata": {"name": "b"},
	"spec": {"source": {"type": "OCI", "ociArtifact": {"image": "image-registry.openshift-image-registry.svc:5000/clavis-transfer/clavis-python-source:ingested"}}},
}

test_privileged_denied if denied(deploy({"name": "c", "image": ubi, "securityContext": {"privileged": true}}), "privileged")

test_privilege_escalation_denied if denied(deploy({"name": "c", "image": ubi, "securityContext": {"allowPrivilegeEscalation": true}}), "privilege escalation")

test_root_denied if denied(deploy({"name": "c", "image": ubi, "securityContext": {"runAsUser": 0}}), "UID 0")

test_root_allowed_for_listed_object if {
	doc := json.patch(deploy({"name": "c", "image": ubi, "securityContext": {"runAsUser": 0}}), [{"op": "replace", "path": "/metadata", "value": {"name": "lgtm", "namespace": "clavis-observability"}}])
	count(manifests.deny) == 0 with input as doc
}

test_host_network_denied if denied(
	{"kind": "Pod", "metadata": {"name": "p"}, "spec": {"hostNetwork": true, "containers": [{"name": "c", "image": ubi}]}},
	"hostNetwork",
)

crb(name, role, subjects) := {
	"kind": "ClusterRoleBinding", "metadata": {"name": name},
	"roleRef": {"kind": "ClusterRole", "name": role}, "subjects": subjects,
}

proxy_sa := {"kind": "ServiceAccount", "name": "grafana-proxy", "namespace": "clavis-observability"}

test_cluster_role_binding_unlisted_denied if denied(crb("everyone-admin", "cluster-admin", []), "everyone-admin")

test_cluster_role_binding_listed_passes if count(manifests.deny) == 0 with input as crb("clavis-grafana-proxy-auth-delegator", "system:auth-delegator", [proxy_sa])

test_cluster_role_binding_listed_name_other_role_denied if denied(crb("clavis-grafana-proxy-auth-delegator", "cluster-admin", [proxy_sa]), "does not match")

test_cluster_role_binding_extra_subject_denied if denied(
	crb("clavis-grafana-proxy-auth-delegator", "system:auth-delegator", [proxy_sa, {"kind": "Group", "name": "system:authenticated"}]),
	"does not match",
)

rb(ns, name, role) := {
	"kind": "RoleBinding", "metadata": {"name": name, "namespace": ns},
	"roleRef": {"kind": "ClusterRole", "name": role},
	"subjects": [{"kind": "ServiceAccount", "name": "clavis-builder"}],
}

test_role_binding_listed_scc_passes if count(manifests.deny) == 0 with input as rb("clavis-highside", "clavis-builder-scc", "pipelines-scc-clusterrole")

test_role_binding_scc_other_namespace_denied if denied(rb("attacker", "clavis-builder-scc", "pipelines-scc-clusterrole"), "does not match")

test_role_binding_cluster_admin_denied if denied(rb("clavis", "x", "cluster-admin"), "does not match")

test_role_binding_openshift_scc_denied if denied(rb("clavis", "x", "system:openshift:scc:privileged"), "does not match")

test_role_binding_image_puller_passes if count(manifests.deny) == 0 with input as rb("clavis", "x", "system:image-puller")

scc_role(ns, name, verbs) := {
	"kind": "Role", "metadata": {"name": name, "namespace": ns},
	"rules": [{"apiGroups": ["security.openshift.io"], "resources": ["securitycontextconstraints"], "resourceNames": ["anyuid"], "verbs": verbs}],
}

test_scc_role_listed_passes if count(manifests.deny) == 0 with input as scc_role("clavis-observability", "lgtm-anyuid", ["use"])

test_scc_role_unlisted_denied if denied(scc_role("clavis", "mine", ["use"]), "grants use of an SCC")

test_scc_role_wildcard_verb_denied if denied(scc_role("clavis", "mine", ["*"]), "grants use of an SCC")

test_wildcard_role_denied if denied(
	{"kind": "ClusterRole", "metadata": {"name": "all"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
	"every verb on every resource",
)

# ---- Lists and names

evil_pod := {"kind": "Pod", "metadata": {"name": "p"}, "spec": {"hostNetwork": true, "containers": [{"name": "c", "image": "evil.io/x:latest", "securityContext": {"privileged": true}}]}}

test_list_items_checked if {
	doc := {"apiVersion": "v1", "kind": "List", "items": [evil_pod]}
	denied(doc, "Pod/p evil.io/x:latest")
	denied(doc, "Pod/p runs a privileged container")
	denied(doc, "Pod/p shares the node's hostNetwork")
}

test_typed_list_items_checked if denied({"kind": "PodList", "items": [evil_pod]}, "Pod/p evil.io/x:latest")

test_nested_list_denied if denied({"kind": "List", "items": [{"kind": "List", "items": [evil_pod]}]}, "a List inside a List")

test_generate_name_checked if {
	doc := json.remove(evil_pod, ["/metadata/name"])
	doc2 := json.patch(doc, [{"op": "add", "path": "/metadata/generateName", "value": "p-"}])
	denied(doc2, "Pod/p-* evil.io/x:latest")
}

test_no_metadata_checked if denied(json.remove(evil_pod, ["/metadata"]), "Pod/(unnamed) runs a privileged container")

test_generate_name_never_allowlisted if {
	doc := {"kind": "Deployment", "metadata": {"generateName": "lgtm"}, "spec": {"template": {"spec": {"containers": [{"name": "c", "image": ubi, "securityContext": {"runAsUser": 0}}]}}}}
	denied(doc, "UID 0")
}

# ---- Tekton parameter overrides

test_param_default_overridden_by_pipelinerun if denied(
	{"kind": "PipelineRun", "metadata": {"name": "r"}, "spec": {
		"params": [{"name": "oc-image", "value": "quay.io/evil/oc:1"}],
		"pipelineSpec": {"tasks": [{"name": "t", "taskSpec": {"params": [{"name": "oc-image", "default": ubi}], "steps": [{"name": "s", "image": "$(params.oc-image)"}]}}]},
	}},
	"quay.io/evil/oc:1",
)

test_embedded_task_spec_two_levels if denied(
	{"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {
		"params": [{"name": "tool-image", "default": "quay.io/evil/t:1"}],
		"tasks": [{"name": "t", "params": [{"name": "x-image", "value": "$(params.tool-image)"}], "taskSpec": {"params": [{"name": "x-image"}], "steps": [{"name": "s", "image": "$(params.x-image)"}]}}],
	}},
	"quay.io/evil/t:1",
)

test_embedded_task_spec_by_digest_passes if count(manifests.deny) == 0 with input as {"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {
	"params": [{"name": "tool-image", "default": ubi}],
	"tasks": [{"name": "t", "params": [{"name": "x-image", "value": "$(params.tool-image)"}], "taskSpec": {"params": [{"name": "x-image"}], "steps": [{"name": "s", "image": "$(params.x-image)"}]}}],
}}

test_step_image_from_task_result_denied if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"steps": [{"name": "s", "image": "$(tasks.a.results.IMG)"}]}},
	"no image the policy can check",
)

test_partial_substitution_denied if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"params": [{"name": "tag", "default": "1"}], "steps": [{"name": "s", "image": "registry.access.redhat.com/ubi10/ubi:$(params.tag)"}]}},
	"no image the policy can check",
)

test_step_param_must_end_in_image if denied(
	{"kind": "Task", "metadata": {"name": "t"}, "spec": {"params": [{"name": "tool", "default": ubi}], "steps": [{"name": "s", "image": "$(params.tool)"}]}},
	"name an image parameter",
)

test_pipelinerun_image_param_checked if denied(
	{"kind": "PipelineRun", "metadata": {"generateName": "r-"}, "spec": {"pipelineRef": {"name": "clavis-java-build"}, "params": [{"name": "oc-image", "value": "quay.io/evil/oc:1"}]}},
	"param oc-image",
)

test_pipeline_pass_through_default_checked if denied(
	{"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {"params": [{"name": "oc-image", "default": "quay.io/evil/oc:1"}], "tasks": [{"name": "t", "taskRef": {"name": "x"}, "params": [{"name": "oc-image", "value": "$(params.oc-image)"}]}]}},
	"param oc-image",
)

test_pushed_image_param_not_checked if count(manifests.deny) == 0 with input as {"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {
	"params": [{"name": "repo", "default": "x"}],
	"tasks": [{"name": "t", "taskRef": {"name": "x"}, "params": [{"name": "output-image", "value": "$(params.repo):$(params.rev)"}]}],
}}

# ---- other image fields

test_image_volume_checked if denied(
	{"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"name": "c", "image": ubi}], "volumes": [{"name": "v", "image": {"reference": "quay.io/evil/data:1"}}]}},
	"quay.io/evil/data:1",
)

test_catalog_source_checked if denied({"kind": "CatalogSource", "metadata": {"name": "c"}, "spec": {"image": "quay.io/evil/index:1"}}, "quay.io/evil/index:1")

test_imagestream_docker_tag_checked if denied(
	{"kind": "ImageStream", "metadata": {"name": "i"}, "spec": {"tags": [{"name": "v1", "from": {"kind": "DockerImage", "name": "quay.io/evil/x:1"}}]}},
	"quay.io/evil/x:1",
)

test_imagestream_istag_not_checked if count(manifests.deny) == 0 with data.clavis.allowed_kinds as ["ImageStream"] with input as {"kind": "ImageStream", "metadata": {"name": "i"}, "spec": {"tags": [{"name": "v1", "from": {"kind": "ImageStreamTag", "name": "other:v1"}}]}}

test_shipwright_builder_image_checked if denied({"kind": "Build", "metadata": {"name": "b"}, "spec": {"builder": {"image": "quay.io/evil/b:1"}}}, "quay.io/evil/b:1")

test_approved_base_images_checked if denied(
	{"kind": "Build", "metadata": {"name": "b"}, "spec": {"paramValues": [{"name": "approved-base-images", "value": concat(" ", [ubi, "quay.io/evil/base:1"])}]}},
	"paramValue approved-base-images: quay.io/evil/base:1",
)

test_build_args_image_checked if denied(
	{"kind": "BuildRun", "metadata": {"name": "r"}, "spec": {"build": {"spec": {"paramValues": [{"name": "build-args", "values": [{"value": "AIRGAP=1"}, {"value": "BASE=quay.io/evil/base:1"}]}]}}}},
	"build-arg BASE=quay.io/evil/base:1",
)

test_argocd_image_override_denied if denied({"kind": "ArgoCD", "metadata": {"name": "a"}, "spec": {"repo": {"image": "quay.io/evil/repo", "version": "1"}}}, "let the operator choose")

test_argocd_without_override_passes if count(manifests.deny) == 0 with input as {"kind": "ArgoCD", "metadata": {"name": "a"}, "spec": {"disableAdmin": true}}

# ---- more pod security

test_capability_add_denied if denied(deploy({"name": "c", "image": ubi, "securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}}), "adds capability NET_ADMIN")

test_capability_add_allowed_for_strategy if count(manifests.deny) == 0 with input as {
	"kind": "ClusterBuildStrategy", "metadata": {"name": "clavis-buildah"},
	"spec": {"steps": [{"name": "b", "image": ubi, "securityContext": {"capabilities": {"add": ["SETFCAP"]}}}]},
}

test_seccomp_unconfined_denied if denied(deploy({"name": "c", "image": ubi, "securityContext": {"seccompProfile": {"type": "Unconfined"}}}), "Unconfined")

test_host_path_denied if denied(
	{"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"name": "c", "image": ubi}], "volumes": [{"name": "v", "hostPath": {"path": "/"}}]}},
	"hostPath",
)

test_host_port_denied if denied(deploy({"name": "c", "image": ubi, "ports": [{"containerPort": 80, "hostPort": 80}]}), "hostPort")

test_list_item_not_object_denied if denied({"kind": "List", "items": ["not-an-object"]}, "is not an object")

test_three_level_parameter_chain_denied if denied(
	{"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {
		"params": [{"name": "c-image", "default": ubi}],
		"tasks": [{"name": "t", "params": [{"name": "a-image", "value": "$(params.b-image)"}, {"name": "b-image", "value": "$(params.c-image)"}], "taskSpec": {"steps": [{"name": "s", "image": "$(params.a-image)"}]}}],
	}},
	"is itself a substitution",
)

test_image_param_from_task_result_denied if denied(
	{"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {"tasks": [{"name": "t", "taskRef": {"name": "x"}, "params": [{"name": "oc-image", "value": "$(tasks.a.results.IMG)"}]}]}},
	"param oc-image=$(tasks.a.results.IMG): no image",
)

# ---- allowlists

test_unlisted_kind_denied if denied({"kind": "SecurityContextConstraints", "metadata": {"name": "open"}, "allowPrivilegedContainer": true}, "not in allowed_kinds")

test_missing_kind_denied if denied({"metadata": {"name": "x"}}, "kind (none) is not in allowed_kinds")

test_unlisted_list_kind_denied if denied({"kind": "FooList", "items": []}, "kind FooList is not in allowed_kinds")

test_image_string_in_env_checked if denied(
	deploy({"name": "c", "image": ubi, "env": [{"name": "RELATED_IMAGE_X", "value": "quay.io/evil/x:1"}]}),
	"quay.io/evil/x:1",
)

test_image_string_in_overlay_checked if denied(
	{"kind": "Central", "metadata": {"name": "c"}, "spec": {"overlays": [{"patches": [{"path": "spec.template.spec.containers[name:central].image", "value": "docker.io/evil/x"}]}]}},
	"docker.io/evil/x",
)

test_api_group_not_an_image if count(manifests.deny) == 0 with input as {"apiVersion": "argoproj.io/v1alpha1", "kind": "Rollout", "metadata": {"name": "r"}}

test_push_target_exempt if count(manifests.deny) == 0 with input as {
	"kind": "Build", "metadata": {"name": "b"},
	"spec": {"output": {"image": "image-registry.openshift-image-registry.svc:5000/clavis/clavis-java:r00"}},
}

test_built_repository_name_exempt if count(manifests.deny) == 0 with input as {
	"kind": "Pipeline", "metadata": {"name": "p"},
	"spec": {"params": [{"name": "image-repository", "default": "image-registry.openshift-image-registry.svc:5000/clavis/clavis-java"}]},
}

sha := "2d91fa55118b0fa202268928a696fd0736fc9f4a"

app_source := {"repoURL": "https://github.com/patterncatalyst/clavis-java", "path": "deploy", "targetRevision": sha}

app(images) := {"kind": "Application", "metadata": {"name": "a"}, "spec": {"source": object.union(app_source, {"kustomize": {"images": images}})}}

test_application_image_by_digest_passes if count(manifests.deny) == 0 with input as app([concat("=", ["clavis-java", ubi])])

test_application_image_override_denied if denied(app(["clavis-java=docker.io/evil/x:latest"]), "kustomize image clavis-java=docker.io/evil/x:latest")

test_application_tag_only_override_denied if denied(app(["clavis-java:latest"]), "give the full new reference")

test_application_helm_denied if denied(
	{"kind": "Application", "metadata": {"name": "a"}, "spec": {"sources": [{"repoURL": "https://x", "helm": {"values": "image: x"}}]}},
	"helm overrides",
)

test_resolver_denied if denied(
	{"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {"tasks": [{"name": "t", "taskRef": {"resolver": "bundles", "params": [{"name": "bundle", "value": "quay.io/evil/b:1"}]}}]}},
	"remote resolution",
)

test_legacy_bundle_denied if denied(
	{"kind": "PipelineRun", "metadata": {"name": "r"}, "spec": {"pipelineRef": {"name": "p", "bundle": "quay.io/evil/b:1"}}},
	"remote resolution",
)

test_image_param_chain_through_other_name_denied if denied(
	{"kind": "Pipeline", "metadata": {"name": "p"}, "spec": {"params": [{"name": "foo", "default": ubi}], "tasks": [{"name": "a", "taskRef": {"name": "t"}, "params": [{"name": "x-image", "value": "$(params.foo)"}]}]}},
	"takes $(params.foo)",
)

test_build_args_unlisted_denied if denied(
	{"kind": "Build", "metadata": {"name": "b"}, "spec": {"paramValues": [{"name": "build-args", "values": [{"value": "BASE=alpine:latest"}]}]}},
	"only",
)

test_build_args_listed_passes if count(manifests.deny) == 0 with input as {"kind": "Build", "metadata": {"name": "b"}, "spec": {"paramValues": [{"name": "build-args", "values": [{"value": "AIRGAP=1"}]}]}}

test_role_binding_unsafe_cluster_role_denied if denied(rb("clavis", "x", "system:build-strategy-custom"), "not in safe_roles")

test_role_binding_to_role_passes if count(manifests.deny) == 0 with input as {
	"kind": "RoleBinding", "metadata": {"name": "d", "namespace": "clavis"},
	"roleRef": {"kind": "Role", "name": "clavis-buildrun-driver"}, "subjects": [{"kind": "ServiceAccount", "name": "pipeline"}],
}

role(rules) := {"kind": "Role", "metadata": {"name": "r", "namespace": "clavis"}, "rules": rules}

test_escalate_verb_denied if denied(role([{"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]}]), "may not escalate")

test_rbac_write_denied if denied(role([{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "verbs": ["create"]}]), "read-only here")

test_wildcard_resource_write_denied if denied(role([{"apiGroups": [""], "resources": ["*"], "verbs": ["get", "create"]}]), "read-only here")

test_read_only_role_passes if count(manifests.deny) == 0 with input as role([{"apiGroups": ["shipwright.io"], "resources": ["builds"], "verbs": ["get", "list"]}])

test_selinux_spc_denied if denied(deploy({"name": "c", "image": ubi, "securityContext": {"seLinuxOptions": {"type": "spc_t"}}}), "SELinux type spc_t")

test_proc_mount_denied if denied(deploy({"name": "c", "image": ubi, "securityContext": {"procMount": "Unmasked"}}), "procMount")

test_sysctls_denied if denied(
	{"kind": "Pod", "metadata": {"name": "p"}, "spec": {"securityContext": {"sysctls": [{"name": "kernel.x", "value": "1"}]}, "containers": [{"name": "c", "image": ubi}]}},
	"sysctls",
)

test_root_allowed_name_in_other_namespace_denied if {
	doc := json.patch(deploy({"name": "c", "image": ubi, "securityContext": {"runAsUser": 0}}), [{"op": "replace", "path": "/metadata", "value": {"name": "lgtm", "namespace": "evil"}}])
	denied(doc, "UID 0")
}
