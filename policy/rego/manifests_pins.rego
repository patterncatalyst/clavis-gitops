# Pins for the objects that steer the platform itself: where builds and
# deliveries take their source, the admission policies, namespaces and their
# labels, operator catalogs, Tekton configuration, and RBAC reach. Same
# package as manifests.rego, so check.sh runs both over every manifest.
package clavis.manifests

import rego.v1

import data.lib.image

# ------------------------------------------------- image-named fields

# A field named image, images or reference (any case) is checked whatever
# its value looks like; the shape test in manifests.rego is only for fields
# with other names.
field_key(path) := path[count(path) - 2] if {
	count(path) >= 2
	is_number(path[count(path) - 1])
}

field_key(path) := path[count(path) - 1] if {
	count(path) >= 1
	not is_number(path[count(path) - 1])
}

image_field(path) if {
	k := field_key(path)
	is_string(k)
	regex.match(`(?i)^(.*images?|reference)$`, k)
}

# Application kustomize.images entries are name=ref, checked by their rule.
app_images_path(obj, path) if {
	obj.kind == "Application"
	"kustomize" in path
	field_key(path) == "images"
}

deny contains sprintf("%v %v: %s", [id(obj), dotted(path), msg]) if {
	some obj in objects
	walk(obj, [path, s])
	is_string(s)
	image_field(path)
	not image_path(obj, path)
	not image_string_exempt(obj, path)
	not app_images_path(obj, path)
	not contains(s, "$(")
	some problem in image.problems(s)
	msg := sprintf("%s (if this field is not an image, list kind and path in image_string_exempt)", [problem])
}

deny contains sprintf("%v %v=%s: an image field the policy cannot resolve", [id(obj), dotted(path), s]) if {
	some obj in objects
	walk(obj, [path, s])
	is_string(s)
	image_field(path)
	not image_path(obj, path)
	contains(s, "$(")
}

# A transport prefix (docker://, oci://, ...) in any string.
deny contains sprintf("%v %v: image transport %s is not allowed; name the image by registry reference", [id(obj), dotted(path), s]) if {
	some obj in objects
	walk(obj, [path, s])
	is_string(s)
	regex.match(`(?i)^(docker|oci|docker-archive|oci-archive|containers-storage|docker-daemon)://`, s)
}

# Operator overlays and pod templates written as strings hide images and
# security settings from every rule.
deny contains sprintf("%v %v: overlays are not allowed; set the field the operator exposes", [id(obj), dotted(path)]) if {
	some obj in objects
	walk(obj, [path, _])
	count(path) > 0
	path[count(path) - 1] == "overlays"
}

deny contains sprintf("%v %v: a pod template in a string is not allowed", [id(obj), dotted(path)]) if {
	some obj in objects
	walk(obj, [path, _])
	count(path) > 0
	k := path[count(path) - 1]
	is_string(k)
	regex.match(`(?i)pod-template$`, k)
}

# ------------------------------------------------------ case variants

# Controllers that decode with Go's encoding/json match keys without regard
# to case, so `SecurityContext` may act as `securityContext`. A key that
# differs from a watched key only in case is refused.
watched_keys := {
	"image", "images", "reference", "securityContext", "podSecurityContext", "privileged",
	"allowPrivilegeEscalation", "runAsUser", "runAsNonRoot", "capabilities", "add",
	"seccompProfile", "seLinuxOptions", "procMount", "sysctls", "hostNetwork", "hostPID",
	"hostIPC", "hostPath", "hostPort", "containers", "initContainers", "ephemeralContainers",
	"steps", "sidecars", "stepTemplate", "volumes", "serviceAccountName", "serviceAccount",
	"params", "paramValues", "taskRef", "pipelineRef", "resolver", "bundle", "items", "kind",
	"metadata", "name", "namespace", "roleRef", "subjects", "rules", "verbs", "resources",
	"resourceNames", "value", "values", "default", "configMapValue", "secretValue", "source",
	"output", "ociArtifact", "git", "url", "repoURL", "targetRevision", "path", "kustomize",
	"helm", "plugin", "overlays",
}

lower_watched := {lower(k): k | some k in watched_keys}

deny contains sprintf("%v %v: key %v differs from %v only in case", [id(obj), dotted(path), k, lower_watched[lower(k)]]) if {
	some obj in objects
	walk(obj, [path, _])
	count(path) > 0
	k := path[count(path) - 1]
	is_string(k)
	lower_watched[lower(k)]
	not k in watched_keys
}

# ------------------------------------------------- Shipwright sources

# Image-bearing parameters take a literal value, never one read at run time
# from a ConfigMap or Secret.
deny contains sprintf("%v paramValue %s: give a literal value, not configMapValue or secretValue", [id(obj), p.name]) if {
	some obj in objects
	some p in param_value_entries(obj)
	p.name in ({"build-args"} | {n | some n in data.clavis.image_list_params})
	some field in ["configMapValue", "secretValue"]
	walk(p, [path, _])
	count(path) > 0
	path[count(path) - 1] == field
}

build_spec(obj) := obj.spec if obj.kind == "Build"

build_spec(obj) := obj.spec.build.spec if {
	obj.kind == "BuildRun"
	obj.spec.build.spec
}

deny contains sprintf("%v builds from %v; only build_sources (policy/data/clavis.yaml)", [id(obj), object.get(spec, "source", "(no source)")]) if {
	some obj in objects
	spec := build_spec(obj)
	not approved_source(spec.source)
}

approved_source(src) if {
	src.type == "Git"
	src.git.url in data.clavis.build_sources.git_urls
}

approved_source(src) if {
	src.type == "OCI"
	some path in data.clavis.build_sources.oci_repositories
	image.on_registry(src.ociArtifact.image, path)
}

deny contains sprintf("%v pushes to %v; only to a built or tool repository in the internal registry", [id(obj), out]) if {
	some obj in objects
	spec := build_spec(obj)
	out := spec.output.image
	not image.is_built(out)
	not image.is_tool(out)
}

deny contains sprintf("%v builds from contextDir %v; the gate checks the repository root, so build that", [id(obj), spec.source.contextDir]) if {
	some obj in objects
	spec := build_spec(obj)
	spec.source.contextDir != "."
}

deny contains sprintf("%v builds %v; the gate checks Containerfile, so build that", [id(obj), p.value]) if {
	some obj in objects
	spec := build_spec(obj)
	some p in object.get(spec, "paramValues", [])
	p.name == "dockerfile"
	p.value != "Containerfile"
}

# ---------------------------------------------------------- Argo CD

deny contains sprintf("%v delivers %v path %v; only argocd_sources (policy/data/clavis.yaml)", [id(obj), object.get(src, "repoURL", "?"), object.get(src, "path", "?")]) if {
	some obj in objects
	obj.kind == "Application"
	some src in app_sources(obj)
	not {"repoURL": object.get(src, "repoURL", ""), "path": object.get(src, "path", "")} in data.clavis.argocd_sources
}

deny contains sprintf("%v targetRevision %v: pin a commit SHA", [id(obj), object.get(src, "targetRevision", "(none)")]) if {
	some obj in objects
	obj.kind == "Application"
	some src in app_sources(obj)
	not regex.match(`^[0-9a-f]{40}$`, object.get(src, "targetRevision", ""))
}

app_source_keys := {"repoURL", "targetRevision", "path", "kustomize"}

deny contains sprintf("%v source sets %v; only %v", [id(obj), k, app_source_keys]) if {
	some obj in objects
	obj.kind == "Application"
	some src in app_sources(obj)
	some k, _ in src
	not k in app_source_keys
}

deny contains sprintf("%v kustomize sets %v; only images", [id(obj), k]) if {
	some obj in objects
	obj.kind == "Application"
	some src in app_sources(obj)
	some k, _ in object.get(src, "kustomize", {})
	k != "images"
}

deny contains sprintf("%v differs from appprojects (policy/data/clavis.yaml) in %v", [qualified_id(obj), diff_paths(got, want)]) if {
	some obj in objects
	obj.kind == "AppProject"
	want := object.get(data.clavis.appprojects, sprintf("%v/%v", [ns(obj), obj_name(obj)]), null)
	got := object.get(obj, "spec", {})
	got != want
}

# The keys where two objects differ, one level down where both sides are
# objects, for messages about exact pins.
as_object(x) := x if {
	is_object(x)
} else := {}

diff_keys(a, b) := {k |
	some k, _ in object.union(as_object(a), as_object(b))
	object.get(as_object(a), k, null) != object.get(as_object(b), k, null)
}

diff_paths(a, b) := {sprintf("%v.%v", [k, j]) |
	some k in diff_keys(a, b)
	is_object(as_object(a)[k])
	is_object(as_object(b)[k])
	some j in diff_keys(a[k], b[k])
} | {sprintf("%v", [k]) |
	some k in diff_keys(a, b)
	not both_objects(a, b, k)
}

both_objects(a, b, k) if {
	is_object(as_object(a)[k])
	is_object(as_object(b)[k])
}

# ----------------------------------------------- platform configuration

deny contains sprintf("%v differs from tektonconfig_spec (policy/data/clavis.yaml) in %v", [id(obj), diff_paths(object.get(obj, "spec", {}), data.clavis.tektonconfig_spec)]) if {
	some obj in objects
	obj.kind == "TektonConfig"
	object.get(obj, "spec", {}) != data.clavis.tektonconfig_spec
}

deny contains sprintf("%v: labels and annotations differ from namespaces (policy/data/clavis.yaml)", [id(obj)]) if {
	some obj in objects
	obj.kind == "Namespace"
	want := object.get(data.clavis.namespaces, obj_name(obj), null)
	got := {
		"labels": object.get(obj, ["metadata", "labels"], {}),
		"annotations": object.get(obj, ["metadata", "annotations"], {}),
	}
	got != {
		"labels": object.get(want, "labels", {}),
		"annotations": object.get(want, "annotations", {}),
	}
}

deny contains sprintf("%v is not in namespaces (policy/data/clavis.yaml)", [id(obj)]) if {
	some obj in objects
	obj.kind == "Namespace"
	not data.clavis.namespaces[obj_name(obj)]
}

deny contains sprintf("%v: failurePolicy %v; admission policies fail closed", [id(obj), obj.spec.failurePolicy]) if {
	some obj in objects
	obj.kind == "ValidatingAdmissionPolicy"
	obj.spec.failurePolicy != "Fail"
}

deny contains sprintf("%v: validationActions must include Deny", [id(obj)]) if {
	some obj in objects
	obj.kind == "ValidatingAdmissionPolicyBinding"
	not "Deny" in object.get(obj, ["spec", "validationActions"], [])
}

deny contains sprintf("%v: package %v from %v; subscriptions (policy/data/clavis.yaml) lists the allowed catalogs", [id(obj), object.get(obj, ["spec", "name"], "?"), object.get(obj, ["spec", "source"], "?")]) if {
	some obj in objects
	obj.kind == "Subscription"
	object.get(subscription_entry(obj), "source", null) != object.get(obj, ["spec", "source"], "")
}

subscription_entry(obj) := object.get(data.clavis.subscriptions, object.get(obj, ["spec", "name"], ""), {})

deny contains sprintf("%v: installPlanApproval must be Manual, with a startingCSV", [id(obj)]) if {
	some obj in objects
	obj.kind == "Subscription"
	not manual_pinned(obj)
}

manual_pinned(obj) if {
	obj.spec.installPlanApproval == "Manual"
	is_string(obj.spec.startingCSV)
	obj.spec.startingCSV != ""
}

deny contains sprintf("%v: spec.config differs from subscriptions (policy/data/clavis.yaml)", [id(obj)]) if {
	some obj in objects
	obj.kind == "Subscription"
	object.get(obj, ["spec", "config"], null) != object.get(subscription_entry(obj), "config", null)
}

# ------------------------------------------------------------- RBAC reach

scc_role_entry(obj) := e if {
	some e in data.clavis.scc_roles
	e.role == qualified_id(obj)
}

deny contains sprintf("%v grants SCCs %v; scc_roles allows %v", [qualified_id(obj), object.get(rule, "resourceNames", ["(all)"]), scc_role_entry(obj).resourceNames]) if {
	some obj in objects
	obj.kind in {"Role", "ClusterRole"}
	some rule in obj.rules
	grants(rule, "securitycontextconstraints", "use")
	object.get(rule, "resourceNames", []) != scc_role_entry(obj).resourceNames
}

scc_role_ids := {e.role | some e in data.clavis.scc_roles}

deny contains sprintf("%v binds SCC role %v and does not match privileged_bindings (policy/data/clavis.yaml)", [qualified_id(obj), obj.roleRef.name]) if {
	some obj in objects
	obj.kind == "RoleBinding"
	obj.roleRef.kind == "Role"
	sprintf("Role/%v/%v", [ns(obj), obj.roleRef.name]) in scc_role_ids
	not approved_binding(obj)
}

deny contains sprintf("%v names %v; no binding may", [qualified_id(obj), s]) if {
	some obj in objects
	obj.kind in {"RoleBinding", "ClusterRoleBinding"}
	some s in subjects(obj)
	s in data.clavis.broad_subjects
}

deny contains sprintf("%v grants %v on %v; sensitive_resources (policy/data/clavis.yaml) may not be granted", [qualified_id(obj), rule.verbs, r]) if {
	some obj in objects
	obj.kind in {"Role", "ClusterRole"}
	some rule in obj.rules
	some r in rule.resources
	r in data.clavis.sensitive_resources
}

deny contains sprintf("%v runs as %v, which holds an SCC; only %v may", [id(obj), sa, data.clavis.privileged_service_accounts.kinds]) if {
	some obj in objects
	not obj.kind in data.clavis.privileged_service_accounts.kinds
	walk(obj, [path, sa])
	count(path) > 0
	path[count(path) - 1] in {"serviceAccountName", "serviceAccount"}
	sa in data.clavis.privileged_service_accounts.accounts
}
