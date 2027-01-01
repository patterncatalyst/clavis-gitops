# Rules for Kubernetes, Tekton and Shipwright manifests (rendered kustomize
# output or plain YAML). conftest passes one document at a time.
#
#   conftest test --all-namespaces -p policy/rego -d policy/data <file.yaml>
package clavis.manifests

import rego.v1

import data.lib.image

# ---------------------------------------------------------------- objects

# A List (kind: List, PodList, ...) carries its objects in items, and
# `oc apply` creates each one, so each item is checked as an object.
is_list(doc) if {
	is_object(doc)
	endswith(object.get(doc, "kind", ""), "List")
	is_array(doc.items)
}

objects contains input if {
	is_object(input)
	not is_list(input)
}

objects contains item if {
	is_list(input)
	some item in input.items
	is_object(item)
}

deny contains sprintf("%v: a List inside a List; list the objects in one List", [id(item)]) if {
	is_list(input)
	some item in input.items
	is_list(item)
}

deny contains sprintf("%v: kind %v is not in allowed_kinds (policy/data/clavis.yaml)", [id(input), input.kind]) if {
	is_list(input)
	not input.kind in data.clavis.allowed_kinds
}

deny contains sprintf("%v: item %d of the List is not an object", [id(input), i]) if {
	is_list(input)
	some i, item in input.items
	not is_object(item)
}

# kind/name for messages and allowlists. An object with only generateName
# gets a "*" suffix, so it never matches an allowlist entry.
id(obj) := sprintf("%v/%v", [object.get(obj, "kind", "(no kind)"), obj_name(obj)])

meta(obj, field) := object.get(obj, ["metadata", field], null)

obj_name(obj) := meta(obj, "name") if is_string(meta(obj, "name"))

obj_name(obj) := concat("", [meta(obj, "generateName"), "*"]) if {
	not is_string(meta(obj, "name"))
	is_string(meta(obj, "generateName"))
}

obj_name(obj) := "(unnamed)" if {
	not is_string(meta(obj, "name"))
	not is_string(meta(obj, "generateName"))
}

ns(obj) := n if {
	n := object.get(obj, ["metadata", "namespace"], "")
	is_string(n)
} else := "(invalid)"

# kind/namespace/name (kind/name for a cluster-scoped object).
qualified_id(obj) := sprintf("%v/%v/%v", [object.get(obj, "kind", "(no kind)"), ns(obj), obj_name(obj)]) if ns(obj) != ""

qualified_id(obj) := sprintf("%v/%v", [object.get(obj, "kind", "(no kind)"), obj_name(obj)]) if ns(obj) == ""

# ----------------------------------------------------------------- images

# Arrays whose entries are containers (or Tekton steps) with an `image`.
container_lists := {"containers", "initContainers", "ephemeralContainers", "steps", "sidecars"}

# Fields that name an image the cluster pulls.
image_path(_, path) if {
	n := count(path)
	n >= 3
	path[n - 1] == "image"
	is_number(path[n - 2])
	path[n - 3] in container_lists
}

image_path(_, path) if {
	n := count(path)
	n >= 2
	path[n - 2] == "stepTemplate"
	path[n - 1] == "image"
}

# Image volumes: volumes[].image.reference.
image_path(_, path) if {
	n := count(path)
	n >= 4
	path[n - 1] == "reference"
	path[n - 2] == "image"
	is_number(path[n - 3])
	path[n - 4] == "volumes"
}

image_path(obj, path) if {
	path == ["spec", "image"]
	obj.kind in {"StepAction", "CatalogSource"}
}

# Shipwright v1alpha1 Builds named a builder image.
image_path(obj, path) if {
	path == ["spec", "builder", "image"]
	obj.kind in {"Build", "BuildRun"}
}

# ImageStream tags that import from a registry.
image_path(obj, path) if {
	obj.kind == "ImageStream"
	count(path) == 5
	path[0] == "spec"
	path[1] == "tags"
	path[3] == "from"
	path[4] == "name"
	obj.spec.tags[path[2]].from.kind == "DockerImage"
}

images(obj) := {[path, ref] |
	walk(obj, [path, ref])
	is_string(ref)
	image_path(obj, path)
}

# A Tekton image may come from a parameter, $(params.NAME). The image that
# runs is the parameter's default or a value passed for it, possibly through
# one more parameter (a Pipeline passing $(params.x) on to a task).
param_name(ref) := trim_suffix(trim_prefix(ref, "$(params."), ")") if {
	regex.match(`^\$\(params\.[A-Za-z0-9_-]+\)$`, ref)
}

# Every params entry in the object (declarations and values).
param_entries(obj) := {p |
	walk(obj, [path, p])
	count(path) >= 2
	path[count(path) - 2] == "params"
	is_object(p)
	is_string(p.name)
}

values_for(obj, n) := {v |
	some p in param_entries(obj)
	p.name == n
	some field in ["default", "value"]
	v := p[field]
	is_string(v)
}

# candidates(obj, ref): the images `ref` could run as. Empty when the policy
# cannot tell (a parameter with no default, a task result, ...).
candidates(_, ref) := {ref} if not contains(ref, "$(")

candidates(obj, ref) := direct | indirect if {
	n := param_name(ref)
	first := values_for(obj, n)
	direct := {v | some v in first; not contains(v, "$(")}
	indirect := {w |
		some v in first
		m := param_name(v)
		some w in values_for(obj, m)
	}
}

candidates(_, ref) := set() if {
	contains(ref, "$(")
	not param_name(ref)
}

deny contains sprintf("%v %s: no image the policy can check (a parameter with no default, or a substitution)", [id(obj), ref]) if {
	some obj in objects
	some [_, ref] in images(obj)
	count(candidates(obj, ref)) == 0
}

deny contains sprintf("%v %s: a candidate image %s is itself a substitution", [id(obj), ref, c]) if {
	some obj in objects
	some [_, ref] in images(obj)
	some c in candidates(obj, ref)
	contains(c, "$(")
}

deny contains sprintf("%v %s", [id(obj), msg]) if {
	some obj in objects
	some [_, ref] in images(obj)
	some c in candidates(obj, ref)
	not contains(c, "$(")
	some msg in image.problems(c)
}

# A step image taken from a parameter uses a parameter named *-image, so the
# rule below checks a Pipeline or PipelineRun that overrides it, even one in
# another file.
deny contains sprintf("%v %s: name an image parameter <name>-image", [id(obj), ref]) if {
	some obj in objects
	some [_, ref] in images(obj)
	n := param_name(ref)
	not endswith(n, "-image")
}

# Values passed for *-image parameters (Pipeline tasks, PipelineRuns,
# TaskRuns). pushed_image_params name push targets, not images that run.
image_param_values(obj) := {[p.name, p.value] |
	some p in param_entries(obj)
	endswith(p.name, "-image")
	not p.name in data.clavis.pushed_image_params
	is_string(p.value)
}

deny contains sprintf("%v param %s=%s: no image the policy can check", [id(obj), n, v]) if {
	some obj in objects
	some [n, v] in image_param_values(obj)
	count(candidates(obj, v)) == 0
}

deny contains sprintf("%v param %s: %s", [id(obj), n, msg]) if {
	some obj in objects
	some [n, v] in image_param_values(obj)
	some c in candidates(obj, v)
	not contains(c, "$(")
	some msg in image.problems(c)
}

# Shipwright parameter values that carry images: lists of approved base
# images. build-args are limited to build_args_allowed further down.
param_value_entries(obj) := {p |
	walk(obj, [path, p])
	count(path) >= 2
	path[count(path) - 2] == "paramValues"
	is_object(p)
}

param_value_strings(p) := {v | v := p.value; is_string(v)} | {v | some e in p.values; v := e.value; is_string(v)}

deny contains sprintf("%v paramValue %s: %s", [id(obj), p.name, msg]) if {
	some obj in objects
	some p in param_value_entries(obj)
	p.name in data.clavis.image_list_params
	some s in param_value_strings(p)
	some ref in regex.split(`\s+`, trim_space(s))
	ref != ""
	some msg in image.problems(ref)
}

# The GitOps operator CRs choose their own images; overriding one bypasses
# the approved list.
deny contains sprintf("%v sets %v; let the operator choose its images", [id(obj), concat(".", [sprintf("%v", [s]) | some s in path])]) if {
	some obj in objects
	obj.kind in {"ArgoCD", "RolloutManager"}
	walk(obj.spec, [path, _])
	count(path) > 0
	key := path[count(path) - 1]
	is_string(key)
	regex.match(`(?i)(image|version)$`, key)
}

# -------------------------------------------------------- pod security

# Every securityContext in the object (pod level and container level).
security_contexts(obj) := {sc |
	walk(obj, [path, sc])
	count(path) >= 1
	path[count(path) - 1] in {"securityContext", "podSecurityContext"}
	is_object(sc)
}

deny contains sprintf("%v runs a privileged container", [id(obj)]) if {
	some obj in objects
	some sc in security_contexts(obj)
	sc.privileged == true
}

deny contains sprintf("%v allows privilege escalation", [id(obj)]) if {
	some obj in objects
	some sc in security_contexts(obj)
	sc.allowPrivilegeEscalation == true
}

deny contains sprintf("%v runs as UID 0; only %v may", [qualified_id(obj), data.clavis.root_allowed]) if {
	some obj in objects
	some sc in security_contexts(obj)
	sc.runAsUser == 0
	not qualified_id(obj) in data.clavis.root_allowed
}

deny contains sprintf("%v adds capability %v; capabilities_allowed (policy/data/clavis.yaml) lists what each object may add", [qualified_id(obj), cap]) if {
	some obj in objects
	some sc in security_contexts(obj)
	some cap in sc.capabilities.add
	not cap in object.get(data.clavis.capabilities_allowed, qualified_id(obj), [])
}

deny contains sprintf("%v sets seccompProfile Unconfined", [id(obj)]) if {
	some obj in objects
	walk(obj, [path, profile])
	count(path) >= 1
	path[count(path) - 1] == "seccompProfile"
	profile.type == "Unconfined"
}

deny contains sprintf("%v shares the node's %s namespace", [id(obj), field]) if {
	some obj in objects
	walk(obj, [_, spec])
	is_object(spec)
	some field in ["hostNetwork", "hostPID", "hostIPC"]
	spec[field] == true
}

deny contains sprintf("%v mounts a hostPath volume", [id(obj)]) if {
	some obj in objects
	walk(obj, [path, v])
	count(path) >= 2
	is_number(path[count(path) - 1])
	path[count(path) - 2] == "volumes"
	v.hostPath
}

deny contains sprintf("%v binds a hostPort", [id(obj)]) if {
	some obj in objects
	walk(obj, [path, _])
	count(path) >= 1
	path[count(path) - 1] == "hostPort"
}

# ------------------------------------------------------------------ RBAC

restricted_role(name) if name in data.clavis.restricted_roles

restricted_role(name) if startswith(name, "system:openshift:scc:")

subject_id(s, _) := sprintf("ServiceAccount/%v/%v", [s.namespace, s.name]) if {
	s.kind == "ServiceAccount"
	is_string(s.namespace)
}

subject_id(s, default_ns) := sprintf("ServiceAccount/%v/%v", [default_ns, s.name]) if {
	s.kind == "ServiceAccount"
	not is_string(object.get(s, "namespace", null))
}

subject_id(s, _) := sprintf("%v/%v", [s.kind, s.name]) if s.kind != "ServiceAccount"

subjects(obj) := {subject_id(s, ns(obj)) | some s in object.get(obj, "subjects", [])}

# The binding matches an entry in privileged_bindings on its name, role and
# every subject, so renaming the role or adding a subject fails the check.
approved_binding(obj) if {
	some e in data.clavis.privileged_bindings
	e.binding == qualified_id(obj)
	e.role == obj.roleRef.name
	{s | some s in e.subjects} == subjects(obj)
}

deny contains sprintf("%v (role %v, subjects %v) does not match privileged_bindings (policy/data/clavis.yaml)", [qualified_id(obj), object.get(obj, ["roleRef", "name"], "?"), subjects(obj)]) if {
	some obj in objects
	obj.kind == "ClusterRoleBinding"
	not approved_binding(obj)
}

deny contains sprintf("%v binds %v (role %v, subjects %v) and does not match privileged_bindings (policy/data/clavis.yaml)", [qualified_id(obj), obj.roleRef.kind, obj.roleRef.name, subjects(obj)]) if {
	some obj in objects
	obj.kind == "RoleBinding"
	object.get(obj, ["roleRef", "kind"], "") != "Role"
	restricted_role(obj.roleRef.name)
	not approved_binding(obj)
}

grants(rule, resource, verb) if {
	some r in rule.resources
	r in {resource, "*"}
	some v in rule.verbs
	v in {verb, "*"}
}

deny contains sprintf("%v grants use of an SCC; only scc_roles (policy/data/clavis.yaml) may", [qualified_id(obj)]) if {
	some obj in objects
	obj.kind in {"Role", "ClusterRole"}
	some rule in obj.rules
	grants(rule, "securitycontextconstraints", "use")
	not qualified_id(obj) in scc_role_ids
}

deny contains sprintf("%v grants every verb on every resource", [qualified_id(obj)]) if {
	some obj in objects
	obj.kind in {"Role", "ClusterRole"}
	some rule in obj.rules
	"*" in rule.resources
	"*" in rule.verbs
}

# ------------------------------------------------------------ allowlists

# Only kinds the data file lists. A new kind (an SCC, a mirror set, a
# webhook, a BuildConfig, ...) fails until it is added there, in a PR the
# owner reviews, together with any rule it needs.
deny contains sprintf("%v: kind %v is not in allowed_kinds (policy/data/clavis.yaml)", [id(obj), object.get(obj, "kind", "(none)")]) if {
	some obj in objects
	not object.get(obj, "kind", "") in data.clavis.allowed_kinds
}

# Any string shaped like a registry image reference, in any field, passes the
# image check, so an image in a field no rule names (an operator overlay, an
# env var, a Helm value) is still checked. Paths in image_string_exempt are
# push targets and source bundles, not images that run.
image_pattern := `^(localhost|[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+|[A-Za-z0-9-]+:[0-9]+)(:[0-9]+)?/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$`

# With a tag or digest, or with two or more path segments (host/org/repo), so
# an API group such as argoproj.io/v1alpha1 is not taken for an image.
image_like(s) if {
	regex.match(image_pattern, s)
	image.tag(s)
}

image_like(s) if {
	regex.match(image_pattern, s)
	image.digest(s)
}

image_like(s) if {
	regex.match(image_pattern, s)
	count(split(image.name(s), "/")) >= 3
}

dotted(path) := concat(".", [sprintf("%v", [p]) | some p in path])

# A repository of a built image with neither tag nor digest names where the
# pipeline pushes, not an image to pull.
built_repository_name(s) if {
	image.is_built(s)
	not image.tag(s)
	not image.digest(s)
}

image_string_exempt(obj, path) if {
	some e in data.clavis.image_string_exempt
	e.kind == obj.kind
	e.path == dotted(path)
}

deny contains sprintf("%v %s", [id(obj), msg]) if {
	some obj in objects
	walk(obj, [path, s])
	is_string(s)
	path != ["apiVersion"]
	not image_path(obj, path)
	not image_field(path)
	image_like(s)
	not built_repository_name(s)
	not image_string_exempt(obj, path)
	some problem in image.problems(s)
	msg := sprintf("%s (%s looks like an image reference; if it is not one, list kind and path in image_string_exempt)", [problem, dotted(path)])
}

# Argo CD Applications may retarget an image with kustomize.images; the new
# reference is checked. Helm overrides are not used here and are refused.
app_sources(obj) := array.concat([s | s := obj.spec.source], object.get(obj.spec, "sources", []))

deny contains sprintf("%v kustomize image %v: %s", [id(obj), entry, msg]) if {
	some obj in objects
	obj.kind == "Application"
	some src in app_sources(obj)
	some entry in object.get(src, ["kustomize", "images"], [])
	contains(entry, "=")
	ref := substring(entry, indexof(entry, "=") + 1, -1)
	some msg in image.problems(ref)
}

deny contains sprintf("%v kustomize image %v: give the full new reference (name=registry/repo@sha256:...)", [id(obj), entry]) if {
	some obj in objects
	obj.kind == "Application"
	some src in app_sources(obj)
	some entry in object.get(src, ["kustomize", "images"], [])
	not contains(entry, "=")
}

deny contains sprintf("%v sets helm overrides; not allowed", [id(obj)]) if {
	some obj in objects
	obj.kind == "Application"
	some src in app_sources(obj)
	src.helm
}

# Tekton remote resolution (bundles, git, hub, cluster) fetches Tasks and
# Pipelines the gate never sees.
deny contains sprintf("%v %v uses remote resolution; reference Tasks and Pipelines by name", [id(obj), dotted(path)]) if {
	some obj in objects
	walk(obj, [path, ref])
	count(path) > 0
	path[count(path) - 1] in {"taskRef", "pipelineRef", "ref"}
	is_object(ref)
	some field in ["resolver", "bundle"]
	ref[field]
}

# A *-image parameter passed on from another parameter keeps the suffix, so
# a PipelineRun that overrides the outer one is checked too.
deny contains sprintf("%v param %s takes $(params.%s); name it <name>-image", [id(obj), p.name, n]) if {
	some obj in objects
	some p in param_entries(obj)
	endswith(p.name, "-image")
	is_string(p.value)
	n := param_name(p.value)
	not endswith(n, "-image")
}

# Shipwright build-args set ARGs a FROM may read; only listed switches.
deny contains sprintf("%v build-arg %s: only %v may be set", [id(obj), s, data.clavis.build_args_allowed]) if {
	some obj in objects
	some p in param_value_entries(obj)
	p.name == "build-args"
	some s in param_value_strings(p)
	not s in data.clavis.build_args_allowed
}

# RoleBindings: to a Role (its rules are checked in the file that defines
# it), to a ClusterRole in safe_roles, or exactly as listed in
# privileged_bindings.
deny contains sprintf("%v binds ClusterRole %v, which is not in safe_roles; list the binding in privileged_bindings (policy/data/clavis.yaml)", [qualified_id(obj), object.get(obj, ["roleRef", "name"], "?")]) if {
	some obj in objects
	obj.kind == "RoleBinding"
	object.get(obj, ["roleRef", "kind"], "") != "Role"
	not object.get(obj, ["roleRef", "name"], "") in data.clavis.safe_roles
	not approved_binding(obj)
}

escalation_verbs := {"escalate", "bind", "impersonate", "*"}

read_verbs := {"get", "list", "watch"}

rbac_resources := {"roles", "rolebindings", "clusterroles", "clusterrolebindings", "*"}

deny contains sprintf("%v grants %v; roles may not escalate, bind or impersonate", [qualified_id(obj), v]) if {
	some obj in objects
	obj.kind in {"Role", "ClusterRole"}
	some rule in obj.rules
	some v in rule.verbs
	v in escalation_verbs
}

deny contains sprintf("%v may %v %v; RBAC objects and * are read-only here", [qualified_id(obj), v, r]) if {
	some obj in objects
	obj.kind in {"Role", "ClusterRole"}
	some rule in obj.rules
	some r in rule.resources
	r in rbac_resources
	some v in rule.verbs
	not v in read_verbs
}

deny contains sprintf("%v sets SELinux type %v", [id(obj), t]) if {
	some obj in objects
	some sc in security_contexts(obj)
	t := sc.seLinuxOptions.type
	not t in data.clavis.selinux_types_allowed
}

deny contains sprintf("%v sets procMount %v", [id(obj), sc.procMount]) if {
	some obj in objects
	some sc in security_contexts(obj)
	sc.procMount != "Default"
}

deny contains sprintf("%v sets sysctls", [id(obj)]) if {
	some obj in objects
	some sc in security_contexts(obj)
	count(object.get(sc, "sysctls", [])) > 0
}
