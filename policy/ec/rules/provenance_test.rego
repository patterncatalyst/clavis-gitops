package clavis_provenance_test

import rego.v1

import data.clavis_provenance

d := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

java_repo := "image-registry.openshift-image-registry.svc:5000/clavis/clavis-java"

task(name, ref, ns, params) := {
	"name": name, "status": "Succeeded", "ref": {"kind": "Task", "name": ref},
	"invocation": {
		"parameters": params,
		"environment": {"annotations": {"results.tekton.dev/result": concat("/", [ns, "results", "uid"])}},
	},
}

java_statement(ns) := {
	"predicateType": "https://slsa.dev/provenance/v0.2",
	"subject": [{"name": java_repo, "digest": {"sha256": d}}],
	"predicate": {
		"buildType": "tekton.dev/v1/PipelineRun",
		"invocation": {"environment": {"labels": {"tekton.dev/pipeline": "clavis-java-build"}}},
		"buildConfig": {"tasks": [
			task("create-buildrun", "clavis-create-buildrun", ns, {"git-url": "https://github.com/patterncatalyst/clavis-java", "git-revision": "9d4e59f6e3172eb1e3f162eca2802c506ea112db"}),
			task("syft-sbom", "clavis-syft-sbom", ns, {"image-digest": concat(":", ["sha256", d])}),
			task("scan-gate", "clavis-scan-gate", ns, {"image-digest": concat(":", ["sha256", d])}),
			task("emit-image", "clavis-emit-image", ns, {"image-digest": concat(":", ["sha256", d])}),
		]},
	},
}

image_input(statement) := {
	"image": {"ref": concat("", ["default-route.example/clavis/clavis-java@sha256:", d])},
	"attestations": [{"statement": statement}],
}

codes(inp) := {r.code | some r in clavis_provenance.deny with input as inp}

good := image_input(java_statement("clavis"))

test_java_lane_passes if count(codes(good)) == 0

test_python_lane_passes if {
	py_repo := "image-registry.openshift-image-registry.svc:5000/clavis-highside/clavis-python"
	s := {
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"subject": [{"name": py_repo, "digest": {"sha256": d}}],
		"predicate": {
			"buildType": "tekton.dev/v1/PipelineRun",
			"invocation": {"environment": {"labels": {"tekton.dev/pipeline": "clavis-python"}}},
			"buildConfig": {"tasks": [
				task("syft-sbom", "syft-sbom", "clavis-highside", {"image-digest": concat(":", ["sha256", d])}),
				task("scan-gate", "scan-gate", "clavis-highside", {"image-digest": concat(":", ["sha256", d])}),
				task("emit-image", "emit-image", "clavis-highside", {"image-digest": concat(":", ["sha256", d])}),
			]},
		},
	}
	count(codes(image_input(s))) == 0
}

test_no_provenance if "clavis_provenance.provenance_present" in codes({"image": good.image, "attestations": []})

test_provenance_for_another_digest if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/subject/0/digest/sha256", "value": concat("", ["f", substring(d, 1, -1)])}])
	"clavis_provenance.provenance_present" in codes(image_input(s))
}

test_taskrun_provenance_ignored if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/predicate/buildType", "value": "tekton.dev/v1/TaskRun"}])
	"clavis_provenance.provenance_present" in codes(image_input(s))
}

test_unknown_pipeline if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/predicate/invocation/environment/labels/tekton.dev~1pipeline", "value": "probe-build"}])
	"clavis_provenance.known_pipeline" in codes(image_input(s))
}

test_lane_name_but_other_repository if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/subject/0/name", "value": "image-registry.openshift-image-registry.svc:5000/rogue/app"}])
	"clavis_provenance.known_pipeline" in codes(image_input(s))
}

test_other_namespace if "clavis_provenance.lane_namespace" in codes(image_input(java_statement("rogue")))

test_gate_failed if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/predicate/buildConfig/tasks/2/status", "value": "Failed"}])
	"clavis_provenance.gated_tasks" in codes(image_input(s))
}

test_gate_task_missing if {
	s := json.patch(java_statement("clavis"), [{"op": "remove", "path": "/predicate/buildConfig/tasks/3"}])
	"clavis_provenance.gated_tasks" in codes(image_input(s))
}

test_gate_ran_another_task if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/predicate/buildConfig/tasks/2/ref/name", "value": "always-pass"}])
	"clavis_provenance.gated_tasks" in codes(image_input(s))
}

test_gate_scanned_another_digest if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/predicate/buildConfig/tasks/2/invocation/parameters/image-digest", "value": "sha256:feed"}])
	"clavis_provenance.scanned_digest" in codes(image_input(s))
}

test_other_git_repository if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/predicate/buildConfig/tasks/0/invocation/parameters/git-url", "value": "https://github.com/someone/fork"}])
	"clavis_provenance.git_source" in codes(image_input(s))
}

test_branch_not_commit if {
	s := json.patch(java_statement("clavis"), [{"op": "replace", "path": "/predicate/buildConfig/tasks/0/invocation/parameters/git-revision", "value": "main"}])
	"clavis_provenance.git_source" in codes(image_input(s))
}

test_java_without_create_buildrun if {
	s := json.patch(java_statement("clavis"), [{"op": "remove", "path": "/predicate/buildConfig/tasks/0"}])
	c := codes(image_input(s))
	"clavis_provenance.git_source" in c
	"clavis_provenance.gated_tasks" in c
}

test_task_without_annotations if {
	s := json.remove(java_statement("clavis"), ["/predicate/buildConfig/tasks/1/invocation/environment"])
	"clavis_provenance.lane_namespace" in codes(image_input(s))
}

test_scan_without_parameters if {
	s := java_statement("clavis")
	i := [n | some n, t in s.predicate.buildConfig.tasks; t.name == "scan-gate"][0]
	s2 := json.remove(s, [sprintf("/predicate/buildConfig/tasks/%d/invocation/parameters", [i])])
	"clavis_provenance.scanned_digest" in codes(image_input(s2))
}
