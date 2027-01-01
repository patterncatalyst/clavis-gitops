# METADATA
# title: clavis provenance
# description: >-
#   The image was built by one of the two clavis pipelines, in its own
#   namespace, and passed the SBOM and scan-gate tasks on this exact digest.
#   Chains signs the image named by any TaskRun, and RHACS admission checks
#   only that signature, so this is where provenance is checked.
package clavis_provenance

import rego.v1

slsa_v02 := "https://slsa.dev/provenance/v0.2"

image_digest := split(input.image.ref, "@")[1]

# PipelineRun provenance statements whose subject is this digest.
statements contains s if {
	some att in input.attestations
	s := att.statement
	s.predicateType == slsa_v02
	endswith(s.predicate.buildType, "/PipelineRun")
	some sub in s.subject
	concat(":", ["sha256", sub.digest.sha256]) == image_digest
}

# A statement and the lane entry it claims: same pipeline, same repository.
matches contains [s, lane] if {
	some s in statements
	some lane in data.clavis_lanes
	s.predicate.invocation.environment.labels["tekton.dev/pipeline"] == lane.pipeline
	some sub in s.subject
	sub.name == lane.repository
}

task(s, name) := t if {
	some t in s.predicate.buildConfig.tasks
	t.name == name
}

# METADATA
# title: PipelineRun provenance present
# description: A signed SLSA v0.2 provenance from a Tekton PipelineRun names this digest.
# custom:
#   short_name: provenance_present
#   failure_msg: No PipelineRun provenance names %s
deny contains result if {
	count(statements) == 0
	result := {"code": "clavis_provenance.provenance_present", "msg": sprintf("No PipelineRun provenance names %s", [image_digest])}
}

# METADATA
# title: Built by a clavis pipeline
# description: The provenance names clavis-java-build or clavis-python and that lane's image repository.
# custom:
#   short_name: known_pipeline
#   failure_msg: Built by pipeline %q into %v, not a clavis lane
deny contains result if {
	some s in statements
	count({l | some [x, l] in matches; x == s}) == 0
	result := {
		"code": "clavis_provenance.known_pipeline",
		"msg": sprintf("Built by pipeline %q into %v, not a clavis lane", [
			object.get(s.predicate.invocation.environment.labels, "tekton.dev/pipeline", "unknown"),
			[sub.name | some sub in s.subject],
		]),
	}
}

# METADATA
# title: Built in the lane's namespace
# description: >-
#   Every task of the run ran in the lane's namespace. Tekton Results records
#   each TaskRun under <namespace>/results/<uid>. A PipelineRun can set that
#   annotation itself, so this is a second line: the admission policy
#   clavis-pipelinerun-identity is what keeps clavis-* runs in the build
#   namespaces.
# custom:
#   short_name: lane_namespace
#   failure_msg: Task %s ran in namespace %q, not %q
deny contains result if {
	some [s, lane] in matches
	some t in s.predicate.buildConfig.tasks
	ns := object.get(t, ["invocation", "environment", "annotations", "results.tekton.dev/result"], "unknown/")
	split(ns, "/")[0] != lane.namespace
	result := {"code": "clavis_provenance.lane_namespace", "msg": sprintf("Task %s ran in namespace %q, not %q", [t.name, split(ns, "/")[0], lane.namespace])}
}

# METADATA
# title: Gated tasks succeeded
# description: The SBOM, scan-gate and emit tasks ran the lane's Tasks and succeeded.
# custom:
#   short_name: gated_tasks
#   failure_msg: Task %s did not run %s and succeed
deny contains result if {
	some [s, lane] in matches
	some name, ref in lane.gated_tasks
	not gated(s, name, ref)
	result := {"code": "clavis_provenance.gated_tasks", "msg": sprintf("Task %s did not run %s and succeed", [name, ref])}
}

gated(s, name, ref) if {
	t := task(s, name)
	t.status == "Succeeded"
	t.ref.name == ref
}

# METADATA
# title: The gate scanned this digest
# description: scan-gate and syft-sbom were given this image's digest.
# custom:
#   short_name: scanned_digest
#   failure_msg: Task %s checked %s, not %s
deny contains result if {
	some [s, lane] in matches
	some name in ["syft-sbom", "scan-gate"]
	t := task(s, name)
	got := object.get(t, ["invocation", "parameters", "image-digest"], "nothing")
	got != image_digest
	result := {"code": "clavis_provenance.scanned_digest", "msg": sprintf("Task %s checked %s, not %s", [name, got, image_digest])}
}

# METADATA
# title: Built from the lane's repository at a commit
# description: The Java lane builds from its GitHub repository at a 40-character commit SHA.
# custom:
#   short_name: git_source
#   failure_msg: Built from %s at %q; want %s at a commit SHA
deny contains result if {
	some [s, lane] in matches
	lane.git_url
	params := task_params(s, "create-buildrun")
	url := object.get(params, "git-url", "")
	rev := object.get(params, "git-revision", "")
	not git_ok(url, rev, lane.git_url)
	result := {"code": "clavis_provenance.git_source", "msg": sprintf("Built from %s at %q; want %s at a commit SHA", [url, rev, lane.git_url])}
}

# The task's parameters, or none when the run has no such task (which then
# fails the check rather than skipping it).
task_params(s, name) := p if {
	t := task(s, name)
	p := t.invocation.parameters
} else := {}

git_ok(url, rev, want) if {
	url == want
	regex.match(`^[0-9a-f]{40}$`, rev)
}
