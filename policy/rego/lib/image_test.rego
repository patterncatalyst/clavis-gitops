package lib.image_test

import rego.v1

import data.lib.image

d := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

reg := "image-registry.openshift-image-registry.svc:5000"

test_allowed_by_digest if count(image.problems(concat("@", ["registry.access.redhat.com/ubi10/ubi", d]))) == 0

test_tag_hint_with_digest if count(image.problems(concat("@", ["registry.access.redhat.com/ubi10/ubi-minimal:10.3", d]))) == 0

test_tag_only if {
	ps := image.problems("registry.access.redhat.com/ubi10/ubi:10.1")
	some p in ps
	contains(p, "by digest")
}

test_short_digest if {
	some p in image.problems("registry.access.redhat.com/ubi10/ubi@sha256:abc")
	contains(p, "by digest")
}

test_unlisted_repository if {
	some p in image.problems(concat("@", ["docker.io/library/alpine", d]))
	contains(p, "not in allowed_repositories")
}

test_built_by_digest if count(image.problems(concat("", [reg, "/clavis/clavis-java@", d]))) == 0

test_built_without_digest if {
	some p in image.problems(concat("", [reg, "/clavis/clavis-java:latest"]))
	contains(p, "by digest")
}

test_tool_bare if count(image.problems(concat("", [reg, "/clavis-tools/syft"]))) == 0

test_tool_with_digest if {
	some p in image.problems(concat("", [reg, "/clavis-tools/syft@", d]))
	contains(p, "fills in the recorded digest")
}

test_tool_with_tag if {
	some p in image.problems(concat("", [reg, "/clavis-tools/syft:1.0"]))
	contains(p, "without a tag")
}

test_registry_port_is_not_a_tag if {
	not image.tag(concat("", [reg, "/clavis/clavis-java"]))
	image.repo(concat("", [reg, "/clavis/clavis-java"])) == concat("", [reg, "/clavis/clavis-java"])
}
