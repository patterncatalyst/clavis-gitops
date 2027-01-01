package clavis.containerfile_test

import rego.v1

import data.clavis.containerfile

d := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

ubi := concat("@", ["registry.access.redhat.com/ubi10/ubi-minimal:10.3", d])

# The shape conftest test passes for one Containerfile: the instruction list.
from(v, stage) := {"Cmd": "from", "Flags": [], "Value": v, "Stage": stage}

arg(v) := {"Cmd": "arg", "Flags": [], "Value": [v], "Stage": 0}

copy_from(src, stage) := {"Cmd": "copy", "Flags": [concat("", ["--from=", src])], "Value": ["/a", "/b"], "Stage": stage}

run_mount(opts, stage) := {"Cmd": "run", "Flags": [concat("", ["--mount=", opts])], "Value": ["true"], "Stage": stage}

denied(doc, text) if {
	some m in containerfile.deny with input as doc
	contains(m, text)
}

passes(doc) if count(containerfile.deny) == 0 with input as doc

test_from_by_digest_passes if passes([from([ubi], 0)])

test_from_tag_denied if denied([from(["registry.access.redhat.com/ubi10/ubi:10.1"], 0)], "by digest")

test_from_unlisted_denied if denied([from([concat("@", ["docker.io/library/python", d])], 0)], "not in allowed_repositories")

test_from_arg_default_passes if passes([arg(concat("=", ["BASE", ubi])), from(["${BASE}", "AS", "fetch"], 0), from(["$BASE"], 1)])

test_from_arg_default_tag_denied if denied([arg("BASE=registry.access.redhat.com/ubi10/ubi:10.1"), from(["${BASE}"], 0)], "by digest")

test_from_arg_without_default_denied if denied([arg("BASE"), from(["${BASE}"], 0)], "cannot resolve")

test_from_default_expansion_denied if denied([from(["${BASE:-registry.access.redhat.com/ubi10/ubi}"], 0)], "cannot resolve")

test_arg_redeclared_last_wins if denied(
	[arg(concat("=", ["BASE", ubi])), arg("BASE=quay.io/evil/x:1"), from(["${BASE}"], 0)],
	"quay.io/evil/x:1",
)

test_arg_after_from_ignored if denied([from([ubi], 0), arg("BASE=x"), from(["${BASE}"], 1)], "cannot resolve")

test_from_stage_alias_passes if passes([from([ubi, "AS", "build"], 0), from(["build"], 1)])

test_alias_used_before_declared_denied if denied([from(["build"], 0), from([ubi, "AS", "build"], 1)], "FROM build")

test_from_scratch_passes if passes([from(["scratch"], 0)])

test_copy_from_stage_passes if passes([from([ubi, "AS", "build"], 0), from([ubi], 1), copy_from("build", 1), copy_from("0", 1)])

test_copy_from_image_denied if denied([from([ubi], 0), copy_from("quay.io/evil/x:1", 0)], "COPY --from quay.io/evil/x:1")

test_copy_from_later_stage_index_denied if denied([from([ubi], 0), copy_from("1", 0), from([ubi], 1)], "COPY --from 1")

test_run_mount_from_image_denied if denied([from([ubi], 0), run_mount("type=bind,from=docker.io/evil:1,target=/x", 0)], "RUN --mount from docker.io/evil:1")

test_run_mount_without_from_passes if passes([from([ubi], 0), run_mount("type=bind,source=airgap,target=/airgap", 0)])

test_stage_arg_override_of_from_arg_denied if denied(
	[arg(concat("=", ["BASE", ubi])), from(["${BASE}", "AS", "b"], 0), {"Cmd": "arg", "Flags": [], "Value": ["BASE=docker.io/evil/x:latest"], "Stage": 0}, copy_from("${BASE}", 0)],
	"ARG BASE inside a stage",
)

test_stage_arg_unrelated_passes if passes([from([ubi], 0), {"Cmd": "arg", "Flags": [], "Value": ["AIRGAP=0"], "Stage": 0}])

test_add_url_denied if denied([from([ubi], 0), {"Cmd": "add", "Flags": [], "Value": ["https://x/y", "/z"], "Stage": 0}], "ADD https://x/y")

test_add_git_denied if denied([from([ubi], 0), {"Cmd": "add", "Flags": [], "Value": ["git@github.com:x/y.git", "/z"], "Stage": 0}], "ADD git@")

test_add_local_passes if passes([from([ubi], 0), {"Cmd": "add", "Flags": [], "Value": ["app.tar", "/z"], "Stage": 0}])

test_onbuild_denied if denied([from([ubi], 0), {"Cmd": "onbuild", "Flags": [], "Value": ["/a", "/b"], "Stage": 0}], "ONBUILD")

test_env_shadowing_from_arg_denied if denied(
	[arg(concat("=", ["IMG", ubi])), from(["${IMG}", "AS", "a"], 0), {"Cmd": "arg", "Flags": [], "Value": ["IMG"], "Stage": 0}, {"Cmd": "env", "Flags": [], "Value": ["IMG", "evil.example.com/x:1", "="], "Stage": 0}, copy_from("${IMG}", 0)],
	"ENV IMG shadows",
)

test_env_other_name_passes if passes([from([ubi], 0), {"Cmd": "env", "Flags": [], "Value": ["PATH", "/x", "="], "Stage": 0}])

test_add_url_uppercase_scheme_denied if denied([from([ubi], 0), {"Cmd": "add", "Flags": [], "Value": ["HTTPS://x/y", "/z"], "Stage": 0}], "ADD HTTPS://x/y")

test_run_mount_from_uppercase_key_denied if denied([from([ubi], 0), run_mount("type=bind,From=docker.io/evil:1,target=/x", 0)], "RUN --mount from docker.io/evil:1")
