# Rules for Containerfiles: every image the build pulls (FROM, COPY --from,
# RUN --mount from=) is pinned and approved.
#
#   conftest test --parser dockerfile --all-namespaces -p policy/rego -d policy/data Containerfile
package clavis.containerfile

import rego.v1

import data.lib.image

# conftest test passes the instruction list itself (conftest parse prints it
# wrapped in one more array).
instructions := input if is_array(input)

from_indexes := {i | some i, ins in instructions; ins.Cmd == "from"}

# ARGs before the first FROM are the only ones a FROM can read. A later
# declaration of the same name replaces an earlier one.
global_args contains [i, name, value] if {
	some i, ins in instructions
	ins.Cmd == "arg"
	i < min(from_indexes)
	some v in ins.Value
	contains(v, "=")
	name := substring(v, 0, indexof(v, "="))
	value := trim(substring(v, indexof(v, "=") + 1, -1), `"'`)
}

arg_defaults[name] := value if {
	some [i, name, value] in global_args
	not redeclared(i, name)
}

redeclared(i, name) if {
	some [j, name2, _] in global_args
	name2 == name
	j > i
}

# ${NAME} or $NAME resolves to the ARG default; a reference without "$" is
# literal. Anything else (${NAME:-x}, a partial substitution) does not resolve.
resolve(ref) := ref if not contains(ref, "$")

resolve(ref) := arg_defaults[name] if {
	regex.match(`^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$`, ref)
	name := trim_suffix(trim_prefix(trim_prefix(ref, "$"), "{"), "}")
}

# Stage aliases with the stage that declares them (FROM <image> AS <alias>).
alias_decls contains [lower(ins.Value[2]), ins.Stage] if {
	some ins in instructions
	ins.Cmd == "from"
	count(ins.Value) == 3
	lower(ins.Value[1]) == "as"
}

# A name refers to an earlier stage (by alias or index) or to scratch.
earlier_stage(name, stage) if {
	some [alias, declared] in alias_decls
	alias == lower(name)
	declared < stage
}

earlier_stage(name, stage) if {
	regex.match(`^[0-9]+$`, name)
	to_number(name) < stage
}

earlier_stage(name, _) if lower(name) == "scratch"

# [instruction, stage, reference] for every image the build may pull.
refs contains ["FROM", ins.Stage, ins.Value[0]] if {
	some ins in instructions
	ins.Cmd == "from"
}

refs contains ["COPY --from", ins.Stage, substring(f, 7, -1)] if {
	some ins in instructions
	ins.Cmd in {"copy", "add"}
	some f in ins.Flags
	startswith(f, "--from=")
}

refs contains ["RUN --mount from", ins.Stage, substring(opt, 5, -1)] if {
	some ins in instructions
	ins.Cmd == "run"
	some f in ins.Flags
	startswith(f, "--mount=")
	some raw in split(substring(f, 8, -1), ",")
	opt := concat("=", array.concat([lower(split(raw, "=")[0])], array.slice(split(raw, "="), 1, count(split(raw, "=")))))
	startswith(opt, "from=")
}

deny contains sprintf("%s %s: a substitution the policy cannot resolve; use ${NAME} with an ARG default (before the first FROM) that pins the image", [what, ref]) if {
	some [what, _, ref] in refs
	not resolve(ref)
}

deny contains sprintf("%s %s", [what, msg]) if {
	some [what, stage, ref] in refs
	base := resolve(ref)
	not earlier_stage(base, stage)
	some msg in image.problems(base)
}

# An ARG with a default inside a stage replaces the global value for the
# rest of that stage, so a `COPY --from=${NAME}` after it would pull an image
# the rules never saw. Redeclare a global ARG without a value (ARG NAME) to
# use it in a stage.
ref_arg_names contains name if {
	some [_, _, ref] in refs
	regex.match(`^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$`, ref)
	name := trim_suffix(trim_prefix(trim_prefix(ref, "$"), "{"), "}")
}

deny contains sprintf("ARG %s inside a stage replaces the image a FROM or --from reads; declare it without a default (ARG %s)", [name, name]) if {
	some i, ins in instructions
	ins.Cmd == "arg"
	i > min(from_indexes)
	some v in ins.Value
	contains(v, "=")
	name := substring(v, 0, indexof(v, "="))
	name in ref_arg_names
}

# ADD from a URL or a git repository brings in content no digest pins.
deny contains sprintf("ADD %s: fetch remote content in a pinned, checksum-verified step instead", [src]) if {
	some ins in instructions
	ins.Cmd == "add"
	count(ins.Value) >= 2
	some src in array.slice(ins.Value, 0, count(ins.Value) - 1)
	regex.match(`(?i)^([a-z][a-z0-9+.-]*://|git@)`, src)
}

# ONBUILD runs in someone else's build, where these rules do not.
deny contains sprintf("ONBUILD %s: not allowed", [concat(" ", ins.Value)]) if {
	some ins in instructions
	ins.Cmd == "onbuild"
}

# ENV with the name of an ARG a FROM or --from reads would shadow it.
deny contains sprintf("ENV %s shadows the ARG a FROM or --from reads", [name]) if {
	some ins in instructions
	ins.Cmd == "env"
	some i, v in ins.Value
	i % 3 == 0
	name := v
	name in ref_arg_names
}
