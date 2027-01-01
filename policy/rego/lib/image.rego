# Parse an image reference and decide whether clavis may run it.
package lib.image

import rego.v1

# name: the reference without the digest; repo: the name without the tag.
name(ref) := split(ref, "@")[0]

digest(ref) := d if {
	parts := split(ref, "@")
	count(parts) == 2
	d := parts[1]
}

# A tag is a ":" after the last "/" (a ":" before it is a registry port).
tag(ref) := t if {
	segs := split(name(ref), "/")
	last := segs[count(segs) - 1]
	contains(last, ":")
	t := split(last, ":")[1]
}

repo(ref) := r if {
	t := tag(ref)
	r := trim_suffix(name(ref), concat("", [":", t]))
}

repo(ref) := name(ref) if not tag(ref)

pinned(ref) if regex.match(`^sha256:[0-9a-f]{64}$`, digest(ref))

on_registry(ref, path) if repo(ref) == concat("/", [data.clavis.internal_registry, path])

is_tool(ref) if {
	some path in data.clavis.tool_repositories
	on_registry(ref, path)
}

is_built(ref) if {
	some path in data.clavis.built_repositories
	on_registry(ref, path)
}

allowed_repo(ref) if repo(ref) in data.clavis.allowed_repositories

# problems(ref): the reasons clavis may not run this reference (empty: it may).
problems(ref) := (({m | m := _tool_digest(ref)} | {m | m := _tool_tag(ref)}) | {m | m := _unpinned(ref)}) | {m | m := _unlisted(ref)}

_tool_digest(ref) := sprintf("%s: name tool images bare; tools/with-tool-images.sh fills in the recorded digest", [ref]) if {
	is_tool(ref)
	digest(ref)
}

_tool_tag(ref) := sprintf("%s: name tool images bare, without a tag", [ref]) if {
	is_tool(ref)
	tag(ref)
}

_unpinned(ref) := sprintf("%s: reference the image by digest (@sha256:...)", [ref]) if {
	not is_tool(ref)
	not pinned(ref)
}

_unlisted(ref) := sprintf("%s: repository %s is not in allowed_repositories (policy/data/clavis.yaml)", [ref, repo(ref)]) if {
	not is_tool(ref)
	not is_built(ref)
	not allowed_repo(ref)
}
