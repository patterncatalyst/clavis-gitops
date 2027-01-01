# Rules for uv.lock: every package comes from an approved index, and every
# downloaded artifact carries a hash, so `uv sync --require-hashes` installs
# exactly what was locked.
#
#   conftest test --parser toml --all-namespaces -p policy/rego -d policy/data uv.lock
package clavis.uvlock

import rego.v1

# The project itself is the one package built from the working tree.
local_project(pkg) if pkg.source.editable == "."

local_project(pkg) if pkg.source.virtual == "."

deny contains sprintf("uv.lock: %v %v comes from %v; only the package index (python_indexes) and the project itself are allowed", [object.get(pkg, "name", "?"), object.get(pkg, "version", "?"), object.get(pkg, "source", "(no source)")]) if {
	some pkg in input.package
	not pkg.source.registry
	not local_project(pkg)
}

deny contains sprintf("uv.lock: %s %s resolves from %s, which is not in python_indexes (policy/data/clavis.yaml)", [pkg.name, pkg.version, pkg.source.registry]) if {
	some pkg in input.package
	pkg.source.registry
	not pkg.source.registry in data.clavis.python_indexes
}

# Every artifact uv downloads: the sdist and each wheel.
artifacts(pkg) := array.concat([a | a := pkg.sdist], object.get(pkg, "wheels", []))

hashed(a) if regex.match(`^sha256:[0-9a-f]{64}$`, object.get(a, "hash", ""))

from_file_host(a) if {
	some host in data.clavis.python_file_hosts
	startswith(object.get(a, "url", ""), host)
}

deny contains sprintf("uv.lock: %s %s has an artifact without a sha256 hash", [pkg.name, pkg.version]) if {
	some pkg in input.package
	pkg.source.registry
	some a in artifacts(pkg)
	not hashed(a)
}

deny contains sprintf("uv.lock: %s %s downloads %v, not from python_file_hosts (policy/data/clavis.yaml)", [pkg.name, pkg.version, object.get(a, "url", "(no url)")]) if {
	some pkg in input.package
	pkg.source.registry
	some a in artifacts(pkg)
	not from_file_host(a)
}

deny contains sprintf("uv.lock: %s %s has nothing to install by hash", [pkg.name, pkg.version]) if {
	some pkg in input.package
	pkg.source.registry
	not pkg.sdist
	count(object.get(pkg, "wheels", [])) == 0
}
