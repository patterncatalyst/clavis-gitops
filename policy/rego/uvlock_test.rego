package clavis.uvlock_test

import rego.v1

import data.clavis.uvlock

h := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

u := "https://files.pythonhosted.org/packages/x/fastapi-1.0.tar.gz"

pkg(extra) := object.union({"name": "fastapi", "version": "1.0", "source": {"registry": "https://pypi.org/simple"}}, extra)

denied(doc, text) if {
	some m in uvlock.deny with input as doc
	contains(m, text)
}

test_hashed_passes if count(uvlock.deny) == 0 with input as {"package": [pkg({"sdist": {"url": u, "hash": h}, "wheels": [{"url": u, "hash": h}]})]}

test_project_itself_ignored if count(uvlock.deny) == 0 with input as {"package": [{"name": "clavis-python", "version": "0.1", "source": {"editable": "."}}]}

test_sdist_without_hash_denied if denied({"package": [pkg({"sdist": {"url": u}, "wheels": [{"url": u, "hash": h}]})]}, "without a sha256 hash")

test_wheel_without_hash_denied if denied({"package": [pkg({"wheels": [{"url": u}]})]}, "without a sha256 hash")

test_nothing_to_install_denied if denied({"package": [pkg({})]}, "nothing to install")

test_git_source_denied if denied({"package": [{"name": "evil", "version": "1", "source": {"git": "https://example.com/evil.git"}}]}, "evil 1 comes from")

test_url_source_denied if denied({"package": [{"name": "evil", "version": "1", "source": {"url": "https://example.com/evil.whl"}}]}, "evil 1 comes from")

test_path_source_denied if denied({"package": [{"name": "evil", "version": "1", "source": {"path": "vendor/evil.whl"}}]}, "evil 1 comes from")

test_editable_other_dir_denied if denied({"package": [{"name": "evil", "version": "1", "source": {"editable": "../evil"}}]}, "evil 1 comes from")

test_other_index_denied if denied(
	{"package": [object.union(pkg({"wheels": [{"url": u, "hash": h}]}), {"source": {"registry": "https://evil.example.com/simple"}})]},
	"not in python_indexes",
)

test_empty_hash_denied if denied({"package": [pkg({"wheels": [{"url": u, "hash": ""}]})]}, "without a sha256 hash")

test_artifact_from_other_host_denied if denied(
	{"package": [pkg({"wheels": [{"url": "https://evil.example.com/e.whl", "hash": h}]})]},
	"not from python_file_hosts",
)

test_package_without_source_denied if denied({"package": [{"name": "evil", "version": "1"}]}, "evil 1 comes from (no source)")
