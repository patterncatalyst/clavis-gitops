#!/usr/bin/env bash
# Install the pinned policy tools (conftest, OPA, and with --with-ec the
# Conforma CLI for the delivery gate) into a directory, each checked against
# its release SHA-256. CI runs this. To bump a tool, change its version and
# every platform checksum together, from the release's checksum files.
# Linux and macOS, x86_64 and arm64.
#
#   policy/install-tools.sh <bin-dir> [--with-ec]
set -euo pipefail

CONFTEST_VERSION=0.71.1
OPA_VERSION=1.23.3
EC_VERSION=0.10.99

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)
    conftest_asset=Linux_x86_64 conftest_sha=c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985
    opa_asset=opa_linux_amd64_static opa_sha=eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
    ec_asset=ec_linux_amd64 ec_sha=eb6c4d26ca84b7624570f8e35c95e2d2c2cab1ecc15b33699f957d9cd26ac164 ;;
  Linux/aarch64 | Linux/arm64)
    conftest_asset=Linux_arm64 conftest_sha=218c682e110ae7e826dc14a746a6f9b43eb782643dbe730b771fd305634e3f47
    opa_asset=opa_linux_arm64_static opa_sha=74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5
    ec_asset=ec_linux_arm64 ec_sha=0ccc6b34c7d1201d71b3bc79b35498e49721a159e5a22f7ecd1ccac6159b441c ;;
  Darwin/x86_64)
    conftest_asset=Darwin_x86_64 conftest_sha=a309853b5763c18486768157442d440248ee683b20a2aa1f6b28214e818bd780
    opa_asset=opa_darwin_amd64 opa_sha=dd9596c39197c7aed6d828c96e44dab7014897f0dc50de1cb2f9c62a7fb8198d
    ec_asset=ec_darwin_amd64 ec_sha=1592ed446c9d147f0a602e417908e8f6347caaae803b9328697667057f3994a0 ;;
  Darwin/arm64)
    conftest_asset=Darwin_arm64 conftest_sha=e1cc50d2590b6c5e3da6912666a71264bae82d60bdd62d7ae2b99971ccc8eedd
    opa_asset=opa_darwin_arm64_static opa_sha=25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1
    ec_asset=ec_darwin_arm64 ec_sha=329e9224e2e68045a6580859c5f112fa5f33826e48e7a82ae41d81eacf3e8e4d ;;
  *) die "no pinned build for $(uname -s)/$(uname -m)" ;;
esac

if command -v sha256sum >/dev/null; then
  sha256() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null; then
  sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
else
  die "sha256sum or shasum is required"
fi

verify() {
  local got
  got=$(sha256 "$1")
  [[ $got == "$2" ]] || die "$1: SHA-256 $got, expected $2"
}

bin=${1:?usage: $0 <bin-dir> [--with-ec]}
with_ec=""
case "${2-}" in
  "") ;;
  --with-ec) with_ec=1 ;;
  *) die "usage: $0 <bin-dir> [--with-ec]" ;;
esac
mkdir -p "$bin"
tmp=""
trap '[[ -z $tmp ]] || rm -rf -- "$tmp"' EXIT
tmp=$(mktemp -d)

fetch() { curl -fsSL --proto '=https' --proto-redir '=https' -o "$2" "$1"; }

fetch "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_${conftest_asset}.tar.gz" "$tmp/conftest.tar.gz"
verify "$tmp/conftest.tar.gz" "$conftest_sha"
tar -xzf "$tmp/conftest.tar.gz" -C "$tmp" conftest
install -m 0755 "$tmp/conftest" "$bin/conftest"

fetch "https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/${opa_asset}" "$tmp/opa"
verify "$tmp/opa" "$opa_sha"
install -m 0755 "$tmp/opa" "$bin/opa"

if [[ -n $with_ec ]]; then
  fetch "https://github.com/conforma/cli/releases/download/v${EC_VERSION}/${ec_asset}" "$tmp/ec"
  verify "$tmp/ec" "$ec_sha"
  install -m 0755 "$tmp/ec" "$bin/ec"
  "$bin/ec" version | sed -n 1p
fi

"$bin/conftest" --version | sed -n 1p
"$bin/opa" version | sed -n 1p
