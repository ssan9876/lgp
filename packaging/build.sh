#!/bin/sh
# Builds the lgp .deb and .rpm for one architecture with nfpm (packaging/nfpm.yaml).
#
#   packaging/build.sh <version> <x86_64|aarch64> <lgp binary> <output dir>
#
# <version> is the Cargo version, e.g. 0.1.0-alpha.3. The package version is
# 0.1.0~alpha.3-1; the file names keep the "-" (GitHub release assets cannot
# contain "~"): lgp_0.1.0-alpha.3-1_amd64.deb, lgp-0.1.0-alpha.3-1.x86_64.rpm.
set -eu

if [ $# -ne 4 ]; then
    echo "usage: $0 <version> <x86_64|aarch64> <lgp binary> <output dir>" >&2
    exit 2
fi
version=$1 arch=$2 binary=$3 out=$4
case "$arch" in
    x86_64) deb_arch=amd64 ;;
    aarch64) deb_arch=arm64 ;;
    *)
        echo "$0: unknown architecture $arch (x86_64 or aarch64)" >&2
        exit 2
        ;;
esac
[ -f "$binary" ] || {
    echo "$0: no binary at $binary" >&2
    exit 2
}

mkdir -p "$out"
out=$(cd "$out" && pwd)
binary=$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")
cd "$(dirname "$0")/.."

# nfpm expands variables in version and arch but not in file sources, so the
# binary's path is filled in here, with sed's special characters (\ | &) escaped.
config=$(mktemp)
trap 'rm -f "$config"' EXIT
escaped=$(printf '%s\n' "$binary" | sed 's/[\\|&]/\\&/g')
sed "s|@LGP_BINARY@|$escaped|" packaging/nfpm.yaml >"$config"
grep -qF "\"$binary\"" "$config" || {
    echo "$0: cannot put $binary into the nfpm configuration" >&2
    exit 1
}
export LGP_VERSION="$version" LGP_ARCH="$deb_arch"
nfpm package --config "$config" --packager deb --target "$out/lgp_${version}-1_${deb_arch}.deb"
nfpm package --config "$config" --packager rpm --target "$out/lgp-${version}-1.${arch}.rpm"
