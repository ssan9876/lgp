#!/bin/sh
# Downloads the pinned nfpm release for Linux x86_64, checks its SHA-256 and
# installs the binary into <dir> (default ~/.local/bin).
#
#   packaging/install-nfpm.sh [dir]
#
# To move to a newer nfpm, take the checksum of nfpm_<version>_Linux_x86_64.tar.gz
# from the release's checksums.txt (https://github.com/goreleaser/nfpm/releases).
set -eu

NFPM_VERSION=2.49.0
NFPM_SHA256=2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7

dir=${1:-$HOME/.local/bin}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tarball="nfpm_${NFPM_VERSION}_Linux_x86_64.tar.gz"
curl -fsSL -o "$tmp/$tarball" "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/$tarball"
(cd "$tmp" && echo "$NFPM_SHA256  $tarball" | sha256sum -c -)
tar -xzf "$tmp/$tarball" -C "$tmp" nfpm
mkdir -p "$dir"
install -m 0755 "$tmp/nfpm" "$dir/nfpm"
"$dir/nfpm" --version | grep -q "$NFPM_VERSION" || {
    echo "$0: $dir/nfpm is not version $NFPM_VERSION" >&2
    exit 1
}
echo "nfpm $NFPM_VERSION installed in $dir"
