#!/bin/bash
# Tests packaging/repo/fetch-releases.sh with stand-ins for gh and cosign: which
# releases go to which channel, how many are kept, and that a release whose
# signature or hashes do not check out stops it. No network, no GitHub.
#
#   packaging/repo/fetch-releases-test.sh
#
# The cosign stand-in accepts a bundle only if it names the identity asked for, so
# the test also shows that each release is checked against its own tag.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() {
    echo "fetch-releases-test: FAIL: $*" >&2
    exit 1
}
step() { echo "fetch-releases-test: $*"; }

mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'EOF'
#!/bin/bash
# gh release list | view <tag> | download <tag> over $FIXTURES/<tag>/; --jq is implied.
set -eu
[ "$1" = release ] || exit 2
case "$2" in
    list) cat "$FIXTURES/tags" ;;
    view) ls "$FIXTURES/$3" ;;
    download)
        tag=$3 dir=. patterns=()
        shift 3
        while [ $# -gt 0 ]; do
            case "$1" in
                --dir) dir=$2; shift 2 ;;
                --pattern) patterns+=("$2"); shift 2 ;;
                --repo) shift 2 ;;
                *) exit 2 ;;
            esac
        done
        n=0
        for p in "${patterns[@]}"; do
            for f in "$FIXTURES/$tag"/$p; do
                [ -e "$f" ] || continue
                cp "$f" "$dir/"
                n=$((n + 1))
            done
        done
        [ "$n" -gt 0 ] || { echo "no assets match the file pattern" >&2; exit 1; }
        ;;
    *) exit 2 ;;
esac
EOF
cat >"$work/bin/cosign" <<'EOF'
#!/bin/bash
# cosign verify-blob <file> --bundle <b> --certificate-identity <id> --certificate-oidc-issuer <i>
#   --certificate-github-workflow-repository <repo> --certificate-github-workflow-trigger push:
# the stand-in "bundle" holds the identity and the file's hash; the other options
# must be the release workflow's.
set -eu
[ "$1" = verify-blob ] && [ "$3" = --bundle ] && [ "$5" = --certificate-identity ] || exit 2
[ "${*:7}" = "--certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-github-workflow-repository example/lgp --certificate-github-workflow-trigger push" ] || {
    echo "cosign stand-in: unexpected options: ${*:7}" >&2
    exit 2
}
[ "$(sed -n 1p "$4")" = "$6" ] && [ "$(sed -n 2p "$4")" = "$(sha256sum <"$2" | cut -d' ' -f1)" ] || {
    echo "Error: none of the expected identities matched" >&2
    exit 1
}
echo "Verified OK"
EOF
chmod +x "$work/bin/gh" "$work/bin/cosign"
export PATH="$work/bin:$PATH" FIXTURES="$work/releases"
repo=example/lgp

# A release as the release workflow makes it: packages for both architectures, a
# tarball, SHA256SUMS of all of them and its (stand-in) bundle for the tag.
release() {
    local tag=$1 version=${1#v} d="$FIXTURES/$1"
    mkdir -p "$d"
    for f in "lgp_${version}-1_amd64.deb" "lgp_${version}-1_arm64.deb" "lgp-${version}-1.x86_64.rpm" \
        "lgp-${version}-1.aarch64.rpm" "lgp-$tag-x86_64-unknown-linux-musl.tar.gz"; do
        echo "$tag $f" >"$d/$f"
    done
    (cd "$d" && sha256sum -- * >SHA256SUMS)
    printf '%s\n%s\n' "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag" \
        "$(sha256sum <"$d/SHA256SUMS" | cut -d' ' -f1)" >"$d/SHA256SUMS.sigstore.json"
}
# Newest first, as gh lists them. Pre-releases of both kinds the project tags (-rc,
# -alpha); v0.1.0-alpha.8 predates signing: no bundle.
tags=(v0.3.0-rc.1 v0.2.0 v0.2.0-rc.1 v0.1.1 v0.1.1-alpha.2 v0.1.0-alpha.8)
fixtures() {
    rm -rf "$FIXTURES"
    mkdir -p "$FIXTURES"
    printf '%s\n' "${tags[@]}" >"$FIXTURES/tags"
    for t in "${tags[@]}"; do release "$t"; done
    rm "$FIXTURES/v0.1.0-alpha.8/SHA256SUMS.sigstore.json"
}
# The versions in a channel, sorted.
versions() { (cd "$1" && ls) | sed -n 's/^lgp_\(.*\)-1_amd64\.deb$/\1/p' | LC_ALL=C sort | tr '\n' ' '; }
fetch() { bash "$here/fetch-releases.sh" "$repo" "$@"; }

step "every signed release; pre-releases only in testing"
fixtures
fetch "$work/all" >"$work/out" || fail "fetch failed: $(cat "$work/out")"
cat "$work/out"
[ "$(versions "$work/all/testing")" = "0.1.1 0.1.1-alpha.2 0.2.0 0.2.0-rc.1 0.3.0-rc.1 " ] || fail "testing: $(versions "$work/all/testing")"
[ "$(versions "$work/all/stable")" = "0.1.1 0.2.0 " ] || fail "stable: $(versions "$work/all/stable")"
[ "$(find "$work/all/stable" -type f | wc -l)" -eq 8 ] || fail "stable should have 4 packages per release: $(ls "$work/all/stable")"
if ls "$work/all"/*/*.tar.gz >/dev/null 2>&1; then fail "a tarball was taken"; fi
grep -q "v0.1.0-alpha.8: no signed SHA256SUMS, left out" "$work/out" || fail "the unsigned release was not reported"

step "keep 2: the newest two of each channel"
fetch "$work/two" 2 >"$work/out" || fail "fetch failed: $(cat "$work/out")"
[ "$(versions "$work/two/testing")" = "0.2.0 0.3.0-rc.1 " ] || fail "testing: $(versions "$work/two/testing")"
[ "$(versions "$work/two/stable")" = "0.1.1 0.2.0 " ] || fail "stable: $(versions "$work/two/stable")"

# fetch must fail, saying $1.
refused() {
    if fetch "$work/refused" >"$work/out" 2>&1; then
        cat "$work/out"
        fail "fetch accepted it"
    fi
    rm -rf "$work/refused"
    grep -qF "$1" "$work/out" || fail "no \"$1\" in: $(cat "$work/out")"
    echo "  refused: $1"
}
step "a package that does not match SHA256SUMS stops it"
fixtures
echo tampered >>"$FIXTURES/v0.2.0/lgp-0.2.0-1.x86_64.rpm"
refused "v0.2.0: a package does not match SHA256SUMS"
step "a package SHA256SUMS does not list stops it"
fixtures
echo extra >"$FIXTURES/v0.2.0/lgp_0.2.0-2_amd64.deb"
refused "v0.2.0: the release's packages are not the ones SHA256SUMS lists"
step "a signature made for another tag stops it"
fixtures
sed -i '1s|@refs/tags/v0\.2\.0$|@refs/tags/v0.2.0-rc.1|' "$FIXTURES/v0.2.0/SHA256SUMS.sigstore.json"
refused "v0.2.0: SHA256SUMS is not signed by the release workflow for v0.2.0"
step "a SHA256SUMS changed after signing stops it"
fixtures
echo "$(sha256sum <"$FIXTURES/v0.1.1/SHA256SUMS" | cut -d' ' -f1)  lgp_0.1.1-2_amd64.deb" >>"$FIXTURES/v0.1.1/SHA256SUMS"
refused "v0.1.1: SHA256SUMS is not signed by the release workflow for v0.1.1"
step "OK"
