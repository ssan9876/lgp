#!/bin/bash
# Downloads the .deb and .rpm files of lgp's GitHub releases, newest first, into
# <packages dir>/stable and <packages dir>/testing for packaging/repo/build.sh:
#
#   packaging/repo/fetch-releases.sh <owner/repo> <packages dir> [keep]
#
# testing gets the newest <keep> releases (default 10), pre-releases included;
# stable gets the newest <keep> releases whose tag has no "-" (the release job's
# rule for a pre-release). A release is taken only after the checks of docs/install.md
# "Verifying a release": its SHA256SUMS is signed by the release workflow for that
# very tag, run by a tag push in this repository (cosign, Sigstore bundle), and every
# package matches its hash there.
# A release without a signature bundle (0.1.0-alpha.8 and older) is left out; a
# bundle or a hash that does not verify stops the script.
#
# Needs gh (GH_TOKEN set), cosign, sha256sum.
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    echo "usage: $0 <owner/repo> <packages dir> [keep]" >&2
    exit 2
fi
repo=$1 out=$2 keep=${3:-10}
fail() {
    echo "$0: $*" >&2
    exit 1
}
[[ "$keep" =~ ^[1-9][0-9]*$ ]] || fail "keep must be a positive number, not $keep"
mkdir -p "$out/stable" "$out/testing"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

stable=0 testing=0
# gh lists the newest release first; drafts are not published.
tags=$(gh release list --repo "$repo" --exclude-drafts --limit 1000 --json tagName --jq '.[].tagName')
for tag in $tags; do
    if [ "$testing" -ge "$keep" ] && [ "$stable" -ge "$keep" ]; then
        break
    fi
    case "$tag" in
        *-*) prerelease=1 ;;
        *) prerelease= ;;
    esac
    if [ "$testing" -ge "$keep" ] && [ -n "$prerelease" ]; then
        continue
    fi
    # A failed lookup stops the script: it must not pass for an unsigned release.
    assets=$(gh release view "$tag" --repo "$repo" --json assets --jq '.assets[].name')
    if ! grep -qx 'SHA256SUMS\.sigstore\.json' <<<"$assets"; then
        echo "$tag: no signed SHA256SUMS, left out"
        continue
    fi
    dir="$tmp/$tag"
    mkdir -p "$dir"
    gh release download "$tag" --repo "$repo" --dir "$dir" --pattern SHA256SUMS --pattern SHA256SUMS.sigstore.json
    cosign verify-blob "$dir/SHA256SUMS" --bundle "$dir/SHA256SUMS.sigstore.json" \
        --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --certificate-github-workflow-repository "$repo" --certificate-github-workflow-trigger push ||
        fail "$tag: SHA256SUMS is not signed by the release workflow for $tag"
    gh release download "$tag" --repo "$repo" --dir "$dir" --pattern '*.deb' --pattern '*.rpm'
    (
        cd "$dir"
        grep -E '^[0-9a-f]{64}  [^/]+\.(deb|rpm)$' SHA256SUMS >packages.sums || true
        [ -s packages.sums ] || fail "$tag: SHA256SUMS lists no packages"
        sha256sum --strict -c packages.sums >/dev/null || fail "$tag: a package does not match SHA256SUMS"
        # Exactly the listed packages, nothing more.
        diff <(printf '%s\n' *.deb *.rpm | sort) <(sed 's/^[0-9a-f]\{64\}  //' packages.sums | sort) >/dev/null ||
            fail "$tag: the release's packages are not the ones SHA256SUMS lists"
    )
    channels=()
    if [ "$testing" -lt "$keep" ]; then
        cp "$dir"/*.deb "$dir"/*.rpm "$out/testing/"
        testing=$((testing + 1))
        channels+=(testing)
    fi
    if [ -z "$prerelease" ] && [ "$stable" -lt "$keep" ]; then
        cp "$dir"/*.deb "$dir"/*.rpm "$out/stable/"
        stable=$((stable + 1))
        channels+=(stable)
    fi
    echo "$tag: verified, in ${channels[*]}"
    rm -rf "$dir"
done
echo "stable: $stable releases, testing: $testing releases"
