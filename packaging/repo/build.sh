#!/bin/sh
# Builds lgp's signed apt and dnf repositories (the GitHub Pages site) from packages.
#
#   packaging/repo/build.sh <packages dir> <site dir> <key fingerprint>
#
# <packages dir> has one directory per channel (stable, testing), each holding the
# .deb and .rpm files of that channel; a channel may be empty. The signing key must
# be in gpg's keyring ($GNUPGHOME); when LGP_REPO_GPG_PASSPHRASE_FILE is set, its
# passphrase is read from that file. <site dir> must not exist yet. It gets:
#
#   deb/pool/main/l/lgp/*.deb                      every channel's .deb, once
#   deb/dists/<channel>/{Release,InRelease,Release.gpg}
#   deb/dists/<channel>/main/binary-{amd64,arm64}/Packages{,.gz}
#   rpm/<channel>/*.rpm, rpm/<channel>/repodata/   one dnf repository per channel for
#                                                  x86_64 and aarch64; packages signed
#                                                  with rpmsign, repomd.xml with
#                                                  repomd.xml.asc
#   lgp-archive-keyring.gpg                        the public key, binary (apt Signed-By)
#   RPM-GPG-KEY-lgp                                the public key, armored (dnf gpgkey)
#
# Needs apt-ftparchive (apt-utils), createrepo_c, rpmsign (rpm), gpg and gpgv.
# docs/maintainers.md describes the key and the release workflow's pages job.
set -eu

if [ $# -ne 3 ]; then
    echo "usage: $0 <packages dir> <site dir> <key fingerprint>" >&2
    exit 2
fi
pkgs=$1 site=$2 key=$3
fail() {
    echo "$0: $*" >&2
    exit 1
}
[ -d "$pkgs" ] || fail "no packages directory $pkgs"
[ ! -e "$site" ] || fail "$site already exists"
gpg --batch --list-secret-keys "$key" >/dev/null 2>&1 || fail "no secret key $key in gpg's keyring"
created=$(gpg --batch --with-colons --list-secret-keys "$key" | awk -F: '$1 == "sec" { print $6; exit }')

pkgs=$(cd "$pkgs" && pwd)
mkdir -p "$site"
site=$(cd "$site" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# gpg and rpmsign sign without a prompt: the passphrase comes from a file.
set -- --batch --yes --local-user "$key"
sign_extra="--batch"
if [ -n "${LGP_REPO_GPG_PASSPHRASE_FILE:-}" ]; then
    # rpm splits its macro at spaces.
    case "$LGP_REPO_GPG_PASSPHRASE_FILE" in
        *[[:space:]]*) fail "the passphrase file's path must not contain spaces" ;;
    esac
    set -- "$@" --pinentry-mode loopback --passphrase-file "$LGP_REPO_GPG_PASSPHRASE_FILE"
    sign_extra="--batch --pinentry-mode loopback --passphrase-file $LGP_REPO_GPG_PASSPHRASE_FILE"
fi

channels=$(cd "$pkgs" && for d in */; do [ -d "$d" ] && printf '%s\n' "${d%/}"; done)
[ -n "$channels" ] || fail "no channel directories in $pkgs"
for channel in $channels; do
    case "$channel" in
        stable | testing) ;;
        *) fail "unknown channel $channel (stable or testing)" ;;
    esac
    for f in "$pkgs/$channel"/*; do
        [ -e "$f" ] || continue
        case "$(basename "$f")" in
            lgp_*_amd64.deb | lgp_*_arm64.deb | lgp-*.x86_64.rpm | lgp-*.aarch64.rpm) ;;
            *) fail "not an lgp package for x86_64 or aarch64: $f" ;;
        esac
    done
done

# apt: one pool for every channel (a release in both channels is stored once), and
# per channel and architecture a Packages index of that channel's files only.
pool=pool/main/l/lgp
mkdir -p "$site/deb/$pool"
for channel in $channels; do
    for deb in "$pkgs/$channel"/*.deb; do
        [ -e "$deb" ] || continue
        name=$(basename "$deb")
        if [ -e "$site/deb/$pool/$name" ]; then
            cmp -s "$deb" "$site/deb/$pool/$name" || fail "two different files named $name"
        else
            cp "$deb" "$site/deb/$pool/$name"
        fi
    done
    for arch in amd64 arm64; do
        # apt-ftparchive scans a directory: give it one with this channel's files,
        # laid out as in the archive so that Filename: is the pool path.
        scan="$tmp/$channel-$arch"
        mkdir -p "$scan/$pool"
        for deb in "$pkgs/$channel"/*_"$arch".deb; do
            [ -e "$deb" ] || continue
            cp "$deb" "$scan/$pool/"
        done
        index="$site/deb/dists/$channel/main/binary-$arch"
        mkdir -p "$index"
        (cd "$scan" && apt-ftparchive packages pool) >"$index/Packages"
        gzip -9n <"$index/Packages" >"$index/Packages.gz"
    done
    dist="$site/deb/dists/$channel"
    (cd "$dist" && apt-ftparchive \
        -o APT::FTPArchive::Release::Origin=lgp \
        -o APT::FTPArchive::Release::Label=lgp \
        -o APT::FTPArchive::Release::Suite="$channel" \
        -o APT::FTPArchive::Release::Codename="$channel" \
        -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
        -o APT::FTPArchive::Release::Components=main \
        -o APT::FTPArchive::Release::Description="lgp packages, $channel channel" \
        -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
        release .) >"$tmp/Release"
    mv "$tmp/Release" "$dist/Release"
    # Acquire-By-Hash: apt fetches each index by its hash from InRelease, so a cached
    # older Packages (GitHub Pages caches for minutes) cannot stand in for the new one.
    for index in "$dist"/main/binary-*; do
        for f in Packages Packages.gz; do
            for h in MD5Sum:md5sum SHA1:sha1sum SHA256:sha256sum SHA512:sha512sum; do
                mkdir -p "$index/by-hash/${h%%:*}"
                cp "$index/$f" "$index/by-hash/${h%%:*}/$("${h#*:}" <"$index/$f" | cut -d' ' -f1)"
            done
        done
    done
    gpg "$@" --clearsign --output "$dist/InRelease" "$dist/Release"
    gpg "$@" --armor --detach-sign --output "$dist/Release.gpg" "$dist/Release"
done

# dnf: one repository per channel with both architectures (dnf picks the machine's).
for channel in $channels; do
    repo="$site/rpm/$channel"
    mkdir -p "$repo"
    for rpm in "$pkgs/$channel"/*.rpm; do
        [ -e "$rpm" ] || continue
        cp "$rpm" "$repo/"
    done
    # The same release signed again must give the same bytes: dnf has the old sha256
    # in cached metadata, and a mismatch fails its download. So the signature's time
    # is the package's build time (or the key's creation, if later: gpg cannot sign
    # before it), not the clock's. RSA and EdDSA signatures are otherwise deterministic.
    for rpm in "$repo"/*.rpm; do
        [ -e "$rpm" ] || continue
        when=$(rpm -qp --qf '%{BUILDTIME}' "$rpm" 2>/dev/null)
        case "$when" in
            '' | *[!0-9]*) fail "no build time in $rpm" ;;
        esac
        [ "$when" -ge "$created" ] || when=$created
        # __gpg: Debian's and Ubuntu's rpm look for gpg2.
        rpmsign --define "__gpg $(command -v gpg)" --define "_gpg_name $key" \
            --define "_gpg_sign_cmd_extra_args $sign_extra --faked-system-time $when!" \
            --addsign "$rpm" >/dev/null 2>"$tmp/rpmsign" || {
            cat "$tmp/rpmsign" >&2
            fail "rpmsign failed on $rpm"
        }
    done
    # gzip, not zstd: every dnf and yum reads it.
    createrepo_c --quiet --no-database --general-compress-type=gz "$repo"
    gpg "$@" --armor --detach-sign --output "$repo/repodata/repomd.xml.asc" "$repo/repodata/repomd.xml"
done

gpg --batch --export --export-options export-minimal "$key" >"$site/lgp-archive-keyring.gpg"
gpg --batch --armor --export --export-options export-minimal "$key" >"$site/RPM-GPG-KEY-lgp"
[ -s "$site/lgp-archive-keyring.gpg" ] || fail "cannot export the public key $key"

# Check every signature with the published public key alone, as a client would.
for channel in $channels; do
    gpgv --keyring "$site/lgp-archive-keyring.gpg" "$site/deb/dists/$channel/InRelease" 2>/dev/null ||
        fail "deb/dists/$channel/InRelease does not verify with the published key"
    gpgv --keyring "$site/lgp-archive-keyring.gpg" "$site/deb/dists/$channel/Release.gpg" \
        "$site/deb/dists/$channel/Release" 2>/dev/null ||
        fail "deb/dists/$channel/Release.gpg does not verify with the published key"
    gpgv --keyring "$site/lgp-archive-keyring.gpg" "$site/rpm/$channel/repodata/repomd.xml.asc" \
        "$site/rpm/$channel/repodata/repomd.xml" 2>/dev/null ||
        fail "rpm/$channel/repodata/repomd.xml.asc does not verify with the published key"
done

cat >"$site/index.html" <<'EOF'
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>lgp package repositories</title></head>
<body>
<h1>lgp package repositories</h1>
<p>apt and dnf repositories for <a href="https://github.com/ssan9876/lgp">lgp</a>,
signed with the key in <a href="lgp-archive-keyring.gpg">lgp-archive-keyring.gpg</a>
(<a href="RPM-GPG-KEY-lgp">armored</a>). Setup:
<a href="https://github.com/ssan9876/lgp/blob/main/docs/install.md#installing-from-the-package-repositories">Installing
from the package repositories</a>. The folders below are for apt and dnf, not for browsing.</p>
<ul>
<li><code>deb/</code>: apt, suites <code>stable</code> and <code>testing</code></li>
<li><code>rpm/stable/</code>, <code>rpm/testing/</code>: dnf</li>
</ul>
</body>
</html>
EOF
echo "$0: built $site"
