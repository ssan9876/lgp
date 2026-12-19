#!/bin/bash
# End-to-end test of the apt and dnf repositories (task dist-repo, AC1), on a host
# with docker (Linux, or Git Bash on Windows):
#
#   packaging/repo/e2e-test.sh <lgp binary, x86_64 musl>
#
#   cargo build --release --locked --target x86_64-unknown-linux-musl
#   packaging/repo/e2e-test.sh target/x86_64-unknown-linux-musl/release/lgp
#
# 1. In ubuntu:24.04 (the release runner's system): runs fetch-releases-test.sh,
#    makes two throwaway signing keys (with a passphrase, as the real one has), takes
#    one through import-key.sh as the pages job takes the secrets (and checks that a
#    wrong passphrase, two keys or no key are refused), builds
#    the .deb and .rpm with packaging/build.sh for two versions, 0.0.1 as a stable
#    release and the Cargo version as a pre-release, and builds the site with
#    packaging/repo/build.sh: stable holds 0.0.1, testing holds both. Then copies of
#    the site that a client must refuse: unsigned, metadata changed after signing,
#    packages changed after indexing, signed with a key the client does not trust,
#    and (dnf) an unsigned package in signed metadata. The keys live and die in this
#    container: no private key reaches the host or target/.
# 2. Serves target/repo-e2e/site over HTTP (busybox httpd) on a private network.
# 3. Debian 12 and AlmaLinux 10 clients configured exactly as docs/install.md "Installing
#    from the package repositories" says (its lgp.sources and lgp.repo blocks, pointed at
#    the local server): every bad copy is refused and installs nothing, then lgp
#    installs from stable, upgrades from testing, and the older version is still
#    offered.
#
# LGP_E2E_KEY picks the key type: rsa4096 (the default, as docs/maintainers.md
# recommends) or ed25519 (passed too on 2026-12-16).
set -euo pipefail
# Git Bash: give docker the paths as written.
export MSYS_NO_PATHCONV=1

PAGES=https://ssan9876.github.io/lgp
BASE=http://repo:8080
STABLE=0.0.1

fail() {
    echo "e2e-test: FAIL: $*" >&2
    exit 1
}
step() { echo "e2e-test: $*"; }

# The package version (dpkg and rpm) of a Cargo version: ~ before a pre-release.
pkg_version() {
    case "$1" in
        *-*) echo "${1%%-*}~${1#*-}" ;;
        *) echo "$1" ;;
    esac
}

builder() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ca-certificates curl apt-utils createrepo-c rpm gnupg >/dev/null
    sh /src/packaging/install-nfpm.sh /usr/local/bin
    bash /src/packaging/repo/fetch-releases-test.sh

    step "throwaway $LGP_E2E_KEY keys"
    GNUPGHOME=$(mktemp -d)
    export GNUPGHOME
    pass=$(mktemp)
    head -c 24 /dev/urandom | base64 >"$pass"
    for name in good other; do
        gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$pass" \
            --quick-gen-key "lgp e2e test $name <$name@lgp.invalid>" "$LGP_E2E_KEY" sign 1d
    done
    fpr() { gpg --batch --with-colons --list-secret-keys "$1@lgp.invalid" | awk -F: '$1 == "fpr" { print $10; exit }'; }

    step "packages $STABLE and $LGP_E2E_VERSION"
    # The aarch64 packages carry the x86_64 binary: they only fill the arm64 and
    # aarch64 indexes here, nothing installs them.
    for v in "$STABLE" "$LGP_E2E_VERSION"; do
        for arch in x86_64 aarch64; do
            sh /src/packaging/build.sh "$v" "$arch" /work/lgp "/work/pkgs/$v" >/dev/null
        done
    done
    mkdir -p /work/packages/stable /work/packages/testing
    cp /work/pkgs/"$STABLE"/* /work/packages/stable/
    cp /work/pkgs/"$STABLE"/* /work/pkgs/"$LGP_E2E_VERSION"/* /work/packages/testing/

    # The pages job's path: the armored key and its passphrase, as the secrets hold
    # them, imported by import-key.sh into a keyring of their own.
    step "the key imported as the pages job does"
    gpg --batch --pinentry-mode loopback --passphrase-file "$pass" --armor --export-secret-keys "$(fpr good)" >"$GNUPGHOME/good.asc"
    gpg --batch --pinentry-mode loopback --passphrase-file "$pass" --armor --export-secret-keys "$(fpr good)" "$(fpr other)" >"$GNUPGHOME/both.asc"
    import_key() { KEY=$(cat "$1") PASSPHRASE=$2 sh /src/packaging/repo/import-key.sh "$3" "$3.pass"; }
    ci=$(mktemp -u)
    [ "$(import_key "$GNUPGHOME/good.asc" "$(cat "$pass")" "$ci")" = "$(fpr good)" ] || fail "import-key.sh did not print the key's fingerprint"
    for bad in "$GNUPGHOME/good.asc:wrong passphrase" "$GNUPGHOME/both.asc:$(cat "$pass")" "/dev/null:$(cat "$pass")"; do
        if import_key "${bad%%:*}" "${bad#*:}" "$(mktemp -u)" 2>"$GNUPGHOME/err"; then
            fail "import-key.sh accepted ${bad%%:*} with that passphrase"
        fi
        echo "  refused: $(cat "$GNUPGHOME/err")"
    done

    step "the site"
    GNUPGHOME=$ci LGP_REPO_GPG_PASSPHRASE_FILE="$ci.pass" sh /src/packaging/repo/build.sh /work/packages /work/site/good "$(fpr good)"
    # The next release rebuilds the site: what it had must come out byte for byte the
    # same, or a client's cached metadata no longer matches the packages.
    step "a rebuild gives the same packages and indexes"
    sleep 2
    GNUPGHOME=$ci LGP_REPO_GPG_PASSPHRASE_FILE="$ci.pass" sh /src/packaging/repo/build.sh /work/packages /work/rebuilt "$(fpr good)" >/dev/null
    (cd /work/site/good && find . -name '*.rpm' -o -name '*.deb' -o -name 'Packages*' -path '*/binary-*' | sort) >/work/same
    [ "$(grep -c '\.rpm$' /work/same)" -eq 6 ] && [ "$(grep -c '\.deb$' /work/same)" -eq 4 ] || fail "not the files expected: $(cat /work/same)"
    while read -r f; do
        cmp -s "/work/site/good/$f" "/work/rebuilt/$f" || fail "$f changed on a rebuild"
    done </work/same
    rm -rf /work/rebuilt /work/same
    LGP_REPO_GPG_PASSPHRASE_FILE="$pass" sh /src/packaging/repo/build.sh /work/packages /work/site/other-key "$(fpr other)"
    cd /work/site
    find good -type f | sort
    want=$(pkg_version "$LGP_E2E_VERSION")
    for arch in amd64 arm64; do
        p="good/deb/dists/stable/main/binary-$arch/Packages"
        [ "$(sed -n 's/^Version: //p' "$p")" = "$STABLE-1" ] || fail "$p: $(cat "$p")"
        p="good/deb/dists/testing/main/binary-$arch/Packages"
        [ "$(sed -n 's/^Version: //p' "$p" | sort | tr '\n' ' ')" = "$STABLE-1 $want-1 " ] || fail "$p: $(cat "$p")"
        grep -qx "Architecture: $arch" "$p" || fail "$p has no $arch package"
    done
    [ "$(find good/deb/pool/main/l/lgp -type f | wc -l)" -eq 4 ] || fail "the pool should hold each .deb once: $(ls good/deb/pool/main/l/lgp)"

    # Copies a client must refuse.
    cp -a good unsigned
    rm unsigned/deb/dists/*/InRelease unsigned/deb/dists/*/Release.gpg unsigned/rpm/*/repodata/repomd.xml.asc

    cp -a good tampered-meta
    sed -i 's/^Label: lgp$/Label: lgp changed/' tampered-meta/deb/dists/*/Release tampered-meta/deb/dists/*/InRelease
    sed -i 's|<revision>[0-9]*</revision>|<revision>1</revision>|' tampered-meta/rpm/*/repodata/repomd.xml
    for f in deb/dists/stable/Release deb/dists/stable/InRelease rpm/stable/repodata/repomd.xml; do
        ! cmp -s "good/$f" "tampered-meta/$f" || fail "tampered-meta/$f is unchanged"
    done

    # Same size, other bytes: only the hash can tell.
    cp -a good tampered-pkg
    for f in "deb/pool/main/l/lgp/lgp_${STABLE}-1_amd64.deb" "rpm/stable/lgp-${STABLE}-1.x86_64.rpm"; do
        printf 'tampered' | dd of="tampered-pkg/$f" bs=1 seek=$(($(stat -c %s "good/$f") / 2)) conv=notrunc status=none
        if [ "$(stat -c %s "good/$f")" != "$(stat -c %s "tampered-pkg/$f")" ] || cmp -s "good/$f" "tampered-pkg/$f"; then
            fail "tampered-pkg/$f should differ from good/$f in content only"
        fi
    done

    # dnf: the package as nfpm built it (no signature), in metadata signed by the
    # right key.
    cp -a good unsigned-pkg
    cp "/work/pkgs/$STABLE/lgp-${STABLE}-1.x86_64.rpm" unsigned-pkg/rpm/stable/
    rm -r unsigned-pkg/rpm/stable/repodata
    createrepo_c --quiet --no-database --general-compress-type=gz unsigned-pkg/rpm/stable
    gpg --batch --yes --pinentry-mode loopback --passphrase-file "$pass" --local-user "$(fpr good)" \
        --armor --detach-sign --output unsigned-pkg/rpm/stable/repodata/repomd.xml.asc unsigned-pkg/rpm/stable/repodata/repomd.xml

    rm -rf "$GNUPGHOME" "$pass" "$ci" "$ci.pass"
    chown -R "$HOST_UID" /work 2>/dev/null || true
}

# A block of the install guide: from the line matching $1 to the next line matching
# $2, once.
readme_block() {
    local block
    block=$(sed -n "/$1/,/$2/p" /src/docs/install.md)
    [ -n "$block" ] || fail "docs/install.md has no block from /$1/ to /$2/"
    [ "$(grep -c "$1" <<<"$block")" -eq 1 ] || fail "docs/install.md has more than one block from /$1/"
    echo "$block"
}

debian_client() {
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ca-certificates curl >/dev/null
    local sources keyring keyurl out=/tmp/out
    sources=$(readme_block '^Types: deb$' '^Signed-By: ')
    echo "$sources"
    keyring=$(sed -n 's/^Signed-By: //p' <<<"$sources")
    keyurl=$(sed -n "s|^sudo curl -fsSLo $keyring \($PAGES/[^ ]*\)$|\1|p" /src/docs/install.md)
    [ "$keyurl" = "$PAGES/lgp-archive-keyring.gpg" ] || fail "docs/install.md's curl line for $keyring: $keyurl"
    # The install guide's key is the good one, wherever the packages come from.
    curl -fsSLo "$keyring" "${keyurl/$PAGES/$BASE/good}"

    use() {
        sed -e "s|^URIs: $PAGES/|URIs: $BASE/$1/|" -e "s|^Suites: stable$|Suites: $2|" <<<"$sources" \
            >/etc/apt/sources.list.d/lgp.sources
        grep -q "^URIs: $BASE/$1/deb$" /etc/apt/sources.list.d/lgp.sources || fail "docs/install.md's URIs: line"
        rm -f /var/lib/apt/lists/repo*
    }
    # Only lgp's source, so that an error can only be about it.
    update() {
        apt-get update --error-on=any -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/lgp.sources \
            -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 "$@"
    }
    not_installed() {
        ! dpkg -s lgp >/dev/null 2>&1 || fail "lgp got installed"
    }
    refused_update() {
        step "apt refuses $1 ($2)"
        use "$1" stable
        if update >"$out" 2>&1; then
            cat "$out"
            fail "apt-get update accepted $1"
        fi
        grep -E "$2" "$out" || fail "apt-get update failed on $1 without \"$2\": $(cat "$out")"
        candidate=$(apt-cache policy lgp | sed -n 's/^ *Candidate: //p')
        [ -z "$candidate" ] || [ "$candidate" = "(none)" ] || fail "apt offers lgp $candidate from $1"
        not_installed
    }
    refused_update unsigned 'is not signed'
    refused_update tampered-meta 'BADSIG'
    refused_update other-key 'NO_PUBKEY'

    step "apt refuses a changed package"
    use tampered-pkg stable
    update -qq
    if apt-get install -y -q lgp </dev/null >"$out" 2>&1; then
        cat "$out"
        fail "apt-get installed a changed package"
    fi
    grep -E 'Hash Sum mismatch' "$out" || fail "apt-get install failed without a hash error: $(cat "$out")"
    not_installed

    step "apt installs lgp from stable"
    use good stable
    # force: only by-hash URLs, so the by-hash files must be there.
    update -o Acquire::By-Hash=force
    apt-get install -y -q lgp </dev/null
    [ "$(dpkg-query -W -f '${Version}' lgp)" = "$STABLE-1" ] || fail "stable installed $(dpkg-query -W -f '${Version}' lgp)"
    lgp --version

    step "apt upgrades lgp from testing"
    use good testing
    update -o Acquire::By-Hash=force
    apt-get install -y -q lgp </dev/null
    want=$(pkg_version "$LGP_E2E_VERSION")
    [ "$(dpkg-query -W -f '${Version}' lgp)" = "$want-1" ] || fail "testing installed $(dpkg-query -W -f '${Version}' lgp)"
    apt-cache madison lgp | tee "$out"
    grep -q " $STABLE-1 " "$out" || fail "testing does not offer $STABLE any more"
    step "Debian 12 OK"
}

alma_client() {
    local repo out=/tmp/out
    repo=$(readme_block '^\[lgp\]$' '^gpgkey=')
    echo "$repo"
    for want in gpgcheck=1 repo_gpgcheck=1 "baseurl=$PAGES/rpm/stable" "gpgkey=$PAGES/RPM-GPG-KEY-lgp"; do
        grep -qx "$want" <<<"$repo" || fail "docs/install.md's lgp.repo lacks $want"
    done
    use() {
        # The install guide's key is the good one, wherever the packages come from.
        sed -e "s|^baseurl=$PAGES/rpm/stable$|baseurl=$BASE/$1/rpm/$2|" -e "s|^gpgkey=$PAGES/|gpgkey=$BASE/good/|" \
            <<<"$repo" >/etc/yum.repos.d/lgp.repo
        rm -rf /var/cache/dnf/lgp-*
    }
    not_installed() {
        ! rpm -q lgp >/dev/null 2>&1 || fail "lgp got installed"
    }
    refused() {
        step "dnf refuses $1 ($3)"
        use "$1" stable
        if dnf -y "${@:4}" >"$out" 2>&1; then
            cat "$out"
            fail "dnf ${*:4} accepted $1"
        fi
        grep -Ei "$3" "$out" || fail "dnf ${*:4} failed on $1 without \"$3\": $(cat "$out")"
        not_installed
    }
    # Metadata: only lgp's repository, so that an error can only be about it.
    dnf -q makecache >/dev/null
    for site in unsigned tampered-meta other-key; do
        case $site in
            unsigned) why='GPG signature is not available|repomd.xml.asc' ;;
            *) why='repomd.xml GPG signature verification error' ;;
        esac
        refused "$site" stable "$why" --disablerepo='*' --enablerepo=lgp makecache
    done
    refused tampered-pkg stable 'does not match intended download|checksum doesn.t match' install lgp
    refused unsigned-pkg stable 'is not signed|GPG check FAILED' install lgp

    step "dnf installs lgp from stable"
    use good stable
    dnf -y -q install lgp
    [ "$(rpm -q --qf '%{VERSION}-%{RELEASE}' lgp)" = "$STABLE-1" ] || fail "stable installed $(rpm -q lgp)"
    # rpmsign writes a header signature: DSAHEADER for DSA, RSAHEADER for the others.
    sig=$(rpm -q --qf '%|DSAHEADER?{%{DSAHEADER:pgpsig}}:{%|RSAHEADER?{%{RSAHEADER:pgpsig}}:{(none)}|}|' lgp)
    echo "lgp signature: $sig"
    [ "$sig" != "(none)" ] || fail "the installed lgp has no signature"
    rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE} %{SUMMARY}\n'
    lgp --version

    step "dnf upgrades lgp from testing"
    use good testing
    dnf -y -q upgrade lgp
    want=$(pkg_version "$LGP_E2E_VERSION")
    [ "$(rpm -q --qf '%{VERSION}-%{RELEASE}' lgp)" = "$want-1" ] || fail "testing installed $(rpm -q lgp)"
    dnf -q --showduplicates list lgp | tee "$out"
    grep -q " $STABLE-1 " "$out" || fail "testing does not offer $STABLE any more"
    step "AlmaLinux 10 OK"
}

case "${1:-}" in
    --builder) builder ;;
    --debian) debian_client ;;
    --alma) alma_client ;;
    -* | "")
        echo "usage: $0 <lgp binary, x86_64 musl>" >&2
        exit 2
        ;;
    *)
        cd "$(dirname "$0")/../.."
        [ -f "$1" ] || fail "no lgp binary at $1"
        version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
        [ -n "$version" ] || fail "no version in Cargo.toml"
        work=target/repo-e2e
        rm -rf "$work"
        mkdir -p "$work"
        cp "$1" "$work/lgp"
        host_path() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }); }
        src=$(host_path .)
        site=$(host_path "$work")
        id="lgp-repo-e2e-$$"
        trap 'docker rm -f "$id-web" >/dev/null 2>&1 || true; docker network rm "$id" >/dev/null 2>&1 || true' EXIT
        env=(-e "LGP_E2E_VERSION=$version" -e "LGP_E2E_KEY=${LGP_E2E_KEY:-rsa4096}")
        docker run --rm "${env[@]}" -e "HOST_UID=$(id -u)" -v "$src:/src:ro" -v "$site:/work" \
            ubuntu:24.04 bash /src/packaging/repo/e2e-test.sh --builder
        docker network create "$id" >/dev/null
        docker run -d --name "$id-web" --network "$id" --network-alias repo -v "$site/site:/srv:ro" \
            busybox:1.37 httpd -f -p 8080 -h /srv >/dev/null
        docker run --rm "${env[@]}" --network "$id" -v "$src:/src:ro" debian:12 bash /src/packaging/repo/e2e-test.sh --debian
        docker run --rm "${env[@]}" --network "$id" -v "$src:/src:ro" almalinux:10 bash /src/packaging/repo/e2e-test.sh --alma
        step "OK"
        ;;
esac
