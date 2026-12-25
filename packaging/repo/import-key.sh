#!/bin/sh
# Imports the repository signing key from the environment into a new keyring and
# prints its fingerprint, for packaging/repo/build.sh:
#
#   KEY=<armored secret key> PASSPHRASE=<its passphrase> \
#     packaging/repo/import-key.sh <new GNUPGHOME> <passphrase file>
#
# KEY and PASSPHRASE are the secrets LGP_REPO_GPG_PRIVATE_KEY and
# LGP_REPO_GPG_PASSPHRASE (docs/maintainers.md). The passphrase is written to
# <passphrase file> (mode 0600) for LGP_REPO_GPG_PASSPHRASE_FILE. KEY must hold
# exactly one secret key.
set -eu

if [ $# -ne 2 ]; then
    echo "usage: KEY=... PASSPHRASE=... $0 <new GNUPGHOME> <passphrase file>" >&2
    exit 2
fi
fail() {
    echo "$0: $*" >&2
    exit 1
}
[ -n "${KEY:-}" ] || fail "KEY is empty"
[ -n "${PASSPHRASE:-}" ] || fail "PASSPHRASE is empty"
[ ! -e "$1" ] || fail "$1 already exists"
GNUPGHOME=$1
export GNUPGHOME
mkdir -m 0700 "$GNUPGHOME"
printf '%s\n' "$KEY" | gpg --batch --quiet --import 2>/dev/null || fail "KEY is not an OpenPGP key gpg can import"
(umask 077 && printf '%s' "$PASSPHRASE" >"$2")
fprs=$(gpg --batch --with-colons --list-secret-keys |
    awk -F: '$1 == "sec" { sec = 1; next } sec && $1 == "fpr" { print $10; sec = 0 }')
[ "$(printf '%s\n' "$fprs" | grep -c .)" -eq 1 ] || fail "KEY must hold exactly one secret key, not: ${fprs:-none}"
# The passphrase must open it: sign something now rather than fail halfway through.
echo test | gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$2" --local-user "$fprs" \
    --detach-sign >/dev/null 2>&1 || {
    # gpg refuses to sign with an expired or revoked key too, whatever the passphrase.
    case "$(gpg --batch --with-colons --list-secret-keys "$fprs" | awk -F: '$1 == "sec" { print $2; exit }')" in
        e) fail "the key $fprs has expired: renew it (docs/maintainers.md, \"Renewing\")" ;;
        r) fail "the key $fprs is revoked: replace it (docs/maintainers.md, \"Replacing it\")" ;;
    esac
    fail "PASSPHRASE does not unlock the key $fprs"
}
echo "$fprs"
