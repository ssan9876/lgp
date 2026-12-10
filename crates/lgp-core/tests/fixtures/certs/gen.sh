#!/bin/bash
# Makes the throwaway certificate fixtures of the trusted-roots tests (OpenSSL 3.4+ for -not_after).
# Nothing here is a real CA: the keys are thrown away.
set -euo pipefail
OUT=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
cd "$W"
mkdir -p "$OUT"

cat > ca.ext <<'EOF'
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
cat > leaf.ext <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:web.corp.example.com
EOF

# Root CA, valid for 100 years.
openssl req -new -newkey rsa:2048 -nodes -keyout ca.key -subj "/O=example/CN=lgp test root CA" -out ca.csr 2>/dev/null
openssl x509 -req -in ca.csr -signkey ca.key -days 36500 -extfile ca.ext -outform DER -out "$OUT/root-ca.der"

# A second root CA (the enterprise root of the AD tests).
openssl req -new -newkey rsa:2048 -nodes -keyout ent.key -subj "/O=example/CN=lgp test enterprise CA" -out ent.csr 2>/dev/null
openssl x509 -req -in ent.csr -signkey ent.key -days 36500 -extfile ca.ext -outform DER -out "$OUT/enterprise-ca.der"

# A leaf (not a CA), signed by the root.
openssl req -new -newkey rsa:2048 -nodes -keyout leaf.key -subj "/O=example/CN=web.corp.example.com" -out leaf.csr 2>/dev/null
openssl x509 -req -in leaf.csr -CA <(openssl x509 -inform DER -in "$OUT/root-ca.der") -CAkey ca.key -days 36500 -extfile leaf.ext -outform DER -out "$OUT/leaf.der"

# A CA that expired in 2021.
openssl req -new -newkey rsa:2048 -nodes -keyout old.key -subj "/O=example/CN=lgp test expired CA" -out old.csr 2>/dev/null
openssl x509 -req -in old.csr -signkey old.key -not_before 20200101000000Z -not_after 20210101000000Z -extfile ca.ext -outform DER -out "$OUT/expired-ca.der"

# A CA that is not valid before 2099.
openssl req -new -newkey rsa:2048 -nodes -keyout fut.key -subj "/O=example/CN=lgp test future CA" -out fut.csr 2>/dev/null
openssl x509 -req -in fut.csr -signkey fut.key -not_before 20990101000000Z -not_after 21990101000000Z -extfile ca.ext -outform DER -out "$OUT/future-ca.der"

# A self-signed certificate without extensions (no basicConstraints).
openssl req -new -newkey rsa:2048 -nodes -keyout v1.key -subj "/O=example/CN=lgp test no extensions" -out v1.csr 2>/dev/null
openssl x509 -req -in v1.csr -signkey v1.key -days 36500 -outform DER -out "$OUT/no-extensions.der"


# GPMC-style Registry.pol with the root CA under Public Key Policies > Trusted Root Certification Authorities.
python3 - "$OUT" <<'EOF'
import hashlib, struct, sys
out = sys.argv[1]
der = open(f"{out}/root-ca.der", "rb").read()
thumb = hashlib.sha1(der).hexdigest().upper()

def prop(pid, data):
    return struct.pack("<III", pid, 1, len(data)) + data

# Serialized certificate store element: properties, the certificate (32) last.
blob = (prop(3, hashlib.sha1(der).digest())          # CERT_SHA1_HASH_PROP_ID
        + prop(4, hashlib.md5(der).digest())          # CERT_MD5_HASH_PROP_ID
        + prop(20, hashlib.sha1(b"key-id").digest())  # CERT_KEY_IDENTIFIER_PROP_ID
        + prop(15, hashlib.md5(b"sig").digest())      # CERT_SIGNATURE_HASH_PROP_ID
        + prop(32, der))                              # CERT_CERT_PROP_ID
open(f"{out}/root-ca.blob", "wb").write(blob)

# The same root with GPMC's "Certificate purposes": property 9 ("Enable only the
# following purposes": Client Authentication) or 122 (that purpose disabled).
client_auth = bytes.fromhex("300a06082b06010505070302")  # SEQUENCE OF OID 1.3.6.1.5.5.7.3.2
base = prop(3, hashlib.sha1(der).digest()) + prop(20, hashlib.sha1(b"key-id").digest())
open(f"{out}/root-ca-eku.blob", "wb").write(base + prop(9, client_auth) + prop(32, der))
open(f"{out}/root-ca-disallowed.blob", "wb").write(base + prop(122, client_auth) + prop(32, der))

def u16(s):
    return (s + "\0").encode("utf-16-le")

def entry(key, name, typ, data):
    semi = ";".encode("utf-16-le")
    return ("[".encode("utf-16-le") + u16(key) + semi + u16(name) + semi + struct.pack("<I", typ) + semi
            + struct.pack("<I", len(data)) + semi + data + "]".encode("utf-16-le"))

base = r"Software\Policies\Microsoft\SystemCertificates\Root"
pol = b"PReg" + struct.pack("<I", 1)
pol += entry(base + r"\Certificates", "", 0, b"")
pol += entry(base + r"\CRLs", "", 0, b"")
pol += entry(base + r"\CTLs", "", 0, b"")
pol += entry(base + "\\Certificates\\" + thumb, "Blob", 3, blob)
open(f"{out}/Registry.pol", "wb").write(pol)
print("thumbprint", thumb)
EOF
rm -rf "$W"
