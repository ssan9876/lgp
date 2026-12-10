# Certificate fixtures

Throwaway certificates for the trusted-roots tests, made by `gen.sh` (OpenSSL 3.4 or later). None of
them is a real CA; their keys were not kept.

| File | What it is | SHA-1 |
|---|---|---|
| `root-ca.der` | CN=lgp test root CA, O=example; CA:TRUE, valid 100 years | d2e812a002271d93eacdc530272f3d46bac11c96 |
| `enterprise-ca.der` | CN=lgp test enterprise CA, O=example; CA:TRUE (the AD tests' enterprise root) | df7a5e2287ad2bee0cfec3b2cfc6b0380a9a69c5 |
| `leaf.der` | CN=web.corp.example.com, signed by the root; CA:FALSE | 92e567adeafd3965f8412075141c964cea1dc0fb |
| `expired-ca.der` | CN=lgp test expired CA; CA:TRUE, expired 2021-01-01 | 4298442caab82428e16f8dd7c777cb971d82927e |
| `future-ca.der` | CN=lgp test future CA; CA:TRUE, not valid before 2099-01-01 | 75470f33297010b13e020d31f970d738eb61e0a2 |
| `no-extensions.der` | CN=lgp test no extensions; self-signed, no basicConstraints | 05679515472f51acf00e7fa794806a67cbbf670e |
| `root-ca.blob` | `root-ca.der` as a serialized certificate store element: properties 3, 4, 20, 15, then 32 (the certificate) | |
| `root-ca-eku.blob` | `root-ca.der` with properties 3, 20, 9 ("Enable only the following purposes": Client Authentication), 32 | |
| `root-ca-disallowed.blob` | the same with property 122 (Client Authentication disabled) instead of 9 | |
| `Registry.pol` | GPMC-style Public Key Policies > Trusted Root Certification Authorities with `root-ca.blob` under `Root\Certificates\D2E8...1C96`, value `Blob`, plus the `Certificates`, `CRLs` and `CTLs` key markers | |

Running `gen.sh` again makes new keys, so new thumbprints: update the tests that name them.

Still to capture in the lab: a `Registry.pol` that GPMC itself saved after importing a self-made test CA
into a GPO (never a real CA), to compare with the one built here.
