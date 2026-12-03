# PQSec-DDS

PQSec-DDS is a multi-DDS project for experimenting with post-quantum and
hybrid authentication through the DDS Security Authentication SPI.

## Reference implementation

`main` is the maintained development reference. The PKI-DH implementation was
introduced on [`pkidh-mlkem`](https://github.com/qursa-uc3m/pqsec-dds/tree/pkidh-mlkem).
It replaces the earlier experimental protocol 1.1. The tested environment uses
OpenSSL 3.6; Cyclone retains its OpenSSL 3.5 minimum, while the OpenDDS adapter
requires 3.6 or newer. Existing protocol 1.1 peers are not wire-compatible with
this version.

Both adapters support ML-KEM-768, ML-KEM-1024 and X25519MLKEM768, with pure
ML-DSA-65, pure ML-DSA-87 or ECDSA P-256 identities. The DDS hash and traffic-key
schedule remains unchanged. This is a research implementation, not a claim of
CNSA 2.0 compliance. The hybrid DDS composition still needs computational
analysis beyond its symbolic model.

## Repository layout

```text
pqsec-dds/
  protocol/                 Shared experimental wire-protocol documents
  formal/                   Tamarin model of the PKI-DH handshake
  core/                     Future DDS-neutral OpenSSL core
  adapters/
    cyclonedds/             External CycloneDDS authentication plugin
    opendds/                External OpenDDS authentication plugin
  tests/
    vectors/                Shared protocol-vector area
    interoperability/       CycloneDDS against OpenDDS
```

The adapters are separate because CycloneDDS exposes a C plugin ABI while
OpenDDS exposes IDL-generated C++ interfaces and an ACE service loader.  They
can eventually share algorithms, transcript construction, protocol documents,
and test vectors, but they cannot share one plugin binary.

## Adapters

### CycloneDDS

The implementation has been cleaned up and retained at
[adapters/cyclonedds](adapters/cyclonedds/README.md). Cryptographic operations
use OpenSSL EVP and its default provider only. Neither adapter uses liboqs or
oqs-provider.

```sh
cd adapters/cyclonedds
./scripts/build_cyclonedds.sh
./scripts/build_plugin.sh
```

### OpenDDS

The experimental OpenDDS adapter is documented in
[adapters/opendds](adapters/opendds/README.md). It requires the pinned OpenDDS
fork and pure ML-DSA helper patch documented in [dependencies](dependencies/README.md). The previously documented
`security-1.2-algorithms` branch is not available on the public remote.

```sh
cmake -S adapters/opendds -B adapters/opendds/build \
  -DOPENDDS_ROOT=/path/to/OpenDDS \
  -DOPENSSL_ROOT_DIR=/path/to/openssl-3.6
cmake --build adapters/opendds/build -j
ctest --test-dir adapters/opendds/build --output-on-failure
```

## Shared work

Both adapters implement [DDS:Auth:PKI-DH with ML-KEM and
ML-DSA](protocol/pkidh-mlkem.md) and test against the same byte-for-byte
[vectors](tests/vectors).  Each still has its
own crypto wrapper and transcript code; moving those into `core/` is future
work. The [interoperability harness](tests/interoperability) covers both vendors
and handshake roles. Its documented dependency and discovery limitations apply;
current vendor-range discovery identifiers do not provide cross-vendor DDS 1.2
negotiation.

## License

See [LICENSE.txt](LICENSE.txt).
