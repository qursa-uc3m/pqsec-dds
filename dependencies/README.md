# Reproducible OpenDDS dependency

The adapter depends on external security-plugin loading and the experimental
DDS Security 1.2 interface in [fj-blanco/OpenDDS](https://github.com/fj-blanco/OpenDDS).
Use `feature/dds-security-1.2` at
`ca393b58b5c6c6feec7d2f71d041a0988920bfe5`, then apply
[opendds-pure-mldsa.patch](opendds-pure-mldsa.patch). The patch adds pure,
one-shot ML-DSA-65/87 transcript signatures and certificate-key recognition;
classical signature paths retain their existing behavior. It makes the formerly
missing helper prerequisite reviewable and reproducible.

```sh
git clone https://github.com/fj-blanco/OpenDDS.git OpenDDS
cd OpenDDS
git checkout -b pqsec-dependency ca393b58b5c6c6feec7d2f71d041a0988920bfe5
git apply /absolute/path/to/pqsec-dds/dependencies/opendds-pure-mldsa.patch
./configure --security --openssl=/path/to/shared-openssl-3.6 --no-tests
make -j4
```

OpenDDS also requires its normal build dependencies, including Xerces headers
for security. Both OpenDDS and the adapter must load the same shared libcrypto.
Installing headers alone does not provide a PQ-capable runtime. Use a fresh
CMake build directory when changing an OpenSSL prefix.

The public branch previously named `security-1.2-algorithms` is unavailable.
Do not substitute an arbitrary OpenDDS release: the Authentication SPI and
external loader are dependencies, not runtime options.

Cross-vendor application tests have additional requirements listed in
[the interoperability README](../tests/interoperability/README.md), including
fragmentation/payload-padding fixes and the provisional discovery identifiers.
The pure ML-DSA helper patch does not resolve those separate limitations.
