# Hybrid HPKE qualification for FluxEncrypt v2

Issue [#54](https://github.com/ThreatFlux/FluxEncrypt/issues/54) requires interoperable hybrid recipient encryption and a security review before changing defaults. This first increment qualifies a candidate provider in hosted tests. The `hpke` crate is pinned as a development dependency, so it is outside the production dependency graph.

The tests exercise the following HPKE Base mode combinations with AES-256-GCM (`0x0002`).

| KEM | KEM ID | KDF in the fixture |
| --- | --- | --- |
| ML-KEM-768 + P-256 | `0x0050` | SHAKE128 (`0x0010`) |
| ML-KEM-1024 + P-384 | `0x0051` | HKDF-SHA384 (`0x0002`) |

The two JSON fixtures contain public test input from the HPKE working group's [pinned vector revision](https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json). For each tuple the test derives the recipient public key, opens the first two ciphertext records in sequence, and checks that a different application context cannot open the first record. The fixtures retain only the inputs used by these checks.

The provider documents the HPKE post-quantum draft revisions behind this release. The [working-group draft](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05) and [IANA registry](https://www.iana.org/assignments/hpke) provide the KEM context. The tests qualify receiver interoperability for these exact tuples. Pending review covers the provider's side-channel behavior, sender interoperability, draft revision compatibility, private key lifecycle, and the complete FluxEncrypt wire format.

The v2 format needs one independent HPKE wrap per recipient and segment, using a fresh random data-encryption key for that segment. The reviewed application context needs to bind the suite, recipient, segment, and canonical header. The body needs bounded AES-256-GCM records with authenticated indices and an authenticated terminal record. File publication must wait for complete authentication. Writer identity and whole-segment replay protection require an external authenticated sequence or manifest.

Remaining work includes the two standalone curves, standalone ML-KEM profiles, the versioned recipient bundles and envelope, the file, stream, blob, CLI and async entry points, legacy compatibility, and throughput measurements. The candidate dependency currently exposes ML-KEM-768 and ML-KEM-1024 and needs a separate provider evaluation for ML-KEM-512.
