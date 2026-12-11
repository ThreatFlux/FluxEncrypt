# Pinned external HPKE vectors

The five PQ and hybrid `hpke-*.json` files are minimal extracts from
[`hpkewg/hpke-pq/test-vectors.json` at `6433c8fce0b8b749dfc86c1095081a88698ccfab`](https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json).
The full upstream JSON has SHA-256
`35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`.

The P-256 extract comes from the [RFC 9180 referenced JSON at
`5f503c564da00b0687b3de75f1dfbdfc4079ad31`](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json)
(full JSON SHA-256 `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`).
RFC 9180 has no P-384 vector. The P-384 extract comes from the [independently
generated IronCrypto vector at `4c031c34e814ec2a834b3b471a191438c75b8985`](https://github.com/nervosys/IronCrypto/blob/4c031c34e814ec2a834b3b471a191438c75b8985/testvectors/hpke-p384.json)
(full JSON SHA-256 `1400f9389dd4f656039e6a06bc26535874f8fb42675d932e5578bd88e502a7e4`).
Its generator was qualified against the RFC P-256/P-521 vectors and a separate
pyca/cryptography HPKE implementation; it is an external interoperability
vector, not a standard or draft vector.

Each extract retains the Base-mode recipient seed/public key, encapsulation,
application context, and the first two ordered AAD/ciphertext/plaintext records.
The 768+P-256 and 1024+P-384 extracts came from the qualification work in
[PR #67](https://github.com/ThreatFlux/FluxEncrypt/pull/67). The standalone
ML-KEM extracts add published receiver tuples for all three
parameter sets.

| Fixture | KEM ID | KDF ID | AEAD ID | SHA-256 |
| --- | --- | --- | --- | --- |
| `hpke-mlkem768-p256.json` | `0x0050` | `0x0010` | `0x0002` | `5734ddf7ea9440b1a5ae6231a44451b44c213a413c8874680d9a52b0018c94e0` |
| `hpke-mlkem1024-p384.json` | `0x0051` | `0x0002` | `0x0002` | `db5a5d28ae89320f9c06e7c0fee0e452c996ed176beb89d4efe080345a6bcde8` |
| `hpke-mlkem1024.json` | `0x0042` | `0x0002` | `0x0002` | `9575f7ddb7c968a5a35622cd50de4cfce0e59caef45156da16d730a30696023e` |
| `hpke-mlkem512.json` | `0x0040` | `0x0001` | `0x0001` | `bc98ada6a168ee2cc0611608fb1083520ee75622348937fb094ff349c9399a37` |
| `hpke-mlkem768.json` | `0x0041` | `0x0001` | `0x0001` | `6d2c8f014a6e792f0a40c010fd0d2dbb00b7ee3a5091adbaa1f60ceb161b0e70` |
| `hpke-p256.json` | `0x0010` | `0x0001` | `0x0002` | `4df28f75d3392a4989f304fd22756695791dcdef461ced490ee79ae23e5eb2d5` |
| `hpke-p384.json` | `0x0011` | `0x0002` | `0x0002` | `70c9f5f77cca5b5549466a305e57048afbe94a7a1b225b80caccd4ed54c4a10e` |

The pure ML-KEM-1024 tuple uses the same HKDF-SHA384 and AES-256-GCM combination
as FluxEncrypt's explicit high-assurance PQ suite. The published ML-KEM-512 and
ML-KEM-768 tuples use HKDF-SHA256 and AES-128-GCM. FluxEncrypt's v2 DEK wrapping
uses AES-256-GCM, and its ML-KEM-768 tuple uses SHAKE128. Their receiver tests
qualify the KEM/HPKE provider against the published tuples; separate end-to-end
tests verify each product suite and the assembled envelope. These vectors do
not constitute an independent protocol or side-channel review.
