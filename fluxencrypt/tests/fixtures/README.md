# Pinned HPKE working-group vectors

The four `hpke-*.json` files are minimal extracts from
[`hpkewg/hpke-pq/test-vectors.json` at `6433c8fce0b8b749dfc86c1095081a88698ccfab`](https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json).
The full upstream JSON has SHA-256
`35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`.
Each extract retains the Base-mode recipient seed/public key, encapsulation,
application context, and the first two ordered AAD/ciphertext/plaintext records.
The 768+P-256 and 1024+P-384 extracts came from the qualification work in
[PR #67](https://github.com/ThreatFlux/FluxEncrypt/pull/67). The pure
ML-KEM-1024 and ML-KEM-512 extracts add published standalone receiver tuples.

| Fixture | KEM ID | KDF ID | AEAD ID | SHA-256 |
| --- | --- | --- | --- | --- |
| `hpke-mlkem768-p256.json` | `0x0050` | `0x0010` | `0x0002` | `5734ddf7ea9440b1a5ae6231a44451b44c213a413c8874680d9a52b0018c94e0` |
| `hpke-mlkem1024-p384.json` | `0x0051` | `0x0002` | `0x0002` | `db5a5d28ae89320f9c06e7c0fee0e452c996ed176beb89d4efe080345a6bcde8` |
| `hpke-mlkem1024.json` | `0x0042` | `0x0002` | `0x0002` | `9575f7ddb7c968a5a35622cd50de4cfce0e59caef45156da16d730a30696023e` |
| `hpke-mlkem512.json` | `0x0040` | `0x0001` | `0x0001` | `bc98ada6a168ee2cc0611608fb1083520ee75622348937fb094ff349c9399a37` |

The pure ML-KEM-1024 tuple uses the same HKDF-SHA384 and AES-256-GCM combination
as FluxEncrypt's explicit high-assurance PQ suite. The ML-KEM-512 published tuple
uses AES-128-GCM. FluxEncrypt's v2 data and
DEK wrapping policy uses AES-256-GCM; the test verifies KEM/HPKE receiver
interoperability against the published tuple, while end-to-end tests verify
the product envelope separately.
