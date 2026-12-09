# Pinned HPKE working-group vectors

The three `hpke-*.json` files are minimal extracts from
[`hpkewg/hpke-pq/test-vectors.json` at `6433c8fce0b8b749dfc86c1095081a88698ccfab`](https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json).
The full upstream JSON has SHA-256
`35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`.
Each extract retains the Base-mode recipient seed/public key, encapsulation,
application context, and the first two ordered AAD/ciphertext/plaintext records.
The 768+P-256 and 1024+P-384 extracts came from the qualification work in
[PR #67](https://github.com/ThreatFlux/FluxEncrypt/pull/67). The ML-KEM-512
extract adds the published standalone receiver tuple.

| Fixture | KEM ID | KDF ID | AEAD ID | SHA-256 |
| --- | --- | --- | --- | --- |
| `hpke-mlkem768-p256.json` | `0x0050` | `0x0010` | `0x0002` | `080b2f2aea19b8ada7cfdd8ac98f0c162d8cbf3a5815fc2c1411d08c` |
| `hpke-mlkem1024-p384.json` | `0x0051` | `0x0002` | `0x0002` | `f5df483205ed8bcb3409b6c3b1d8add4815c98fb2fdd2ddd87b296a0a3373de2` |
| `hpke-mlkem512.json` | `0x0040` | `0x0001` | `0x0001` | `1a50567145b1b1cab49adb8138d557e4b8898edaab2373c9a532b5e63f639571` |

The ML-KEM-512 published tuple uses AES-128-GCM. FluxEncrypt's v2 data and
DEK wrapping policy uses AES-256-GCM; the test verifies KEM/HPKE receiver
interoperability against the published tuple, while end-to-end tests verify
the product envelope separately.
