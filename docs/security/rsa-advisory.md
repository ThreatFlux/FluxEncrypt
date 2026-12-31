# RSA private operations

[RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) (CVE-2023-49092, the Marvin attack) describes a timing side channel in RustCrypto's RSA private operations. The advisory lists `rsa >= 0.10.0` as patched. The workspace depends on `rsa` 0.10 and additionally performs its private RSA operation in AWS-LC.

## What FluxEncrypt does

`RsaOaepCipher::decrypt`, which hybrid decryption, the async crate and the CLI all reach, exports the private key to a temporary PKCS#8 document and decrypts with **aws-lc-rs**. The parameters are **OAEP SHA-512 / MGF1 SHA-512** with an empty label. The PKCS#8 document and the temporary plaintext buffer zeroize on drop. Backend failures for a ciphertext of the right length all return the same error; a wrong ciphertext length returns an input error.

RustCrypto `rsa` still provides key generation, key codecs and public encryption. Key generation accepts 2048, 3072 and 4096 bits. AWS-LC accepts standard private keys of 2048 to 8192 bits; an imported key outside its range returns the generic error and never falls back to RustCrypto. FluxEncrypt implements no RSA signing.

The backend adds a native dependency: a C compiler is needed, and CMake on targets that `aws-lc-sys` cannot build directly. The Dockerfiles install these tools.

## What it does not cover

**Raw key accessor:** `PrivateKey::inner()` exposes `&rsa::RsaPrivateKey` for API compatibility. Private operations called on that key run in RustCrypto, not AWS-LC, and their security review belongs to the caller.

**Earlier releases:** releases that carry `rsa 0.9` remain affected wherever a consumer uses its private operations.

**Compatibility harness:** `compat/legacy-0-5` pins the published `fluxencrypt 0.5.0`, which resolves the vulnerable `rsa 0.9.10` in that harness's own lockfile. Its fixed-ciphertext `SymmetricCipher` test does not call RSA private operations. It must keep that dependency to test stored-secret interoperability.

## How it is checked

The audit and deny checks cover the workspace dependency graph and have no exception for this advisory. `scripts/check-rsa-scope.py` rejects the former RustCrypto private call chain and private-operation imports. It is a regression guard, not an exhaustive call-graph or constant-time proof.

Unit tests cover cross-backend OAEP SHA-512 encryption and decryption, rejection of SHA-256 ciphertexts, and uniform errors for malformed ciphertexts. They establish compatibility, not the absence of side channels; that rests on the AWS-LC implementation.

References: [AWS-LC RSA API](https://aws.github.io/aws-lc/rsa.h.html), [aws-lc-rs private decryption key API](https://docs.rs/aws-lc-rs/latest/aws_lc_rs/rsa/struct.PrivateDecryptingKey.html).
