# v2 macOS ACL static-analysis audit

This records the source review of the ten high-severity Codacy alerts added by
[PR #68](https://github.com/ThreatFlux/FluxEncrypt/pull/68) at
`86b45cd1ec49da339ce0bac246cd35b72919fc8a`. The detector correctly finds
eight macOS `unsafe` calls and two process APIs in test code. The review found
no uncontrolled pointer, unbounded buffer, missing ACL cleanup call, or production process
execution at these sites. Keep the security rule and quality gate enabled;
each alert needs its own audited disposition in Codacy.

| Source | Calls | Audit result |
| --- | --- | --- |
| `fluxencrypt-cli/src/commands/keygen/v2_publication/access.rs:227-228` | `fcopyfile`, `copyfile_state_free` | Both file descriptors stay open. The state is allocated once, used during the copy, and its free function is called once even when copying fails. The copy result is returned; the state-free result is checked after a successful copy. `SECURITY` copies POSIX metadata and ACLs without replacing the staged public-key bytes. The source and destination metadata and serialized ACLs are compared before publication. |
| `fluxencrypt-cli/src/commands/keygen/v2_publication/access.rs:271,277,291,303` | `acl_free`, `acl_get_fd_np`, `acl_size`, `acl_copy_ext` | The opened file descriptor stays live. A non-null ACL has one owner, and `acl_free` is called once on every path; its result is ignored in `Drop`. Negative sizes fail, serialization is capped at 64 KiB, the buffer has the requested size, and a short or failed write is rejected. |
| `fluxencrypt/src/secure_temp/macos.rs:38,52` | `acl_get_fd_np`, `acl_free` | The opened directory or file descriptor stays live for the query. The returned ACL is freed exactly once and the result is checked. An extended ACL or unexpected query error prevents secret staging. |
| `fluxencrypt-cli/src/commands/keygen/v2_publication/unix/tests.rs:122` | `current_exe` | This is a `#[cfg(test)]` child test that re-executes its own test binary with a fixed test name. It is absent from production builds. |
| `fluxencrypt-cli/src/commands/keygen/v2_publication/unix_tests.rs:8` | `args_os` | This is a `#[cfg(test)]` child test. It canonicalizes its own executable path and uses a fixed test name and marker, not untrusted command input. |

The [macOS CI job](../../.github/workflows/ci.yml) exercises public-key ACL
preservation and inherited-ACE rejection during rotation. Its private-staging
tests reject an ACL-bearing parent before creating a secret file and check
that a new tempfile remains ACL-free through persistence. The implementation
also checks the opened staging inode before returning it; these tests do not
inject an ACL between tempfile creation and that check. The Unix test suite
exercises both child-process fixtures.
These tests complement the pointer and ownership review; they do not prove the
absence of all platform or protocol defects.

References: [Apple `fcopyfile(3)`](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/fcopyfile.3.html),
[Apple `acl_get_fd_np(3)`](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/acl_get_fd_np.3.html),
[Apple `acl_free(3)`](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/acl_free.3.html),
and [macOS `acl_copy_ext(3)`](https://man.freebsd.org/cgi/man.cgi?manpath=macOS+26.7&query=acl_copy_ext&sektion=3).

This is a static-analysis disposition record. The independent protocol,
combiner, and side-channel review required by
[issue #54](https://github.com/ThreatFlux/FluxEncrypt/issues/54) remains open.
