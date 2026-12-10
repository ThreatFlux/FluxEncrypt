# V2 format size and file/stream throughput

The CI `Benchmark` job runs the existing Criterion suite with paired 1 MiB
stream and file comparisons: v1 RSA-4096 versus v2 P-256+ML-KEM-768. It also runs
`v2_format_metrics` and uploads both raw outputs in the
`v2-format-and-throughput` artifact. These report actual envelope sizes and
same-host throughput instead of asserting that one format is always smaller
or faster.

The file comparison uses the same 1 MiB plaintext for both profiles. Each
encryption benchmark writes a complete ciphertext file; each decryption
benchmark reads a ciphertext prepared with its matching profile. Timed
iterations include file opening, writes, and final publication. Each iteration
removes the previous output first, so filesystem behavior is part of
the measured end-to-end path. To run only this comparison locally, use
`cargo bench --locked -p fluxencrypt --bench encryption_benchmarks -- file_1mib_v1_vs_v2 --output-format bencher`.

## Local candidate measurement

The following sample was measured on Windows x86_64 with Rust 1.100.1 and an
AMD Ryzen 9 9950X3D2 16-Core Processor, from the v2 candidate based on main
`36918516dd8bb5e5fb0c6507b0db57d4c369da77`. The worktree had uncommitted
v2 changes. The command was
`cargo bench --locked -p fluxencrypt --bench encryption_benchmarks -- stream_1mib_v1_vs_v2 --output-format bencher`.

| 1 MiB stream path | Time per iteration | Approximate throughput |
| --- | ---: | ---: |
| RSA-4096 v1 encrypt | 3.700 ms | 270 MiB/s |
| P-256+ML-KEM-768 v2 encrypt | 0.885 ms | 1,131 MiB/s |
| RSA-4096 v1 decrypt | 54.691 ms | 18.3 MiB/s |
| P-256+ML-KEM-768 v2 decrypt | 0.947 ms | 1,056 MiB/s |

These are one machine's **stream** measurements, not guaranteed throughput or
file measurements. Criterion
warned that its original 3-second target could not complete ten samples for
the RSA decrypt case; the checked-in benchmark now uses an 8-second target.
Use the exact-head hosted artifact for the release comparison.

The release-profile command
`cargo test --locked -p fluxencrypt --release --test v2_format_metrics -- --nocapture`
reported these encoded sizes:

| Plaintext | RSA-4096 v1 | P-256+ML-KEM-768 v2 | P-384+ML-KEM-1024 v2 |
| --- | ---: | ---: | ---: |
| Empty blob | 540 B | 2,565 B | 3,493 B |
| 64 KiB blob | 66,076 B | 68,130 B | 69,058 B |
| 512 KiB blob | 524,828 B | 527,085 B | 528,013 B |
| 1 MiB stream | 1,057,280 B | 1,051,605 B | 1,052,533 B |

The v2 header adds cost to small blobs. The stream format wraps the DEK once
per segment, which reduced total bytes in the 1 MiB comparison with the
legacy per-chunk RSA stream path.
