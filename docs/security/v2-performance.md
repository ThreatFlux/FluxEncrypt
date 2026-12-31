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

## Encoded sizes

The sizes below are for one recipient and the default 64 KiB chunk size. To
reproduce them, run
`cargo test --locked -p fluxencrypt --release --test v2_format_metrics -- --nocapture`.

| Plaintext | RSA-4096 v1 | P-256+ML-KEM-768 v2 | P-384+ML-KEM-1024 v2 |
| --- | ---: | ---: | ---: |
| Empty blob | 540 B | 2,565 B | 3,493 B |
| 64 KiB blob | 66,076 B | 68,130 B | 69,058 B |
| 512 KiB blob | 524,828 B | 527,085 B | 528,013 B |
| 1 MiB stream | 1,057,280 B | 1,051,605 B | 1,052,533 B |

The v2 header adds cost to small blobs. The stream format wraps the DEK once
per segment, so its 1 MiB stream is smaller than the legacy RSA stream, which
wraps a key for every chunk.
