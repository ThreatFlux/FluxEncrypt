window.BENCHMARK_DATA = {
  "lastUpdate": 1797474154775,
  "repoUrl": "https://github.com/ThreatFlux/FluxEncrypt",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "email": "admin@threatflux.ai",
            "name": "vtriple",
            "username": "vtriple"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "123a7299d90b3f3139e26eb69dc5e60cfd870819",
          "message": "Merge pull request #77 from ThreatFlux/chore/deps-consolidated\n\nci(deps): bump pinned workflow actions",
          "timestamp": "2026-12-16T21:04:00-05:00",
          "tree_id": "03d3f3fcb151d4adcceb07de00aa1d4115acf3a6",
          "url": "https://github.com/ThreatFlux/FluxEncrypt/commit/123a7299d90b3f3139e26eb69dc5e60cfd870819"
        },
        "date": 1797474154301,
        "tool": "cargo",
        "benches": [
          {
            "name": "key_generation/rsa/2048",
            "value": 59868605,
            "range": "± 35772257",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/3072",
            "value": 223370253,
            "range": "± 181359069",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/4096",
            "value": 672916550,
            "range": "± 585510589",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/1024",
            "value": 74285,
            "range": "± 629",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/8192",
            "value": 75915,
            "range": "± 465",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/65536",
            "value": 86477,
            "range": "± 3430",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/524288",
            "value": 191326,
            "range": "± 3969",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/1024",
            "value": 1243854,
            "range": "± 18108",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/8192",
            "value": 1245031,
            "range": "± 19565",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/65536",
            "value": 1256696,
            "range": "± 9955",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/524288",
            "value": 1355362,
            "range": "± 14106",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes128Gcm",
            "value": 75586,
            "range": "± 2137",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes256Gcm",
            "value": 75588,
            "range": "± 2461",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/default",
            "value": 75703,
            "range": "± 779",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/small_chunks",
            "value": 75615,
            "range": "± 1127",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/large_chunks",
            "value": 75655,
            "range": "± 166",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/no_hw_accel",
            "value": 75742,
            "range": "± 2057",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/1024",
            "value": 968,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/1024",
            "value": 995,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/1024",
            "value": 430,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/1024",
            "value": 458,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/8192",
            "value": 1924,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/8192",
            "value": 2070,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/8192",
            "value": 1471,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/8192",
            "value": 1616,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/65536",
            "value": 10227,
            "range": "± 52",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/65536",
            "value": 11302,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/65536",
            "value": 10722,
            "range": "± 149",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/65536",
            "value": 11851,
            "range": "± 89",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/524288",
            "value": 82500,
            "range": "± 611",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/524288",
            "value": 101905,
            "range": "± 2713",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/524288",
            "value": 98196,
            "range": "± 3386",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/524288",
            "value": 105321,
            "range": "± 1479",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes128",
            "value": 485,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes256",
            "value": 486,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/1024",
            "value": 123690,
            "range": "± 911",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/1024",
            "value": 1327736,
            "range": "± 7587",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/8192",
            "value": 134133,
            "range": "± 1830",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/8192",
            "value": 1333539,
            "range": "± 33317",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/65536",
            "value": 170014,
            "range": "± 1868",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/65536",
            "value": 1365197,
            "range": "± 19364",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/524288",
            "value": 1015950,
            "range": "± 16138",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/524288",
            "value": 10542867,
            "range": "± 301218",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/1024",
            "value": 74364,
            "range": "± 653",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/1024",
            "value": 1243880,
            "range": "± 32438",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/8192",
            "value": 75616,
            "range": "± 139",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/8192",
            "value": 1246048,
            "range": "± 18996",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/65536",
            "value": 86116,
            "range": "± 349",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/65536",
            "value": 1261090,
            "range": "± 16902",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/524288",
            "value": 203690,
            "range": "± 3746",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/524288",
            "value": 1354154,
            "range": "± 18368",
            "unit": "ns/iter"
          },
          {
            "name": "concurrent_operations/concurrent_encrypt_4_threads",
            "value": 262963,
            "range": "± 4824",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/zeros",
            "value": 86238,
            "range": "± 3701",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/ones",
            "value": 87731,
            "range": "± 500",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/sequential",
            "value": 86304,
            "range": "± 185",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/random_pattern",
            "value": 86352,
            "range": "± 2109",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/config_default",
            "value": 1,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/config_builder",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/cipher_creation",
            "value": 1,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/cryptum_creation",
            "value": 26,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data",
            "value": 757,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte",
            "value": 794,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/large_aad",
            "value": 5312,
            "range": "± 106",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data_decrypt",
            "value": 264,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte_decrypt",
            "value": 298,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 5464197,
            "range": "± 5397",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 952598,
            "range": "± 1733",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 102716256,
            "range": "± 596357",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 1172907,
            "range": "± 2826",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 5980819,
            "range": "± 32653",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 2647724,
            "range": "± 105835",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 103139951,
            "range": "± 603323",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 2633274,
            "range": "± 43087",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}