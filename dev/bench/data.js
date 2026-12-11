window.BENCHMARK_DATA = {
  "lastUpdate": 1797017527097,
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
          "id": "814115a19920596ab34c047826fb33721f7b492c",
          "message": "Merge pull request #72 from ThreatFlux/automation/release\n\nchore(release): v0.9.1",
          "timestamp": "2026-12-11T14:14:36-05:00",
          "tree_id": "8251e00af896289aa2b1920aa07565c0c04b4a13",
          "url": "https://github.com/ThreatFlux/FluxEncrypt/commit/814115a19920596ab34c047826fb33721f7b492c"
        },
        "date": 1797017526241,
        "tool": "cargo",
        "benches": [
          {
            "name": "key_generation/rsa/2048",
            "value": 37193227,
            "range": "± 19184444",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/3072",
            "value": 125824817,
            "range": "± 82671747",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/4096",
            "value": 401734333,
            "range": "± 298432310",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/1024",
            "value": 42562,
            "range": "± 610",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/8192",
            "value": 43599,
            "range": "± 1975",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/65536",
            "value": 50804,
            "range": "± 2440",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/524288",
            "value": 109471,
            "range": "± 8075",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/1024",
            "value": 571226,
            "range": "± 5522",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/8192",
            "value": 572005,
            "range": "± 15511",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/65536",
            "value": 577886,
            "range": "± 36088",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/524288",
            "value": 634696,
            "range": "± 7931",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes128Gcm",
            "value": 44357,
            "range": "± 753",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes256Gcm",
            "value": 44527,
            "range": "± 552",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/default",
            "value": 44440,
            "range": "± 1493",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/small_chunks",
            "value": 45532,
            "range": "± 707",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/large_chunks",
            "value": 45731,
            "range": "± 612",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/no_hw_accel",
            "value": 45435,
            "range": "± 1778",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/1024",
            "value": 683,
            "range": "± 50",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/1024",
            "value": 674,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/1024",
            "value": 296,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/1024",
            "value": 304,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/8192",
            "value": 1312,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/8192",
            "value": 1402,
            "range": "± 79",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/8192",
            "value": 1012,
            "range": "± 37",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/8192",
            "value": 1044,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/65536",
            "value": 7021,
            "range": "± 176",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/65536",
            "value": 7695,
            "range": "± 283",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/65536",
            "value": 7075,
            "range": "± 127",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/65536",
            "value": 7306,
            "range": "± 661",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/524288",
            "value": 51483,
            "range": "± 666",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/524288",
            "value": 57411,
            "range": "± 3963",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/524288",
            "value": 60820,
            "range": "± 4395",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/524288",
            "value": 62976,
            "range": "± 840",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes128",
            "value": 300,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes256",
            "value": 314,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/1024",
            "value": 73833,
            "range": "± 2317",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/1024",
            "value": 605954,
            "range": "± 13595",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/8192",
            "value": 81787,
            "range": "± 2010",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/8192",
            "value": 605782,
            "range": "± 18910",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/65536",
            "value": 103285,
            "range": "± 2293",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/65536",
            "value": 619397,
            "range": "± 31715",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/524288",
            "value": 635653,
            "range": "± 14857",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/524288",
            "value": 4884363,
            "range": "± 132011",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/1024",
            "value": 42559,
            "range": "± 3536",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/1024",
            "value": 574940,
            "range": "± 26263",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/8192",
            "value": 43033,
            "range": "± 1157",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/8192",
            "value": 570413,
            "range": "± 25078",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/65536",
            "value": 49791,
            "range": "± 4669",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/65536",
            "value": 582307,
            "range": "± 35474",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/524288",
            "value": 110468,
            "range": "± 3811",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/524288",
            "value": 644954,
            "range": "± 10352",
            "unit": "ns/iter"
          },
          {
            "name": "concurrent_operations/concurrent_encrypt_4_threads",
            "value": 146680,
            "range": "± 4897",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/zeros",
            "value": 50184,
            "range": "± 1570",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/ones",
            "value": 51659,
            "range": "± 667",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/sequential",
            "value": 51182,
            "range": "± 622",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/random_pattern",
            "value": 51419,
            "range": "± 739",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/config_default",
            "value": 0,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/config_builder",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/cipher_creation",
            "value": 0,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "configuration_overhead/cryptum_creation",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data",
            "value": 489,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte",
            "value": 517,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/large_aad",
            "value": 4894,
            "range": "± 71",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data_decrypt",
            "value": 168,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte_decrypt",
            "value": 190,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 2962525,
            "range": "± 83435",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 537715,
            "range": "± 7536",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 37660352,
            "range": "± 453032",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 629097,
            "range": "± 7458",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 3349291,
            "range": "± 96044",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 3956941,
            "range": "± 109607",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 38301659,
            "range": "± 463154",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 3929906,
            "range": "± 105502",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}