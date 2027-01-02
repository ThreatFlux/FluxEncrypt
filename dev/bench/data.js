window.BENCHMARK_DATA = {
  "lastUpdate": 1798903372404,
  "repoUrl": "https://github.com/ThreatFlux/FluxEncrypt",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "email": "wyattroersma@gmail.com",
            "name": "Wyatt Roersma",
            "username": "wroersma"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "99485eef6ba5d17c166c9e158c8f5e4090674f0e",
          "message": "Merge pull request #96 from ThreatFlux/ci/github-actions-0.10.0\n\nci: date the changelog and show version output on release PRs",
          "timestamp": "2027-01-02T15:06:38Z",
          "tree_id": "58f60ba4b43eadcac53636aed48c12a44583181c",
          "url": "https://github.com/ThreatFlux/FluxEncrypt/commit/99485eef6ba5d17c166c9e158c8f5e4090674f0e"
        },
        "date": 1798903371782,
        "tool": "cargo",
        "benches": [
          {
            "name": "key_generation/rsa/2048",
            "value": 37851039,
            "range": "± 17912164",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/3072",
            "value": 124467333,
            "range": "± 110893406",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/4096",
            "value": 368014099,
            "range": "± 263063793",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/1024",
            "value": 45119,
            "range": "± 409",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/8192",
            "value": 45928,
            "range": "± 182",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/65536",
            "value": 53536,
            "range": "± 3102",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/524288",
            "value": 123757,
            "range": "± 368",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/1024",
            "value": 673598,
            "range": "± 2154",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/8192",
            "value": 678107,
            "range": "± 3891",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/65536",
            "value": 690795,
            "range": "± 50486",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/524288",
            "value": 753823,
            "range": "± 52498",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes128Gcm",
            "value": 45814,
            "range": "± 313",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes256Gcm",
            "value": 45905,
            "range": "± 284",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/default",
            "value": 46013,
            "range": "± 174",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/small_chunks",
            "value": 45960,
            "range": "± 195",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/large_chunks",
            "value": 46092,
            "range": "± 527",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/no_hw_accel",
            "value": 46017,
            "range": "± 248",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/1024",
            "value": 593,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/1024",
            "value": 612,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/1024",
            "value": 280,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/1024",
            "value": 297,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/8192",
            "value": 1151,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/8192",
            "value": 1291,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/8192",
            "value": 895,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/8192",
            "value": 994,
            "range": "± 33",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/65536",
            "value": 6764,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/65536",
            "value": 7736,
            "range": "± 247",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/65536",
            "value": 7324,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/65536",
            "value": 8285,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/524288",
            "value": 60562,
            "range": "± 148",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/524288",
            "value": 68452,
            "range": "± 2817",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/524288",
            "value": 57475,
            "range": "± 217",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/524288",
            "value": 63265,
            "range": "± 181",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes128",
            "value": 263,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes256",
            "value": 264,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/1024",
            "value": 61801,
            "range": "± 590",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/1024",
            "value": 695762,
            "range": "± 7104",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/8192",
            "value": 65600,
            "range": "± 279",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/8192",
            "value": 697533,
            "range": "± 3537",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/65536",
            "value": 81844,
            "range": "± 459",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/65536",
            "value": 713386,
            "range": "± 1943",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/524288",
            "value": 552820,
            "range": "± 2616",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/524288",
            "value": 5650719,
            "range": "± 21748",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/1024",
            "value": 45113,
            "range": "± 241",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/1024",
            "value": 668880,
            "range": "± 1556",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/8192",
            "value": 45978,
            "range": "± 219",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/8192",
            "value": 669474,
            "range": "± 1782",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/65536",
            "value": 53536,
            "range": "± 204",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/65536",
            "value": 677983,
            "range": "± 2720",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/524288",
            "value": 123150,
            "range": "± 744",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/524288",
            "value": 751793,
            "range": "± 47028",
            "unit": "ns/iter"
          },
          {
            "name": "concurrent_operations/concurrent_encrypt_4_threads",
            "value": 149480,
            "range": "± 1747",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/zeros",
            "value": 53503,
            "range": "± 263",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/ones",
            "value": 54822,
            "range": "± 307",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/sequential",
            "value": 54700,
            "range": "± 283",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/random_pattern",
            "value": 54864,
            "range": "± 350",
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
            "value": 7,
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
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data",
            "value": 454,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte",
            "value": 481,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/large_aad",
            "value": 3442,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data_decrypt",
            "value": 173,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte_decrypt",
            "value": 196,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 3229497,
            "range": "± 1954",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 575214,
            "range": "± 323",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 43653120,
            "range": "± 84977",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 684391,
            "range": "± 34785",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 3396849,
            "range": "± 5189",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 5318151,
            "range": "± 246082",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 43918423,
            "range": "± 3827662",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 5267386,
            "range": "± 199586",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}