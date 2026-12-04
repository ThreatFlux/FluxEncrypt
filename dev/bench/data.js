window.BENCHMARK_DATA = {
  "lastUpdate": 1796355181646,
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
          "id": "d2dc9bff3d3ede8ddb1125095dbd9f1fd721d55c",
          "message": "Merge pull request #64 from ThreatFlux/automation/release\n\nchore(release): v0.8.5",
          "timestamp": "2026-12-03T22:17:39-05:00",
          "tree_id": "b57dd4bd6f3f63afda3d4c9cb446a0408cb78e41",
          "url": "https://github.com/ThreatFlux/FluxEncrypt/commit/d2dc9bff3d3ede8ddb1125095dbd9f1fd721d55c"
        },
        "date": 1796355180718,
        "tool": "cargo",
        "benches": [
          {
            "name": "key_generation/rsa/2048",
            "value": 48844014,
            "range": "± 33187988",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/3072",
            "value": 233104358,
            "range": "± 165363226",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/4096",
            "value": 608864749,
            "range": "± 525993427",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/1024",
            "value": 65042,
            "range": "± 477",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/8192",
            "value": 66072,
            "range": "± 180",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/65536",
            "value": 74637,
            "range": "± 362",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/524288",
            "value": 149062,
            "range": "± 637",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/1024",
            "value": 725028,
            "range": "± 5644",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/8192",
            "value": 724894,
            "range": "± 3002",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/65536",
            "value": 733305,
            "range": "± 2391",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/524288",
            "value": 805759,
            "range": "± 2487",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes128Gcm",
            "value": 65999,
            "range": "± 95",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes256Gcm",
            "value": 66168,
            "range": "± 208",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/default",
            "value": 66080,
            "range": "± 251",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/small_chunks",
            "value": 66051,
            "range": "± 178",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/large_chunks",
            "value": 66103,
            "range": "± 216",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/no_hw_accel",
            "value": 66149,
            "range": "± 622",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/1024",
            "value": 864,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/1024",
            "value": 878,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/1024",
            "value": 387,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/1024",
            "value": 407,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/8192",
            "value": 1637,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/8192",
            "value": 1744,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/8192",
            "value": 1216,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/8192",
            "value": 1306,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/65536",
            "value": 8296,
            "range": "± 60",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/65536",
            "value": 9180,
            "range": "± 62",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/65536",
            "value": 8648,
            "range": "± 253",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/65536",
            "value": 9166,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/524288",
            "value": 65087,
            "range": "± 291",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/524288",
            "value": 72343,
            "range": "± 226",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/524288",
            "value": 72470,
            "range": "± 266",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/524288",
            "value": 78239,
            "range": "± 512",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes128",
            "value": 457,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes256",
            "value": 466,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/1024",
            "value": 99000,
            "range": "± 772",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/1024",
            "value": 764509,
            "range": "± 13801",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/8192",
            "value": 107371,
            "range": "± 840",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/8192",
            "value": 768308,
            "range": "± 3419",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/65536",
            "value": 136023,
            "range": "± 1714",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/65536",
            "value": 787986,
            "range": "± 3481",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/524288",
            "value": 850872,
            "range": "± 9026",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/524288",
            "value": 6045770,
            "range": "± 28728",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/1024",
            "value": 64917,
            "range": "± 540",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/1024",
            "value": 722754,
            "range": "± 2923",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/8192",
            "value": 66010,
            "range": "± 333",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/8192",
            "value": 726683,
            "range": "± 30309",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/65536",
            "value": 74542,
            "range": "± 537",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/65536",
            "value": 731637,
            "range": "± 4003",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/524288",
            "value": 149385,
            "range": "± 390",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/524288",
            "value": 806239,
            "range": "± 2068",
            "unit": "ns/iter"
          },
          {
            "name": "concurrent_operations/concurrent_encrypt_4_threads",
            "value": 209966,
            "range": "± 2365",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/zeros",
            "value": 74869,
            "range": "± 652",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/ones",
            "value": 76286,
            "range": "± 306",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/sequential",
            "value": 75171,
            "range": "± 289",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/random_pattern",
            "value": 74811,
            "range": "± 1916",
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
            "value": 9,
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
            "value": 21,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data",
            "value": 710,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte",
            "value": 737,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/large_aad",
            "value": 5154,
            "range": "± 67",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data_decrypt",
            "value": 240,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte_decrypt",
            "value": 263,
            "range": "± 7",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}