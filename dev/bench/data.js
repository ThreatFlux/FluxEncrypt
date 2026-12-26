window.BENCHMARK_DATA = {
  "lastUpdate": 1798270614814,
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
          "id": "977350582c5a2bb9bc54fbdf97cafb60183d2dad",
          "message": "Merge pull request #84 from ThreatFlux/automation/release\n\nchore(release): v0.10.1",
          "timestamp": "2026-12-26T02:19:24-05:00",
          "tree_id": "cbeadb1650b32cfddb06cce0b79535aa7f6d4ede",
          "url": "https://github.com/ThreatFlux/FluxEncrypt/commit/977350582c5a2bb9bc54fbdf97cafb60183d2dad"
        },
        "date": 1798270614157,
        "tool": "cargo",
        "benches": [
          {
            "name": "key_generation/rsa/2048",
            "value": 35817346,
            "range": "± 19862405",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/3072",
            "value": 114681574,
            "range": "± 99547779",
            "unit": "ns/iter"
          },
          {
            "name": "key_generation/rsa/4096",
            "value": 395753218,
            "range": "± 366443156",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/1024",
            "value": 42842,
            "range": "± 1218",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/8192",
            "value": 44075,
            "range": "± 1653",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/65536",
            "value": 50989,
            "range": "± 1043",
            "unit": "ns/iter"
          },
          {
            "name": "encryption/hybrid/524288",
            "value": 111738,
            "range": "± 1669",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/1024",
            "value": 566126,
            "range": "± 19418",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/8192",
            "value": 576308,
            "range": "± 13308",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/65536",
            "value": 579665,
            "range": "± 29913",
            "unit": "ns/iter"
          },
          {
            "name": "decryption/hybrid/524288",
            "value": 643074,
            "range": "± 9706",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes128Gcm",
            "value": 44207,
            "range": "± 1414",
            "unit": "ns/iter"
          },
          {
            "name": "cipher_suites/encrypt/Aes256Gcm",
            "value": 44722,
            "range": "± 1556",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/default",
            "value": 44918,
            "range": "± 400",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/small_chunks",
            "value": 45036,
            "range": "± 3256",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/large_chunks",
            "value": 44572,
            "range": "± 2118",
            "unit": "ns/iter"
          },
          {
            "name": "configurations/encrypt/no_hw_accel",
            "value": 45309,
            "range": "± 1064",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/1024",
            "value": 648,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/1024",
            "value": 647,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/1024",
            "value": 299,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/1024",
            "value": 302,
            "range": "± 21",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/8192",
            "value": 1270,
            "range": "± 53",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/8192",
            "value": 1393,
            "range": "± 136",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/8192",
            "value": 1013,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/8192",
            "value": 1026,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/65536",
            "value": 6934,
            "range": "± 196",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/65536",
            "value": 7602,
            "range": "± 79",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/65536",
            "value": 7148,
            "range": "± 151",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/65536",
            "value": 7311,
            "range": "± 351",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_encrypt/524288",
            "value": 52362,
            "range": "± 519",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_encrypt/524288",
            "value": 58682,
            "range": "± 1372",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes128_decrypt/524288",
            "value": 61514,
            "range": "± 1805",
            "unit": "ns/iter"
          },
          {
            "name": "aes_gcm/aes256_decrypt/524288",
            "value": 63313,
            "range": "± 428",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes128",
            "value": 313,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "aes_key_generation/aes256",
            "value": 321,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/1024",
            "value": 76291,
            "range": "± 571",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/1024",
            "value": 611646,
            "range": "± 5224",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/8192",
            "value": 83047,
            "range": "± 848",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/8192",
            "value": 610665,
            "range": "± 4354",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/65536",
            "value": 103897,
            "range": "± 957",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/65536",
            "value": 616556,
            "range": "± 4722",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_encrypt/524288",
            "value": 613212,
            "range": "± 13122",
            "unit": "ns/iter"
          },
          {
            "name": "file_operations/file_decrypt/524288",
            "value": 4572633,
            "range": "± 94335",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/1024",
            "value": 40413,
            "range": "± 476",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/1024",
            "value": 550109,
            "range": "± 10511",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/8192",
            "value": 42524,
            "range": "± 677",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/8192",
            "value": 545489,
            "range": "± 10307",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/65536",
            "value": 49110,
            "range": "± 915",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/65536",
            "value": 555962,
            "range": "± 11102",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_encrypt/524288",
            "value": 104664,
            "range": "± 2164",
            "unit": "ns/iter"
          },
          {
            "name": "cryptum_api/cryptum_decrypt/524288",
            "value": 619286,
            "range": "± 88356",
            "unit": "ns/iter"
          },
          {
            "name": "concurrent_operations/concurrent_encrypt_4_threads",
            "value": 137182,
            "range": "± 8050",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/zeros",
            "value": 51728,
            "range": "± 500",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/ones",
            "value": 51594,
            "range": "± 986",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/sequential",
            "value": 51203,
            "range": "± 1088",
            "unit": "ns/iter"
          },
          {
            "name": "memory_patterns/encrypt/random_pattern",
            "value": 51070,
            "range": "± 1189",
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
            "value": 501,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte",
            "value": 529,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/large_aad",
            "value": 5053,
            "range": "± 165",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/empty_data_decrypt",
            "value": 177,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "edge_cases/single_byte_decrypt",
            "value": 197,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 2938969,
            "range": "± 35145",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 537168,
            "range": "± 4551",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 38639826,
            "range": "± 253788",
            "unit": "ns/iter"
          },
          {
            "name": "stream_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 624238,
            "range": "± 9073",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_encrypt",
            "value": 3362122,
            "range": "± 42612",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_encrypt",
            "value": 3841621,
            "range": "± 911722",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/rsa4096_v1_decrypt",
            "value": 38802072,
            "range": "± 341805",
            "unit": "ns/iter"
          },
          {
            "name": "file_1mib_v1_vs_v2/hybrid_p256_mlkem768_v2_decrypt",
            "value": 3811961,
            "range": "± 113392",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}