# Deterministic Falcon KATs

- Source: `https://github.com/algorand/falcon`, commit
  `19f185792c39326bebc173b2a100c2c247423be3`, files `tests/test_deterministic512_kat.h` and
  `tests/test_deterministic1024_kat.h`.
- `falcon-det512-KAT.txt` holds the first 32 entries of `FALCON_DET512_KAT`;
  `falcon-det1024-KAT.txt` holds the first 16 entries of `FALCON_DET1024_KAT`. One hex signature
  per line, in the compressed deterministic format: `header | 0x80`, salt version, compressed s2.
- Entry `i` (zero-based) signs `SHAKE256("msg-%04d" % i)` truncated to `i` bytes, with the key
  generated from the SHAKE256 stream seeded with `"key-%04d" % i`.
- Upstream generates these with emulated floating point (`FALCON_FPEMU`).
