# misc

Miscellaneous items that can be useful when developing or testing.

`unrolled-` files generate optimized inner kernels from compact, spec-derived schedules and
verify them against textbook reference implementations.

`unrolled-mldsa.js` generates the compact looped Radix-4 NTT / INTT (`nttForward`, `nttInverse`)
and the specialized FIPS 204 `BitPack` / `SimpleBitPack` polynomial coders (`packT1`/`unpackT1`,
`packT0`/`unpackT0`, `packEta2`/`unpackEta2`, `packEta4`/`unpackEta4`, `packZ18`/`unpackZ18`,
`packZ20`/`unpackZ20`) in `src/ml-dsa.ts`. It independently derives and asserts the FIPS 204
Appendix B `zetas` table and self-checks every generated function against reference FIPS 204
Algorithms 41/42 and bit-by-bit packing. Run it with `--check` to ensure the generator and
`src/ml-dsa.ts` stay in sync, or `--write` to regenerate.

It also proves the lazy-reduction intervals the NTT kernels promise their callers (forward
inputs `|a| < Q` stay within `9Q`; inverse inputs `|a| <= Q` stay within `256Q < 2^31` and come
out in `[-Q, Q]`). Every arithmetic step of the generated text is rerouted through a hook, then
the kernel runs once on magnitude bounds (interval analysis, covers all inputs) and once on
worst-case and pseudo-random coefficients with each step checked for int32 wrap-around and range.
A new arithmetic shape in the templates fails the run until the instrumentation knows it.

`reference-mldsa.ts` is `src/ml-dsa.ts` from before the optimized rewrite, unchanged apart from
import paths: slow, spec-shaped, fully reducing at every step. `test/ml-dsa.test.ts` uses it as
the oracle for byte-for-byte keygen / sign / verify comparison (a few hundred keys by default,
100,000 per parameter set under `SLOW_TESTS=1`). Do not optimize it or sync it with `src`.

`unrolled-mlkem.js` generates the compact looped Mont16 Radix-4+2 NTT / Radix-2+4 INTT
(`nttForward`, `nttInverse`), the 12-bit polynomial coders (`pack12`, `unpack12`,
`unpack12Checked`), and the fused FIPS 203 `Compress_d`/`Decompress_d` + `ByteEncode_d`/
`ByteDecode_d` coders (`d = 1, 4, 5, 10, 11`) in `src/ml-kem.ts`. It independently derives and
asserts the FIPS 203 Appendix A `zetas` table, exhaustively verifies the Barrett canonicalizer
and `Compress_d`/`Decompress_d` formulas, self-checks every generated function against
reference FIPS 203 Algorithms 9/10 and bit-by-bit encoding, and proves the lazy Montgomery
interval bounds via static interval analysis and per-step int32 wrap-around checks. Run it with
`--check` or `--write`.

`unrolled-slhdsa.js` generates the 4×16-round scalar-register SHA-256 compression function
(`sha256Compress`) in `src/_hashes.ts`. It independently derives and asserts the FIPS 180-4
SHA-256 round constants, and self-checks the generated kernel against `@noble/hashes` (`sha256`).
Run it with `--check` or `--write`.

`unrolled-falcon.js` generates the compact looped Mont16 Radix-4(+2) NTT / INTT (`nttForward`,
`nttInverse` for `q = 12289`) and the NTRU basis-check NTT (`checkNTTForward` for `q = 18433`)
in `src/falcon.ts`. It independently derives and asserts the bit-reversed root tables for both
`N = 512` and `N = 1024`, exhaustively verifies both Barrett reducers, self-checks every generated
function against textbook NTT/INTT, and proves the lazy Montgomery interval bounds via static
interval analysis. It also pins the range in which the `q = 12289` Barrett reducer is exactly
centered and proves the verification norm stays inside it. Run it with `--check` or `--write`.

`reference-mlkem.ts`, `reference-slhdsa.ts`, and `reference-falcon.ts` are `src/ml-kem.ts`,
`src/slh-dsa.ts`, and `src/falcon.ts` from before their optimized rewrites, unchanged apart from
import paths. `test/ml-kem.test.ts`, `test/slh-dsa.test.ts`, and `test/falcon.test.ts` use them
as byte-for-byte differential oracles. Do not optimize them or sync them with `src`.
