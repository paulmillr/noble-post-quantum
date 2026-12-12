# noble-post-quantum

Auditable & minimal JS implementation of post-quantum public-key cryptography.

- 🔒 Auditable
- 🪶 Minimal: 7KB (gzipped) ML-KEM, unused code is excluded from your builds
- 🏎 Fast: hand-optimized for caveats of JS engines
- 🔍 Reliable: ACVP / wycheproof tests ensure correctness
- 🦾 ML-KEM & CRYSTALS-Kyber: lattice-based KEM from FIPS-203
- 🔋 ML-DSA & CRYSTALS-Dilithium: lattice-based signatures from FIPS-204
- 🐈 SLH-DSA & SPHINCS+: hash-based Winternitz signatures from FIPS-205
- 🦅 Falcon: lattice-based signatures from Falcon Round 3
- 🍡 Hybrid algorithms (combining classic & post-quantum)

> [!IMPORTANT]
> NIST published final [IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) in Oct 2026:
> classical public-key cryptography (RSA, DSA, ECDSA, EdDSA, ECDH) is deprecated after 2030 and disallowed after 2035.
> Australia's ASD does the same [after 2030](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography).
> Take this into account when designing new cryptographic systems.

### This library belongs to _noble_ cryptography

> **noble cryptography** — high-security, easily auditable set of contained cryptographic libraries and tools.

- Zero or minimal dependencies
- Highly readable TypeScript / JS code
- PGP-signed releases and transparent NPM builds
- All libraries:
  [ciphers](https://github.com/paulmillr/noble-ciphers),
  [curves](https://github.com/paulmillr/noble-curves),
  [hashes](https://github.com/paulmillr/noble-hashes),
  [post-quantum](https://github.com/paulmillr/noble-post-quantum),
  5kb [secp256k1](https://github.com/paulmillr/noble-secp256k1) /
  [ed25519](https://github.com/paulmillr/noble-ed25519)
- WASM version: [awasm-noble](https://github.com/paulmillr/awasm-noble)
- [Check out the homepage](https://paulmillr.com/noble/)
  for reading resources, documentation, and apps built with noble

## Usage

> `npm install @noble/post-quantum`

We support all major platforms and runtimes.
For React Native, you may need a
[polyfill for getRandomValues](https://github.com/LinusU/react-native-get-random-values).
A standalone file
[noble-post-quantum.js](https://github.com/paulmillr/noble-post-quantum/releases) is also available.

```js
// import * from '@noble/post-quantum'; // Error: use sub-imports instead
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
} from '@noble/post-quantum/slh-dsa.js';
import {
  falcon512, falcon512padded, falcon1024, falcon1024padded,
} from '@noble/post-quantum/falcon.js';
import {
  ml_kem768_x25519, ml_kem768_p256, ml_kem1024_p384,
  KitchenSink_ml_kem768_x25519, QSF_ml_kem768_p256, QSF_ml_kem1024_p384,
} from '@noble/post-quantum/hybrid.js';
```

- [ML-KEM / Kyber](#ml-kem--kyber-shared-secrets)
- [ML-DSA / Dilithium](#ml-dsa--dilithium-signatures)
- [SLH-DSA / SPHINCS+](#slh-dsa--sphincs-signatures)
- [Falcon](#falcon-signatures)
- [hybrid: X-Wing, KitchenSink and others](#hybrid-x-wing-kitchensink-and-others)
- [Security](#security)
- [Contributing & testing](#contributing--testing)
- [Speed](#speed)
- [License](#license)

### ML-KEM / Kyber shared secrets

```ts
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { equalBytes, randomBytes } from '@noble/post-quantum/utils.js';
const seed = randomBytes(64); // seed is optional
const aliceKeys = ml_kem768.keygen(seed);
const { cipherText, sharedSecret: bobShared } = ml_kem768.encapsulate(aliceKeys.publicKey);
const aliceShared = ml_kem768.decapsulate(cipherText, aliceKeys.secretKey);

// Warning: Can be MITM-ed
const malloryKeys = ml_kem768.keygen();
const malloryShared = ml_kem768.decapsulate(cipherText, malloryKeys.secretKey); // No error!
console.log(equalBytes(aliceShared, malloryShared)); // false: different key!
```

Lattice-based key encapsulation mechanism, defined in [FIPS-203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) ([website](https://www.pq-crystals.org/kyber/resources.shtml), [repo](https://github.com/pq-crystals/kyber)).
Can be used as follows:

1. *Alice* generates secret & public keys, then sends publicKey to *Bob*
2. *Bob* generates shared secret for Alice publicKey.
  bobShared never leaves *Bob* system and is unknown to other parties
3. *Alice* gets and decrypts cipherText from Bob
  Now, both Alice and Bob have same sharedSecret key
  without exchanging in plainText: aliceShared == bobShared.

Unlike ECDH, KEM doesn't verify whether it was "Bob" who've sent the ciphertext.
Instead of throwing an error when the ciphertext is encrypted by a different pubkey,
`decapsulate` will simply return a different shared secret.
ML-KEM is also probabilistic and relies on quality of CSPRNG.

#### webcrypto: friendly wrapper

WebCrypto-backed ML-KEM, `ml_kem768_x25519` and ML-DSA wrappers are also available. Their methods
are async and require a runtime that implements the corresponding experimental WebCrypto API.

```ts
import { ml_kem768 } from '@noble/post-quantum/webcrypto.js';

if (await ml_kem768.isSupported()) {
  const aliceKeys = await ml_kem768.keygen();
  const { cipherText, sharedSecret: bobShared } = await ml_kem768.encapsulate(aliceKeys.publicKey);
  const aliceShared = await ml_kem768.decapsulate(cipherText, aliceKeys.secretKey);
}
```

The ML-KEM wrappers serialize private keys as 64-byte `raw-seed` values; the X25519 hybrid uses a
32-byte seed. They can be passed to the corresponding synchronous implementation's `keygen(seed)`,
but are not expanded decapsulation keys.

ML-DSA wrappers have the same shape, with `sign` / `verify` and the optional `context` option.
Private keys are 32-byte seeds; signing randomness comes from the runtime. `isSupported()` probes
without `context`, so some runtimes (such as Deno) still throw `NotSupportedError` when a non-empty
`context` is supplied.

```ts
import { ml_dsa65 } from '@noble/post-quantum/webcrypto.js';

if (await ml_dsa65.isSupported()) {
  const keys = await ml_dsa65.keygen();
  const msg = new TextEncoder().encode('hello noble');
  const sig = await ml_dsa65.sign(msg, keys.secretKey);
  const isValid = await ml_dsa65.verify(sig, msg, keys.publicKey);
}
```

### ML-DSA / Dilithium signatures

```ts
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from '@noble/post-quantum/utils.js';
const seed = randomBytes(32); // seed is optional
const keys = ml_dsa65.keygen(seed);
const msg = new TextEncoder().encode('hello noble');
const sig = ml_dsa65.sign(msg, keys.secretKey);
const isValid = ml_dsa65.verify(sig, msg, keys.publicKey);
```

Lattice-based digital signature algorithm, defined in [FIPS-204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) ([website](https://www.pq-crystals.org/dilithium/index.shtml),
[repo](https://github.com/pq-crystals/dilithium)).
The internals are similar to ML-KEM, but keys and params are different.

`sign` / `verify` accept optional parameters:

```ts
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha512 } from '@noble/hashes/sha2.js';
const keys = ml_dsa65.keygen();
const msg = new TextEncoder().encode('hello noble');
const ctx = new Uint8Array([1, 2, 3]);
const sigCtx = ml_dsa65.sign(msg, keys.secretKey, { context: ctx }); // verify needs same context
const sigDet = ml_dsa65.sign(msg, keys.secretKey, { extraEntropy: false }); // deterministic
const hml = ml_dsa65.prehash(sha512); // HashML-DSA
const sigPre = hml.sign(msg, keys.secretKey);
const isValidPre = hml.verify(sigPre, msg, keys.publicKey);
```

- `context`: domain-separation byte string, up to 255 bytes; must match between `sign` and `verify`
- `extraEntropy`: hedged-signing randomness. Default is 32 random bytes;
  `false` produces deterministic signatures; custom 32-byte value is also allowed
- `prehash(hash)`: pre-hash variant (HashML-DSA) from FIPS-204

Unknown option keys are rejected rather than ignored, so a misspelling such as
`{ ctx }` fails loudly instead of silently signing with no domain separation.

`externalMu`, which treats `msg` as the precomputed 64-byte message representative
µ, is available on `ml_dsa*.internal.sign` / `internal.verify` only. The public
wrappers reject it: `sign` formats `M'` before the 64-byte check so it could never
accept a µ, and `verify` did not forward it, returning `false` for a valid
external-mu signature.

> **Note on FIPS 204 §3.6.4 (No Floating-Point Arithmetic):** In JavaScript, all `number` values
> are IEEE 754 binary64 floats with fixed round-to-nearest-even semantics. For performance, our
> ML-DSA NTT and matrix-vector kernels use `float64` reciprocal quotient estimates and exact-integer
> `Float64Array` accumulators (bounded well below `2^53`), paired with exact 32-bit `Math.imul`
> reductions and verified interval bounds (`test/misc/unrolled-mldsa.js`). Outputs match FIPS 204
> ACVP vectors bit-for-bit, though this deviates from the literal "no floating-point arithmetic"
> clause in FIPS 204 §3.6.4 for strict conformance audits.

### SLH-DSA / SPHINCS+ signatures

```ts
import {
  slh_dsa_sha2_128f as sph,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
} from '@noble/post-quantum/slh-dsa.js';

const keys2 = sph.keygen();
const msg2 = new TextEncoder().encode('hello noble');
const sig2 = sph.sign(msg2, keys2.secretKey);
const isValid2 = sph.verify(sig2, msg2, keys2.publicKey);
```

Hash-based digital signature algorithm, defined in [FIPS-205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) ([website](https://sphincs.org), [repo](https://github.com/sphincs/sphincsplus)). We implement spec v3.1 with FIPS adjustments.

- sha2 vs shake (sha3): indicates internal hash function used
- 128 / 192 / 256: indicates security level in bits
- s / f: indicates small vs fast trade-off

`sign` / `verify` accept the same optional `context`, `extraEntropy` and `prehash(hash)`
(HashSLH-DSA) parameters as ML-DSA. With `extraEntropy: false`, signing is deterministic.

SLH-DSA is slow: see [benchmarks](#speed) for key size & speed.

### Falcon signatures

```ts
import { falcon512, falcon1024 } from '@noble/post-quantum/falcon.js';
import { randomBytes } from '@noble/post-quantum/utils.js';
const seed3 = randomBytes(48); // seed is optional
const keys3 = falcon512.keygen(seed3);
const msg3 = new TextEncoder().encode('hello noble');
const sig3 = falcon512.sign(msg3, keys3.secretKey);
const isValid3 = falcon512.verify(sig3, msg3, keys3.publicKey);
```

Lattice-based digital signature algorithm, submitted to NIST PQC Round 3 ([website](https://falcon-sign.info/), [Round 3 submissions](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions)).

This is Falcon Round 3, not FN-DSA. FN-DSA is not final yet.

- `falcon512`, `falcon1024`: variable-length detached signatures
- `falcon512padded`, `falcon1024padded`: fixed-length detached signatures
- `attached.seal(...)` / `attached.open(...)`: attached-signature API for Round 3 vectors and interop

Falcon signing is randomized by design. Leave signing options unset in production so every
signature receives a fresh 40-byte public nonce and a fresh 48-byte sampler seed from the system
CSPRNG.

`extraEntropy: false` makes signing deterministic. `falcon512` and `falcon1024` follow
[Deterministic Falcon](https://github.com/algorand/falcon/blob/main/falcon-det.pdf)

`attached.open(...)` throws when verification fails and returns a fresh copy of the embedded
message when it succeeds. The result does not alias the attached signature or public-key buffers.
Detached `verify(...)` returns `false` for an invalid signature.

```ts
import { falcon512 } from '@noble/post-quantum/falcon.js';
const keys4 = falcon512.keygen();
// hashPoint: Uint16Array of N coefficients mod q, computed by the caller's own hash-to-point
const hashPoint = new Uint16Array(512);
const s2 = falcon512.internal.sign(hashPoint, keys4.secretKey); // raw s2, Int16Array
const isValid4 = falcon512.internal.verify(s2, hashPoint, keys4.publicKey);
```

`internal.sign` / `internal.verify` work on an externally computed hash point and the raw s2,
like ML-DSA `internal` + `externalMu`. They exist for protocols that replace the SHAKE256
hash-to-point, such as on-chain verifiers using a VM-friendly hash. A signature is also valid for
points close to the signed one: the hash point must come from a cryptographic hash, never from raw
or attacker-chosen input. `internal.sign` is deterministic: its 48-byte sampler seed is
SHAKE256("noble-falcon-internal-v1" || secretKey || hash point packed like a public key), so signing
the same point again gives the same s2. Two different s2 for one point would leak key material. The
`random` option replaces this seed, for tests only. Unlike `sign`, `internal.sign` skips the
compressed-length check: the raw s2 may not fit the scheme's signature encoding, and padded
variants give the same s2 as unpadded ones. This API may change or be removed once FN-DSA
(FIPS-206) is out.

### hybrid: X-Wing, KitchenSink and others

```js
import {
  ml_kem768_x25519, ml_kem768_p256, ml_kem1024_p384,
  KitchenSink_ml_kem768_x25519,
  QSF_ml_kem768_p256, QSF_ml_kem1024_p384,
} from '@noble/post-quantum/hybrid.js';
```

The hybrid submodule combines post-quantum algorithms with elliptic curve cryptography:

- `ml_kem768_x25519`: ML-KEM-768 + X25519, implementing X-Wing under the descriptive
  `ml_kem768_x25519` export name. There is no separate `XWing` alias.
- `ml_kem768_p256`: ML-KEM-768 + P-256 using the current CG framework construction
- `ml_kem1024_p384`: ML-KEM-1024 + P-384 using the current CG framework construction
- `KitchenSink_ml_kem768_x25519`: ML-KEM-768 + X25519 with HKDF-SHA256 combiner
- `QSF_ml_kem768_p256`, `QSF_ml_kem1024_p384`: legacy compatibility presets for the older
  QSF/C2PRI naming and labels. New code should use `ml_kem768_p256` and `ml_kem1024_p384`.

> **Security note:** `_ecdhKem(curve)` is an internal raw-ECDH component adapter, not a standalone
> IND-CCA-secure KEM. It has no KDF and does not bind the encapsulation or recipient public key, so
> different accepted point encodings can derive the same bytes. Use it only within a specified
> combiner that performs that binding, or use a standardized DHKEM. The built-in hybrid presets
> retain their specified combiners and test-vector-compatible behavior.

The current `ml_kem*` presets are tested against these work-in-progress specifications:

- [irtf-cfrg-hybrid-kems-12](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-hybrid-kems-12)
- [irtf-cfrg-concrete-hybrid-kems-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-03)
- [connolly-cfrg-xwing-kem-10](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10)

## Security

The library has not been independently audited yet.

- at version 0.6.1, in Apr 2026, it was audited by ourselves (self-audited)
  - Scope: everything
  - [Changes since audit](https://github.com/paulmillr/noble-post-quantum/compare/0.6.1..main)
- Independent ACVP-based reproducibility evidence for ML-KEM/ML-DSA/SLH-DSA against noble 0.7.0 on pinned public NIST vectors (reproducibility study, not an audit): [study](https://arxiv.org/abs/2608.13784), [artifact](https://doi.org/10.5281/zenodo.21910571)

If you see anything unusual: investigate and report.

### Constant-timeness

This pure JavaScript implementation does not claim constant-time execution. JavaScript engines,
JIT compilers, garbage collection, floating-point operations and `bigint` arithmetic do not offer
the execution guarantees needed for a formal constant-time claim.

- ML-DSA signing uses rejection loops, early-exit norm checks, floating-point reciprocal
  reductions and conditional arithmetic whose execution depends on secret-key and per-signature
  state. Fresh randomized signing is the default, but it does not turn the implementation into a
  constant-time one.
- Falcon signing uses data-dependent Gaussian and rejection sampling, floating-point operations,
  and `bigint` paths. Its timing and microarchitectural side-channel posture is materially weaker
  than a hardened native implementation. Deterministic or repeated signing randomness can make
  observations easier to correlate and should be avoided.
- These limitations matter most when an attacker can measure signing closely, such as hostile
  co-tenancy, shared hardware, or a high-resolution local timing oracle. Use an isolated execution
  environment or a reviewed native/constant-time backend when that is part of the threat model.

We actively research how to improve this property for post-quantum algorithms in JS. Even hardware
ML-KEM implementations require careful side-channel engineering and [have had practical attacks](https://eprint.iacr.org/2023/1084).

### Supply chain security

- **Commits** are signed with PGP keys to prevent forgery. Be sure to verify the commit signatures
- **Releases** are made transparently through token-less GitHub CI and Trusted Publishing. Be sure to verify the [provenance logs](https://docs.npmjs.com/generating-provenance-statements) for authenticity.
- **Rare releasing** is practiced to minimize the need for re-audits by end-users.
- **Dependencies** are minimized and strictly pinned to reduce supply-chain risk.
  - We use as few dependencies as possible.
  - Version ranges are locked, and changes are checked with npm-diff.
- **Dev dependencies** are excluded from end-user installs; they're only used for development and build steps.

For this package, there are 3 dependencies; and a few dev dependencies:

- [noble-hashes](https://github.com/paulmillr/noble-hashes) provides cryptographic hashing functionality, used internally in every algorithm
- [noble-curves](https://github.com/paulmillr/noble-curves) provides elliptic curve cryptography for hybrid algorithms
- [noble-ciphers](https://github.com/paulmillr/noble-ciphers) provides AES-CTR DRBG, used internally in Falcon
- jsbt is used for benchmarking / testing / build tooling and developed by the same author
- prettier, fast-check and typescript are used for code quality / test generation / ts compilation

### Randomness

We rely on the built-in
[`crypto.getRandomValues`](https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues),
which is considered a cryptographically secure PRNG.

Browsers have had weaknesses in the past - and could again - but implementing a userspace CSPRNG is even worse, as there’s no reliable userspace source of high-quality entropy.

## Contributing & testing

`npm install && npm run build && npm test` will build the code and run tests.

`npm test` also runs the `test/misc/unrolled-*.js` generators with `--check`, which ensures the
generated NTT and coder kernels in `src` are in sync with their spec-derived templates.
Slow large-input and extended differential tests are available separately: `npm run test:slow`.
Bun and Deno runs: `npm run test:bun`, `npm run test:deno`.

See [paulmillr.com/noble](https://paulmillr.com/noble/) for useful resources, articles,
documentation and demos related to the library.

## Speed

> `npm run benchmark`

Noble is the fastest JS implementation of post-quantum algorithms.
`npm run benchmark:webcrypto` compares it with the runtime's native WebCrypto
through the [wrappers](#webcrypto-friendly-wrapper); `benchmark/workers/` runs both inside Cloudflare Workers.

Benchmarks on Apple M5 **(operations/sec, higher is better)**:

| Primitive         | Keygen | Sign / Encaps | Verification | Pubkey size | Sig / CT size |
| ----------------- | ------ | ------- | ------------ | -------- | ------------- |
| ML-KEM-768        | 21471  | 20017   |              | 1184B    | 1088B         |
| ML-KEM-1024       | 13787  | 13307   |              | 1568B    | 1568B         |
| ML-DSA-65         | 5611   | 4618    | 6358         | 1952B    | 3309B         |
| ML-DSA-87         | 3500   | 1511    | 3651         | 2592B    | 4627B         |
| SLH-DSA-SHA2-192f | 885    | 30      | 531          | 48B      | 35664B        |
| SLH-DSA-SHA2-256f | 333    | 14      | 475          | 64B      | 49856B        |
| Falcon1024        | 55     | 1730    | 26329        | 1793B    | 1280B         |

SLH-DSA, **operations/sec**:

|            | keygen | sign | verify |
| ---------- | ------ | ---- | ------ |
| sha2_192f  | 885    | 30   | 531    |
| shake_192f | 203    | 8    | 143    |
| sha2_192s  | 14     | 1    | 1405   |
| shake_192s | 3.1    | 0.34 | 412    |
| sha2_256f  | 333    | 14   | 475    |
| shake_256f | 75     | 3.73 | 139    |
| sha2_256s  | 20     | 1.25 | 930    |
| shake_256s | 4.6    | 0.38 | 279    |

## License

The MIT License (MIT)

Copyright (c) 2024 Paul Miller [(https://paulmillr.com)](https://paulmillr.com)

See LICENSE file.
