# noble-post-quantum

Auditable & minimal JS implementation of post-quantum public-key cryptography.

- 🔒 Auditable
- 🪶 Minimal: 7KB (gzipped) ML-KEM, unused code is excluded from your builds
- 🏎 Fast: ML-KEM at 20000 encaps/sec, ML-DSA at 4500 sig/sec
- 🔍 Reliable: ACVP and wycheproof tests ensure correctness
- 🦾 Includes ML-KEM, ML-DSA, SLH-DSA, Falcon & hybrid algorithms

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

- [ML-KEM shared secrets](#ml-kem-shared-secrets)
- [ML-DSA signatures](#ml-dsa-signatures)
- [SLH-DSA signatures](#slh-dsa-signatures)
- [Falcon signatures](#falcon-signatures)
- [hybrid: X-Wing, KitchenSink and others](#hybrid-x-wing-kitchensink-and-others)
- [webcrypto: wrapper around built-ins](#webcrypto-wrapper-around-built-ins)
- [Security](#security)
- [Contributing & testing](#contributing--testing)
- [Speed](#speed)
- [License](#license)

### ML-KEM shared secrets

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

Lattice-based key encapsulation mechanism, defined in [FIPS-203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) ([website](https://www.pq-crystals.org/kyber/resources.shtml), [repo](https://github.com/pq-crystals/kyber)). Previously known as CRYSTALS-Kyber.

Unlike ECDH, KEM doesn't verify whether it was "Bob" who've sent the ciphertext.
Instead of throwing an error when the ciphertext is encrypted by a different pubkey,
`decapsulate` will simply return a different shared secret.
ML-KEM is also probabilistic and relies on quality of CSPRNG.

### ML-DSA signatures

```ts
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from '@noble/post-quantum/utils.js';
import { sha512 } from '@noble/hashes/sha2.js';
const seed = randomBytes(32); // seed is optional
const keys = ml_dsa65.keygen(seed);
const msg = new TextEncoder().encode('hello noble');
const sig = ml_dsa65.sign(msg, keys.secretKey);
const isValid = ml_dsa65.verify(sig, msg, keys.publicKey);

// Optional parameters
const sigCtx = ml_dsa65.sign(msg, keys.secretKey, { context: new Uint8Array([1, 2, 3]) });
const sigDet = ml_dsa65.sign(msg, keys.secretKey, { extraEntropy: false }); // deterministic
const hml = ml_dsa65.prehash(sha512); // HashML-DSA
const isValidPre = hml.verify(hml.sign(msg, keys.secretKey), msg, keys.publicKey);
```

Lattice-based digital signature algorithm, defined in [FIPS-204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) ([website](https://www.pq-crystals.org/dilithium/index.shtml),
[repo](https://github.com/pq-crystals/dilithium)). Previously known as CRYSTALS-Dilithium.

- `context`: domain separation, up to 255 bytes; must match in `sign` and `verify`
- `extraEntropy`: hedged signing; 32 random bytes by default, `false` for deterministic, or custom 32 bytes
- `prehash(hash)`: HashML-DSA variant
- Unknown option keys throw, so typos like `{ ctx }` fail loudly
- `externalMu` (precomputed 64-byte µ) is only supported by `internal.sign` / `internal.verify`

> [!NOTE]
> FIPS 204 §3.6.4 (no floating-point): for speed, NTT and matrix-vector kernels use `float64`
> quotient estimates and exact-integer `Float64Array` accumulators (bounded below `2^53`), with
> verified interval bounds (`test/misc/unrolled-mldsa.js`). Outputs match ACVP vectors bit-for-bit,
> but strict conformance audits may flag this. Also ALL JS numbers are floats anyway.

### SLH-DSA signatures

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

Hash-based digital signature algorithm, defined in [FIPS-205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) ([website](https://sphincs.org), [repo](https://github.com/sphincs/sphincsplus)). Previously known as SPHINCS+.

`sign` / `verify` accept the same optional `context`, `extraEntropy` and `prehash(hash)`
(HashSLH-DSA) parameters as ML-DSA. With `extraEntropy: false`, signing is deterministic.

### Falcon signatures

```ts
import { falcon512, falcon1024 } from '@noble/post-quantum/falcon.js';
import { randomBytes } from '@noble/post-quantum/utils.js';
const seed3 = randomBytes(48); // seed is optional
const keys3 = falcon512.keygen(seed3);
const msg3 = new TextEncoder().encode('hello noble');
const sig3 = falcon512.sign(msg3, keys3.secretKey);
const isValid3 = falcon512.verify(sig3, msg3, keys3.publicKey);

// Low-level: caller-computed hash point (Uint16Array of N coefficients mod q) and raw s2
const hashPoint = new Uint16Array(512);
const s2 = falcon512.internal.sign(hashPoint, keys3.secretKey); // Int16Array
const isValid4 = falcon512.internal.verify(s2, hashPoint, keys3.publicKey);
```

Lattice-based digital signature algorithm from NIST PQC Round 3 ([website](https://falcon-sign.info/), [Round 3 submissions](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions)).
This is Falcon Round 3, not FN-DSA, which is not final yet.

- `falcon512`, `falcon1024`: variable-length detached signatures
- `falcon512padded`, `falcon1024padded`: fixed-length detached signatures
- `attached.seal` / `attached.open`: attached signatures, for Round 3 vectors and interop.
  `open` throws on failure and returns a fresh copy of the message; detached `verify` returns `false`
- Signing is randomized (fresh 40-byte nonce and 48-byte sampler seed): leave options unset in production.
  `extraEntropy: false` gives [Deterministic Falcon](https://github.com/algorand/falcon/blob/main/falcon-det.pdf)
- `internal.sign` / `internal.verify`: for protocols replacing the SHAKE256 hash-to-point,
  e.g. on-chain verifiers. The hash point must come from a cryptographic hash, never raw or
  attacker-chosen input. Signing is deterministic (seed derived from secret key and hash point;
  `random` option is for tests only) and skips the compressed-length check.
  May change or be removed once FN-DSA (FIPS-206) is out

### hybrid: X-Wing, KitchenSink and others

```js
import {
  ml_kem768_x25519, ml_kem768_p256, ml_kem1024_p384,
  KitchenSink_ml_kem768_x25519,
  QSF_ml_kem768_p256, QSF_ml_kem1024_p384,
} from '@noble/post-quantum/hybrid.js';
```

Post-quantum KEMs combined with elliptic curves:

- `ml_kem768_x25519`: X-Wing (ML-KEM-768 + X25519); no separate `XWing` alias
- `ml_kem768_p256`, `ml_kem1024_p384`: ML-KEM + P-256 / P-384, CG framework construction
- `KitchenSink_ml_kem768_x25519`: ML-KEM-768 + X25519 with HKDF-SHA256 combiner
- `QSF_ml_kem768_p256`, `QSF_ml_kem1024_p384`: legacy QSF/C2PRI presets; prefer `ml_kem*` in new code

Tested against drafts [hybrid-kems-12](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-hybrid-kems-12),
[concrete-hybrid-kems-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-03),
[xwing-kem-10](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10).

> [!WARNING]
> `_ecdhKem(curve)` is an internal raw-ECDH adapter, not an IND-CCA-secure KEM: no KDF, no binding
> of ciphertext or recipient public key. Use only inside a combiner that does that binding.

#### webcrypto: wrapper around built-ins

Async wrappers for ML-KEM, ML-DSA and `ml_kem768_x25519`, backed by the runtime's experimental WebCrypto API.

```ts
import { ml_kem768, ml_dsa65 } from '@noble/post-quantum/webcrypto.js';

if (await ml_kem768.isSupported()) {
  const aliceKeys = await ml_kem768.keygen();
  const { cipherText, sharedSecret: bobShared } = await ml_kem768.encapsulate(aliceKeys.publicKey);
  const aliceShared = await ml_kem768.decapsulate(cipherText, aliceKeys.secretKey);
}
if (await ml_dsa65.isSupported()) {
  const keys = await ml_dsa65.keygen();
  const msg = new TextEncoder().encode('hello noble');
  const sig = await ml_dsa65.sign(msg, keys.secretKey);
  const isValid = await ml_dsa65.verify(sig, msg, keys.publicKey);
}
```

- Secret keys are seeds (64 bytes ML-KEM, 32 bytes X25519 hybrid & ML-DSA), compatible with sync `keygen(seed)`
- ML-DSA supports `context`; `isSupported()` doesn't probe it, so some runtimes (Deno) throw `NotSupportedError` on non-empty `context`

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

For this package, there are 2 dependencies; and a few dev dependencies:

- [noble-hashes](https://github.com/paulmillr/noble-hashes) provides cryptographic hashing functionality, used internally in every algorithm
- [noble-curves](https://github.com/paulmillr/noble-curves) provides elliptic curve cryptography for hybrid algorithms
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
