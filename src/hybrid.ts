/**
 * Post-Quantum Hybrid Cryptography
 *
 * The current implementation is flawed and likely redundant. We should offer
 * a small, generic API to compose hybrid schemes instead of reimplementing
 * protocol-specific logic (SSH, GPG, etc.) with ad hoc encodings.
 *
 * 1. Core Issues
 *    - sign/verify: implemented as two separate operations with different keys.
 *    - EC getSharedSecret: could be refactored into a proper KEM.
 *    - Multiple calls: keys, signatures, and shared secrets could be
 *      concatenated to reduce the number of API invocations.
 *    - Reinvention: most libraries add strange domain separations and
 *      encodings instead of simple byte concatenation.
 *
 * 2. API Goals
 *    - Provide primitives to build hybrids generically.
 *    - Avoid embedding SSH- or GPG-specific formats in the core API.
 *
 * 3. Edge Cases
 *    • Variable-length signatures:
 *      - DER-encoded (Weierstrass curves).
 *      - Falcon (unpadded).
 *      - Concatenation works only if length is fixed; otherwise a length
 *        prefix is required (but that breaks compatibility).
 *
 *    • getSharedSecret:
 *      - Default: non-KEM (authenticated ECDH).
 *      - KEM conversion: generate a random SK to remove implicit auth.
 *
 * 4. Common Pitfalls
 *    - Seed expansion:
 *      • Expanding a small seed into multiple keys reduces entropy.
 *      • API should allow identity mapping (no expansion).
 *
 *    - Skipping full point encoding:
 *      • Some omit the compression byte (parity) for WebCrypto compatibility.
 *      • Better: hash the raw secret; coordinate output is already non-uniform.
 *      • Some curves (e.g., X448) produce secrets that must be re-hashed to match
 *        symmetric-key lengths.
 *
 *    - Combiner inconsistencies:
 *      • Different domain separations and encodings across libraries.
 *      • Should live at the application layer, since key lengths vary.
 *
 * 5. Protocol Examples
 *    - SSH:
 *      • Concatenate keys.
 *      • Combiner: SHA-512.
 *
 *    - GPG:
 *      • Concatenate keys.
 *      • Combiner:
 *        SHA3-256(kemShare || ecdhShare || ciphertext || pubKey || algId || domSep || len(domSep))
 *
 *    - TLS:
 *      • Transcript-based derivation (HKDF).
 *
 * 6. Relevant Specs & Implementations
 *    - IETF Hybrid KEM drafts:
 *      • draft-irtf-cfrg-hybrid-kems
 *      • draft-connolly-cfrg-xwing-kem
 *      • draft-westerbaan-tls-xyber768d00
 *
 *    - PQC Libraries:
 *      • superdilithium (cyph/pqcrypto.js) – low adoption.
 *      • hybrid-pqc (DogeProtocol, quantumcoinproject) – complex encodings.
 *
 * 7. Signatures
 *    - Ed25519: fixed-size, easy to support.
 *    - Variable-size: introduces custom format requirements; best left to
 *      higher-level code.
 *
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { type EdDSA } from '@noble/curves/abstract/edwards.js';
import { type MontgomeryECDH } from '@noble/curves/abstract/montgomery.js';
import { type ECDSA } from '@noble/curves/abstract/weierstrass.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { p256, p384 } from '@noble/curves/nist.js';
import {
  abool,
  afunction,
  asciiToBytes,
  bytesToNumberBE,
  bytesToNumberLE,
  concatBytes,
  numberToBytesBE,
} from '@noble/curves/utils.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { abytes, ahash, anumber, isBytes, type CHash, type CHashXOF } from '@noble/hashes/utils.js';
import { keccakAbsorbBI, keccakSqueezeBytesBI } from './_hashes.ts';
import { ml_kem1024, ml_kem768 } from './ml-kem.ts';
import {
  aobject,
  astring,
  cleanBytes,
  copyBytes,
  randomBytes,
  splitCoder,
  validateSigOpts,
  validateVerOpts,
  type CryptoKeys,
  type KEM,
  type Signer,
} from './utils.ts';

type CurveAll = ECDSA | EdDSA | MontgomeryECDH;
type CurveECDH = ECDSA | MontgomeryECDH;
type CurveSign = ECDSA | EdDSA;
const validateKEM = (kem: KEM, title: string): KEM => {
  const k = aobject<KEM>(kem, title);
  aobject(k.lengths, `${title}.lengths`);
  afunction(k.keygen, `${title}.keygen`);
  afunction(k.getPublicKey, `${title}.getPublicKey`);
  afunction(k.encapsulate, `${title}.encapsulate`);
  afunction(k.decapsulate, `${title}.decapsulate`);
  return k;
};
const validateSigner = (signer: Signer, title: string): Signer => {
  const s = aobject<Signer>(signer, title);
  aobject(s.lengths, `${title}.lengths`);
  afunction(s.keygen, `${title}.keygen`);
  afunction(s.getPublicKey, `${title}.getPublicKey`);
  afunction(s.sign, `${title}.sign`);
  afunction(s.verify, `${title}.verify`);
  return s;
};

// Can re-use if decide to signatures support, on other hand getSecretKey is specific and ugly
function ecKeygen(curve: CurveAll, allowZeroKey: boolean = false) {
  const c = aobject<CurveAll>(curve, 'curve');
  aobject(c.lengths, 'curve.lengths');
  afunction(c.keygen, 'curve.keygen');
  afunction(c.getPublicKey, 'curve.getPublicKey');
  abool(allowZeroKey, 'allowZeroKey');
  const lengths = curve.lengths;
  let keygen = curve.keygen;
  if (allowZeroKey) {
    // Only the ECDSA/Weierstrass branch uses raw scalar-byte secret keys here. Edwards seeds are
    // hashed/pruned and Montgomery keys are clamped byte strings, so forcing Point.Fn semantics on
    // those curves would change key construction instead of just relaxing scalar range handling.
    if (!('getSharedSecret' in curve && 'sign' in curve && 'verify' in curve))
      throw new Error('allowZeroKey requires a Weierstrass curve');
    // This legacy flag is really "skip the +1 shift" for vector matching, not "accept scalar 0".
    // It swaps seeded Weierstrass keygen from reduction into [1, ORDER) to direct reduction into
    // [0, ORDER), which preserves exact reduced bytes but still leaves scalar 0 invalid.
    // This is ugly, but we need to return exact results here.
    const wCurve = curve as ECDSA;
    const Fn = wCurve.Point.Fn;
    // Unlike noble-curves' seeded Weierstrass keygen, this path removes the post-reduction +1.
    // That is enough to match exact reduced-vector bytes, but an all-zero seed still reduces to
    // scalar 0 here and getPublicKey(secretKey) throws instead of "allowing zero".
    keygen = (seed: Uint8Array = randomBytes(lengths.seed)) => {
      abytes(seed, lengths.seed!, 'seed');
      const seedScalar = Fn.isLE ? bytesToNumberLE(seed) : bytesToNumberBE(seed);
      // Reduce directly into [0, ORDER); scalar 0 still stays invalid.
      const secretKey = Fn.toBytes(Fn.create(seedScalar));
      return {
        secretKey: secretKey as Uint8Array<ArrayBuffer>,
        publicKey: curve.getPublicKey(secretKey),
      };
    };
  }
  return {
    lengths: { secretKey: lengths.secretKey, publicKey: lengths.publicKey, seed: lengths.seed },
    keygen: (seed?: Uint8Array) => {
      const keys = keygen(seed);
      // Edwards/Montgomery curve.keygen(seed) hand back the caller's seed storage as secretKey.
      // Detach it so the exported secretKey never aliases caller-owned seed bytes (same rule as
      // combineKeys): later caller mutation of the seed must not silently change the secret key.
      const aliasesSeed = seed !== undefined && keys.secretKey.buffer === seed.buffer;
      return {
        secretKey: aliasesSeed ? copyBytes(keys.secretKey) : keys.secretKey,
        publicKey: keys.publicKey,
      } as {
        secretKey: Uint8Array<ArrayBuffer>;
        publicKey: Uint8Array<ArrayBuffer>;
      };
    },
    getPublicKey: (secretKey: Uint8Array) =>
      curve.getPublicKey(secretKey) as Uint8Array<ArrayBuffer>,
  };
}

/**
 * Wraps an ECDH-capable curve as a KEM.
 * Shared secrets stay in the wrapped curve's raw ECDH byte format with no built-in KDF.
 *
 * SECURITY: this is a low-level component adapter, not a standalone IND-CCA-secure KEM. It does
 * not bind the encapsulation or recipient public key into the secret, so distinct accepted point
 * encodings can produce the same output. Use it only inside a construction whose specified
 * combiner binds those values, or use a standardized DHKEM with labeled extract-and-expand.
 *
 * On SEC 1 / Weierstrass curves, that means the compressed shared-point body without the
 * 1-byte `0x02` / `0x03` prefix.
 * The X25519 path also leaves RFC 7748's optional all-zero shared-secret check to callers.
 * @param curve - Curve with `getSharedSecret`.
 * @param allowZeroKey - Legacy vector-matching toggle for Weierstrass keygen.
 * On Weierstrass curves this removes the usual post-reduction `+1` shift, changing seeded scalar
 * reduction from `[1, ORDER)` to direct reduction into `[0, ORDER)`. It does not make scalar zero
 * valid: an all-zero seed still derives scalar `0` and throws in `curve.getPublicKey(...)`.
 * Only supported on Weierstrass/ECDSA curves.
 * @returns KEM wrapper over the curve.
 * @throws If the curve does not expose `getSharedSecret`. {@link Error}
 * @example
 * Wrap an ECDH-capable curve as a generic KEM.
 * ```ts
 * import { x25519 } from '@noble/curves/ed25519.js';
 * import { _ecdhKem } from '@noble/post-quantum/hybrid.js';
 * const kem = _ecdhKem(x25519);
 * const publicKeyLen = kem.lengths.publicKey;
 * ```
 */
export function _ecdhKem(curve: CurveECDH, allowZeroKey: boolean = false): KEM {
  const kg = ecKeygen(curve, allowZeroKey);
  if (!curve.getSharedSecret) throw new Error('wrong curve'); // ed25519 doesn't have one!
  // Resolve once, from an own field: Montgomery `lengths` has no such key, and a value inherited
  // from a polluted Object.prototype must not change the shared-secret layout.
  const hasPrefix =
    Object.prototype.hasOwnProperty.call(curve.lengths, 'publicKeyHasPrefix') &&
    curve.lengths.publicKeyHasPrefix === true;
  // Standalone (not `this.decapsulate`) so encapsulate works even when methods are destructured.
  const decapsulate = (cipherText: Uint8Array, secretKey: Uint8Array) => {
    const res = curve.getSharedSecret(secretKey, cipherText);
    return (hasPrefix ? res.subarray(1) : res) as Uint8Array<ArrayBuffer>;
  };
  return {
    lengths: { ...kg.lengths, msg: kg.lengths.seed, cipherText: kg.lengths.publicKey },
    keygen: kg.keygen,
    getPublicKey: kg.getPublicKey,
    encapsulate(publicKey: Uint8Array, rand: Uint8Array = randomBytes(curve.lengths.seed)) {
      // Some curve.keygen(seed) paths reuse the provided seed buffer as secretKey; detach caller
      // randomness first so cleanBytes() only wipes wrapper-owned material.
      const seed = copyBytes(rand);
      let ek: Uint8Array | undefined = undefined;
      try {
        const keys = kg.keygen(seed);
        ek = keys.secretKey;
        const sharedSecret = decapsulate(publicKey, ek);
        const pk = keys.publicKey;
        const cipherText = (
          pk.buffer === seed.buffer || pk.buffer === ek.buffer ? copyBytes(pk) : pk
        ) as Uint8Array<ArrayBuffer>;
        return { sharedSecret, cipherText };
      } finally {
        // Invalid peer public keys can make decapsulation throw; wipe both the detached seed and
        // derived ephemeral secret key even when encapsulation aborts before returning.
        cleanBytes(seed);
        if (ek) cleanBytes(ek);
      }
    },
    decapsulate,
  };
}

/**
 * Wraps a curve signer as a generic `Signer`.
 * Signatures stay in the wrapped curve's native byte encoding.
 * This wrapper does not normalize or document which per-curve signing options are meaningful.
 * @param curve - Curve with `sign` and `verify`.
 * @param allowZeroKey - Legacy vector-matching toggle for Weierstrass keygen.
 * On Weierstrass curves this removes the usual post-reduction `+1` shift, changing seeded scalar
 * reduction from `[1, ORDER)` to direct reduction into `[0, ORDER)`. It does not make scalar zero
 * valid: an all-zero seed still derives scalar `0` and throws in `curve.getPublicKey(...)`.
 * Only supported on Weierstrass/ECDSA curves.
 * @returns Signer wrapper over the curve.
 * @throws If the curve does not expose `sign` and `verify`. {@link Error}
 * @example
 * Wrap a curve signer as a generic signer.
 * ```ts
 * import { ed25519 } from '@noble/curves/ed25519.js';
 * import { ecSigner } from '@noble/post-quantum/hybrid.js';
 * const signer = ecSigner(ed25519);
 * const sigLen = signer.lengths.signature;
 * ```
 */
export function ecSigner(curve: CurveSign, allowZeroKey: boolean = false): Signer {
  const kg = ecKeygen(curve, allowZeroKey);
  if (!curve.sign || !curve.verify) throw new Error('wrong curve'); // ed25519 doesn't have one!
  return {
    lengths: { ...kg.lengths, signature: curve.lengths.signature, signRand: 0 },
    keygen: kg.keygen,
    getPublicKey: kg.getPublicKey,
    sign: (message, secretKey, opts = {}) => {
      opts = validateSigOpts(opts);
      // This generic wrapper intentionally keeps the Signer contract to message + key only.
      // Backend-specific knobs like ECDSA extraEntropy or Ed25519ctx context cannot be forwarded
      // uniformly through combineSigners(), so callers that need them must use the curve directly.
      if (opts.extraEntropy !== undefined)
        throw new Error(
          'ecSigner does not support extraEntropy; use the underlying curve directly'
        );
      if (opts.context !== undefined)
        throw new Error('ecSigner does not support context; use the underlying curve directly');
      return curve.sign(message, secretKey);
    },
    /** Verify one wrapped curve signature.
     * Requires a synchronous boolean verdict from the curve. Throws on unsupported generic opts
     * and propagates wrapped-curve errors.
     */
    verify: (signature, message, publicKey, opts = {}) => {
      opts = validateVerOpts(opts);
      if (opts.context !== undefined)
        throw new Error('ecSigner does not support context; use the underlying curve directly');
      return abool(curve.verify(signature, message, publicKey), 'curve.verify()');
    },
  };
}

function positiveLength(value: number, title: string): number {
  const length = anumber(value, title);
  if (length === 0) throw new RangeError(`"${title}" expected integer greater than 0, got 0`);
  return length;
}

function splitLengths<K extends string, T extends { lengths: Partial<Record<K, number>> }>(
  lst: T[],
  name: K
) {
  // Preserve caller order exactly; raw numeric fields still decode as splitCoder() subarray views.
  const coder = splitCoder(
    name,
    ...lst.map((i) => {
      if (typeof i.lengths[name] !== 'number') throw new Error('wrong length: ' + name);
      return positiveLength(i.lengths[name], name);
    })
  );
  positiveLength(coder.bytesLen, name);
  return coder;
}

/** Seed-expansion callback used by the hybrid combiners. */
export type ExpandSeed = (seed: Uint8Array, len: number) => Uint8Array<ArrayBuffer>;
type XOF = CHashXOF<any, { dkLen: number }>;

// It is XOF for most cases, but can be more complex!
/**
 * Adapts an XOF into an `ExpandSeed` callback.
 * The returned callback interprets its second argument as an output byte length passed as `dkLen`.
 * @param xof - Extendable-output hash function.
 * @returns Seed expander using `dkLen`.
 * @example
 * Adapt an XOF into a seed expander.
 * ```ts
 * import { shake256 } from '@noble/hashes/sha3.js';
 * import { expandSeedXof } from '@noble/post-quantum/hybrid.js';
 * const expandSeed = expandSeedXof(shake256);
 * const seed = expandSeed(new Uint8Array([1]), 4);
 * ```
 */
export function expandSeedXof(xof: XOF): ExpandSeed {
  // Forward the caller seed directly: XOFs are expected to treat inputs as read-only, and this
  // adapter only translates the requested byte length into the hash API's `dkLen` option.
  return (seed: Uint8Array, seedLen: number): Uint8Array<ArrayBuffer> =>
    (xof as XOF)(seed, {
      dkLen: anumber(seedLen, 'seedLen'),
    });
}

/** Combines public keys, ciphertexts, and shared secrets into one shared secret. */
export type Combiner = (
  publicKeys: Uint8Array[],
  cipherTexts: Uint8Array[],
  sharedSecrets: Uint8Array[]
) => Uint8Array<ArrayBuffer>;

function combineKeys(
  realSeedLen: number | undefined, // how much bytes expandSeed expects
  expandSeed_: ExpandSeed,
  ...ck_: CryptoKeys[]
) {
  const expandSeed = expandSeed_ as ExpandSeed;
  const ck = ck_ as CryptoKeys[];
  const seedCoder = splitLengths(ck, 'seed');
  const pkCoder = splitLengths(ck, 'publicKey');
  // Allows to use identity functions for combiner/expandSeed
  const rootSeedLen = positiveLength(
    realSeedLen === undefined ? seedCoder.bytesLen : realSeedLen,
    'realSeedLen'
  );
  function expandDecapsulationKey(seed: Uint8Array): {
    secretKey: Uint8Array<ArrayBuffer>[];
    publicKey: Uint8Array<ArrayBuffer>[];
  } {
    abytes(seed, rootSeedLen);
    const expandedRaw = expandSeed(seed, seedCoder.bytesLen);
    // Identity/subarray expanders can hand back caller-owned seed storage. Detach those outputs so
    // later cleanup can wipe the expanded schedule without mutating the caller's root seed bytes.
    const expandedSeed = expandedRaw.buffer === seed.buffer ? copyBytes(expandedRaw) : expandedRaw;
    const expanded: Uint8Array[] = [];
    const keySecret: Uint8Array[] = [];
    const secretKey: Uint8Array[] = [];
    const publicKey: Uint8Array[] = [];
    let ok = false;
    try {
      // seedCoder.decode() returns zero-copy slices into expandedSeed and can throw before child
      // keygen() runs, so keep the raw expanded buffer separate and copy each child seed before any
      // later cleanup wipes the shared backing bytes.
      for (const part of seedCoder.decode(expandedSeed)) expanded.push(copyBytes(part));
      for (let i = 0; i < ck.length; i++) {
        const keys = ck[i].keygen(expanded[i]);
        keySecret.push(keys.secretKey);
        secretKey.push(copyBytes(keys.secretKey));
        publicKey.push(keys.publicKey);
      }
      ok = true;
      return { secretKey, publicKey } as {
        secretKey: Uint8Array<ArrayBuffer>[];
        publicKey: Uint8Array<ArrayBuffer>[];
      };
    } finally {
      // Child keygen() can throw after deriving only a prefix of the composite key schedule. Keep
      // the exported copies on success, but wipe all temporary and partially built secret material
      // on either path so failures do not strand derived child seeds in memory.
      cleanBytes(expandedSeed, expanded, keySecret);
      if (!ok) cleanBytes(secretKey);
    }
  }
  // Standalone (not a method) so getPublicKey / destructured usage never depends on `this`.
  const keygen = (seed?: Uint8Array) => {
    // Detach the root: the exported secretKey must not alias caller-owned seed bytes, so later
    // caller mutation of the seed cannot silently change the secret key (and vice versa).
    const root = seed === undefined ? randomBytes(rootSeedLen) : copyBytes(seed);
    let res;
    try {
      const { publicKey: pk, secretKey } = expandDecapsulationKey(root);
      try {
        res = {
          secretKey: root,
          publicKey: pkCoder.encode(pk),
        };
      } finally {
        // The exported secretKey is the (detached) root seed; child secret keys are internal
        // expansion outputs that are cleaned whether encoding succeeds or throws.
        cleanBytes(pk, secretKey);
      }
      return res;
    } finally {
      if (!res) cleanBytes(root);
    }
  };
  return {
    info: { lengths: { seed: rootSeedLen, publicKey: pkCoder.bytesLen, secretKey: rootSeedLen } },
    // Composite secret keys are root seeds, so public-key derivation reruns key expansion from
    // that seed instead of decoding a packed child-secret-key structure.
    getPublicKey: (secretKey: Uint8Array) => {
      // keygen() treats a missing seed as "generate one"; a missing secret key must throw instead.
      abytes(secretKey, rootSeedLen, 'secretKey');
      const keys = keygen(secretKey);
      // keygen detaches its exported root; getPublicKey discards that half of the result.
      cleanBytes(keys.secretKey);
      return keys.publicKey;
    },
    keygen,
    expandDecapsulationKey,
    realSeedLen: rootSeedLen,
  };
}

// This generic function that combines multiple KEMs into single one
/**
 * Combines multiple KEMs into one composite KEM.
 * @param realSeedLen - Positive input seed length expected by `expandSeed`, or `undefined` to use
 * the sum of component seed lengths. Callers remain responsible for choosing a security-appropriate
 * size.
 * @param realMsgLen - Positive shared-secret length returned by `combiner`, or `undefined` to use
 * the sum of component message lengths.
 * @param expandSeed - Seed expander used to derive per-KEM seeds.
 * @param combiner - Combines the per-KEM outputs into one shared secret.
 * @param kems - At least one KEM implementation. A construction advertised as hybrid normally
 * supplies two or more.
 * @returns Composite KEM.
 * @throws On wrong argument types. {@link TypeError}
 * @throws If there are no components or any required length resolves to zero. {@link RangeError}
 * @example
 * Combine multiple KEMs into one composite KEM.
 * ```ts
 * import { shake256 } from '@noble/hashes/sha3.js';
 * import { combineKEMS, expandSeedXof } from '@noble/post-quantum/hybrid.js';
 * import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
 * const hybrid = combineKEMS(
 *   32,
 *   32,
 *   expandSeedXof(shake256),
 *   (_pk, _ct, sharedSecrets) => sharedSecrets[0].slice(),
 *   ml_kem768,
 *   ml_kem768
 * );
 * const { publicKey } = hybrid.keygen();
 * ```
 */
export function combineKEMS(
  realSeedLen: number | undefined, // how much bytes expandSeed expects
  realMsgLen: number | undefined, // how much bytes combiner returns
  expandSeed: ExpandSeed,
  combiner: Combiner,
  ...kems: KEM[]
): KEM {
  if (realSeedLen !== undefined) positiveLength(realSeedLen, 'realSeedLen');
  if (realMsgLen !== undefined) positiveLength(realMsgLen, 'realMsgLen');
  if (typeof expandSeed !== 'function')
    throw new TypeError('"expandSeed" expected function, got type=' + typeof expandSeed);
  if (typeof combiner !== 'function')
    throw new TypeError('"combiner" expected function, got type=' + typeof combiner);
  const rawCombiner = combiner as Combiner;
  const rawKems = kems as KEM[];
  if (rawKems.length === 0) throw new RangeError('combineKEMS requires at least one KEM');
  for (let i = 0; i < rawKems.length; i++) validateKEM(rawKems[i], `kems[${i}]`);
  const keys = combineKeys(realSeedLen, expandSeed, ...rawKems);
  const ctCoder = splitLengths(rawKems, 'cipherText');
  const pkCoder = splitLengths(rawKems, 'publicKey');
  const msgCoder = splitLengths(rawKems, 'msg');
  const sharedSecretLen = positiveLength(
    realMsgLen === undefined ? msgCoder.bytesLen : realMsgLen,
    'realMsgLen'
  );
  const lengths = Object.freeze({
    ...keys.info.lengths,
    msg: sharedSecretLen,
    msgRand: msgCoder.bytesLen,
    cipherText: ctCoder.bytesLen,
  });
  const combine = (
    publicKeys: Uint8Array[],
    cipherTexts: Uint8Array[],
    sharedSecrets: Uint8Array[]
  ): Uint8Array<ArrayBuffer> => {
    const combined = rawCombiner(publicKeys, cipherTexts, sharedSecrets);
    try {
      return copyBytes(abytes(combined, sharedSecretLen, 'sharedSecret'));
    } catch (error) {
      if (isBytes(combined)) {
        // A combiner may return any callback argument. Public keys during encapsulation and
        // ciphertexts during decapsulation are views into caller-owned inputs, so wipe an invalid
        // byte result only when its range does not overlap either public argument vector. Child
        // shared-secret aliases are already wiped by the operation's outer finally block.
        const overlaps = (value: Uint8Array) =>
          combined.buffer === value.buffer &&
          combined.byteOffset < value.byteOffset + value.byteLength &&
          value.byteOffset < combined.byteOffset + combined.byteLength;
        const aliasesPublicInput =
          (publicKeys as Uint8Array[]).some(overlaps) ||
          (cipherTexts as Uint8Array[]).some(overlaps);
        if (!aliasesPublicInput) cleanBytes(combined);
      }
      throw error;
    }
  };
  return Object.freeze({
    lengths,
    getPublicKey: keys.getPublicKey,
    keygen: keys.keygen,
    encapsulate(pk: Uint8Array, randomness: Uint8Array = randomBytes(msgCoder.bytesLen)) {
      const pks = pkCoder.decode(pk);
      const rand = msgCoder.decode(randomness);
      const sharedSecret: Uint8Array[] = [];
      const cipherText: Uint8Array[] = [];
      try {
        for (let i = 0; i < rawKems.length; i++) {
          const enc = rawKems[i].encapsulate(pks[i], rand[i]);
          sharedSecret.push(enc.sharedSecret);
          cipherText.push(enc.cipherText);
        }
        // Validate and detach public ciphertexts before deriving a final secret from them. This
        // also ensures a malformed child cannot make us allocate and then strand a combined key.
        const encodedCipherText = ctCoder.encode(cipherText);
        return {
          // Detach the combiner result before cleanup: a caller-provided combiner may alias one of
          // the child sharedSecret buffers, and those child buffers are zeroized immediately below.
          sharedSecret: combine(pks, cipherText, sharedSecret),
          cipherText: encodedCipherText,
        };
      } finally {
        // Child encapsulation or combiner failures can happen after some components already
        // returned secret material; zeroize whatever was produced before propagating the error.
        cleanBytes(sharedSecret, cipherText);
      }
    },
    decapsulate(ct: Uint8Array, seed: Uint8Array) {
      const cts = ctCoder.decode(ct);
      const { publicKey, secretKey } = keys.expandDecapsulationKey(seed);
      const sharedSecret: Uint8Array[] = [];
      try {
        // Child decapsulate() is inside the try: it can throw on an attacker-supplied ciphertext
        // (e.g. a low-order X25519 point), and by then the expanded child secret keys — plus any
        // child shared secrets already produced — are live and must still be wiped.
        for (let i = 0; i < rawKems.length; i++)
          sharedSecret.push(rawKems[i].decapsulate(cts[i], secretKey[i]));
        // Detach the decapsulation result before cleanup: the combiner may hand back one of the
        // child shared-secret buffers, and those temporary buffers are zeroized below.
        return combine(publicKey, cts, sharedSecret);
      } finally {
        // Decapsulation only needs the expanded child secret keys and child shared secrets for this
        // call; keep the caller/root seed intact, but wipe all derived material even on errors.
        cleanBytes(secretKey, sharedSecret);
      }
    },
  });
}
// There is no specs for this, but can be useful
// realSeedLen: how much bytes expandSeed expects.
/**
 * Combines multiple signers into one composite signer.
 * @param realSeedLen - Positive input seed length expected by `expandSeed`, or `undefined` to use
 * the sum of component seed lengths. Callers remain responsible for choosing a security-appropriate
 * size.
 * @param expandSeed - Seed expander used to derive per-signer seeds.
 * @param signers - At least one signer. A construction advertised as hybrid normally supplies two
 * or more.
 * @returns Composite signer.
 * @throws On wrong argument types. {@link TypeError}
 * @throws If there are no components or any required length resolves to zero. {@link RangeError}
 * @example
 * Combine multiple signers into one composite signer.
 * ```ts
 * import { shake256 } from '@noble/hashes/sha3.js';
 * import { combineSigners, expandSeedXof } from '@noble/post-quantum/hybrid.js';
 * import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
 * const hybrid = combineSigners(32, expandSeedXof(shake256), ml_dsa44, ml_dsa44);
 * const seed = new Uint8Array(hybrid.lengths.seed!).fill(1);
 * const { secretKey, publicKey } = hybrid.keygen(seed);
 * const msg = new TextEncoder().encode('hello noble');
 * const sig = hybrid.sign(msg, secretKey);
 * const isValid = hybrid.verify(sig, msg, publicKey);
 * ```
 */
export function combineSigners(
  realSeedLen: number | undefined,
  expandSeed: ExpandSeed,
  ...signers: Signer[]
): Signer {
  if (realSeedLen !== undefined) positiveLength(realSeedLen, 'realSeedLen');
  if (typeof expandSeed !== 'function')
    throw new TypeError('"expandSeed" expected function, got type=' + typeof expandSeed);
  const rawSigners = signers as Signer[];
  if (rawSigners.length === 0) throw new RangeError('combineSigners requires at least one signer');
  for (let i = 0; i < rawSigners.length; i++) validateSigner(rawSigners[i], `signers[${i}]`);
  const keys = combineKeys(realSeedLen, expandSeed, ...rawSigners);
  const sigCoder = splitLengths(rawSigners, 'signature');
  const pkCoder = splitLengths(rawSigners, 'publicKey');
  return {
    lengths: { ...keys.info.lengths, signature: sigCoder.bytesLen, signRand: 0 },
    getPublicKey: keys.getPublicKey,
    keygen: keys.keygen,
    sign(message, seed, opts = {}) {
      opts = validateSigOpts(opts);
      // This generic wrapper intentionally keeps the composite signer contract to message + root
      // seed only. Per-signer opts like context or extraEntropy cannot be preserved uniformly
      // across mixed backends, so callers that need them must use the underlying signer directly.
      if (opts.extraEntropy !== undefined)
        throw new Error(
          'combineSigners does not support extraEntropy; use the underlying signer directly'
        );
      if (opts.context !== undefined)
        throw new Error(
          'combineSigners does not support context; use the underlying signer directly'
        );
      const { secretKey } = keys.expandDecapsulationKey(seed);
      try {
        const sigs = rawSigners.map((i, j) => i.sign(message, secretKey[j]));
        return sigCoder.encode(sigs);
      } finally {
        // Composite secret keys are root seeds; the per-signer child secret keys are temporary
        // expansion outputs and must not stay live after the combined signature is produced.
        cleanBytes(secretKey);
      }
    },
    /** Verify one combined signature.
     * A failing child verify returns `false`. Throws on unsupported generic opts, wrong-length
     * aggregate signature or publicKey (matching ml-dsa / slh-dsa behavior), or a non-boolean
     * child verdict.
     */
    verify: (signature, message, publicKey, opts = {}) => {
      opts = validateVerOpts(opts);
      if (opts.context !== undefined)
        throw new Error(
          'combineSigners does not support context; use the underlying signer directly'
        );
      // Wrong aggregate lengths are API misuse and throw, consistent with ml-dsa / slh-dsa:
      // TypeError for non-byte arguments, RangeError for a wrong length.
      abytes(signature, undefined, 'signature');
      const pks = pkCoder.decode(publicKey);
      abytes(signature, sigCoder.bytesLen, 'signature');
      const sigs = sigCoder.decode(signature);
      for (let i = 0; i < rawSigners.length; i++) {
        const valid = rawSigners[i].verify(sigs[i], message, pks[i]);
        if (!abool(valid, `signers[${i}].verify()`)) return false;
      }
      return true;
    },
  };
}

/**
 * Builds a QSF hybrid KEM preset from a PQ KEM and an elliptic-curve KEM.
 * The combined shared-secret length follows `kdf.outputLen`; the built-in presets use 32-byte
 * SHA3-256 output, while custom `kdf` choices inherit their own digest size.
 * Its combiner hashes `ss0 || ss1 || ct1 || pk1 || label`, not the full
 * `(c1, c2, ek1, ek2)` example input shape from SP 800-227 equation (15).
 * Labels are encoded with `asciiToBytes()`, so non-ASCII labels are rejected.
 * @param label - Domain-separation label.
 * @param pqc - Post-quantum KEM.
 * @param curveKEM - Classical curve KEM.
 * @param xof - XOF used for seed expansion.
 * @param kdf - Hash used for the final combiner.
 * @returns Hybrid KEM.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Build a QSF hybrid KEM preset from a PQ KEM and an elliptic-curve KEM.
 * ```ts
 * import { p256 } from '@noble/curves/nist.js';
 * import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
 * import { QSF, _ecdhKem } from '@noble/post-quantum/hybrid.js';
 * import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
 * const kem = QSF('example', ml_kem768, _ecdhKem(p256, true), shake256, sha3_256);
 * const publicKeyLen = kem.lengths.publicKey;
 * ```
 */
export function QSF(label: string, pqc: KEM, curveKEM: KEM, xof: XOF, kdf: CHash): KEM {
  astring(label, 'label');
  validateKEM(pqc, 'pqc');
  validateKEM(curveKEM, 'curveKEM');
  if (typeof xof !== 'function' || typeof (xof as any).create !== 'function')
    throw new TypeError('"xof" expected hash function, got type=' + typeof xof);
  ahash(xof);
  if (typeof kdf !== 'function' || typeof (kdf as any).create !== 'function')
    throw new TypeError('"kdf" expected hash function, got type=' + typeof kdf);
  ahash(kdf);
  return combineKEMS(
    32,
    kdf.outputLen,
    expandSeedXof(xof),
    (pk: Uint8Array[], ct: Uint8Array[], ss: Uint8Array[]) =>
      kdf(concatBytes(ss[0], ss[1], ct[1], pk[1], asciiToBytes(label))),
    pqc,
    curveKEM
  );
}

/** QSF preset combining ML-KEM-768 with P-256. */
export const QSF_ml_kem768_p256: KEM = /* @__PURE__ */ (() =>
  QSF(
    'QSF-KEM(ML-KEM-768,P-256)-XOF(SHAKE256)-KDF(SHA3-256)',
    ml_kem768,
    _ecdhKem(p256, true),
    shake256,
    sha3_256
  ))();
/** QSF preset combining ML-KEM-1024 with P-384. */
export const QSF_ml_kem1024_p384: KEM = /* @__PURE__ */ (() =>
  QSF(
    'QSF-KEM(ML-KEM-1024,P-384)-XOF(SHAKE256)-KDF(SHA3-256)',
    ml_kem1024,
    _ecdhKem(p384, true),
    shake256,
    sha3_256
  ))();

/**
 * Builds the "KitchenSink" hybrid KEM combiner.
 * The current builder always derives a fixed 32-byte output,
 * regardless of the hash's native output size.
 * Its HKDF extract step uses implicit zero salt with IKM
 * `hybrid_prk || ss0 || ss1 || ct0 || pk0 || ct1 || pk1 || label`.
 * Its HKDF expand step fixes `info` to `len || 'shared_secret' || ''`.
 * Labels are encoded with `asciiToBytes()`, so non-ASCII labels are rejected.
 * @param label - Domain-separation label.
 * @param pqc - Post-quantum KEM.
 * @param curveKEM - Classical curve KEM.
 * @param xof - XOF used for seed expansion.
 * @param hash - Hash used for HKDF extraction and expansion.
 * @returns Hybrid KEM.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Build the "KitchenSink" hybrid KEM combiner.
 * ```ts
 * import { sha256 } from '@noble/hashes/sha2.js';
 * import { shake256 } from '@noble/hashes/sha3.js';
 * import { createKitchenSink, _ecdhKem } from '@noble/post-quantum/hybrid.js';
 * import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
 * import { x25519 } from '@noble/curves/ed25519.js';
 * const kem = createKitchenSink('example', ml_kem768, _ecdhKem(x25519), shake256, sha256);
 * const publicKeyLen = kem.lengths.publicKey;
 * ```
 */
export function createKitchenSink(
  label: string,
  pqc: KEM,
  curveKEM: KEM,
  xof: XOF,
  hash: CHash
): KEM {
  astring(label, 'label');
  validateKEM(pqc, 'pqc');
  validateKEM(curveKEM, 'curveKEM');
  if (typeof xof !== 'function' || typeof (xof as any).create !== 'function')
    throw new TypeError('"xof" expected hash function, got type=' + typeof xof);
  ahash(xof);
  if (typeof hash !== 'function' || typeof (hash as any).create !== 'function')
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  return combineKEMS(
    32,
    32,
    expandSeedXof(xof),
    (pk: Uint8Array[], ct: Uint8Array[], ss: Uint8Array[]) => {
      const preimage = concatBytes(ss[0], ss[1], ct[0], pk[0], ct[1], pk[1], asciiToBytes(label));
      const len = 32;
      const ikm = concatBytes(asciiToBytes('hybrid_prk'), preimage);
      const prk = extract(hash, ikm);
      const info = concatBytes(
        numberToBytesBE(len, 2),
        asciiToBytes('shared_secret'),
        asciiToBytes('')
      );
      const res = expand(hash, prk, info, len);
      cleanBytes(prk, info, ikm, preimage);
      return res;
    },
    pqc,
    curveKEM
  );
}

// Internal alias only: this stays exactly `_ecdhKem(x25519)`
// and inherits that wrapper's mutation/oracle behavior.
const x25519kem = /* @__PURE__ */ _ecdhKem(x25519);
/** KitchenSink preset combining ML-KEM-768 with X25519.
 * Caller randomness splits into 32 ML-KEM coins plus a 32-byte X25519 ephemeral-secret seed.
 */
export const KitchenSink_ml_kem768_x25519: KEM = /* @__PURE__ */ (() =>
  createKitchenSink(
    'KitchenSink-KEM(ML-KEM-768,X25519)-XOF(SHAKE256)-KDF(HKDF-SHA-256)',
    ml_kem768,
    x25519kem,
    shake256,
    sha256
  ))();

// Minimal BI+LC SHAKE256 / SHA3-256 helpers over `_hashes.ts` so built-in ML-KEM hybrid presets
// reuse the Keccak core already bundled by `ml-kem.ts` and stream combiner inputs without
// allocating an unwiped `concatBytes(ss0, ss1, ...)` buffer.
function shake256BI(seed: Uint8Array, seedLen: number): Uint8Array<ArrayBuffer> {
  const dkLen = anumber(seedLen, 'seedLen');
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const buf = new Uint8Array(136);
  const out = new Uint8Array(dkLen);
  try {
    keccakAbsorbBI(s, t, buf, 136, 0x1f, seed);
    keccakSqueezeBytesBI(s, t, 17, out);
    return out;
  } finally {
    cleanBytes(s, t, buf);
  }
}

function sha3_256BI5(
  in1: Uint8Array,
  in2: Uint8Array,
  in3: Uint8Array,
  in4: Uint8Array,
  in5: Uint8Array
): Uint8Array<ArrayBuffer> {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const buf = new Uint8Array(136);
  const out = new Uint8Array(32);
  try {
    keccakAbsorbBI(s, t, buf, 136, 0x06, in1, in2, in3, in4, in5);
    keccakSqueezeBytesBI(s, t, 17, out);
    return out;
  } finally {
    cleanBytes(s, t, buf);
  }
}

// Always X25519 and ML-KEM - 768, no point to export
/** X25519 + ML-KEM-768 hybrid preset.
 * Uses the hard-coded domain-separation label `\\.//^\\` and hashes only `ct1 || pk1`
 * from the X25519 side in addition to the two component shared secrets.
 */
export const ml_kem768_x25519: KEM = /* @__PURE__ */ (() => {
  // Awesome label, so much escaping hell in a single line.
  const labelBytes = asciiToBytes('\\.//^\\');
  return combineKEMS(
    32,
    32,
    shake256BI,
    (pk: Uint8Array[], ct: Uint8Array[], ss: Uint8Array[]) =>
      sha3_256BI5(ss[0], ss[1], ct[1], pk[1], labelBytes),
    ml_kem768,
    x25519kem
  );
})();

/**
 * Internal SEC 1-style KEM wrapper for NIST curves.
 * `nseed` is only the rejection-sampling byte budget for deriving one nonzero scalar:
 * current presets use `128` bytes for P-256 and `48` bytes for P-384.
 * `decapsulate()` returns only the x coordinate, the SEC 1 `x_P` ECDH primitive output: the
 * compressed shared point without its `0x02` / `0x03` prefix. This is the value the CFRG
 * concrete hybrid KEM combiners hash.
 */
function nistCurveKem(curve: ECDSA, scalarLen: number, elemLen: number, nseed: number): KEM {
  const Fn = curve.Point.Fn;
  if (!Fn) throw new Error('no Point.Fn');
  // Scan scalar-sized windows until one decodes to a nonzero scalar in `[1, n-1]`; if every
  // window is zero or out of range, fail instead of silently reducing modulo `n`.
  function rejectionSampling(seed: Uint8Array): {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
  } {
    let sk: bigint;
    for (let start = 0, end = scalarLen; ; start = end, end += scalarLen) {
      if (end > seed.length) throw new Error('rejection sampling failed');
      sk = Fn.fromBytes(seed.subarray(start, end), true);
      if (Fn.isValidNot0(sk)) break;
    }
    const secretKey = Fn.toBytes(Fn.create(sk));
    const publicKey = curve.getPublicKey(secretKey, false);
    return { secretKey, publicKey } as {
      secretKey: Uint8Array<ArrayBuffer>;
      publicKey: Uint8Array<ArrayBuffer>;
    };
  }

  // Standalone (not `this.decapsulate`) so encapsulate works even when methods are destructured.
  const decapsulate = (cipherText: Uint8Array, secretKey: Uint8Array) => {
    const full = curve.getSharedSecret(secretKey, cipherText);
    return full.subarray(1) as Uint8Array<ArrayBuffer>;
  };
  return {
    lengths: {
      secretKey: scalarLen,
      publicKey: elemLen,
      seed: nseed,
      msg: nseed,
      cipherText: elemLen,
    },
    keygen(seed: Uint8Array = randomBytes(nseed)) {
      abytes(seed, nseed, 'seed');
      return rejectionSampling(seed);
    },
    getPublicKey(secretKey: Uint8Array) {
      return curve.getPublicKey(secretKey, false);
    },
    encapsulate(publicKey: Uint8Array, rand: Uint8Array = randomBytes(nseed)) {
      abytes(rand, nseed, 'rand');
      let ek: Uint8Array | undefined = undefined;
      try {
        const keys = rejectionSampling(rand);
        ek = keys.secretKey;
        const sharedSecret = decapsulate(publicKey, ek);
        return { sharedSecret, cipherText: keys.publicKey };
      } finally {
        // Rejection-sampled NIST-curve ephemeral secret keys are temporary encapsulation state and
        // must be wiped even if peer-key validation or shared-secret derivation throws.
        if (ek) cleanBytes(ek);
      }
    },
    decapsulate,
  };
}

/**
 * Internal ML-KEM + NIST-curve combiner.
 * `nseed` controls only the curve-side rejection-sampling budget; it is expanded from the
 * 32-byte root seed and is not itself part of the exported secret-key length.
 * The domain-separation `label` is used only in the final `sha3_256` combiner, not in
 * `shake256(seed, { dkLen: 64 + nseed })`,
 * and the combiner hashes `ss0 || ss1 || ct1 || pk1 || label`.
 */
function concreteHybridKem(label: string, mlkem: KEM, curve: ECDSA, nseed: number): KEM {
  const { secretKey: scalarLen, publicKeyUncompressed: elemLen } = curve.lengths;
  if (!scalarLen || !elemLen) throw new Error('wrong curve');
  const curveKem = nistCurveKem(curve, scalarLen, elemLen, nseed);
  const mlkemSeedLen = 64;
  const totalSeedLen = mlkemSeedLen + nseed;
  const labelBytes = asciiToBytes(label);

  return combineKEMS(
    32,
    32,
    (seed: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(seed, 32);
      // One SHAKE256 stream split by the seed coder as mlkemSeed (64) || curveSeed (nseed).
      // Returned directly: the previous concatBytes of two adjacent subarrays produced an
      // identical copy while leaving this original buffer unwiped; expandDecapsulationKey
      // wipes the returned buffer after the child seeds are copied out.
      return shake256BI(seed, totalSeedLen);
    },
    (pk: Uint8Array[], ct: Uint8Array[], ss: Uint8Array[]) =>
      sha3_256BI5(ss[0], ss[1], ct[1], pk[1], labelBytes),
    mlkem,
    curveKem
  );
}

/** P-256 + ML-KEM-768 hybrid preset. */
export const ml_kem768_p256: KEM = /* @__PURE__ */ (() =>
  concreteHybridKem('MLKEM768-P256', ml_kem768, p256, 128))();

/** P-384 + ML-KEM-1024 hybrid preset. */
export const ml_kem1024_p384: KEM = /* @__PURE__ */ (() =>
  concreteHybridKem('MLKEM1024-P384', ml_kem1024, p384, 48))();
