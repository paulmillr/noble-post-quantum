/**
 * ML-DSA: Module Lattice-based Digital Signature Algorithm from
 * [FIPS-204](https://csrc.nist.gov/pubs/fips/204/ipd). A.k.a. CRYSTALS-Dilithium.
 *
 * Has similar internals to ML-KEM, but their keys and params are different.
 * Check out [official site](https://www.pq-crystals.org/dilithium/index.shtml),
 * [repo](https://github.com/pq-crystals/dilithium).
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { shake256 } from '@awasm/noble';
import { abool } from '@noble/hashes/utils.js';
import mlDsaWasm from './targets/wasm/ml-dsa.ts';
import {
  _u8ByteLength,
  abytes,
  type CHash,
  checkHash,
  checkOptKeys,
  cleanBytes,
  type CryptoKeys,
  getMessage,
  getMessagePrehash,
  randomBytes,
  type Signer,
  type SigOpts,
  validateSigOpts,
  validateVerOpts,
  type VerOpts,
} from './utils.ts';

let _mlDsaBusy = false;
function withMlDsaWasm<T>(fn: (w: ReturnType<typeof mlDsaWasm>) => T): T {
  if (_mlDsaBusy) throw new Error('reentrant WASM call');
  _mlDsaBusy = true;
  let w: ReturnType<typeof mlDsaWasm> | undefined;
  try {
    w = mlDsaWasm();
    return fn(w);
  } finally {
    if (w !== undefined) w.wipe();
    _mlDsaBusy = false;
  }
}

/** Internal ML-DSA options. */
export type DSAInternalOpts = {
  /**
   * Whether `internal.sign` / `internal.verify` receive a caller-supplied 64-byte `mu`
   * instead of the usual FIPS 204 formatted message `M'` / prehash-formatted message.
   * validateInternalOpts() only checks this flag; callers still must supply the right input length.
   */
  externalMu?: boolean;
};
/**
 * Keys each internal surface accepts.
 *
 * `context` is deliberately absent from both. The internal functions never read it: the
 * public wrappers consume it when they format `M'` and must not pass it down, because a
 * key that is accepted and then not acted on is the same silent downgrade this validation
 * exists to prevent. `externalMu` is the mirror case, existing here and rejected above.
 * `extraEntropy` is signing-only, so verification does not take it either.
 */
const INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  'extraEntropy',
  'externalMu',
] as const);
const INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(['externalMu'] as const);

function validateInternalOpts<T extends DSAInternalOpts>(opts: T, allowed: readonly string[]): T {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== undefined) abool(normalized.externalMu, 'opts.externalMu');
  return normalized;
}

/** ML-DSA signer surface with access to the internal message formatting mode. */
export type DSAInternal = CryptoKeys & {
  lengths: Signer['lengths'];
  sign: (
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts?: Omit<SigOpts, 'context'> & DSAInternalOpts
  ) => Uint8Array<ArrayBuffer>;
  verify: (sig: Uint8Array, msg: Uint8Array, pubKey: Uint8Array, opts?: DSAInternalOpts) => boolean;
};
/** Public ML-DSA signer surface. */
export type DSA = Signer & {
  internal: DSAInternal;
  securityLevel: number;
  /**
   * HashML-DSA (FIPS 204 §5.4) variant which signs a pre-hashed message.
   * @param hash - Approved hash, checked against the parameter set security level.
   * @returns Signer which pre-hashes `msg` before formatting `M'`.
   */
  prehash: (hash: CHash) => Signer;
};

// Constants
// FIPS 204 fixes ML-DSA over R = Z[X]/(X^256 + 1), so every polynomial has 256 coefficients.
const N = 256;
// q = 2**23 − 2**13 + 1 = 8380417 (23 bits).
const Q = 8380417;
const Q_HALF = 4190208; // (Q - 1) / 2
// FIPS 204 §2.5 / Table 1 fixes zeta = 1753 as the 512th root of unity used by ML-DSA's NTT.
const ROOT_OF_UNITY = 1753;
// f = 256**−1 mod q = 8347681; centered representative is f - q = -32736.
const F = 8347681;
const F_S = -32736; // F - Q
// FIPS 204 Table 1 / §7.4 fixes d = 13 dropped low bits for Power2Round on t.
const D = 13;
const T0_BIAS = 4096; // 1 << (D - 1)
const GAMMA1_17 = 131072; // 1 << 17
const GAMMA1_19 = 524288; // 1 << 19
// FIPS 204 Table 1 fixes gamma2 to (q-1)/88 for ML-DSA-44 and (q-1)/32 for ML-DSA-65/87;
// §7.4 then uses alpha = 2*gamma2 for Decompose / MakeHint / UseHint.
// Dilithium is kinda parametrized over GAMMA2, but everything will break with any other value.
const GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
const GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;

/** Various lattice params. */
/** Public ML-DSA parameter-set description. */
export type DSAParam = {
  /** Matrix row count. */
  K: number;
  /** Matrix column count. */
  L: number;
  /** Bit width used when rounding `t`. */
  D: number;
  /** Bound used for the `y` sampling range. */
  GAMMA1: number;
  /** Bound used during decomposition and hints. */
  GAMMA2: number;
  /** Number of non-zero challenge coefficients. */
  TAU: number;
  /** Centered-binomial noise parameter. */
  ETA: number;
  /** Maximum number of hint bits in a signature. */
  OMEGA: number;
};
/** Internal params for different versions of ML-DSA  */
// prettier-ignore
/** Built-in ML-DSA parameter presets keyed by security categories `2/3/5`
 * for `ml_dsa44` / `ml_dsa65` / `ml_dsa87`.
 * This is only the Table 1 subset used directly here: `BETA = TAU * ETA` is derived later,
 * while `C_TILDE_BYTES`, `TR_BYTES`, `CRH_BYTES`, and `securityLevel` live in the preset wrappers.
 */
export const PARAMS: Record<string, DSAParam> = /* @__PURE__ */ (() =>
  Object.freeze({
    2: Object.freeze({
      K: 4, L: 4, D, GAMMA1: 2 ** 17, GAMMA2: GAMMA2_1, TAU: 39, ETA: 2, OMEGA: 80
    }),
    3: Object.freeze({
      K: 6, L: 5, D, GAMMA1: 2 ** 19, GAMMA2: GAMMA2_2, TAU: 49, ETA: 4, OMEGA: 55
    }),
    5: Object.freeze({
      K: 8, L: 7, D, GAMMA1: 2 ** 19, GAMMA2: GAMMA2_2, TAU: 60, ETA: 2, OMEGA: 75
    }),
  } as const))();

// Precomputed centered NTT twiddle factors `zeta^BitRev8(i) mod± q` and their float64 reciprocals
// `zeta / q`. Kept in a pure IIFE so PARAMS-only bundles can tree-shake all NTT tables.
//
// FIPS 204 §3.6.4 ("No Floating-Point Arithmetic"): in JS every `number` is an IEEE 754 binary64
// float with fixed round-to-nearest-even semantics. For performance (~15–30% faster than pure
// 32-bit split-word Montgomery/Solinas in JS), the NTT and matrix-vector hot paths use float64
// reciprocal quotient estimates (`z / Q`, `1 / Q`) paired with exact 32-bit `Math.imul` reductions
// (so a ±1 quotient estimate only shifts the lazy representative by ±Q, staying congruent mod Q
// within the headroom verified by `test/misc/unrolled-mldsa.js`), plus exact-integer `Float64Array`
// accumulators (`<= 63*Q^2 < 2^53`). Keep this deviation in mind for strict §3.6.4 audits.
const NTT_TABLES = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N);
  pows[0] = 1;
  for (let i = 1; i < N; i++) pows[i] = (pows[i - 1] * ROOT_OF_UNITY) % Q;
  const zetasS = new Int32Array(N);
  const zetasF = new Float64Array(N);
  for (let i = 0; i < N; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1) brv = (brv << 1) | (x & 1);
    const z = pows[brv];
    const zs = z > Q_HALF ? z - Q : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q;
  }
  // Fold inverse-NTT normalization `F = 256^-1 mod q` into the last stage's twiddle `zeta[1]`.
  const z1Raw = pows[128]; // BitRev8(1) = 128
  const z1fRaw = (z1Raw * F) % Q;
  const z1fS = z1fRaw > Q_HALF ? z1fRaw - Q : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q, invQ: 1 / Q, fF: F_S / Q };
})();

// Radix-4 lazy NTT / INTT (FIPS 204 Algorithms 41 & 42) in place on `a[off .. off+255]`.
// Reduction uses exact 32-bit `Math.imul` paired with a float64 reciprocal quotient estimate:
// `t = imul(b, z) - imul((b * (z / Q)) | 0, Q)`.
// Forward NTT: inputs `|a[j]| < Q` stay within `[-9Q, 9Q]` across 8 lazy stages (zero `% Q`).
// Inverse NTT: inputs `|a[j]| <= Q` stay within `256*Q < 2^31`; pass 4 folds `F = 256^-1 mod q`
// directly into both outputs, returning coefficients in `[-Q, Q]`.
// BEGIN generated ML-DSA NTT
// Generated by test/misc/unrolled-mldsa.js from FIPS 204 Algorithms 41 & 42. Do not edit by hand.
// prettier-ignore
function nttForward(a: Int32Array, off: number): void {
  const { zetasS, zetasF } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = (Math.imul(x2, z0) - Math.imul((x2 * z0F) | 0, Q)) | 0;
        const t3 = (Math.imul(x3, z0) - Math.imul((x3 * z0F) | 0, Q)) | 0;
        const y0 = (x0 + t2) | 0, y2 = (x0 - t2) | 0, y1 = (x1 + t3) | 0, y3 = (x1 - t3) | 0;
        const u1 = (Math.imul(y1, z1) - Math.imul((y1 * z1F) | 0, Q)) | 0;
        const u3 = (Math.imul(y3, z2) - Math.imul((y3 * z2F) | 0, Q)) | 0;
        a[j] = (y0 + u1) | 0; a[j1] = (y0 - u1) | 0;
        a[j2] = (y2 + u3) | 0; a[j3] = (y2 - u3) | 0;
      }
    }
    k += N / len;
  }
}

// prettier-ignore
function nttInverse(a: Int32Array, off: number): void {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL = zetasS[kL], zLF = zetasF[kL], zR = zetasS[kR], zRF = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0;
        const y1 = (Math.imul(d0, zL) - Math.imul((d0 * zLF) | 0, Q)) | 0;
        const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0;
        const y3 = (Math.imul(d1, zR) - Math.imul((d1 * zRF) | 0, Q)) | 0;
        a[j] = (y0 + y2) | 0;
        const d2 = (y2 - y0) | 0;
        a[j2] = (Math.imul(d2, zP) - Math.imul((d2 * zPF) | 0, Q)) | 0;
        a[j1] = (y1 + y3) | 0;
        const d3 = (y3 - y1) | 0;
        a[j3] = (Math.imul(d3, zP) - Math.imul((d3 * zPF) | 0, Q)) | 0;
      }
    }
  }
  // Final fused pair (len = 64, 128) with normalization factor F folded into outputs.
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0;
    const y1 = (Math.imul(d0, zL) - Math.imul((d0 * zLF) | 0, Q)) | 0;
    const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0;
    const y3 = (Math.imul(d1, zR) - Math.imul((d1 * zRF) | 0, Q)) | 0;
    const s0 = (y0 + y2) | 0, d2 = (y2 - y0) | 0;
    a[j] = (Math.imul(s0, F_S) - Math.imul((s0 * fF) | 0, Q)) | 0;
    a[j2] = (Math.imul(d2, z1fS) - Math.imul((d2 * z1fF) | 0, Q)) | 0;
    const s1 = (y1 + y3) | 0, d3 = (y3 - y1) | 0;
    a[j1] = (Math.imul(s1, F_S) - Math.imul((s1 * fF) | 0, Q)) | 0;
    a[j3] = (Math.imul(d3, z1fS) - Math.imul((d3 * z1fF) | 0, Q)) | 0;
  }
}
// END generated ML-DSA NTT

// Pointwise NTT multiplication into `dst`. Inputs may be lazy (`|a|, |b| <= 9Q`,
// so `|a*b| <= 81Q^2 < 2^53`). Output coefficients are guaranteed in `[-Q, Q]`.
function mulNTTInto(dst: Int32Array, a: Int32Array, aOff: number, b: Int32Array): void {
  const { invQ } = NTT_TABLES;
  for (let i = 0; i < N; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = (ai * bi * invQ) | 0;
    dst[i] = (Math.imul(ai, bi) - Math.imul(q, Q)) | 0;
  }
}

// Center lazy coefficients in place: `[-Q, Q]` (NTT^-1 output) -> `[-Q/2, Q/2]`.
// Branchless: one conditional `+Q`, then one conditional `-Q`.
function polyCenter(p: Int32Array): void {
  for (let c = 0; c < N; c++) {
    let t = p[c];
    t = (t + ((t >> 31) & Q)) | 0;
    p[c] = (t - (((Q_HALF - t) >> 31) & Q)) | 0;
  }
}

// `(t1, t0) ← Power2Round((t + s2) mod q)`: FIPS 204 Algorithm 35 with d = 13, one polynomial.
// `t` is lazy NTT^-1 output in `[-Q, Q]` and `s2` is in `[-ETA, ETA]`, so the sum spans
// `[-Q-ETA, Q+ETA]`. It can sit just below `-Q`, where one conditional `+Q` leaves it negative
// and Power2Round returns `t1 = 0` instead of 1023: a wrong public key for roughly one seed in
// 10^4 to 10^5. Canonicalizing takes two conditional `+Q` steps, then one conditional `-Q`.
// `t0` may alias `t`: every coefficient is read before it is written.
function power2RoundInto(
  t1: Int32Array,
  t0: Int32Array,
  t: Int32Array,
  s2: Int32Array,
  s2Off: number
): void {
  for (let c = 0; c < N; c++) {
    let v = (t[c] + s2[s2Off + c]) | 0;
    v = (v + ((v >> 31) & Q)) | 0;
    v = (v + ((v >> 31) & Q)) | 0;
    v = (v - (((Q - 1 - v) >> 31) & Q)) | 0;
    const r1 = (v + 4095) >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}

// Specialized FIPS 204 polynomial bit-packers (direct buffer offsets, zero intermediate allocs).
// BEGIN generated ML-DSA bit-packers
// Generated by test/misc/unrolled-mldsa.js from FIPS 204 BitPack. Do not edit by hand.
// prettier-ignore
function packT1(out: Uint8Array, outOff: number, p: Int32Array): void {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = (t0 >> 8) | (t1 << 2);
    out[o + 2] = (t1 >> 6) | (t2 << 4);
    out[o + 3] = (t2 >> 4) | (t3 << 6);
    out[o + 4] = t3 >> 2;
  }
}

// prettier-ignore
function unpackT1(out: Int32Array, src: Uint8Array, srcOff: number): void {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = (b0 | ((b1 & 0x3) << 8));
    out[j + 1] = ((b1 >> 2) | ((b2 & 0xf) << 6));
    out[j + 2] = ((b2 >> 4) | ((b3 & 0x3f) << 4));
    out[j + 3] = ((b3 >> 6) | (b4 << 2));
  }
}

// prettier-ignore
function packT0(out: Uint8Array, outOff: number, p: Int32Array): void {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = (t0 >> 8) | (t1 << 5);
    out[o + 2] = t1 >> 3;
    out[o + 3] = (t1 >> 11) | (t2 << 2);
    out[o + 4] = (t2 >> 6) | (t3 << 7);
    out[o + 5] = t3 >> 1;
    out[o + 6] = (t3 >> 9) | (t4 << 4);
    out[o + 7] = t4 >> 4;
    out[o + 8] = (t4 >> 12) | (t5 << 1);
    out[o + 9] = (t5 >> 7) | (t6 << 6);
    out[o + 10] = t6 >> 2;
    out[o + 11] = (t6 >> 10) | (t7 << 3);
    out[o + 12] = t7 >> 5;
  }
}

// prettier-ignore
function unpackT0(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number): void {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | ((b1 & 0x1f) << 8));
    out[j + 1] = T0_BIAS - ((b1 >> 5) | (b2 << 3) | ((b3 & 0x3) << 11));
    out[j + 2] = T0_BIAS - ((b3 >> 2) | ((b4 & 0x7f) << 6));
    out[j + 3] = T0_BIAS - ((b4 >> 7) | (b5 << 1) | ((b6 & 0xf) << 9));
    out[j + 4] = T0_BIAS - ((b6 >> 4) | (b7 << 4) | ((b8 & 0x1) << 12));
    out[j + 5] = T0_BIAS - ((b8 >> 1) | ((b9 & 0x3f) << 7));
    out[j + 6] = T0_BIAS - ((b9 >> 6) | (b10 << 2) | ((b11 & 0x7) << 10));
    out[j + 7] = T0_BIAS - ((b11 >> 3) | (b12 << 5));
  }
}

// prettier-ignore
function packEta2(out: Uint8Array, outOff: number, p: Int32Array, pOff: number): void {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | (t1 << 3) | (t2 << 6);
    out[o + 1] = (t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7);
    out[o + 2] = (t5 >> 1) | (t6 << 2) | (t7 << 5);
  }
}

// prettier-ignore
function unpackEta2(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number): void {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 0x7, t1 = ((b0 >> 3)) & 0x7, t2 = ((b0 >> 6) | ((b1 & 0x1) << 2)), t3 = ((b1 >> 1)) & 0x7, t4 = ((b1 >> 4)) & 0x7, t5 = ((b1 >> 7) | ((b2 & 0x3) << 1)), t6 = ((b2 >> 2)) & 0x7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4)) throw new Error('malformed key s1/s2 outside of ETA range [-2, 2]');
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}

// prettier-ignore
function packEta4(out: Uint8Array, outOff: number, p: Int32Array, pOff: number): void {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | (t1 << 4);
  }
}

// prettier-ignore
function unpackEta4(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number): void {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 0xf, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8) throw new Error('malformed key s1/s2 outside of ETA range [-4, 4]');
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}

// prettier-ignore
function packZ18(out: Uint8Array, outOff: number, p: Int32Array, pOff: number): void {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = (t0 >> 16) | (t1 << 2);
    out[o + 3] = t1 >> 6;
    out[o + 4] = (t1 >> 14) | (t2 << 4);
    out[o + 5] = t2 >> 4;
    out[o + 6] = (t2 >> 12) | (t3 << 6);
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}

// prettier-ignore
function unpackZ18(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number): void {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | (b1 << 8) | ((b2 & 0x3) << 16));
    out[j + 1] = GAMMA1_17 - ((b2 >> 2) | (b3 << 6) | ((b4 & 0xf) << 14));
    out[j + 2] = GAMMA1_17 - ((b4 >> 4) | (b5 << 4) | ((b6 & 0x3f) << 12));
    out[j + 3] = GAMMA1_17 - ((b6 >> 6) | (b7 << 2) | (b8 << 10));
  }
}

// prettier-ignore
function packZ20(out: Uint8Array, outOff: number, p: Int32Array, pOff: number): void {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = (t0 >> 16) | (t1 << 4);
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}

// prettier-ignore
function unpackZ20(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number): void {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | (b1 << 8) | ((b2 & 0xf) << 16));
    out[j + 1] = GAMMA1_19 - ((b2 >> 4) | (b3 << 4) | (b4 << 12));
  }
}
// END generated ML-DSA bit-packers

// Decompose-based rounding kernels (FIPS 204 §7.4: HighBits / LowBits / UseHint) specialized for
// one `gamma2`. Kept outside getDilithium() so tests can sweep each kernel over the whole lazy
// range its callers produce, not just canonical `[0, Q-1]` inputs.
function getRounding(GAMMA2: number) {
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const ALPHA = 2 * GAMMA2;

  // Canonicalize `w[wOff..]` from `[-Q, Q]` into `[0, Q-1]`, extract `w1 = HighBits(w)`,
  // and pack `w1` directly into `w1Out[w1PackOff..]` (4-bit for 65/87, 6-bit for 44).
  // Both magic-multiplier HighBits formulas are exhaustively verified over all q elements of Z_q.
  const highBitsAndPackW1 = (
    w: Int32Array,
    wOff: number,
    w1: Uint8Array,
    w1Out: Uint8Array,
    w1PackOff: number
  ): void => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = w[wOff + c];
        v0 = (v0 + ((v0 >> 31) & Q)) | 0;
        v0 = (v0 - (((Q - 1 - v0) >> 31) & Q)) | 0;
        w[wOff + c] = v0;
        const h0 = ((Math.imul((v0 + 127) >> 7, 1025) + (1 << 21)) >> 22) & 15;
        w1[wOff + c] = h0;

        let v1 = w[wOff + c + 1];
        v1 = (v1 + ((v1 >> 31) & Q)) | 0;
        v1 = (v1 - (((Q - 1 - v1) >> 31) & Q)) | 0;
        w[wOff + c + 1] = v1;
        const h1 = ((Math.imul((v1 + 127) >> 7, 1025) + (1 << 21)) >> 22) & 15;
        w1[wOff + c + 1] = h1;

        w1Out[w1PackOff++] = h0 | (h1 << 4);
      }
    } else {
      for (let c = 0; c < N; c += 4) {
        let v0 = w[wOff + c];
        v0 = (v0 + ((v0 >> 31) & Q)) | 0;
        v0 = (v0 - (((Q - 1 - v0) >> 31) & Q)) | 0;
        w[wOff + c] = v0;
        let h0 = (Math.imul((v0 + 127) >> 7, 11275) + (1 << 23)) >> 24;
        h0 ^= ((43 - h0) >> 31) & h0;
        w1[wOff + c] = h0;

        let v1 = w[wOff + c + 1];
        v1 = (v1 + ((v1 >> 31) & Q)) | 0;
        v1 = (v1 - (((Q - 1 - v1) >> 31) & Q)) | 0;
        w[wOff + c + 1] = v1;
        let h1 = (Math.imul((v1 + 127) >> 7, 11275) + (1 << 23)) >> 24;
        h1 ^= ((43 - h1) >> 31) & h1;
        w1[wOff + c + 1] = h1;

        let v2 = w[wOff + c + 2];
        v2 = (v2 + ((v2 >> 31) & Q)) | 0;
        v2 = (v2 - (((Q - 1 - v2) >> 31) & Q)) | 0;
        w[wOff + c + 2] = v2;
        let h2 = (Math.imul((v2 + 127) >> 7, 11275) + (1 << 23)) >> 24;
        h2 ^= ((43 - h2) >> 31) & h2;
        w1[wOff + c + 2] = h2;

        let v3 = w[wOff + c + 3];
        v3 = (v3 + ((v3 >> 31) & Q)) | 0;
        v3 = (v3 - (((Q - 1 - v3) >> 31) & Q)) | 0;
        w[wOff + c + 3] = v3;
        let h3 = (Math.imul((v3 + 127) >> 7, 11275) + (1 << 23)) >> 24;
        h3 ^= ((43 - h3) >> 31) & h3;
        w1[wOff + c + 3] = h3;

        w1Out[w1PackOff++] = h0 | (h1 << 6);
        w1Out[w1PackOff++] = (h1 >> 2) | (h2 << 4);
        w1Out[w1PackOff++] = (h2 >> 4) | (h3 << 2);
      }
    }
  };

  // Compute `r0 = LowBits(w[rOff..] - cs2)` into `r0All[rOff..]`, branchlessly over Z_q.
  const lowBitsSub = (r0All: Int32Array, rOff: number, w: Int32Array, cs2: Int32Array): void => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = (t + ((t >> 31) & Q)) | 0;
        t = (t - (((Q_HALF - t) >> 31) & Q)) | 0;
        let v = (w[rOff + c] - t) | 0;
        v = (v + ((v >> 31) & Q)) | 0;
        v = (v - (((Q - 1 - v) >> 31) & Q)) | 0;
        const a1 = ((Math.imul((v + 127) >> 7, 1025) + (1 << 21)) >> 22) & 15;
        let a0 = (v - Math.imul(a1, ALPHA)) | 0;
        a0 = (a0 - (((Q_HALF - a0) >> 31) & Q)) | 0;
        r0All[rOff + c] = a0;
      }
    } else {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = (t + ((t >> 31) & Q)) | 0;
        t = (t - (((Q_HALF - t) >> 31) & Q)) | 0;
        let v = (w[rOff + c] - t) | 0;
        v = (v + ((v >> 31) & Q)) | 0;
        v = (v - (((Q - 1 - v) >> 31) & Q)) | 0;
        let a1 = (Math.imul((v + 127) >> 7, 11275) + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
        let a0 = (v - Math.imul(a1, ALPHA)) | 0;
        a0 = (a0 - (((Q_HALF - a0) >> 31) & Q)) | 0;
        r0All[rOff + c] = a0;
      }
    }
  };

  // Recover `w'1 = UseHint(hRow, wApprox)` and pack directly into `w1Out[w1PackOff..]`.
  const useHintAndPackW1 = (
    wApprox: Int32Array,
    hRow: Uint8Array,
    w1Out: Uint8Array,
    w1PackOff: number
  ): void => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = wApprox[c];
        v0 = (v0 + ((v0 >> 31) & Q)) | 0;
        v0 = (v0 - (((Q - 1 - v0) >> 31) & Q)) | 0;
        let a10 = ((Math.imul((v0 + 127) >> 7, 1025) + (1 << 21)) >> 22) & 15;
        if (hRow[c]) {
          let a00 = (v0 - Math.imul(a10, ALPHA)) | 0;
          a00 = (a00 - (((Q_HALF - a00) >> 31) & Q)) | 0;
          a10 = a00 > 0 ? (a10 + 1) & 15 : (a10 - 1) & 15;
        }

        let v1 = wApprox[c + 1];
        v1 = (v1 + ((v1 >> 31) & Q)) | 0;
        v1 = (v1 - (((Q - 1 - v1) >> 31) & Q)) | 0;
        let a11 = ((Math.imul((v1 + 127) >> 7, 1025) + (1 << 21)) >> 22) & 15;
        if (hRow[c + 1]) {
          let a01 = (v1 - Math.imul(a11, ALPHA)) | 0;
          a01 = (a01 - (((Q_HALF - a01) >> 31) & Q)) | 0;
          a11 = a01 > 0 ? (a11 + 1) & 15 : (a11 - 1) & 15;
        }
        w1Out[w1PackOff++] = a10 | (a11 << 4);
      }
    } else {
      const useOne = (idx: number): number => {
        let v = wApprox[idx];
        v = (v + ((v >> 31) & Q)) | 0;
        v = (v - (((Q - 1 - v) >> 31) & Q)) | 0;
        let a1 = (Math.imul((v + 127) >> 7, 11275) + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
        if (hRow[idx]) {
          let a0 = (v - Math.imul(a1, ALPHA)) | 0;
          a0 = (a0 - (((Q_HALF - a0) >> 31) & Q)) | 0;
          a1 = a0 > 0 ? (a1 === 43 ? 0 : a1 + 1) : a1 === 0 ? 43 : a1 - 1;
        }
        return a1;
      };
      for (let c = 0; c < N; c += 4) {
        const a0 = useOne(c);
        const a1 = useOne(c + 1);
        const a2 = useOne(c + 2);
        const a3 = useOne(c + 3);
        w1Out[w1PackOff++] = a0 | (a1 << 6);
        w1Out[w1PackOff++] = (a1 >> 2) | (a2 << 4);
        w1Out[w1PackOff++] = (a2 >> 4) | (a3 << 2);
      }
    }
  };

  return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
}

type DilithiumOpts = {
  K: number;
  L: number;
  GAMMA1: number;
  GAMMA2: number;
  TAU: number;
  ETA: number;
  OMEGA: number;
  C_TILDE_BYTES: number;
  CRH_BYTES: number;
  TR_BYTES: number;
  securityLevel: number;
};

// Instantiate one ML-DSA parameter set from the Table 1 lattice constants plus the
// Table 2 byte lengths / hash-width choices used by the public wrappers below.
function getDilithium(opts_: DilithiumOpts): DSA {
  const opts = opts_ as DilithiumOpts;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;

  if (![2, 4].includes(ETA)) throw new Error('Wrong ETA');
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1)) throw new Error('Wrong GAMMA1');
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2)) throw new Error('Wrong GAMMA2');

  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const MAX_INLINE_MSG = 4096;

  const signRandBytes = 32;
  // API & argument positions are exactly as in FIPS204.
  const internal: DSAInternal = Object.freeze({
    info: Object.freeze({ type: 'internal-ml-dsa' }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes,
    }),
    keygen: (seed?: Uint8Array) => {
      const randSeed = seed === undefined;
      const s = randSeed ? randomBytes(32) : seed;
      try {
        abytes(s, 32, 'seed');
        return withMlDsaWasm((w) => {
          const seg = w.segments;
          seg.seed.set(s, 0);
          w.keygen(K, L, ETA);
          return {
            publicKey: seg.pk.slice(0, PK_LEN),
            secretKey: seg.sk.slice(0, SK_LEN),
          };
        });
      } finally {
        if (randSeed) cleanBytes(s);
      }
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, SK_LEN, 'secretKey');
      return withMlDsaWasm((w) => {
        const seg = w.segments;
        seg.sk.set(secretKey);
        if (w.getPublicKey(K, L, ETA)) {
          throw new Error(`malformed key s1/s2 outside of ETA range [-${ETA}, ${ETA}]`);
        }
        return seg.pk.slice(0, PK_LEN);
      });
    },
    // NOTE: random is optional.
    sign: (
      msg: Uint8Array,
      secretKey: Uint8Array,
      opts: SigOpts & DSAInternalOpts = {}
    ): Uint8Array<ArrayBuffer> => {
      opts = validateSigOpts(opts, INTERNAL_SIG_OPT_KEYS);
      opts = validateInternalOpts(opts, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts;
      if (externalMu) abytes(msg, CRH_BYTES, 'mu');
      else abytes(msg, undefined, 'msg');
      const ownRnd = random === false || random === undefined;
      const rnd =
        random === false
          ? new Uint8Array(32)
          : random === undefined
            ? randomBytes(signRandBytes)
            : (random as Uint8Array);
      let computedMu: Uint8Array | undefined;
      try {
        abytes(rnd, 32, 'extraEntropy');
        abytes(secretKey, SK_LEN, 'secretKey');
        return withMlDsaWasm((w) => {
          const seg = w.segments;
          seg.sk.set(secretKey);
          seg.rnd.set(rnd);
          let hasMu = 0;
          let msgLen = 0;
          const mLen = _u8ByteLength(msg);
          if (externalMu) {
            seg.mu.set(msg);
            hasMu = 1;
          } else if (mLen <= MAX_INLINE_MSG) {
            seg.msg.set(msg);
            msgLen = mLen;
          } else {
            const tr = seg.sk.subarray(64, 64 + TR_BYTES);
            computedMu = shake256.chunks([tr, msg], { dkLen: CRH_BYTES });
            seg.mu.set(computedMu);
            hasMu = 1;
          }
          const err = w.sign(K, L, ETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, hasMu, msgLen);
          if (err === 1) {
            throw new Error(`malformed key s1/s2 outside of ETA range [-${ETA}, ${ETA}]`);
          }
          if (err !== 0) {
            throw new Error('signing failed: rejection sampling exceeded limit');
          }
          return seg.sig.slice(0, SIG_LEN);
        });
      } finally {
        if (ownRnd) cleanBytes(rnd);
        if (computedMu !== undefined) cleanBytes(computedMu);
      }
    },
    verify: (
      sig: Uint8Array,
      msg: Uint8Array,
      publicKey: Uint8Array,
      opts: DSAInternalOpts = {}
    ) => {
      opts = validateInternalOpts(opts, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts;
      if (externalMu) abytes(msg, CRH_BYTES, 'mu');
      else abytes(msg, undefined, 'msg');
      abytes(publicKey, PK_LEN, 'publicKey');
      abytes(sig, SIG_LEN, 'signature');
      return withMlDsaWasm((w) => {
        const seg = w.segments;
        seg.sig.set(sig);
        seg.pk.set(publicKey);
        let hasMu = 0;
        let msgLen = 0;
        const mLen = _u8ByteLength(msg);
        if (externalMu) {
          seg.mu.set(msg);
          hasMu = 1;
        } else if (mLen <= MAX_INLINE_MSG) {
          seg.msg.set(msg);
          msgLen = mLen;
        } else {
          const tr = shake256(seg.pk.subarray(0, PK_LEN), { dkLen: TR_BYTES });
          const mu = shake256.chunks([tr, msg], { dkLen: CRH_BYTES });
          seg.mu.set(mu);
          hasMu = 1;
        }
        return w.verify(K, L, ETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, hasMu, msgLen) === 1;
      });
    },
  });
  return Object.freeze({
    info: Object.freeze({ type: 'ml-dsa' }),
    internal,
    securityLevel: securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg: Uint8Array, secretKey: Uint8Array, opts: SigOpts = {}): Uint8Array<ArrayBuffer> => {
      opts = validateSigOpts(opts);
      const M = getMessage(msg, opts.context);
      // `context` is consumed by getMessage() above; forwarding it would make the internal
      // surface accept a key it never reads.
      try {
        return internal.sign(M, secretKey, {
          extraEntropy: opts.extraEntropy,
          externalMu: false,
        });
      } finally {
        cleanBytes(M);
      }
    },
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
      opts = validateVerOpts(opts);
      abytes(sig, undefined, 'signature');
      return internal.verify(sig, getMessage(msg, opts.context), publicKey, { externalMu: false });
    },
    prehash: (hash: CHash): Signer => {
      checkHash(hash as CHash, securityLevel);
      const rawHash = hash as CHash;
      return Object.freeze({
        info: Object.freeze({ type: 'hashml-dsa' }),
        securityLevel: securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (
          msg: Uint8Array,
          secretKey: Uint8Array,
          opts: SigOpts = {}
        ): Uint8Array<ArrayBuffer> => {
          opts = validateSigOpts(opts);
          const M = getMessagePrehash(rawHash, msg, opts.context);
          // As above: getMessagePrehash() consumes `context`, so it must not travel further.
          try {
            return internal.sign(M, secretKey, {
              extraEntropy: opts.extraEntropy,
              externalMu: false,
            });
          } finally {
            cleanBytes(M);
          }
        },
        verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
          opts = validateVerOpts(opts);
          abytes(sig, undefined, 'signature');
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts.context), publicKey, {
            externalMu: false,
          });
        },
      });
    },
  });
}

/**
 * ML-DSA-44 for 128-bit security level. Not recommended after 2030, as per ASD.
 * @example
 * Generate deterministic ML-DSA-44 keys, sign one message, and verify the signature.
 * ```ts
 * import { sha256 } from '@awasm/noble';
 * import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
 * const seed = new Uint8Array(ml_dsa44.lengths.seed!);
 * const { secretKey, publicKey } = ml_dsa44.keygen(seed);
 * const msg = new TextEncoder().encode('hello noble');
 * const sig = ml_dsa44.sign(msg, secretKey);
 * const isValid = ml_dsa44.verify(sig, msg, publicKey);
 * const recovered = ml_dsa44.getPublicKey(secretKey);
 * const context = new Uint8Array([1, 2, 3]);
 * const prehash = ml_dsa44.prehash(sha256);
 * const preSig = prehash.sign(msg, secretKey, { context });
 * const preValid = prehash.verify(preSig, msg, publicKey, { context });
 * const internalSig = ml_dsa44.internal.sign(msg, secretKey);
 * ```
 */
export const ml_dsa44: DSA = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[2],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 32,
    securityLevel: 128,
  }))();

/** ML-DSA-65 for 192-bit security level. Not recommended after 2030, as per ASD. */
export const ml_dsa65: DSA = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[3],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 48,
    securityLevel: 192,
  }))();

/** ML-DSA-87 for 256-bit security level. OK after 2030, as per ASD. */
export const ml_dsa87: DSA = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[5],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 64,
    securityLevel: 256,
  }))();

// NOTE: for tests only, don't use. Exposes the exact lazy-arithmetic kernels so tests can sweep
// each one over the full range its producer emits, instead of re-implementing them in test code.
export const __tests: any = /* @__PURE__ */ (() =>
  Object.freeze({
    nttForward,
    nttInverse,
    mulNTTInto,
    polyCenter,
    power2RoundInto,
    getRounding,
    packT1,
    unpackT1,
    packT0,
    unpackT0,
    packEta2,
    unpackEta2,
    packEta4,
    unpackEta4,
    packZ18,
    unpackZ18,
    packZ20,
    unpackZ20,
  }))();
