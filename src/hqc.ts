/**
 * HQC: Hamming Quasi-Cyclic code-based Key Encapsulation Mechanism from
 * [HQC Specifications v5.1](https://pqc-hqc.org) (reference implementation v5.1.1).
 *
 * HQC is a code-based IND-CCA2 KEM selected by NIST for standardization (upcoming FIPS 207),
 * built from an IND-CPA PKE over binary quasi-cyclic codes concatenated with shortened
 * Reed-Solomon and duplicated Reed-Muller `RM(1, 7)` codes, using the salted
 * Fujisaki-Okamoto transform with implicit rejection.
 *
 * Key encapsulation is similar to DH / ECDH, with important differences:
 * * Unlike in ECDH, we can't verify if it was "Bob" who sent the shared secret.
 * * Unlike ECDH, it is probabilistic and relies on quality of randomness (CSPRNG).
 * * For correctly sized inputs, decapsulation returns a deterministic pseudorandom
 *   rejection key if the ciphertext fails verification. Incorrect lengths throw a RangeError.
 *
 * Check out [official site](https://pqc-hqc.org) and
 * [reference repo](https://gitlab.com/pqc-hqc/hqc).
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import {
  keccakAbsorbBI,
  keccakP1600BI,
  keccakSqueezeBytesBI,
  unpackBILanes,
  writeBIState,
} from './_hashes.ts';
import { abytes, cleanBytes, copyBytes, type KEM, randomBytes } from './utils.ts';

const SEED_BYTES = 32;
const SALT_BYTES = 16;
const SHARED_SECRET_BYTES = 32;

// Domain separators for HQC hash functions (Table 3 of HQC v5.1).
const H_DOMAIN = /* @__PURE__ */ Uint8Array.of(1);
const I_DOMAIN = /* @__PURE__ */ Uint8Array.of(2);
const J_DOMAIN = /* @__PURE__ */ Uint8Array.of(3);

// GF(2^8) defined by p(X) = X^8 + X^4 + X^3 + X + 1 (0x11B) with primitive element alpha = 0x03.
const GF_POLY = 0x11b;
const GF_ALPHA = 0x03;
const GF_ORDER = 255;

// Mixed-radix FFT constants.
const SQRT1_2 = Math.SQRT1_2;
const SQRT3_2 = /* @__PURE__ */ (() => Math.sqrt(3) / 2)();
const C5_1 = /* @__PURE__ */ (() => Math.cos((2 * Math.PI) / 5))();
const S5_1 = /* @__PURE__ */ (() => Math.sin((2 * Math.PI) / 5))();
const C5_2 = /* @__PURE__ */ (() => Math.cos((4 * Math.PI) / 5))();
const S5_2 = /* @__PURE__ */ (() => Math.sin((4 * Math.PI) / 5))();
// IEEE-754 magic rounding bias (2^52 + 2^51): adding to any float x in [0, 2^50) rounds x
// to the nearest integer in one ADDSD and places the exact 51-bit integer in the low 51 bits.
const ROUND_BIAS = 6755399441055744;
const IS_LE = /* @__PURE__ */ (() => new Uint8Array(Uint32Array.of(1).buffer)[0] === 1)();

/** Public HQC parameter-set description. */
export type HQCParam = {
  /** Ambient vector length `n` (primitive prime). */
  N: number;
  /** Shortened Reed-Solomon code length `n1` in bytes. */
  N1: number;
  /** Duplicated Reed-Muller code length `n'_2` in bits. */
  N2: number;
  /** Concatenated code length `n1 * n'_2` in bits. */
  N1N2: number;
  /** Message / Reed-Solomon dimension `k` in bytes. */
  K: number;
  /** Reed-Solomon error-correcting capacity `t1`. */
  T: number;
  /** Hamming weight `omega` of keygen vectors `x` and `y`. */
  OMEGA: number;
  /** Hamming weight `omega_r` of encryption vectors `r1` and `r2`. */
  OMEGA_R: number;
  /** Hamming weight `omega_e` of encryption error vector `e`. */
  OMEGA_E: number;
  /** Security level in bits (128, 192, or 256). */
  SECURITY: number;
};

/**
 * Built-in HQC v5.1 parameter presets keyed by NIST security level (`1`, `3`, `5`),
 * corresponding to `hqc1`, `hqc3`, and `hqc5`.
 */
export const PARAMS: Record<string, HQCParam> = /* @__PURE__ */ (() =>
  Object.freeze({
    1: Object.freeze({
      N: 17669,
      N1: 46,
      N2: 384,
      N1N2: 17664,
      K: 16,
      T: 15,
      OMEGA: 67,
      OMEGA_R: 76,
      OMEGA_E: 76,
      SECURITY: 128,
    }),
    3: Object.freeze({
      N: 35851,
      N1: 56,
      N2: 640,
      N1N2: 35840,
      K: 24,
      T: 16,
      OMEGA: 101,
      OMEGA_R: 114,
      OMEGA_E: 114,
      SECURITY: 192,
    }),
    5: Object.freeze({
      N: 57637,
      N1: 90,
      N2: 640,
      N1N2: 57600,
      K: 32,
      T: 29,
      OMEGA: 132,
      OMEGA_R: 150,
      OMEGA_E: 150,
      SECURITY: 256,
    }),
  } as const))();

// ============================================================================
// BI+LC Keccak sponge helpers (SHA3-256, SHA3-512, streaming SHAKE256)
// ============================================================================

type Sponge = {
  s: Int32Array; // 50-word BI+LC Keccak state
  t: Int32Array; // 50-word scratch for keccakP1600BI
  b: Uint8Array; // 136-byte rate buffer (SHAKE256 / SHA3-256)
  pos: number; // read cursor inside b for streaming SHAKE256
};

function newSponge(): Sponge {
  return {
    s: new Int32Array(50),
    t: new Int32Array(50),
    b: new Uint8Array(136),
    pos: 136,
  };
}

function cleanSponge(sp: Sponge): void {
  cleanBytes(sp.s, sp.t, sp.b);
  sp.pos = 136;
}

function xofInit(sp: Sponge, seed: Uint8Array, dom: Uint8Array | null = null): void {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 0x1f, seed, dom);
  unpackBILanes(sp.b, 0, sp.s, 17);
  sp.pos = 0;
}

function xofRead(sp: Sponge, out: Uint8Array, len: number): void {
  let off = 0;
  while (off < len) {
    if (sp.pos === 136) {
      keccakP1600BI(sp.s, sp.t);
      unpackBILanes(sp.b, 0, sp.s, 17);
      sp.pos = 0;
    }
    const avail = 136 - sp.pos;
    const take = len - off < avail ? len - off : avail;
    out.set(sp.b.subarray(sp.pos, sp.pos + take), off);
    sp.pos += take;
    off += take;
  }
}

function xofReadByte(sp: Sponge): number {
  if (sp.pos === 136) {
    keccakP1600BI(sp.s, sp.t);
    unpackBILanes(sp.b, 0, sp.s, 17);
    sp.pos = 0;
  }
  return sp.b[sp.pos++];
}

// Hash functions G, H, I, J from HQC v5.1 Table 3.
function hashG(
  sp: Sponge,
  out: Uint8Array,
  hEk: Uint8Array,
  m: Uint8Array,
  salt: Uint8Array,
  gBuf: Uint8Array
): void {
  gBuf.set(hEk, 0);
  gBuf.set(m, SEED_BYTES);
  gBuf.set(salt, SEED_BYTES + m.length);
  gBuf[gBuf.length - 1] = 0; // G_domain_separator = 0x00
  keccakAbsorbBI(sp.s, sp.t, sp.b, 72, 0x06, gBuf);
  unpackBILanes(out, 0, sp.s, 8);
}

function hashH(sp: Sponge, out: Uint8Array, ek: Uint8Array): void {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 0x06, ek, H_DOMAIN);
  writeBIState(out, 0, sp.s, 4);
}

function hashI(sp: Sponge, out: Uint8Array, seed: Uint8Array): void {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 72, 0x06, seed, I_DOMAIN);
  unpackBILanes(out, 0, sp.s, 8);
}

function hashJ(
  sp: Sponge,
  out: Uint8Array,
  hEk: Uint8Array,
  sigma: Uint8Array,
  ct: Uint8Array,
  jBuf: Uint8Array
): void {
  jBuf.set(hEk, 0);
  jBuf.set(sigma, SEED_BYTES);
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 0x06, jBuf, ct, J_DOMAIN);
  writeBIState(out, 0, sp.s, 4);
}

// ============================================================================
// Constant-time GF(2^8) arithmetic (p(X) = X^8 + X^4 + X^3 + X + 1 = 0x11B)
// ============================================================================

// Unrolled constant-time multiplication in GF(2^8) without secret-indexed lookup tables.
function gfMul(a: number, b: number): number {
  let x = a & 0xff;
  const y = b & 0xff;
  let r = x & -(y & 1);
  x = (x << 1) ^ (GF_POLY & -(x >>> 7));
  r ^= x & -((y >>> 1) & 1);
  x = (x << 1) ^ (GF_POLY & -(x >>> 7));
  r ^= x & -((y >>> 2) & 1);
  x = (x << 1) ^ (GF_POLY & -(x >>> 7));
  r ^= x & -((y >>> 3) & 1);
  x = (x << 1) ^ (GF_POLY & -(x >>> 7));
  r ^= x & -((y >>> 4) & 1);
  x = (x << 1) ^ (GF_POLY & -(x >>> 7));
  r ^= x & -((y >>> 5) & 1);
  x = (x << 1) ^ (GF_POLY & -(x >>> 7));
  r ^= x & -((y >>> 6) & 1);
  x = (x << 1) ^ (GF_POLY & -(x >>> 7));
  r ^= x & -(y >>> 7);
  return r;
}

// Constant-time inverse in GF(2^8) via addition chain for a^254 (maps 0 -> 0).
function gfInverse(a: number): number {
  let inv = gfMul(a, a); // a^2
  let tmp1 = gfMul(inv, a); // a^3
  inv = gfMul(inv, inv); // a^4
  const tmp2 = gfMul(inv, tmp1); // a^7
  tmp1 = gfMul(inv, tmp2); // a^11
  inv = gfMul(tmp1, inv); // a^15
  inv = gfMul(inv, inv); // a^30
  inv = gfMul(inv, inv); // a^60
  inv = gfMul(inv, inv); // a^120
  inv = gfMul(inv, tmp2); // a^127
  inv = gfMul(inv, inv); // a^254
  return inv;
}

// Unrolled constant-time 4-way SWAR GF(2^8) multiplication: 4 packed bytes in x4 by scalar byte y.
function gfMul4x1(x4: number, y: number): number {
  let x = x4 | 0;
  let r = x & -(y & 1);
  let hi = (x & 0x80808080) >>> 7;
  x = ((x & 0x7f7f7f7f) << 1) ^ Math.imul(hi, 0x1b);
  r ^= x & -((y >>> 1) & 1);
  hi = (x & 0x80808080) >>> 7;
  x = ((x & 0x7f7f7f7f) << 1) ^ Math.imul(hi, 0x1b);
  r ^= x & -((y >>> 2) & 1);
  hi = (x & 0x80808080) >>> 7;
  x = ((x & 0x7f7f7f7f) << 1) ^ Math.imul(hi, 0x1b);
  r ^= x & -((y >>> 3) & 1);
  hi = (x & 0x80808080) >>> 7;
  x = ((x & 0x7f7f7f7f) << 1) ^ Math.imul(hi, 0x1b);
  r ^= x & -((y >>> 4) & 1);
  hi = (x & 0x80808080) >>> 7;
  x = ((x & 0x7f7f7f7f) << 1) ^ Math.imul(hi, 0x1b);
  r ^= x & -((y >>> 5) & 1);
  hi = (x & 0x80808080) >>> 7;
  x = ((x & 0x7f7f7f7f) << 1) ^ Math.imul(hi, 0x1b);
  r ^= x & -((y >>> 6) & 1);
  hi = (x & 0x80808080) >>> 7;
  x = ((x & 0x7f7f7f7f) << 1) ^ Math.imul(hi, 0x1b);
  r ^= x & -(y >>> 7);
  return r;
}

// Powers of primitive element alpha = 0x03 in GF(2^8), used only for public table setup.
function buildGfExp(): Uint8Array {
  const exp = new Uint8Array(GF_ORDER);
  let elt = 1;
  for (let i = 0; i < GF_ORDER; i++) {
    exp[i] = elt;
    elt = gfMul(elt, GF_ALPHA);
  }
  return exp;
}

// ============================================================================
// Zero-Scatter DIF-Forward / DIT-Inverse Mixed-Radix Real-to-Complex Float64 FFT
//
// Every HQC multiplication a * b mod (X^N - 1) has a sparse operand a in {y, r2}
// with guaranteed Hamming weight <= W (76 for HQC-1, 114 for HQC-3, 150 for HQC-5).
// Packing k = 3 bits per real FFT coefficient spaced by s bits (s = 7 for HQC-1/3,
// s = 8 for HQC-5) gives integer polynomial products whose 5 bit-lanes each sum at
// most W < 2^s terms (strictly carry-free). The maximum output coefficient is
// <= 2^34.9 (HQC-1/3) or <= 2^39.3 (HQC-5), leaving >= 13.7 bits of headroom in
// IEEE-754 binary64. The inverse FFT must have absolute error below 0.5 to round
// correctly. Tests check a tighter empirical tolerance of 0.01 on selected inputs.
//
// The real FFT of length L = 2*C (12288 for HQC-1, 24576 for HQC-3, 40960 for HQC-5)
// uses natural-order Outer DIF + Power-of-2 DIF on the forward path (producing the
// spectrum in block bit-reversed order Z[rad*rev(p) + r] at out[r*P + p]) and the
// exact adjoint Power-of-2 DIT + Outer DIT on the inverse path, with zero bit-reversal
// scatters. Conjugate pairing k <-> C - k stays 100% sequential in bit-reversed order
// via rev(P - 1 - rev(p)) = P - 1 - p (r > 0) and dyadic block reversal (r = 0).
// ============================================================================

type FftPow2Fn = (
  re: Float64Array,
  im: Float64Array,
  off: number,
  P: number,
  twP: Float64Array
) => void;

type OuterDifFn = (
  outRe: Float64Array,
  outIm: Float64Array,
  tmpRe: Float64Array,
  tmpIm: Float64Array,
  P: number,
  halfM: number,
  twP: Float64Array,
  twOuter: Float64Array,
  fftPow2Dif: FftPow2Fn
) => void;

type CombineDitFn = (
  outRe: Float64Array,
  outIm: Float64Array,
  tmpRe: Float64Array,
  tmpIm: Float64Array,
  P: number,
  twP: Float64Array,
  twOuter: Float64Array,
  fftPow2Dit: FftPow2Fn,
  bias: number
) => void;

type UnpackBitsFn = (
  prod32: Uint32Array,
  cRe: Float64Array,
  cIm: Float64Array,
  cReI32: Int32Array,
  cImI32: Int32Array,
  M: number
) => void;

// Forward Radix-4 DIF stages (len = P down to stopLen), natural order in -> bit-reversed out.
function fftRadix4DIF(
  re: Float64Array,
  im: Float64Array,
  off: number,
  P: number,
  stopLen: number,
  twP: Float64Array
): void {
  const end = off + P;
  let twEnd = twP.length;
  for (let len = P; len >= stopLen; len >>>= 2) {
    const q = len >>> 2;
    const q2 = q << 1;
    const q3 = q + q2;
    const stageTwBase = twEnd - (q - 1) * 6;
    twEnd = stageTwBase;
    for (let i = off; i < end; i += len) {
      // j = 0: all twiddles are 1.
      {
        const a0 = i;
        const a1 = i + q;
        const a2 = i + q2;
        const a3 = i + q3;
        const r0 = re[a0];
        const i0 = im[a0];
        const r1 = re[a1];
        const i1 = im[a1];
        const r2 = re[a2];
        const i2 = im[a2];
        const r3 = re[a3];
        const i3 = im[a3];
        const s02r = r0 + r2;
        const s02i = i0 + i2;
        const d02r = r0 - r2;
        const d02i = i0 - i2;
        const s13r = r1 + r3;
        const s13i = i1 + i3;
        const d13r = r1 - r3;
        const d13i = i1 - i3;
        re[a0] = s02r + s13r;
        im[a0] = s02i + s13i;
        re[a1] = s02r - s13r;
        im[a1] = s02i - s13i;
        re[a2] = d02r + d13i;
        im[a2] = d02i - d13r;
        re[a3] = d02r - d13i;
        im[a3] = d02i + d13r;
      }
      let to = stageTwBase;
      for (let j = 1; j < q; j++, to += 6) {
        const w2r = twP[to];
        const w2i = twP[to + 1];
        const w1r = twP[to + 2];
        const w1i = twP[to + 3];
        const w3r = twP[to + 4];
        const w3i = twP[to + 5];
        const a0 = i + j;
        const a1 = a0 + q;
        const a2 = a0 + q2;
        const a3 = a0 + q3;
        const r0 = re[a0];
        const i0 = im[a0];
        const r1 = re[a1];
        const i1 = im[a1];
        const r2 = re[a2];
        const i2 = im[a2];
        const r3 = re[a3];
        const i3 = im[a3];
        const s02r = r0 + r2;
        const s02i = i0 + i2;
        const d02r = r0 - r2;
        const d02i = i0 - i2;
        const s13r = r1 + r3;
        const s13i = i1 + i3;
        const d13r = r1 - r3;
        const d13i = i1 - i3;
        re[a0] = s02r + s13r;
        im[a0] = s02i + s13i;
        const x2r = s02r - s13r;
        const x2i = s02i - s13i;
        const x1r = d02r + d13i;
        const x1i = d02i - d13r;
        const x3r = d02r - d13i;
        const x3i = d02i + d13r;
        re[a1] = x2r * w2r - x2i * w2i;
        im[a1] = x2r * w2i + x2i * w2r;
        re[a2] = x1r * w1r - x1i * w1i;
        im[a2] = x1r * w1i + x1i * w1r;
        re[a3] = x3r * w3r - x3i * w3i;
        im[a3] = x3r * w3i + x3i * w3r;
      }
    }
  }
}

// Forward Power-of-2 DIF for odd log2(P) (P = 2048 for HQC-1): Radix-4 then fused Radix-8 (len=8+2).
function fftPow2OddDIF(
  re: Float64Array,
  im: Float64Array,
  off: number,
  P: number,
  twP: Float64Array
): void {
  fftRadix4DIF(re, im, off, P, 32, twP);
  const end = off + P;
  for (let i = off; i < end; i += 8) {
    const a0r = re[i];
    const a0i = im[i];
    const a2r = re[i + 2];
    const a2i = im[i + 2];
    const a4r = re[i + 4];
    const a4i = im[i + 4];
    const a6r = re[i + 6];
    const a6i = im[i + 6];
    const s04r = a0r + a4r;
    const s04i = a0i + a4i;
    const d04r = a0r - a4r;
    const d04i = a0i - a4i;
    const s26r = a2r + a6r;
    const s26i = a2i + a6i;
    const d26r = a2r - a6r;
    const d26i = a2i - a6i;
    const u0r = s04r + s26r;
    const u0i = s04i + s26i;
    const u2r = s04r - s26r;
    const u2i = s04i - s26i;
    const u4r = d04r + d26i;
    const u4i = d04i - d26r;
    const u6r = d04r - d26i;
    const u6i = d04i + d26r;

    const a1r = re[i + 1];
    const a1i = im[i + 1];
    const a3r = re[i + 3];
    const a3i = im[i + 3];
    const a5r = re[i + 5];
    const a5i = im[i + 5];
    const a7r = re[i + 7];
    const a7i = im[i + 7];
    const s15r = a1r + a5r;
    const s15i = a1i + a5i;
    const d15r = a1r - a5r;
    const d15i = a1i - a5i;
    const s37r = a3r + a7r;
    const s37i = a3i + a7i;
    const d37r = a3r - a7r;
    const d37i = a3i - a7i;
    const u1r = s15r + s37r;
    const u1i = s15i + s37i;
    const t2r = s15r - s37r;
    const t2i = s15i - s37i;
    const u3r = t2i;
    const u3i = -t2r;
    const t1r = d15r + d37i;
    const t1i = d15i - d37r;
    const u5r = SQRT1_2 * (t1r + t1i);
    const u5i = SQRT1_2 * (t1i - t1r);
    const t3r = d15r - d37i;
    const t3i = d15i + d37r;
    const u7r = SQRT1_2 * (-t3r + t3i);
    const u7i = SQRT1_2 * (-t3i - t3r);

    re[i] = u0r + u1r;
    im[i] = u0i + u1i;
    re[i + 1] = u0r - u1r;
    im[i + 1] = u0i - u1i;
    re[i + 2] = u2r + u3r;
    im[i + 2] = u2i + u3i;
    re[i + 3] = u2r - u3r;
    im[i + 3] = u2i - u3i;
    re[i + 4] = u4r + u5r;
    im[i + 4] = u4i + u5i;
    re[i + 5] = u4r - u5r;
    im[i + 5] = u4i - u5i;
    re[i + 6] = u6r + u7r;
    im[i + 6] = u6i + u7i;
    re[i + 7] = u6r - u7r;
    im[i + 7] = u6i - u7i;
  }
}

// Forward Power-of-2 DIF for even log2(P) (P = 4096 for HQC-3/5): Radix-4 down to len=4.
function fftPow2EvenDIF(
  re: Float64Array,
  im: Float64Array,
  off: number,
  P: number,
  twP: Float64Array
): void {
  fftRadix4DIF(re, im, off, P, 16, twP);
  const end = off + P;
  for (let i = off; i < end; i += 4) {
    const r0 = re[i];
    const i0 = im[i];
    const r1 = re[i + 1];
    const i1 = im[i + 1];
    const r2 = re[i + 2];
    const i2 = im[i + 2];
    const r3 = re[i + 3];
    const i3 = im[i + 3];
    const s02r = r0 + r2;
    const s02i = i0 + i2;
    const d02r = r0 - r2;
    const d02i = i0 - i2;
    const s13r = r1 + r3;
    const s13i = i1 + i3;
    const d13r = r1 - r3;
    const d13i = i1 - i3;
    re[i] = s02r + s13r;
    im[i] = s02i + s13i;
    re[i + 1] = s02r - s13r;
    im[i + 1] = s02i - s13i;
    re[i + 2] = d02r + d13i;
    im[i + 2] = d02i - d13r;
    re[i + 3] = d02r - d13i;
    im[i + 3] = d02i + d13r;
  }
}

// Inverse Radix-4 DIT stages (len = firstLen up to P), bit-reversed in -> natural order out.
// Hardcoded inverse sign (-1) uses conjugate twiddle multiplies with zero sign multiplications.
function fftRadix4DIT(
  re: Float64Array,
  im: Float64Array,
  off: number,
  end: number,
  P: number,
  firstLen: number,
  twP: Float64Array
): void {
  let twOff = 0;
  for (let len = firstLen; len <= P; len <<= 2) {
    const q = len >>> 2;
    const q2 = q << 1;
    const q3 = q + q2;
    const stageTwBase = twOff;
    twOff += (q - 1) * 6;
    for (let i = off; i < end; i += len) {
      // j = 0: all twiddles are 1.
      {
        const a0 = i;
        const a1 = i + q;
        const a2 = i + q2;
        const a3 = i + q3;
        const r0 = re[a0];
        const i0 = im[a0];
        const r2 = re[a1];
        const i2 = im[a1];
        const r1 = re[a2];
        const i1 = im[a2];
        const r3 = re[a3];
        const i3 = im[a3];
        const t0r = r0 + r2;
        const t0i = i0 + i2;
        const t1r = r0 - r2;
        const t1i = i0 - i2;
        const t2r = r1 + r3;
        const t2i = i1 + i3;
        const t3r = i3 - i1;
        const t3i = r1 - r3;
        re[a0] = t0r + t2r;
        im[a0] = t0i + t2i;
        re[a1] = t1r + t3r;
        im[a1] = t1i + t3i;
        re[a2] = t0r - t2r;
        im[a2] = t0i - t2i;
        re[a3] = t1r - t3r;
        im[a3] = t1i - t3i;
      }
      let to = stageTwBase;
      for (let j = 1; j < q; j++, to += 6) {
        const w2r = twP[to];
        const w2i = twP[to + 1];
        const w1r = twP[to + 2];
        const w1i = twP[to + 3];
        const w3r = twP[to + 4];
        const w3i = twP[to + 5];
        const a0 = i + j;
        const a1 = a0 + q;
        const a2 = a0 + q2;
        const a3 = a0 + q3;
        const r0 = re[a0];
        const i0 = im[a0];
        const x2r = re[a1];
        const x2i = im[a1];
        const x1r = re[a2];
        const x1i = im[a2];
        const x3r = re[a3];
        const x3i = im[a3];
        const r2 = x2r * w2r + x2i * w2i;
        const i2 = x2i * w2r - x2r * w2i;
        const r1 = x1r * w1r + x1i * w1i;
        const i1 = x1i * w1r - x1r * w1i;
        const r3 = x3r * w3r + x3i * w3i;
        const i3 = x3i * w3r - x3r * w3i;
        const t0r = r0 + r2;
        const t0i = i0 + i2;
        const t1r = r0 - r2;
        const t1i = i0 - i2;
        const t2r = r1 + r3;
        const t2i = i1 + i3;
        const t3r = i3 - i1;
        const t3i = r1 - r3;
        re[a0] = t0r + t2r;
        im[a0] = t0i + t2i;
        re[a1] = t1r + t3r;
        im[a1] = t1i + t3i;
        re[a2] = t0r - t2r;
        im[a2] = t0i - t2i;
        re[a3] = t1r - t3r;
        im[a3] = t1i - t3i;
      }
    }
  }
}

// Inverse Power-of-2 DIT for odd log2(P) (P = 2048 for HQC-1): fused Radix-8 (len=2+8) then Radix-4.
function fftPow2OddDIT(
  re: Float64Array,
  im: Float64Array,
  off: number,
  P: number,
  twP: Float64Array
): void {
  const end = off + P;
  for (let i = off; i < end; i += 8) {
    const a0r = re[i];
    const a0i = im[i];
    const a1r = re[i + 1];
    const a1i = im[i + 1];
    const s0r = a0r + a1r;
    const s0i = a0i + a1i;
    const s1r = a0r - a1r;
    const s1i = a0i - a1i;

    const a2r = re[i + 2];
    const a2i = im[i + 2];
    const a3r = re[i + 3];
    const a3i = im[i + 3];
    const s2r = a2r + a3r;
    const s2i = a2i + a3i;
    const s3r = a2r - a3r;
    const s3i = a2i - a3i;

    const a4r = re[i + 4];
    const a4i = im[i + 4];
    const a5r = re[i + 5];
    const a5i = im[i + 5];
    const s4r = a4r + a5r;
    const s4i = a4i + a5i;
    const s5r = a4r - a5r;
    const s5i = a4i - a5i;

    const a6r = re[i + 6];
    const a6i = im[i + 6];
    const a7r = re[i + 7];
    const a7i = im[i + 7];
    const s6r = a6r + a7r;
    const s6i = a6i + a7i;
    const s7r = a6r - a7r;
    const s7i = a6i - a7i;

    // len = 8, j = 0: twiddles 1 (inverse sign = -1).
    {
      const t0r = s0r + s2r;
      const t0i = s0i + s2i;
      const t1r = s0r - s2r;
      const t1i = s0i - s2i;
      const t2r = s4r + s6r;
      const t2i = s4i + s6i;
      const t3r = s6i - s4i;
      const t3i = s4r - s6r;
      re[i] = t0r + t2r;
      im[i] = t0i + t2i;
      re[i + 2] = t1r + t3r;
      im[i + 2] = t1i + t3i;
      re[i + 4] = t0r - t2r;
      im[i + 4] = t0i - t2i;
      re[i + 6] = t1r - t3r;
      im[i + 6] = t1i - t3i;
    }
    // len = 8, j = 1 (inverse sign = -1): W^-2 = +i, W^-1 = SQRT1_2*(1+i), W^-3 = SQRT1_2*(-1+i).
    {
      const r2 = -s3i;
      const i2 = s3r;
      const r1 = SQRT1_2 * (s5r - s5i);
      const i1 = SQRT1_2 * (s5i + s5r);
      const r3 = SQRT1_2 * (-s7r - s7i);
      const i3 = SQRT1_2 * (-s7i + s7r);
      const t0r = s1r + r2;
      const t0i = s1i + i2;
      const t1r = s1r - r2;
      const t1i = s1i - i2;
      const t2r = r1 + r3;
      const t2i = i1 + i3;
      const t3r = i3 - i1;
      const t3i = r1 - r3;
      re[i + 1] = t0r + t2r;
      im[i + 1] = t0i + t2i;
      re[i + 3] = t1r + t3r;
      im[i + 3] = t1i + t3i;
      re[i + 5] = t0r - t2r;
      im[i + 5] = t0i - t2i;
      re[i + 7] = t1r - t3r;
      im[i + 7] = t1i - t3i;
    }
  }
  fftRadix4DIT(re, im, off, end, P, 32, twP);
}

// Inverse Power-of-2 DIT for even log2(P) (P = 4096 for HQC-3/5): Radix-4 (len=4) then Radix-4.
function fftPow2EvenDIT(
  re: Float64Array,
  im: Float64Array,
  off: number,
  P: number,
  twP: Float64Array
): void {
  const end = off + P;
  for (let i = off; i < end; i += 4) {
    const r0 = re[i];
    const i0 = im[i];
    const r2 = re[i + 1];
    const i2 = im[i + 1];
    const r1 = re[i + 2];
    const i1 = im[i + 2];
    const r3 = re[i + 3];
    const i3 = im[i + 3];
    const t0r = r0 + r2;
    const t0i = i0 + i2;
    const t1r = r0 - r2;
    const t1i = i0 - i2;
    const t2r = r1 + r3;
    const t2i = i1 + i3;
    const t3r = i3 - i1;
    const t3i = r1 - r3;
    re[i] = t0r + t2r;
    im[i] = t0i + t2i;
    re[i + 1] = t1r + t3r;
    im[i + 1] = t1i + t3i;
    re[i + 2] = t0r - t2r;
    im[i + 2] = t0i - t2i;
    re[i + 3] = t1r - t3r;
    im[i + 3] = t1i - t3i;
  }
  fftRadix4DIT(re, im, off, end, P, 16, twP);
}

// Forward Outer Radix-3 DIF (HQC-1/3): exploits x2 === 0 and x1 === 0 for k >= halfM - P.
function outerDifRadix3(
  outRe: Float64Array,
  outIm: Float64Array,
  tmpRe: Float64Array,
  tmpIm: Float64Array,
  P: number,
  halfM: number,
  twP: Float64Array,
  twOuter: Float64Array,
  fftPow2Dif: FftPow2Fn
): void {
  const P2 = P << 1;
  const lim1 = halfM > P ? halfM - P : 0;
  let to = 0;
  for (let k = 0; k < lim1; k++, to += 4) {
    const x0r = tmpRe[k];
    const x0i = tmpIm[k];
    const x1r = tmpRe[P + k];
    const x1i = tmpIm[P + k];
    outRe[k] = x0r + x1r;
    outIm[k] = x0i + x1i;
    const mr = x0r - 0.5 * x1r;
    const mi = x0i - 0.5 * x1i;
    const jr = SQRT3_2 * x1i;
    const ji = -SQRT3_2 * x1r;
    const y1r = mr + jr;
    const y1i = mi + ji;
    const y2r = mr - jr;
    const y2i = mi - ji;
    const w1r = twOuter[to];
    const w1i = twOuter[to + 1];
    const w2r = twOuter[to + 2];
    const w2i = twOuter[to + 3];
    outRe[P + k] = y1r * w1r - y1i * w1i;
    outIm[P + k] = y1r * w1i + y1i * w1r;
    outRe[P2 + k] = y2r * w2r - y2i * w2i;
    outIm[P2 + k] = y2r * w2i + y2i * w2r;
  }
  for (let k = lim1; k < P; k++, to += 4) {
    const x0r = tmpRe[k];
    const x0i = tmpIm[k];
    outRe[k] = x0r;
    outIm[k] = x0i;
    const w1r = twOuter[to];
    const w1i = twOuter[to + 1];
    const w2r = twOuter[to + 2];
    const w2i = twOuter[to + 3];
    outRe[P + k] = x0r * w1r - x0i * w1i;
    outIm[P + k] = x0r * w1i + x0i * w1r;
    outRe[P2 + k] = x0r * w2r - x0i * w2i;
    outIm[P2 + k] = x0r * w2i + x0i * w2r;
  }
  fftPow2Dif(outRe, outIm, 0, P, twP);
  fftPow2Dif(outRe, outIm, P, P, twP);
  fftPow2Dif(outRe, outIm, P2, P, twP);
}

// Forward Outer Radix-5 DIF (HQC-5): exploits x3 === x4 === 0 and x2 === 0 for k >= halfM - 2*P.
function outerDifRadix5(
  outRe: Float64Array,
  outIm: Float64Array,
  tmpRe: Float64Array,
  tmpIm: Float64Array,
  P: number,
  halfM: number,
  twP: Float64Array,
  twOuter: Float64Array,
  fftPow2Dif: FftPow2Fn
): void {
  const P2 = P * 2;
  const P3 = P * 3;
  const P4 = P * 4;
  const lim2 = halfM > P2 ? halfM - P2 : 0;
  let to = 0;
  for (let k = 0; k < lim2; k++, to += 8) {
    const x0r = tmpRe[k];
    const x0i = tmpIm[k];
    const x1r = tmpRe[P + k];
    const x1i = tmpIm[P + k];
    const x2r = tmpRe[P2 + k];
    const x2i = tmpIm[P2 + k];
    outRe[k] = x0r + x1r + x2r;
    outIm[k] = x0i + x1i + x2i;
    const m1r = x0r + C5_1 * x1r + C5_2 * x2r;
    const m1i = x0i + C5_1 * x1i + C5_2 * x2i;
    const m2r = x0r + C5_2 * x1r + C5_1 * x2r;
    const m2i = x0i + C5_2 * x1i + C5_1 * x2i;
    const n1r = S5_1 * x1i + S5_2 * x2i;
    const n1i = -(S5_1 * x1r + S5_2 * x2r);
    const n2r = S5_2 * x1i - S5_1 * x2i;
    const n2i = -(S5_2 * x1r - S5_1 * x2r);
    const y1r = m1r + n1r;
    const y1i = m1i + n1i;
    const y4r = m1r - n1r;
    const y4i = m1i - n1i;
    const y2r = m2r + n2r;
    const y2i = m2i + n2i;
    const y3r = m2r - n2r;
    const y3i = m2i - n2i;
    const w1r = twOuter[to];
    const w1i = twOuter[to + 1];
    const w2r = twOuter[to + 2];
    const w2i = twOuter[to + 3];
    const w3r = twOuter[to + 4];
    const w3i = twOuter[to + 5];
    const w4r = twOuter[to + 6];
    const w4i = twOuter[to + 7];
    outRe[P + k] = y1r * w1r - y1i * w1i;
    outIm[P + k] = y1r * w1i + y1i * w1r;
    outRe[P2 + k] = y2r * w2r - y2i * w2i;
    outIm[P2 + k] = y2r * w2i + y2i * w2r;
    outRe[P3 + k] = y3r * w3r - y3i * w3i;
    outIm[P3 + k] = y3r * w3i + y3i * w3r;
    outRe[P4 + k] = y4r * w4r - y4i * w4i;
    outIm[P4 + k] = y4r * w4i + y4i * w4r;
  }
  for (let k = lim2; k < P; k++, to += 8) {
    const x0r = tmpRe[k];
    const x0i = tmpIm[k];
    const x1r = tmpRe[P + k];
    const x1i = tmpIm[P + k];
    outRe[k] = x0r + x1r;
    outIm[k] = x0i + x1i;
    const m1r = x0r + C5_1 * x1r;
    const m1i = x0i + C5_1 * x1i;
    const m2r = x0r + C5_2 * x1r;
    const m2i = x0i + C5_2 * x1i;
    const n1r = S5_1 * x1i;
    const n1i = -S5_1 * x1r;
    const n2r = S5_2 * x1i;
    const n2i = -S5_2 * x1r;
    const y1r = m1r + n1r;
    const y1i = m1i + n1i;
    const y4r = m1r - n1r;
    const y4i = m1i - n1i;
    const y2r = m2r + n2r;
    const y2i = m2i + n2i;
    const y3r = m2r - n2r;
    const y3i = m2i - n2i;
    const w1r = twOuter[to];
    const w1i = twOuter[to + 1];
    const w2r = twOuter[to + 2];
    const w2i = twOuter[to + 3];
    const w3r = twOuter[to + 4];
    const w3i = twOuter[to + 5];
    const w4r = twOuter[to + 6];
    const w4i = twOuter[to + 7];
    outRe[P + k] = y1r * w1r - y1i * w1i;
    outIm[P + k] = y1r * w1i + y1i * w1r;
    outRe[P2 + k] = y2r * w2r - y2i * w2i;
    outIm[P2 + k] = y2r * w2i + y2i * w2r;
    outRe[P3 + k] = y3r * w3r - y3i * w3i;
    outIm[P3 + k] = y3r * w3i + y3i * w3r;
    outRe[P4 + k] = y4r * w4r - y4i * w4i;
    outIm[P4 + k] = y4r * w4i + y4i * w4r;
  }
  fftPow2Dif(outRe, outIm, 0, P, twP);
  fftPow2Dif(outRe, outIm, P, P, twP);
  fftPow2Dif(outRe, outIm, P2, P, twP);
  fftPow2Dif(outRe, outIm, P3, P, twP);
  fftPow2Dif(outRe, outIm, P4, P, twP);
}

// Inverse Outer Radix-3 DIT combine (HQC-1/3), hardcoded sign=-1 with fused +bias rounding.
function combineDitRadix3(
  outRe: Float64Array,
  outIm: Float64Array,
  tmpRe: Float64Array,
  tmpIm: Float64Array,
  P: number,
  twP: Float64Array,
  twOuter: Float64Array,
  fftPow2Dit: FftPow2Fn,
  bias: number
): void {
  const P2 = P << 1;
  fftPow2Dit(tmpRe, tmpIm, 0, P, twP);
  fftPow2Dit(tmpRe, tmpIm, P, P, twP);
  fftPow2Dit(tmpRe, tmpIm, P2, P, twP);
  for (let k = 0, to = 0; k < P; k++, to += 4) {
    const x0r = tmpRe[k];
    const x0i = tmpIm[k];
    const a1r = tmpRe[P + k];
    const a1i = tmpIm[P + k];
    const a2r = tmpRe[P2 + k];
    const a2i = tmpIm[P2 + k];
    const w1r = twOuter[to];
    const w1i = twOuter[to + 1];
    const w2r = twOuter[to + 2];
    const w2i = twOuter[to + 3];
    const x1r = a1r * w1r + a1i * w1i;
    const x1i = a1i * w1r - a1r * w1i;
    const x2r = a2r * w2r + a2i * w2i;
    const x2i = a2i * w2r - a2r * w2i;
    const sr = x1r + x2r;
    const si = x1i + x2i;
    const dr = x1r - x2r;
    const di = x1i - x2i;
    const mr = x0r - 0.5 * sr;
    const mi = x0i - 0.5 * si;
    const jr = -SQRT3_2 * di;
    const ji = SQRT3_2 * dr;
    outRe[k] = x0r + sr + bias;
    outIm[k] = x0i + si + bias;
    outRe[P + k] = mr + jr + bias;
    outIm[P + k] = mi + ji + bias;
    outRe[P2 + k] = mr - jr + bias;
    outIm[P2 + k] = mi - ji + bias;
  }
}

// Inverse Outer Radix-5 DIT combine (HQC-5), hardcoded sign=-1 with fused +bias rounding.
function combineDitRadix5(
  outRe: Float64Array,
  outIm: Float64Array,
  tmpRe: Float64Array,
  tmpIm: Float64Array,
  P: number,
  twP: Float64Array,
  twOuter: Float64Array,
  fftPow2Dit: FftPow2Fn,
  bias: number
): void {
  const P2 = P * 2;
  const P3 = P * 3;
  const P4 = P * 4;
  fftPow2Dit(tmpRe, tmpIm, 0, P, twP);
  fftPow2Dit(tmpRe, tmpIm, P, P, twP);
  fftPow2Dit(tmpRe, tmpIm, P2, P, twP);
  fftPow2Dit(tmpRe, tmpIm, P3, P, twP);
  fftPow2Dit(tmpRe, tmpIm, P4, P, twP);
  for (let k = 0, to = 0; k < P; k++, to += 8) {
    const x0r = tmpRe[k];
    const x0i = tmpIm[k];
    const a1r = tmpRe[P + k];
    const a1i = tmpIm[P + k];
    const a2r = tmpRe[P2 + k];
    const a2i = tmpIm[P2 + k];
    const a3r = tmpRe[P3 + k];
    const a3i = tmpIm[P3 + k];
    const a4r = tmpRe[P4 + k];
    const a4i = tmpIm[P4 + k];
    const w1r = twOuter[to];
    const w1i = twOuter[to + 1];
    const w2r = twOuter[to + 2];
    const w2i = twOuter[to + 3];
    const w3r = twOuter[to + 4];
    const w3i = twOuter[to + 5];
    const w4r = twOuter[to + 6];
    const w4i = twOuter[to + 7];
    const x1r = a1r * w1r + a1i * w1i;
    const x1i = a1i * w1r - a1r * w1i;
    const x2r = a2r * w2r + a2i * w2i;
    const x2i = a2i * w2r - a2r * w2i;
    const x3r = a3r * w3r + a3i * w3i;
    const x3i = a3i * w3r - a3r * w3i;
    const x4r = a4r * w4r + a4i * w4i;
    const x4i = a4i * w4r - a4r * w4i;
    const t1r = x1r + x4r;
    const t1i = x1i + x4i;
    const t2r = x2r + x3r;
    const t2i = x2i + x3i;
    const t3r = x1r - x4r;
    const t3i = x1i - x4i;
    const t4r = x2r - x3r;
    const t4i = x2i - x3i;
    outRe[k] = x0r + t1r + t2r + bias;
    outIm[k] = x0i + t1i + t2i + bias;
    const m1r = x0r + C5_1 * t1r + C5_2 * t2r;
    const m1i = x0i + C5_1 * t1i + C5_2 * t2i;
    const m2r = x0r + C5_2 * t1r + C5_1 * t2r;
    const m2i = x0i + C5_2 * t1i + C5_1 * t2i;
    const n1r = -(S5_1 * t3i + S5_2 * t4i);
    const n1i = S5_1 * t3r + S5_2 * t4r;
    const n2r = -(S5_2 * t3i - S5_1 * t4i);
    const n2i = S5_2 * t3r - S5_1 * t4r;
    outRe[P + k] = m1r + n1r + bias;
    outIm[P + k] = m1i + n1i + bias;
    outRe[P4 + k] = m1r - n1r + bias;
    outIm[P4 + k] = m1i - n1i + bias;
    outRe[P2 + k] = m2r + n2r + bias;
    outIm[P2 + k] = m2i + n2i + bias;
    outRe[P3 + k] = m2r - n2r + bias;
    outIm[P3 + k] = m2i - n2i + bias;
  }
}

// Extract 5 parity bits from 7-bit-spaced lanes (bits 0, 7, 14, 21, 28) via SWAR Math.imul
// directly on the IEEE-754 ROUND_BIAS-rounded Int32Array view (96-bit / 3-word branchless unroll).
function unpackShift7(
  prod32: Uint32Array,
  cRe: Float64Array,
  cIm: Float64Array,
  reI: Int32Array,
  imI: Int32Array,
  M: number
): void {
  if (!IS_LE) {
    prod32.fill(0);
    let bitPos = 0;
    for (let k = 0; k < M; k++) {
      let b = Math.imul((Math.round(cRe[k]) | 0) & 0x10204081, 0x08208208) >>> 27;
      let wi = bitPos >>> 5;
      let bo = bitPos & 31;
      prod32[wi] ^= b << bo;
      if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
      bitPos += 3;
      b = Math.imul((Math.round(cIm[k]) | 0) & 0x10204081, 0x08208208) >>> 27;
      wi = bitPos >>> 5;
      bo = bitPos & 31;
      prod32[wi] ^= b << bo;
      if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
      bitPos += 3;
    }
    return;
  }
  const groups = M >>> 4;
  let carry = 0;
  let u = 0;
  let w = 0;
  for (let g = 0; g < groups; g++, u += 32) {
    let w0 = carry;
    w0 ^= Math.imul(reI[u] & 0x10204081, 0x08208208) >>> 27;
    w0 ^= (Math.imul(imI[u] & 0x10204081, 0x08208208) >>> 27) << 3;
    w0 ^= (Math.imul(reI[u + 2] & 0x10204081, 0x08208208) >>> 27) << 6;
    w0 ^= (Math.imul(imI[u + 2] & 0x10204081, 0x08208208) >>> 27) << 9;
    w0 ^= (Math.imul(reI[u + 4] & 0x10204081, 0x08208208) >>> 27) << 12;
    w0 ^= (Math.imul(imI[u + 4] & 0x10204081, 0x08208208) >>> 27) << 15;
    w0 ^= (Math.imul(reI[u + 6] & 0x10204081, 0x08208208) >>> 27) << 18;
    w0 ^= (Math.imul(imI[u + 6] & 0x10204081, 0x08208208) >>> 27) << 21;
    w0 ^= (Math.imul(reI[u + 8] & 0x10204081, 0x08208208) >>> 27) << 24;
    w0 ^= (Math.imul(imI[u + 8] & 0x10204081, 0x08208208) >>> 27) << 27;
    let b = Math.imul(reI[u + 10] & 0x10204081, 0x08208208) >>> 27;
    prod32[w] = w0 ^ (b << 30);
    let w1 = b >>> 2;
    w1 ^= (Math.imul(imI[u + 10] & 0x10204081, 0x08208208) >>> 27) << 1;
    w1 ^= (Math.imul(reI[u + 12] & 0x10204081, 0x08208208) >>> 27) << 4;
    w1 ^= (Math.imul(imI[u + 12] & 0x10204081, 0x08208208) >>> 27) << 7;
    w1 ^= (Math.imul(reI[u + 14] & 0x10204081, 0x08208208) >>> 27) << 10;
    w1 ^= (Math.imul(imI[u + 14] & 0x10204081, 0x08208208) >>> 27) << 13;
    w1 ^= (Math.imul(reI[u + 16] & 0x10204081, 0x08208208) >>> 27) << 16;
    w1 ^= (Math.imul(imI[u + 16] & 0x10204081, 0x08208208) >>> 27) << 19;
    w1 ^= (Math.imul(reI[u + 18] & 0x10204081, 0x08208208) >>> 27) << 22;
    w1 ^= (Math.imul(imI[u + 18] & 0x10204081, 0x08208208) >>> 27) << 25;
    b = Math.imul(reI[u + 20] & 0x10204081, 0x08208208) >>> 27;
    w1 ^= b << 28;
    let w2 = b >>> 4;
    b = Math.imul(imI[u + 20] & 0x10204081, 0x08208208) >>> 27;
    prod32[w + 1] = w1 ^ (b << 31);
    w2 ^= b >>> 1;
    w2 ^= (Math.imul(reI[u + 22] & 0x10204081, 0x08208208) >>> 27) << 2;
    w2 ^= (Math.imul(imI[u + 22] & 0x10204081, 0x08208208) >>> 27) << 5;
    w2 ^= (Math.imul(reI[u + 24] & 0x10204081, 0x08208208) >>> 27) << 8;
    w2 ^= (Math.imul(imI[u + 24] & 0x10204081, 0x08208208) >>> 27) << 11;
    w2 ^= (Math.imul(reI[u + 26] & 0x10204081, 0x08208208) >>> 27) << 14;
    w2 ^= (Math.imul(imI[u + 26] & 0x10204081, 0x08208208) >>> 27) << 17;
    w2 ^= (Math.imul(reI[u + 28] & 0x10204081, 0x08208208) >>> 27) << 20;
    w2 ^= (Math.imul(imI[u + 28] & 0x10204081, 0x08208208) >>> 27) << 23;
    w2 ^= (Math.imul(reI[u + 30] & 0x10204081, 0x08208208) >>> 27) << 26;
    b = Math.imul(imI[u + 30] & 0x10204081, 0x08208208) >>> 27;
    prod32[w + 2] = w2 ^ (b << 29);
    carry = b >>> 3;
    w += 3;
  }
  prod32.fill(0, w);
  prod32[w] = carry;
  let bitPos = w << 5;
  for (let lim = M << 1; u < lim; u += 2) {
    let b = Math.imul(reI[u] & 0x10204081, 0x08208208) >>> 27;
    let wi = bitPos >>> 5;
    let bo = bitPos & 31;
    prod32[wi] ^= b << bo;
    if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
    bitPos += 3;
    b = Math.imul(imI[u] & 0x10204081, 0x08208208) >>> 27;
    wi = bitPos >>> 5;
    bo = bitPos & 31;
    prod32[wi] ^= b << bo;
    if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
    bitPos += 3;
  }
}

// Extract 5 parity bits from 8-bit-spaced lanes (bits 0, 8, 16, 24, 32) via SWAR Math.imul
// directly on the IEEE-754 ROUND_BIAS-rounded Int32Array view (96-bit / 3-word branchless unroll).
function unpackShift8(
  prod32: Uint32Array,
  cRe: Float64Array,
  cIm: Float64Array,
  reI: Int32Array,
  imI: Int32Array,
  M: number
): void {
  if (!IS_LE) {
    prod32.fill(0);
    let bitPos = 0;
    for (let k = 0; k < M; k++) {
      let rounded = Math.round(cRe[k]);
      let b =
        (Math.imul((rounded | 0) & 0x01010101, 0x10204080) >>> 28) |
        ((Math.floor(rounded * 2 ** -32) & 1) << 4);
      let wi = bitPos >>> 5;
      let bo = bitPos & 31;
      prod32[wi] ^= b << bo;
      if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
      bitPos += 3;
      rounded = Math.round(cIm[k]);
      b =
        (Math.imul((rounded | 0) & 0x01010101, 0x10204080) >>> 28) |
        ((Math.floor(rounded * 2 ** -32) & 1) << 4);
      wi = bitPos >>> 5;
      bo = bitPos & 31;
      prod32[wi] ^= b << bo;
      if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
      bitPos += 3;
    }
    return;
  }
  const groups = M >>> 4;
  let carry = 0;
  let u = 0;
  let w = 0;
  for (let g = 0; g < groups; g++, u += 32) {
    let w0 = carry;
    w0 ^= (Math.imul(reI[u] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 1] & 1) << 4);
    w0 ^= ((Math.imul(imI[u] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 1] & 1) << 4)) << 3;
    w0 ^= ((Math.imul(reI[u + 2] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 3] & 1) << 4)) << 6;
    w0 ^= ((Math.imul(imI[u + 2] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 3] & 1) << 4)) << 9;
    w0 ^= ((Math.imul(reI[u + 4] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 5] & 1) << 4)) << 12;
    w0 ^= ((Math.imul(imI[u + 4] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 5] & 1) << 4)) << 15;
    w0 ^= ((Math.imul(reI[u + 6] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 7] & 1) << 4)) << 18;
    w0 ^= ((Math.imul(imI[u + 6] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 7] & 1) << 4)) << 21;
    w0 ^= ((Math.imul(reI[u + 8] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 9] & 1) << 4)) << 24;
    w0 ^= ((Math.imul(imI[u + 8] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 9] & 1) << 4)) << 27;
    let b = (Math.imul(reI[u + 10] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 11] & 1) << 4);
    prod32[w] = w0 ^ (b << 30);
    let w1 = b >>> 2;
    w1 ^=
      ((Math.imul(imI[u + 10] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 11] & 1) << 4)) << 1;
    w1 ^=
      ((Math.imul(reI[u + 12] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 13] & 1) << 4)) << 4;
    w1 ^=
      ((Math.imul(imI[u + 12] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 13] & 1) << 4)) << 7;
    w1 ^=
      ((Math.imul(reI[u + 14] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 15] & 1) << 4)) << 10;
    w1 ^=
      ((Math.imul(imI[u + 14] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 15] & 1) << 4)) << 13;
    w1 ^=
      ((Math.imul(reI[u + 16] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 17] & 1) << 4)) << 16;
    w1 ^=
      ((Math.imul(imI[u + 16] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 17] & 1) << 4)) << 19;
    w1 ^=
      ((Math.imul(reI[u + 18] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 19] & 1) << 4)) << 22;
    w1 ^=
      ((Math.imul(imI[u + 18] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 19] & 1) << 4)) << 25;
    b = (Math.imul(reI[u + 20] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 21] & 1) << 4);
    w1 ^= b << 28;
    let w2 = b >>> 4;
    b = (Math.imul(imI[u + 20] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 21] & 1) << 4);
    prod32[w + 1] = w1 ^ (b << 31);
    w2 ^= b >>> 1;
    w2 ^=
      ((Math.imul(reI[u + 22] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 23] & 1) << 4)) << 2;
    w2 ^=
      ((Math.imul(imI[u + 22] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 23] & 1) << 4)) << 5;
    w2 ^=
      ((Math.imul(reI[u + 24] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 25] & 1) << 4)) << 8;
    w2 ^=
      ((Math.imul(imI[u + 24] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 25] & 1) << 4)) << 11;
    w2 ^=
      ((Math.imul(reI[u + 26] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 27] & 1) << 4)) << 14;
    w2 ^=
      ((Math.imul(imI[u + 26] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 27] & 1) << 4)) << 17;
    w2 ^=
      ((Math.imul(reI[u + 28] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 29] & 1) << 4)) << 20;
    w2 ^=
      ((Math.imul(imI[u + 28] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 29] & 1) << 4)) << 23;
    w2 ^=
      ((Math.imul(reI[u + 30] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 31] & 1) << 4)) << 26;
    b = (Math.imul(imI[u + 30] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 31] & 1) << 4);
    prod32[w + 2] = w2 ^ (b << 29);
    carry = b >>> 3;
    w += 3;
  }
  prod32.fill(0, w);
  prod32[w] = carry;
  let bitPos = w << 5;
  for (let lim = M << 1; u < lim; u += 2) {
    let b = (Math.imul(reI[u] & 0x01010101, 0x10204080) >>> 28) | ((reI[u + 1] & 1) << 4);
    let wi = bitPos >>> 5;
    let bo = bitPos & 31;
    prod32[wi] ^= b << bo;
    if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
    bitPos += 3;
    b = (Math.imul(imI[u] & 0x01010101, 0x10204080) >>> 28) | ((imI[u + 1] & 1) << 4);
    wi = bitPos >>> 5;
    bo = bitPos & 31;
    prod32[wi] ^= b << bo;
    if (bo > 27) prod32[wi + 1] ^= b >>> (32 - bo);
    bitPos += 3;
  }
}

type FftTables = {
  C: number;
  P: number;
  bits: number;
  rad: number;
  halfRad: number;
  M: number;
  invC: number;
  halfInvC: number;
  twP: Float64Array;
  twOuter: Float64Array;
  rTw: Float64Array;
};

function buildFftTables(L: number, rad: number, nBytes: number): FftTables {
  const C = L >>> 1;
  const P = C / rad;
  const bits = Math.round(Math.log2(P));
  const halfRad = (rad - 1) >>> 1;
  const M = Math.ceil((nBytes * 8) / 3);

  const rev = new Uint32Array(P);
  for (let i = 0; i < P; i++) {
    let r = 0;
    let x = i;
    for (let b = 0; b < bits; b++) {
      r = (r << 1) | (x & 1);
      x >>>= 1;
    }
    rev[i] = r;
  }

  const firstR4Len = bits & 1 ? 32 : 16;
  let twCount = 0;
  for (let len = firstR4Len; len <= P; len <<= 2) twCount += ((len >>> 2) - 1) * 6;
  const twP = new Float64Array(twCount);
  let off = 0;
  for (let len = firstR4Len; len <= P; len <<= 2) {
    const q = len >>> 2;
    for (let j = 1; j < q; j++) {
      const a1 = (-2 * Math.PI * j) / len;
      twP[off++] = Math.cos(2 * a1);
      twP[off++] = Math.sin(2 * a1);
      twP[off++] = Math.cos(a1);
      twP[off++] = Math.sin(a1);
      twP[off++] = Math.cos(3 * a1);
      twP[off++] = Math.sin(3 * a1);
    }
  }

  const twOuter = new Float64Array(P * (rad - 1) * 2);
  for (let k = 0; k < P; k++) {
    for (let r = 1; r < rad; r++) {
      const a = (-2 * Math.PI * r * k) / C;
      const idx = (k * (rad - 1) + (r - 1)) * 2;
      twOuter[idx] = Math.cos(a);
      twOuter[idx + 1] = Math.sin(a);
    }
  }

  // Real-FFT twiddles in exact sequential traversal order of the DIF bit-reversed spectrum.
  const rTw = new Float64Array(((C >>> 1) - 1) * 2);
  let tIdx = 0;
  for (let s = 1; s < bits; s++) {
    const start = 1 << s;
    const half = 1 << (s - 1);
    for (let p = start; p < start + half; p++) {
      const a = (-2 * Math.PI * (rad * rev[p])) / L;
      rTw[tIdx++] = Math.cos(a);
      rTw[tIdx++] = Math.sin(a);
    }
  }
  for (let r = 1; r <= halfRad; r++) {
    for (let p = 0; p < P; p++) {
      const a = (-2 * Math.PI * (rad * rev[p] + r)) / L;
      rTw[tIdx++] = Math.cos(a);
      rTw[tIdx++] = Math.sin(a);
    }
  }

  const invC = 1 / C;
  return { C, P, bits, rad, halfRad, M, invC, halfInvC: 0.5 * invC, twP, twOuter, rTw };
}

// Sequential branchless 96-bit bit-pack + Outer DIF + Power-of-2 DIF + sequential Real-FFT unpack.
function fftForward(
  outRe: Float64Array,
  outIm: Float64Array,
  v32: Uint32Array,
  nWords32: number,
  shift: number,
  tbl: FftTables,
  fftPow2Dif: FftPow2Fn,
  outerDif: OuterDifFn,
  tmpRe: Float64Array,
  tmpIm: Float64Array
): void {
  const { P, bits, rad, halfRad, M, twP, twOuter, rTw } = tbl;
  const s1 = shift - 1;
  const s2 = (shift << 1) - 2;
  const fullPairs = M >>> 1;
  const halfM = (M + 1) >>> 1;
  const activeLen = rad === 3 ? P << 1 : P * 3;
  tmpRe.fill(0, fullPairs, activeLen);
  tmpIm.fill(0, fullPairs, activeLen);

  // Branchless 96-bit (3 u32 words -> 16 complex pairs) sequential packing.
  const groups = Math.min(fullPairs >>> 4, Math.floor(nWords32 / 3));
  let wi = 0;
  let j = 0;
  for (let g = 0; g < groups; g++, j += 16) {
    const w0 = v32[wi++];
    const w1 = v32[wi++];
    const w2 = v32[wi++];
    let b = w0;
    tmpRe[j] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 3;
    tmpIm[j] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 6;
    tmpRe[j + 1] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 9;
    tmpIm[j + 1] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 12;
    tmpRe[j + 2] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 15;
    tmpIm[j + 2] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 18;
    tmpRe[j + 3] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 21;
    tmpIm[j + 3] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 24;
    tmpRe[j + 4] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w0 >>> 27;
    tmpIm[j + 4] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = (w0 >>> 30) | (w1 << 2);
    tmpRe[j + 5] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 1;
    tmpIm[j + 5] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 4;
    tmpRe[j + 6] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 7;
    tmpIm[j + 6] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 10;
    tmpRe[j + 7] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 13;
    tmpIm[j + 7] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 16;
    tmpRe[j + 8] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 19;
    tmpIm[j + 8] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 22;
    tmpRe[j + 9] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 25;
    tmpIm[j + 9] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w1 >>> 28;
    tmpRe[j + 10] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = (w1 >>> 31) | (w2 << 1);
    tmpIm[j + 10] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 2;
    tmpRe[j + 11] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 5;
    tmpIm[j + 11] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 8;
    tmpRe[j + 12] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 11;
    tmpIm[j + 12] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 14;
    tmpRe[j + 13] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 17;
    tmpIm[j + 13] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 20;
    tmpRe[j + 14] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 23;
    tmpIm[j + 14] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 26;
    tmpRe[j + 15] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
    b = w2 >>> 29;
    tmpIm[j + 15] = (b & 1) | ((b & 2) << s1) | ((b & 4) << s2);
  }
  let cur = wi < nWords32 ? v32[wi] : 0;
  let avail = 32;
  for (; j < fullPairs; j++) {
    let b6: number;
    if (avail >= 6) {
      b6 = cur & 63;
      cur >>>= 6;
      avail -= 6;
    } else {
      const next = ++wi < nWords32 ? v32[wi] : 0;
      b6 = (cur | (next << avail)) & 63;
      cur = next >>> (6 - avail);
      avail += 26;
    }
    tmpRe[j] = (b6 & 1) | ((b6 & 2) << s1) | ((b6 & 4) << s2);
    const hi3 = b6 >>> 3;
    tmpIm[j] = (hi3 & 1) | ((hi3 & 2) << s1) | ((hi3 & 4) << s2);
  }
  if (M & 1) {
    let b3: number;
    if (avail >= 3) {
      b3 = cur & 7;
    } else {
      const next = ++wi < nWords32 ? v32[wi] : 0;
      b3 = (cur | (next << avail)) & 7;
    }
    tmpRe[fullPairs] = (b3 & 1) | ((b3 & 2) << s1) | ((b3 & 4) << s2);
    tmpIm[fullPairs] = 0;
  }

  outerDif(outRe, outIm, tmpRe, tmpIm, P, halfM, twP, twOuter, fftPow2Dif);

  // Sequential Real-FFT unpack directly in DIF bit-reversed order.
  const z0r = outRe[0];
  const z0i = outIm[0];
  outRe[0] = z0r + z0i;
  outIm[0] = z0r - z0i;
  outIm[1] = -outIm[1];
  let tIdx = 0;
  for (let s = 1; s < bits; s++) {
    const start = 1 << s;
    const end = start + (1 << (s - 1));
    let ck = (3 << s) - 1 - start;
    for (let p = start; p < end; p++, ck--, tIdx += 2) {
      const ar = outRe[p];
      const ai = outIm[p];
      const br = outRe[ck];
      const bi = outIm[ck];
      const er = 0.5 * (ar + br);
      const ei = 0.5 * (ai - bi);
      const or = 0.5 * (ai + bi);
      const oi = 0.5 * (br - ar);
      const wr = rTw[tIdx];
      const wi_ = rTw[tIdx + 1];
      const tr = or * wr - oi * wi_;
      const ti = or * wi_ + oi * wr;
      outRe[p] = er + tr;
      outIm[p] = ei + ti;
      outRe[ck] = er - tr;
      outIm[ck] = ti - ei;
    }
  }
  for (let r = 1; r <= halfRad; r++) {
    const base1 = r * P;
    const base2 = (rad - r) * P + P - 1;
    for (let p = 0; p < P; p++, tIdx += 2) {
      const i1 = base1 + p;
      const i2 = base2 - p;
      const ar = outRe[i1];
      const ai = outIm[i1];
      const br = outRe[i2];
      const bi = outIm[i2];
      const er = 0.5 * (ar + br);
      const ei = 0.5 * (ai - bi);
      const or = 0.5 * (ai + bi);
      const oi = 0.5 * (br - ar);
      const wr = rTw[tIdx];
      const wi_ = rTw[tIdx + 1];
      const tr = or * wr - oi * wi_;
      const ti = or * wi_ + oi * wr;
      outRe[i1] = er + tr;
      outIm[i1] = ei + ti;
      outRe[i2] = er - tr;
      outIm[i2] = ti - ei;
    }
  }
}

// Sequential spectral multiply + real-pack + 1/C scale + Inverse DIT + SWAR bit-unpack + mod (X^N-1).
// Note: cRe/cIm may alias bRe/bIm (or aRe/aIm) because inputs are consumed before combineDit writes c.
function fftMulInverseReduce(
  out32: Uint32Array,
  aRe: Float64Array,
  aIm: Float64Array,
  bRe: Float64Array,
  bIm: Float64Array,
  nWords32: number,
  rem32: number,
  invRem32: number,
  topMask32: number,
  tbl: FftTables,
  fftPow2Dit: FftPow2Fn,
  combineDit: CombineDitFn,
  unpackBits: UnpackBitsFn,
  tmpRe: Float64Array,
  tmpIm: Float64Array,
  cRe: Float64Array,
  cIm: Float64Array,
  cReI32: Int32Array,
  cImI32: Int32Array,
  prod32: Uint32Array
): void {
  const { P, bits, rad, halfRad, M, invC, halfInvC, twP, twOuter, rTw } = tbl;
  const x0 = aRe[0] * bRe[0];
  const xN = aIm[0] * bIm[0];
  tmpRe[0] = halfInvC * (x0 + xN);
  tmpIm[0] = halfInvC * (x0 - xN);
  tmpRe[1] = invC * (aRe[1] * bRe[1] - aIm[1] * bIm[1]);
  tmpIm[1] = -invC * (aRe[1] * bIm[1] + aIm[1] * bRe[1]);
  let tIdx = 0;
  for (let s = 1; s < bits; s++) {
    const start = 1 << s;
    const end = start + (1 << (s - 1));
    let ck = (3 << s) - 1 - start;
    for (let p = start; p < end; p++, ck--, tIdx += 2) {
      const xkr = aRe[p] * bRe[p] - aIm[p] * bIm[p];
      const xki = aRe[p] * bIm[p] + aIm[p] * bRe[p];
      const xcr = aRe[ck] * bRe[ck] - aIm[ck] * bIm[ck];
      const xci = aRe[ck] * bIm[ck] + aIm[ck] * bRe[ck];
      const er = halfInvC * (xkr + xcr);
      const ei = halfInvC * (xki - xci);
      const dr = halfInvC * (xkr - xcr);
      const di = halfInvC * (xki + xci);
      const wr = rTw[tIdx];
      const wi_ = rTw[tIdx + 1];
      const or = dr * wr + di * wi_;
      const oi = di * wr - dr * wi_;
      tmpRe[p] = er - oi;
      tmpIm[p] = ei + or;
      tmpRe[ck] = er + oi;
      tmpIm[ck] = or - ei;
    }
  }
  for (let r = 1; r <= halfRad; r++) {
    const base1 = r * P;
    const base2 = (rad - r) * P + P - 1;
    for (let p = 0; p < P; p++, tIdx += 2) {
      const i1 = base1 + p;
      const i2 = base2 - p;
      const xkr = aRe[i1] * bRe[i1] - aIm[i1] * bIm[i1];
      const xki = aRe[i1] * bIm[i1] + aIm[i1] * bRe[i1];
      const xcr = aRe[i2] * bRe[i2] - aIm[i2] * bIm[i2];
      const xci = aRe[i2] * bIm[i2] + aIm[i2] * bRe[i2];
      const er = halfInvC * (xkr + xcr);
      const ei = halfInvC * (xki - xci);
      const dr = halfInvC * (xkr - xcr);
      const di = halfInvC * (xki + xci);
      const wr = rTw[tIdx];
      const wi_ = rTw[tIdx + 1];
      const or = dr * wr + di * wi_;
      const oi = di * wr - dr * wi_;
      tmpRe[i1] = er - oi;
      tmpIm[i1] = ei + or;
      tmpRe[i2] = er + oi;
      tmpIm[i2] = or - ei;
    }
  }

  combineDit(cRe, cIm, tmpRe, tmpIm, P, twP, twOuter, fftPow2Dit, IS_LE ? ROUND_BIAS : 0);
  unpackBits(prod32, cRe, cIm, cReI32, cImI32, M);

  for (let i = 0; i < nWords32; i++) {
    out32[i] =
      prod32[i] ^ (prod32[i + nWords32 - 1] >>> rem32) ^ (prod32[i + nWords32] << invRem32);
  }
  out32[nWords32 - 1] &= topMask32;
}

// ============================================================================
// Constant-time vector helpers and fixed-weight sampling
// ============================================================================

// Endian-independent LE byte <-> 32-bit word conversions.
function bytesToU32(dst: Uint32Array, src: Uint8Array, nBytes: number): void {
  dst.fill(0);
  const full = nBytes >>> 2;
  for (let i = 0; i < full; i++) {
    const o = i << 2;
    dst[i] = src[o] | (src[o + 1] << 8) | (src[o + 2] << 16) | (src[o + 3] << 24);
  }
  const tail = nBytes & 3;
  if (tail > 0) {
    const o = full << 2;
    let w = src[o];
    if (tail > 1) w |= src[o + 1] << 8;
    if (tail > 2) w |= src[o + 2] << 16;
    dst[full] = w;
  }
}

function u32ToBytes(dst: Uint8Array, dstOff: number, src: Uint32Array, nBytes: number): void {
  const full = nBytes >>> 2;
  for (let i = 0; i < full; i++) {
    const w = src[i];
    const o = dstOff + (i << 2);
    dst[o] = w & 0xff;
    dst[o + 1] = (w >>> 8) & 0xff;
    dst[o + 2] = (w >>> 16) & 0xff;
    dst[o + 3] = w >>> 24;
  }
  const tail = nBytes & 3;
  if (tail > 0) {
    const w = src[full];
    const o = dstOff + (full << 2);
    dst[o] = w & 0xff;
    if (tail > 1) dst[o + 1] = (w >>> 8) & 0xff;
    if (tail > 2) dst[o + 2] = (w >>> 16) & 0xff;
  }
}

// Constant-time Barrett reduction modulo N for 0 <= x < 2^24.
// Since x < 2^24 and nMu = floor(2^32 / N) < 2^18, x * nMu < 2^42 < 2^53 is exact in float64.
function barrettReduce(x: number, N: number, nMu: number): number {
  const q = Math.floor(x * nMu * 2 ** -32);
  let r = (x - Math.imul(q, N)) | 0;
  const mask = ((r - N) >> 31) ^ -1; // -1 if r >= N, 0 if r < N
  r = (r - (mask & N)) | 0;
  return r;
}

// Constant-time block-8 support -> 32-bit-vector scatter (no secret-indexed writes).
// Performs one constant-time block equality test per 8-word (256-bit) block instead of per word.
function writeSupportToVector(
  out32: Uint32Array,
  support: Uint32Array,
  weight: number,
  nWords32: number
): void {
  const blkIdx = new Int32Array(weight);
  const m0 = new Int32Array(weight);
  const m1 = new Int32Array(weight);
  const m2 = new Int32Array(weight);
  const m3 = new Int32Array(weight);
  const m4 = new Int32Array(weight);
  const m5 = new Int32Array(weight);
  const m6 = new Int32Array(weight);
  const m7 = new Int32Array(weight);
  for (let j = 0; j < weight; j++) {
    const pos = support[j];
    const w = pos >>> 5;
    const lane = w & 7;
    const bm = 1 << (pos & 31);
    blkIdx[j] = w >>> 3;
    const d0 = lane | 0;
    const d1 = (lane - 1) | 0;
    const d2 = (lane - 2) | 0;
    const d3 = (lane - 3) | 0;
    const d4 = (lane - 4) | 0;
    const d5 = (lane - 5) | 0;
    const d6 = (lane - 6) | 0;
    const d7 = (lane - 7) | 0;
    m0[j] = bm & ~((d0 | -d0) >> 31);
    m1[j] = bm & ~((d1 | -d1) >> 31);
    m2[j] = bm & ~((d2 | -d2) >> 31);
    m3[j] = bm & ~((d3 | -d3) >> 31);
    m4[j] = bm & ~((d4 | -d4) >> 31);
    m5[j] = bm & ~((d5 | -d5) >> 31);
    m6[j] = bm & ~((d6 | -d6) >> 31);
    m7[j] = bm & ~((d7 | -d7) >> 31);
  }
  try {
    const fullBlocks = nWords32 >>> 3;
    for (let b = 0; b < fullBlocks; b++) {
      let v0 = 0;
      let v1 = 0;
      let v2 = 0;
      let v3 = 0;
      let v4 = 0;
      let v5 = 0;
      let v6 = 0;
      let v7 = 0;
      for (let j = 0; j < weight; j++) {
        const d = (b - blkIdx[j]) | 0;
        const eq = ~((d | -d) >> 31);
        v0 |= eq & m0[j];
        v1 |= eq & m1[j];
        v2 |= eq & m2[j];
        v3 |= eq & m3[j];
        v4 |= eq & m4[j];
        v5 |= eq & m5[j];
        v6 |= eq & m6[j];
        v7 |= eq & m7[j];
      }
      const o = b << 3;
      out32[o] = v0;
      out32[o + 1] = v1;
      out32[o + 2] = v2;
      out32[o + 3] = v3;
      out32[o + 4] = v4;
      out32[o + 5] = v5;
      out32[o + 6] = v6;
      out32[o + 7] = v7;
    }
    const base = fullBlocks << 3;
    if (base < nWords32) {
      let v0 = 0;
      let v1 = 0;
      let v2 = 0;
      let v3 = 0;
      let v4 = 0;
      let v5 = 0;
      let v6 = 0;
      for (let j = 0; j < weight; j++) {
        const d = (fullBlocks - blkIdx[j]) | 0;
        const eq = ~((d | -d) >> 31);
        v0 |= eq & m0[j];
        v1 |= eq & m1[j];
        v2 |= eq & m2[j];
        v3 |= eq & m3[j];
        v4 |= eq & m4[j];
        v5 |= eq & m5[j];
        v6 |= eq & m6[j];
      }
      const tail = nWords32 - base;
      out32[base] = v0;
      if (tail > 1) out32[base + 1] = v1;
      if (tail > 2) out32[base + 2] = v2;
      if (tail > 3) out32[base + 3] = v3;
      if (tail > 4) out32[base + 4] = v4;
      if (tail > 5) out32[base + 5] = v5;
      if (tail > 6) out32[base + 6] = v6;
    }
  } finally {
    cleanBytes(blkIdx, m0, m1, m2, m3, m4, m5, m6, m7);
  }
}

// SampleVect(seed): SHAKE256(seed) squeezed directly into byteBuf, top bits masked, packed to u32.
function sampleVect(
  sp: Sponge,
  seed: Uint8Array,
  out32: Uint32Array,
  nBytes: number,
  maskN: number,
  byteBuf: Uint8Array
): void {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 0x1f, seed);
  keccakSqueezeBytesBI(sp.s, sp.t, 17, byteBuf);
  byteBuf[nBytes - 1] &= maskN;
  bytesToU32(out32, byteBuf, nBytes);
}

// SampleFixedWeightVect$(sp, omega): unbiased rejection sampling used in KeyGen.
function sampleFixedWeight1(
  sp: Sponge,
  out32: Uint32Array,
  weight: number,
  N: number,
  nMu: number,
  rejThreshold: number,
  nWords32: number
): void {
  const support = new Uint32Array(weight);
  const b = sp.b;
  try {
    for (let i = 0; i < weight;) {
      let cand: number;
      if (sp.pos <= 133) {
        const p = sp.pos;
        cand = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16);
        sp.pos = p + 3;
      } else {
        const b0 = xofReadByte(sp);
        const b1 = xofReadByte(sp);
        const b2 = xofReadByte(sp);
        cand = b0 | (b1 << 8) | (b2 << 16);
      }
      let accept = (cand - rejThreshold) >>> 31;
      cand = barrettReduce(cand, N, nMu);
      let found = 0;
      for (let j = 0; j < i; j++) {
        const diff = (support[j] - cand) | 0;
        found |= 1 ^ ((diff | -diff) >>> 31);
      }
      accept &= found ^ 1;
      support[i] = cand;
      i += accept;
    }
    writeSupportToVector(out32, support, weight, nWords32);
  } finally {
    cleanBytes(support);
  }
}

// SampleFixedWeightVect(sp, omega): fixed-iteration sampling (Alg. 5 of Sendrier 2021) used in Encrypt.
function sampleFixedWeight2(
  sp: Sponge,
  out32: Uint32Array,
  weight: number,
  N: number,
  nWords32: number
): void {
  const support = new Uint32Array(weight);
  const randBytes = new Uint8Array(4 * weight);
  try {
    xofRead(sp, randBytes, 4 * weight);
    for (let i = 0; i < weight; i++) {
      const o = i << 2;
      const u32 =
        (randBytes[o] |
          (randBytes[o + 1] << 8) |
          (randBytes[o + 2] << 16) |
          (randBytes[o + 3] << 24)) >>>
        0;
      // u32 < 2^32, N - i < 2^16 => u32 * (N - i) < 2^48 < 2^53 (exact in float64).
      support[i] = i + Math.floor(u32 * (N - i) * 2 ** -32);
    }
    for (let i = weight - 2; i >= 0; i--) {
      let found = 0;
      const si = support[i];
      for (let j = i + 1; j < weight; j++) {
        const diff = (support[j] - si) | 0;
        found |= 1 ^ ((diff | -diff) >>> 31);
      }
      const mask = -found;
      support[i] = ((mask & i) ^ (~mask & si)) >>> 0;
    }
    writeSupportToVector(out32, support, weight, nWords32);
  } finally {
    cleanBytes(support, randBytes);
  }
}

// ============================================================================
// Constant-time Reed-Muller RM(1, 7) duplicated code
// ============================================================================

function rmEncode(out32: Uint32Array, msg: Uint8Array, n1: number, mult: number): void {
  for (let i = 0; i < n1; i++) {
    const m = msg[i];
    let w0 = -((m >>> 7) & 1);
    w0 ^= -((m >>> 0) & 1) & 0x55555555;
    w0 ^= -((m >>> 1) & 1) & 0x33333333;
    w0 ^= -((m >>> 2) & 1) & 0x0f0f0f0f;
    w0 ^= -((m >>> 3) & 1) & 0xff00ff00;
    w0 ^= -((m >>> 4) & 1) & 0xffff0000;
    const w1 = w0 ^ -((m >>> 5) & 1);
    const w3 = w1 ^ -((m >>> 6) & 1);
    const w2 = w3 ^ -((m >>> 5) & 1);
    const base = i * mult * 4;
    for (let c = 0; c < mult; c++) {
      const o = base + (c << 2);
      out32[o] = w0;
      out32[o + 1] = w1;
      out32[o + 2] = w2;
      out32[o + 3] = w3;
    }
  }
}

// Fused 2-pass Radix-4 Hadamard step (equivalent to two consecutive de-interleaving passes).
function hadamardRadix4(src: Int32Array, dst: Int32Array): void {
  for (let k = 0; k < 32; k++) {
    const o = k << 2;
    const x0 = src[o];
    const x1 = src[o + 1];
    const x2 = src[o + 2];
    const x3 = src[o + 3];
    const s01 = x0 + x1;
    const d01 = x0 - x1;
    const s23 = x2 + x3;
    const d23 = x2 - x3;
    dst[k] = s01 + s23;
    dst[k + 32] = d01 + d23;
    dst[k + 64] = s01 - s23;
    dst[k + 96] = d01 - d23;
  }
}

function rmDecode(out: Uint8Array, cdw32: Uint32Array, n1: number, mult: number): void {
  const bufA = new Int32Array(128);
  const bufB = new Int32Array(128);
  const bias = 64 * mult;
  try {
    for (let i = 0; i < n1; i++) {
      const base = i * mult * 4;
      // SWAR bitwise full-adder ExpandAndSum: sums all `mult` codeword copies across 32 bits
      // in parallel before a single 128-element write pass into bufA (MSB-first within each byte).
      if (mult === 3) {
        for (let part = 0; part < 4; part++) {
          const w0 = cdw32[base + part];
          const w1 = cdw32[base + 4 + part];
          const w2 = cdw32[base + 8 + part];
          const x01 = w0 ^ w1;
          let s0 = x01 ^ w2;
          let s1 = (w0 & w1) | (x01 & w2);
          const pOff = part << 5;
          for (let byteIdx = 0; byteIdx < 32; byteIdx += 8) {
            const idx = pOff + byteIdx;
            bufA[idx] = ((s0 >>> 7) & 1) | (((s1 >>> 7) & 1) << 1);
            bufA[idx + 1] = ((s0 >>> 6) & 1) | (((s1 >>> 6) & 1) << 1);
            bufA[idx + 2] = ((s0 >>> 5) & 1) | (((s1 >>> 5) & 1) << 1);
            bufA[idx + 3] = ((s0 >>> 4) & 1) | (((s1 >>> 4) & 1) << 1);
            bufA[idx + 4] = ((s0 >>> 3) & 1) | (((s1 >>> 3) & 1) << 1);
            bufA[idx + 5] = ((s0 >>> 2) & 1) | (((s1 >>> 2) & 1) << 1);
            bufA[idx + 6] = ((s0 >>> 1) & 1) | (((s1 >>> 1) & 1) << 1);
            bufA[idx + 7] = (s0 & 1) | ((s1 & 1) << 1);
            s0 >>>= 8;
            s1 >>>= 8;
          }
        }
      } else if (mult === 5) {
        for (let part = 0; part < 4; part++) {
          const w0 = cdw32[base + part];
          const w1 = cdw32[base + 4 + part];
          const w2 = cdw32[base + 8 + part];
          const w3 = cdw32[base + 12 + part];
          const w4 = cdw32[base + 16 + part];
          const x01 = w0 ^ w1;
          const a0 = x01 ^ w2;
          const a1 = (w0 & w1) | (x01 & w2);
          const x34 = w3 ^ w4;
          let s0 = a0 ^ x34;
          const c1 = (w3 & w4) | (a0 & x34);
          let s1 = a1 ^ c1;
          let s2 = a1 & c1;
          const pOff = part << 5;
          for (let byteIdx = 0; byteIdx < 32; byteIdx += 8) {
            const idx = pOff + byteIdx;
            bufA[idx] = ((s0 >>> 7) & 1) | (((s1 >>> 7) & 1) << 1) | (((s2 >>> 7) & 1) << 2);
            bufA[idx + 1] = ((s0 >>> 6) & 1) | (((s1 >>> 6) & 1) << 1) | (((s2 >>> 6) & 1) << 2);
            bufA[idx + 2] = ((s0 >>> 5) & 1) | (((s1 >>> 5) & 1) << 1) | (((s2 >>> 5) & 1) << 2);
            bufA[idx + 3] = ((s0 >>> 4) & 1) | (((s1 >>> 4) & 1) << 1) | (((s2 >>> 4) & 1) << 2);
            bufA[idx + 4] = ((s0 >>> 3) & 1) | (((s1 >>> 3) & 1) << 1) | (((s2 >>> 3) & 1) << 2);
            bufA[idx + 5] = ((s0 >>> 2) & 1) | (((s1 >>> 2) & 1) << 1) | (((s2 >>> 2) & 1) << 2);
            bufA[idx + 6] = ((s0 >>> 1) & 1) | (((s1 >>> 1) & 1) << 1) | (((s2 >>> 1) & 1) << 2);
            bufA[idx + 7] = (s0 & 1) | ((s1 & 1) << 1) | ((s2 & 1) << 2);
            s0 >>>= 8;
            s1 >>>= 8;
            s2 >>>= 8;
          }
        }
      } else {
        bufA.fill(0);
        for (let c = 0; c < mult; c++) {
          const o = base + (c << 2);
          for (let part = 0; part < 4; part++) {
            let w = cdw32[o + part];
            const pOff = part << 5;
            for (let byteIdx = 0; byteIdx < 32; byteIdx += 8) {
              const idx = pOff + byteIdx;
              bufA[idx] += (w >>> 7) & 1;
              bufA[idx + 1] += (w >>> 6) & 1;
              bufA[idx + 2] += (w >>> 5) & 1;
              bufA[idx + 3] += (w >>> 4) & 1;
              bufA[idx + 4] += (w >>> 3) & 1;
              bufA[idx + 5] += (w >>> 2) & 1;
              bufA[idx + 6] += (w >>> 1) & 1;
              bufA[idx + 7] += w & 1;
              w >>>= 8;
            }
          }
        }
      }
      // 7-stage Fast Hadamard Transform = 3 Radix-4 passes (6 stages) + 1 Radix-2 pass (1 stage).
      hadamardRadix4(bufA, bufB);
      hadamardRadix4(bufB, bufA);
      hadamardRadix4(bufA, bufB);
      for (let j = 0; j < 64; j++) {
        const a = bufB[j << 1];
        const b = bufB[(j << 1) + 1];
        bufA[j] = a + b;
        bufA[j + 64] = a - b;
      }
      bufA[0] -= bias;
      // Constant-time FindPeaks: smallest index wins ties; bit 7 set iff peak > 0.
      let peakAbs = 0;
      let peakVal = 0;
      let peakPos = 0;
      for (let j = 0; j < 128; j++) {
        const t = bufA[j];
        const posMask = -(-t >>> 31);
        const absVal = (posMask & t) | (~posMask & -t);
        const updMask = -((peakAbs - absVal) >>> 31);
        peakVal ^= updMask & (peakVal ^ t);
        peakPos ^= updMask & (peakPos ^ j);
        peakAbs ^= updMask & (peakAbs ^ absVal);
      }
      peakPos |= (-peakVal >>> 31) << 7;
      out[i] = peakPos;
    }
  } finally {
    cleanBytes(bufA, bufB);
  }
}

// ============================================================================
// Constant-time shortened Reed-Solomon code over GF(2^8)
// ============================================================================

type RSTables = {
  genPoly: Uint8Array; // length 2*T + 1
  alphaPacked: Int32Array; // ceil(2*T / 4) x (N1 - 1), 4 syndrome rows packed per Int32
  evalAlphaPacked: Int32Array; // ceil(K / 4) x T, 4 message positions packed per Int32
};

function buildRSTables(N1: number, K: number, T: number): RSTables {
  const gfExp = buildGfExp();
  const twoT = 2 * T;
  // Generator polynomial prod_{e=1}^{2T} (X + alpha^e).
  const genPoly = new Uint8Array(twoT + 1);
  genPoly[0] = 1;
  for (let e = 1; e <= twoT; e++) {
    const root = gfExp[e % GF_ORDER];
    genPoly[e] = 1;
    for (let j = e - 1; j > 0; j--) genPoly[j] = gfMul(genPoly[j], root) ^ genPoly[j - 1];
    genPoly[0] = gfMul(genPoly[0], root);
  }
  // Pack 4 syndrome rows of alpha^{(i+1)*(j+1)} per Int32 for 4-way SWAR gfMul4x1.
  const cols = N1 - 1;
  const syndGroups = (twoT + 3) >>> 2;
  const alphaPacked = new Int32Array(syndGroups * cols);
  for (let g = 0; g < syndGroups; g++) {
    const r0 = g << 2;
    const base = g * cols;
    for (let j = 0; j < cols; j++) {
      const b0 = r0 < twoT ? gfExp[((r0 + 1) * (j + 1)) % GF_ORDER] : 0;
      const b1 = r0 + 1 < twoT ? gfExp[((r0 + 2) * (j + 1)) % GF_ORDER] : 0;
      const b2 = r0 + 2 < twoT ? gfExp[((r0 + 3) * (j + 1)) % GF_ORDER] : 0;
      const b3 = r0 + 3 < twoT ? gfExp[((r0 + 4) * (j + 1)) % GF_ORDER] : 0;
      alphaPacked[base + j] = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
    }
  }
  // Pack 4 message positions of beta_inv^j (j = 1..T) per Int32 for 4-way SWAR evaluation.
  const evalGroups = (K + 3) >>> 2;
  const evalAlphaPacked = new Int32Array(evalGroups * T);
  for (let g = 0; g < evalGroups; g++) {
    const i0 = g << 2;
    const base = g * T;
    const eBeta = (idx: number) => {
      const negPos = (N1 - K + idx) % GF_ORDER;
      return negPos === 0 ? 0 : GF_ORDER - negPos;
    };
    const e0 = i0 < K ? eBeta(i0) : 0;
    const e1 = i0 + 1 < K ? eBeta(i0 + 1) : 0;
    const e2 = i0 + 2 < K ? eBeta(i0 + 2) : 0;
    const e3 = i0 + 3 < K ? eBeta(i0 + 3) : 0;
    for (let j = 1; j <= T; j++) {
      const b0 = i0 < K ? gfExp[(e0 * j) % GF_ORDER] : 0;
      const b1 = i0 + 1 < K ? gfExp[(e1 * j) % GF_ORDER] : 0;
      const b2 = i0 + 2 < K ? gfExp[(e2 * j) % GF_ORDER] : 0;
      const b3 = i0 + 3 < K ? gfExp[(e3 * j) % GF_ORDER] : 0;
      evalAlphaPacked[base + j - 1] = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
    }
  }
  return { genPoly, alphaPacked, evalAlphaPacked };
}

function rsEncode(
  out: Uint8Array,
  msg: Uint8Array,
  N1: number,
  K: number,
  genPoly: Uint8Array
): void {
  const parityLen = N1 - K;
  out.fill(0, 0, parityLen);
  for (let i = 0; i < K; i++) {
    const gate = msg[K - 1 - i] ^ out[parityLen - 1];
    for (let j = parityLen - 1; j > 0; j--) out[j] = out[j - 1] ^ gfMul(gate, genPoly[j]);
    out[0] = gfMul(gate, genPoly[0]);
  }
  out.set(msg, parityLen);
}

// Evaluate poly[0..T] at all K message positions in 4-way SWAR batches.
function rsEvalPolyAll(
  out: Uint8Array,
  poly: Uint8Array,
  evalAlphaPacked: Int32Array,
  K: number,
  T: number
): void {
  const p0 = poly[0];
  const p0_4 = p0 | (p0 << 8) | (p0 << 16) | (p0 << 24);
  const groups = (K + 3) >>> 2;
  for (let g = 0; g < groups; g++) {
    let acc = p0_4;
    const base = g * T;
    for (let j = 1; j <= T; j++) acc ^= gfMul4x1(evalAlphaPacked[base + j - 1], poly[j]);
    const i0 = g << 2;
    out[i0] = acc & 0xff;
    if (i0 + 1 < K) out[i0 + 1] = (acc >>> 8) & 0xff;
    if (i0 + 2 < K) out[i0 + 2] = (acc >>> 16) & 0xff;
    if (i0 + 3 < K) out[i0 + 3] = acc >>> 24;
  }
}

function rsComputeSyndromes(
  syndromes: Uint8Array,
  cdw: Uint8Array,
  N1: number,
  twoT: number,
  alphaPacked: Int32Array
): void {
  const cols = N1 - 1;
  const groups = (twoT + 3) >>> 2;
  const c0 = cdw[0];
  const c0_4 = c0 | (c0 << 8) | (c0 << 16) | (c0 << 24);
  for (let g = 0; g < groups; g++) {
    let acc = c0_4;
    const base = g * cols;
    for (let j = 1; j < N1; j++) acc ^= gfMul4x1(alphaPacked[base + j - 1], cdw[j]);
    const r0 = g << 2;
    syndromes[r0] = acc & 0xff;
    if (r0 + 1 < twoT) syndromes[r0 + 1] = (acc >>> 8) & 0xff;
    if (r0 + 2 < twoT) syndromes[r0 + 2] = (acc >>> 16) & 0xff;
    if (r0 + 3 < twoT) syndromes[r0 + 3] = acc >>> 24;
  }
}

// Constant-time Berlekamp-Massey computing error-locator polynomial sigma[0..T].
function rsComputeSigma(sigma: Uint8Array, syndromes: Uint8Array, T: number): void {
  const twoT = 2 * T;
  const sigmaMu = new Uint8Array(T + 1);
  const xSigmaRho = new Uint8Array(T + 1);
  try {
    sigma.fill(0);
    sigma[0] = 1;
    xSigmaRho[1] = 1;
    let degSigma = 0;
    let degSigmaRho = 0;
    let rho = -1;
    let dRho = 1;
    let dMu = syndromes[0];

    for (let mu = 0; mu < twoT; mu++) {
      const dNonzeroMask = -((dMu | -dMu) >>> 31);
      sigmaMu.set(sigma);
      const degSigmaMu = degSigma;

      const dMuOverDRho = gfMul(dMu, gfInverse(dRho));
      const lim = mu + 1 < T ? mu + 1 : T;
      for (let i = 1; i <= lim; i++) sigma[i] ^= gfMul(dMuOverDRho, xSigmaRho[i]);

      const degXSigmaRho = mu - rho + degSigmaRho;
      const degWouldGrowMask = (degSigmaMu - degXSigmaRho) >> 31;
      const promoteMask = dNonzeroMask & degWouldGrowMask;

      degSigma ^= promoteMask & (degXSigmaRho ^ degSigma);
      for (let i = T; i >= 1; i--)
        xSigmaRho[i] = ((promoteMask & sigmaMu[i - 1]) ^ (~promoteMask & xSigmaRho[i - 1])) & 0xff;
      degSigmaRho ^= promoteMask & (degSigmaMu ^ degSigmaRho);
      rho ^= promoteMask & (mu ^ rho);
      dRho ^= promoteMask & (dMu ^ dRho);

      if (mu + 1 < twoT) {
        dMu = syndromes[mu + 1];
        for (let i = 1; i <= lim; i++) dMu ^= gfMul(sigma[i], syndromes[mu + 1 - i]);
      }
    }
  } finally {
    cleanBytes(sigmaMu, xSigmaRho);
  }
}

// Constant-time batch inversion in GF(2^8); maps 0 inputs to 1 internally so 0 is never inverted.
function gfBatchInverse(inv: Uint8Array, a: Uint8Array, len: number): void {
  const prefix = new Uint8Array(len);
  try {
    let acc = 1;
    for (let i = 0; i < len; i++) {
      const ai = a[i];
      const safeA = ai | (1 ^ ((ai | -ai) >>> 31));
      prefix[i] = acc;
      acc = gfMul(acc, safeA);
    }
    const invAll = gfInverse(acc);
    let suffix = 1;
    for (let i = len - 1; i >= 0; i--) {
      const ai = a[i];
      const safeA = ai | (1 ^ ((ai | -ai) >>> 31));
      inv[i] = gfMul(gfMul(prefix[i], suffix), invAll);
      suffix = gfMul(suffix, safeA);
    }
  } finally {
    cleanBytes(prefix);
  }
}

function rsDecode(
  out: Uint8Array,
  cdw: Uint8Array,
  N1: number,
  K: number,
  T: number,
  tables: RSTables
): void {
  const twoT = 2 * T;
  const syndromes = new Uint8Array(twoT);
  const sigma = new Uint8Array(T + 1);
  const errorPos = new Uint8Array(K);
  const z = new Uint8Array(T + 1);
  const sigmaOdd = new Uint8Array(T + 1);
  const num = new Uint8Array(K);
  const den = new Uint8Array(K);
  const invDen = new Uint8Array(K);
  try {
    rsComputeSyndromes(syndromes, cdw, N1, twoT, tables.alphaPacked);
    rsComputeSigma(sigma, syndromes, T);
    rsEvalPolyAll(errorPos, sigma, tables.evalAlphaPacked, K, T);
    for (let i = 0; i < K; i++) {
      const val = errorPos[i];
      errorPos[i] = 1 ^ ((val | -val) >>> 31);
    }
    z[0] = 1;
    for (let i = 0; i < T; i++) {
      let zi = syndromes[i];
      for (let j = 0; j < i; j++) zi ^= gfMul(sigma[j + 1], syndromes[i - 1 - j]);
      z[i + 1] = zi ^ sigma[i + 1];
    }
    for (let i = 1; i <= T; i += 2) sigmaOdd[i] = sigma[i];
    rsEvalPolyAll(num, z, tables.evalAlphaPacked, K, T);
    rsEvalPolyAll(den, sigmaOdd, tables.evalAlphaPacked, K, T);
    gfBatchInverse(invDen, den, K);
    const parityLen = N1 - K;
    for (let i = 0; i < K; i++) {
      const hasErr = -((errorPos[i] | -errorPos[i]) >>> 31);
      const denNz = -((den[i] | -den[i]) >>> 31);
      const valid = hasErr & denNz;
      const corr = valid & gfMul(num[i], invDen[i]);
      out[i] = cdw[parityLen + i] ^ corr;
    }
  } finally {
    cleanBytes(syndromes, sigma, errorPos, z, sigmaOdd, num, den, invDen);
  }
}

// ============================================================================
// HQC-PKE & HQC-KEM construction
// ============================================================================

// Constant-time select between Khat (when ct == ct2) and Kbar (otherwise).
function selectKey(
  ct: Uint8Array,
  ct2: Uint8Array,
  Khat: Uint8Array,
  Kbar: Uint8Array
): Uint8Array<ArrayBuffer> {
  let diff = 0;
  for (let i = 0; i < ct.length; i++) diff |= ct[i] ^ ct2[i];
  const mask = ((diff - 1) >> 31) & 0xff;
  const out = new Uint8Array(SHARED_SECRET_BYTES);
  for (let i = 0; i < SHARED_SECRET_BYTES; i++) out[i] = Kbar[i] ^ (mask & (Khat[i] ^ Kbar[i]));
  return out;
}

type FftSpec = {
  L: number;
  rad: number;
  shift: number;
  fftPow2Dif: FftPow2Fn;
  outerDif: OuterDifFn;
  fftPow2Dit: FftPow2Fn;
  combineDit: CombineDitFn;
  unpackBits: UnpackBitsFn;
};

function createHqc(param: HQCParam, fftSpec: FftSpec): KEM {
  const { N, N1, N2, N1N2, K, T, OMEGA, OMEGA_R, OMEGA_E } = param;
  const { L, rad, shift, fftPow2Dif, outerDif, fftPow2Dit, combineDit, unpackBits } = fftSpec;
  const nBytes = (N + 7) >>> 3;
  const n1n2Bytes = N1N2 >>> 3;
  const nWords32 = (N + 31) >>> 5;
  const n1n2Words32 = N1N2 >>> 5;
  const rem32 = N & 31;
  const invRem32 = 32 - rem32;
  const topMask32 = (1 << rem32) - 1;
  const maskN = (1 << (N & 7)) - 1;
  const mult = N2 >>> 7;
  const nMu = Math.floor(2 ** 32 / N);
  const rejThreshold = Math.floor(2 ** 24 / N) * N;

  const pkLen = SEED_BYTES + nBytes;
  const skLen = SEED_BYTES;
  const ctLen = nBytes + n1n2Bytes + SALT_BYTES;
  const msgRandLen = K + SALT_BYTES;
  const kDomain = Uint8Array.of(K);
  const C = L >>> 1;
  const prodLen32 = 2 * nWords32 + 2;

  // Lazy table setup keeps module import time near zero and drops unused presets.
  let rsTables_: RSTables | undefined;
  let fftTables_: FftTables | undefined;
  const getRsTables = () => (rsTables_ ??= buildRSTables(N1, K, T));
  const getFftTables = () => (fftTables_ ??= buildFftTables(L, rad, nBytes));

  const fwd = (
    outRe: Float64Array,
    outIm: Float64Array,
    v32: Uint32Array,
    tbl: FftTables,
    tmpRe: Float64Array,
    tmpIm: Float64Array
  ) => fftForward(outRe, outIm, v32, nWords32, shift, tbl, fftPow2Dif, outerDif, tmpRe, tmpIm);

  const mulInv = (
    out32: Uint32Array,
    aRe: Float64Array,
    aIm: Float64Array,
    bRe: Float64Array,
    bIm: Float64Array,
    tbl: FftTables,
    tmpRe: Float64Array,
    tmpIm: Float64Array,
    cRe: Float64Array,
    cIm: Float64Array,
    cReI32: Int32Array,
    cImI32: Int32Array,
    prod32: Uint32Array
  ) =>
    fftMulInverseReduce(
      out32,
      aRe,
      aIm,
      bRe,
      bIm,
      nWords32,
      rem32,
      invRem32,
      topMask32,
      tbl,
      fftPow2Dit,
      combineDit,
      unpackBits,
      tmpRe,
      tmpIm,
      cRe,
      cIm,
      cReI32,
      cImI32,
      prod32
    );

  // Derive publicKey from validated 32-byte seed_kem (2 fwd + 1 inv FFTs; 6*C slab via c=h alias).
  const derivePublicKey = (seedKem: Uint8Array): Uint8Array<ArrayBuffer> => {
    const tbl = getFftTables();
    const sp = newSponge();
    const seedPke = new Uint8Array(SEED_BYTES);
    const kpSeed = new Uint8Array(2 * SEED_BYTES);
    const y = new Uint32Array(nWords32);
    const x = new Uint32Array(nWords32);
    const h = new Uint32Array(nWords32);
    const s = new Uint32Array(nWords32);
    const byteBuf = new Uint8Array(nBytes);
    const prod32 = new Uint32Array(prodLen32);
    const slab = new Float64Array(6 * C);
    const slabI32 = new Int32Array(slab.buffer);
    const yRe = slab.subarray(0, C);
    const yIm = slab.subarray(C, 2 * C);
    const hRe = slab.subarray(2 * C, 3 * C);
    const hIm = slab.subarray(3 * C, 4 * C);
    const hReI32 = slabI32.subarray(4 * C, 6 * C);
    const hImI32 = slabI32.subarray(6 * C, 8 * C);
    const tRe = slab.subarray(4 * C, 5 * C);
    const tIm = slab.subarray(5 * C, 6 * C);
    try {
      xofInit(sp, seedKem, kDomain);
      xofRead(sp, seedPke, SEED_BYTES);

      hashI(sp, kpSeed, seedPke);
      const seedDk = kpSeed.subarray(0, SEED_BYTES);
      const seedEk = kpSeed.subarray(SEED_BYTES, 2 * SEED_BYTES);

      xofInit(sp, seedDk);
      sampleFixedWeight1(sp, y, OMEGA, N, nMu, rejThreshold, nWords32);
      sampleFixedWeight1(sp, x, OMEGA, N, nMu, rejThreshold, nWords32);

      sampleVect(sp, seedEk, h, nBytes, maskN, byteBuf);

      fwd(yRe, yIm, y, tbl, tRe, tIm);
      fwd(hRe, hIm, h, tbl, tRe, tIm);
      mulInv(s, yRe, yIm, hRe, hIm, tbl, tRe, tIm, hRe, hIm, hReI32, hImI32, prod32);
      for (let i = 0; i < nWords32; i++) s[i] ^= x[i];

      const publicKey = new Uint8Array(pkLen);
      publicKey.set(seedEk, 0);
      u32ToBytes(publicKey, SEED_BYTES, s, nBytes);
      return publicKey;
    } finally {
      cleanSponge(sp);
      cleanBytes(seedPke, kpSeed, y, x, h, s, byteBuf, prod32, slab);
    }
  };

  const lengths = Object.freeze({
    secretKey: skLen,
    publicKey: pkLen,
    cipherText: ctLen,
    seed: SEED_BYTES,
    msg: SHARED_SECRET_BYTES,
    msgRand: msgRandLen,
  });

  return Object.freeze({
    info: Object.freeze({ type: 'hqc' }),
    lengths,
    keygen: (seed?: Uint8Array) => {
      const ownSeed = seed === undefined;
      const s = ownSeed ? randomBytes(SEED_BYTES) : seed;
      let secretKey: Uint8Array<ArrayBuffer> | undefined;
      let ok = false;
      try {
        abytes(s, SEED_BYTES, 'seed');
        // Detach secretKey from caller's seed buffer so later mutation cannot alias.
        secretKey = copyBytes(s);
        const publicKey = derivePublicKey(secretKey);
        ok = true;
        return { publicKey, secretKey };
      } finally {
        if (!ok && secretKey) cleanBytes(secretKey);
        if (ownSeed) s.fill(0);
      }
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      const sk = copyBytes(abytes(secretKey, skLen, 'secretKey'));
      try {
        return derivePublicKey(sk);
      } finally {
        cleanBytes(sk);
      }
    },
    encapsulate: (publicKey: Uint8Array, msg?: Uint8Array) => {
      const ek = copyBytes(abytes(publicKey, pkLen, 'publicKey'));
      if (msg !== undefined) abytes(msg, msgRandLen, 'message');
      const tbl = getFftTables();
      const rsTables = getRsTables();
      const sp = newSponge();
      const hashEk = new Uint8Array(SEED_BYTES);
      const gBuf = new Uint8Array(SEED_BYTES + K + SALT_BYTES + 1);
      const kTheta = new Uint8Array(SHARED_SECRET_BYTES + SEED_BYTES);
      const h = new Uint32Array(nWords32);
      const s = new Uint32Array(nWords32);
      const r2 = new Uint32Array(nWords32);
      const e = new Uint32Array(nWords32);
      const r1 = new Uint32Array(nWords32);
      const u = new Uint32Array(nWords32);
      const v = new Uint32Array(n1n2Words32);
      const rsCdw = new Uint8Array(N1);
      const byteBuf = new Uint8Array(nBytes);
      const prod32 = new Uint32Array(prodLen32);
      // 6*C slab: r2Hat preserved across both multiplies; cRe/cIm aliases bRe/bIm.
      const slab = new Float64Array(6 * C);
      const slabI32 = new Int32Array(slab.buffer);
      const r2Re = slab.subarray(0, C);
      const r2Im = slab.subarray(C, 2 * C);
      const bRe = slab.subarray(2 * C, 3 * C);
      const bIm = slab.subarray(3 * C, 4 * C);
      const bReI32 = slabI32.subarray(4 * C, 6 * C);
      const bImI32 = slabI32.subarray(6 * C, 8 * C);
      const tRe = slab.subarray(4 * C, 5 * C);
      const tIm = slab.subarray(5 * C, 6 * C);
      // Hash, encode and serialize the same message and salt even if the input is shared.
      const rand = msg === undefined ? randomBytes(msgRandLen) : copyBytes(msg);
      try {
        const m = rand.subarray(0, K);
        const salt = rand.subarray(K, K + SALT_BYTES);

        hashH(sp, hashEk, ek);
        hashG(sp, kTheta, hashEk, m, salt, gBuf);

        sampleVect(sp, ek.subarray(0, SEED_BYTES), h, nBytes, maskN, byteBuf);
        bytesToU32(s, ek.subarray(SEED_BYTES), nBytes);

        xofInit(sp, kTheta.subarray(SHARED_SECRET_BYTES));
        sampleFixedWeight2(sp, r2, OMEGA_R, N, nWords32);
        sampleFixedWeight2(sp, e, OMEGA_E, N, nWords32);
        sampleFixedWeight2(sp, r1, OMEGA_R, N, nWords32);

        // Reuse r2Hat across both u = r1 + r2*h and v = C(m) + Trunc(r2*s + e) (3 fwd + 2 inv FFTs).
        fwd(r2Re, r2Im, r2, tbl, tRe, tIm);
        fwd(bRe, bIm, h, tbl, tRe, tIm);
        mulInv(u, r2Re, r2Im, bRe, bIm, tbl, tRe, tIm, bRe, bIm, bReI32, bImI32, prod32);
        for (let i = 0; i < nWords32; i++) u[i] ^= r1[i];

        const cipherText = new Uint8Array(ctLen);
        u32ToBytes(cipherText, 0, u, nBytes);

        // Reuse u buffer as tmp for r2 * s.
        fwd(bRe, bIm, s, tbl, tRe, tIm);
        mulInv(u, r2Re, r2Im, bRe, bIm, tbl, tRe, tIm, bRe, bIm, bReI32, bImI32, prod32);
        rsEncode(rsCdw, m, N1, K, rsTables.genPoly);
        rmEncode(v, rsCdw, N1, mult);
        for (let i = 0; i < n1n2Words32; i++) v[i] ^= u[i] ^ e[i];

        u32ToBytes(cipherText, nBytes, v, n1n2Bytes);
        cipherText.set(salt, nBytes + n1n2Bytes);

        return {
          cipherText,
          sharedSecret: copyBytes(kTheta.subarray(0, SHARED_SECRET_BYTES)),
        };
      } finally {
        cleanSponge(sp);
        cleanBytes(rand, hashEk, gBuf, kTheta, h, s, r2, e, r1, u, v, rsCdw, byteBuf, prod32, slab);
      }
    },
    decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, skLen, 'secretKey');
      const ct = copyBytes(abytes(cipherText, ctLen, 'cipherText'));

      const tbl = getFftTables();
      const rsTables = getRsTables();
      const sp = newSponge();
      const seedPke = new Uint8Array(SEED_BYTES);
      const sigma = new Uint8Array(K);
      const kpSeed = new Uint8Array(2 * SEED_BYTES);
      const ekPke = new Uint8Array(pkLen);
      const hashEk = new Uint8Array(SEED_BYTES);
      const gBuf = new Uint8Array(SEED_BYTES + K + SALT_BYTES + 1);
      const jBuf = new Uint8Array(SEED_BYTES + K);
      const y = new Uint32Array(nWords32);
      const x = new Uint32Array(nWords32);
      const h = new Uint32Array(nWords32);
      const s = new Uint32Array(nWords32);
      const u = new Uint32Array(nWords32);
      const v = new Uint32Array(n1n2Words32);
      const tmp = new Uint32Array(nWords32);
      const decCdw = new Uint32Array(n1n2Words32);
      const rmOut = new Uint8Array(N1);
      const mPrime = new Uint8Array(K);
      const kThetaPrime = new Uint8Array(SHARED_SECRET_BYTES + SEED_BYTES);
      const kBar = new Uint8Array(SHARED_SECRET_BYTES);
      const ctPrime = new Uint8Array(ctLen);
      const byteBuf = new Uint8Array(nBytes);
      const prod32 = new Uint32Array(prodLen32);
      // 8*C slab: a (yHat/r2Hat), h (hHat), b (uHat/sHat/cOut), t (tmp).
      const slab = new Float64Array(8 * C);
      const slabI32 = new Int32Array(slab.buffer);
      const aRe = slab.subarray(0, C);
      const aIm = slab.subarray(C, 2 * C);
      const hRe = slab.subarray(2 * C, 3 * C);
      const hIm = slab.subarray(3 * C, 4 * C);
      const hReI32 = slabI32.subarray(4 * C, 6 * C);
      const hImI32 = slabI32.subarray(6 * C, 8 * C);
      const bRe = slab.subarray(4 * C, 5 * C);
      const bIm = slab.subarray(5 * C, 6 * C);
      const bReI32 = slabI32.subarray(8 * C, 10 * C);
      const bImI32 = slabI32.subarray(10 * C, 12 * C);
      const tRe = slab.subarray(6 * C, 7 * C);
      const tIm = slab.subarray(7 * C, 8 * C);
      const sk = copyBytes(secretKey);
      try {
        // 1. Re-derive (seed_pke, sigma) from dk_kem = seed_kem and regenerate PKE keypair.
        xofInit(sp, sk, kDomain);
        xofRead(sp, seedPke, SEED_BYTES);
        xofRead(sp, sigma, K);

        hashI(sp, kpSeed, seedPke);
        const seedDk = kpSeed.subarray(0, SEED_BYTES);
        const seedEk = kpSeed.subarray(SEED_BYTES, 2 * SEED_BYTES);

        xofInit(sp, seedDk);
        sampleFixedWeight1(sp, y, OMEGA, N, nMu, rejThreshold, nWords32);
        sampleFixedWeight1(sp, x, OMEGA, N, nMu, rejThreshold, nWords32);
        sampleVect(sp, seedEk, h, nBytes, maskN, byteBuf);

        // Reuse yHat (a) for y*h and y*u, and hHat (h) for y*h and r2*h!
        fwd(aRe, aIm, y, tbl, tRe, tIm);
        fwd(hRe, hIm, h, tbl, tRe, tIm);
        mulInv(s, aRe, aIm, hRe, hIm, tbl, tRe, tIm, bRe, bIm, bReI32, bImI32, prod32);
        for (let i = 0; i < nWords32; i++) s[i] ^= x[i];

        ekPke.set(seedEk, 0);
        u32ToBytes(ekPke, SEED_BYTES, s, nBytes);

        // 2. Parse ciphertext c_kem = (u || v || salt) and decrypt m' = C.Decode(v + Trunc(y*u)).
        bytesToU32(u, ct.subarray(0, nBytes), nBytes);
        bytesToU32(v, ct.subarray(nBytes, nBytes + n1n2Bytes), n1n2Bytes);
        const salt = ct.subarray(nBytes + n1n2Bytes, ctLen);

        fwd(bRe, bIm, u, tbl, tRe, tIm);
        mulInv(tmp, aRe, aIm, bRe, bIm, tbl, tRe, tIm, bRe, bIm, bReI32, bImI32, prod32);
        for (let i = 0; i < n1n2Words32; i++) decCdw[i] = v[i] ^ tmp[i];
        rmDecode(rmOut, decCdw, N1, mult);
        rsDecode(mPrime, rmOut, N1, K, T, rsTables);

        // 3. Re-encapsulate: (K', theta') = G(H(ek) || m' || salt), c' = (Encrypt(ek, m', theta'), salt).
        hashH(sp, hashEk, ekPke);
        hashG(sp, kThetaPrime, hashEk, mPrime, salt, gBuf);

        // Reuse y, x, u buffers for r2, e, r1.
        xofInit(sp, kThetaPrime.subarray(SHARED_SECRET_BYTES));
        sampleFixedWeight2(sp, y, OMEGA_R, N, nWords32); // r2
        sampleFixedWeight2(sp, x, OMEGA_E, N, nWords32); // e
        sampleFixedWeight2(sp, u, OMEGA_R, N, nWords32); // r1

        // Forward r2 into a, multiply by cached hHat (overwriting h since hHat is no longer needed) -> u'.
        fwd(aRe, aIm, y, tbl, tRe, tIm);
        mulInv(tmp, aRe, aIm, hRe, hIm, tbl, tRe, tIm, hRe, hIm, hReI32, hImI32, prod32);
        for (let i = 0; i < nWords32; i++) tmp[i] ^= u[i];
        u32ToBytes(ctPrime, 0, tmp, nBytes);

        // Forward s into b, multiply by cached r2Hat (a) -> v'.
        fwd(bRe, bIm, s, tbl, tRe, tIm);
        mulInv(tmp, aRe, aIm, bRe, bIm, tbl, tRe, tIm, bRe, bIm, bReI32, bImI32, prod32);
        rsEncode(rmOut, mPrime, N1, K, rsTables.genPoly);
        rmEncode(decCdw, rmOut, N1, mult);
        for (let i = 0; i < n1n2Words32; i++) decCdw[i] ^= tmp[i] ^ x[i];
        u32ToBytes(ctPrime, nBytes, decCdw, n1n2Bytes);
        ctPrime.set(salt, nBytes + n1n2Bytes);

        // 4. Implicit rejection key K_bar = J(H(ek) || sigma || c_kem) and constant-time select.
        hashJ(sp, kBar, hashEk, sigma, ct, jBuf);
        return selectKey(ct, ctPrime, kThetaPrime.subarray(0, SHARED_SECRET_BYTES), kBar);
      } finally {
        cleanSponge(sp);
        cleanBytes(
          sk,
          seedPke,
          sigma,
          kpSeed,
          ekPke,
          hashEk,
          gBuf,
          jBuf,
          y,
          x,
          h,
          s,
          u,
          v,
          tmp,
          decCdw,
          rmOut,
          mPrime,
          kThetaPrime,
          kBar,
          ctPrime,
          byteBuf,
          prod32,
          slab
        );
      }
    },
  });
}

/**
 * HQC-1: NIST security level 1 (`n = 17669, n1 = 46, n2 = 384, k = 16, omega = 67, omega_r = 76`).
 * Key/ciphertext sizes: `publicKey = 2241`, `secretKey = 32`, `cipherText = 4433`, `sharedSecret = 32`.
 * @example
 * Generate deterministic HQC-1 keys, encapsulate a shared secret, and decapsulate it.
 * ```ts
 * import { hqc1 } from '@noble/post-quantum/hqc.js';
 * const seed = new Uint8Array(hqc1.lengths.seed!);
 * const { secretKey, publicKey } = hqc1.keygen(seed);
 * const msg = new Uint8Array(hqc1.lengths.msgRand!);
 * const { cipherText, sharedSecret } = hqc1.encapsulate(publicKey, msg);
 * const recovered = hqc1.decapsulate(cipherText, secretKey);
 * const publicKey2 = hqc1.getPublicKey(secretKey);
 * ```
 */
export const hqc1: KEM = /* @__PURE__ */ (() =>
  createHqc(PARAMS[1], {
    L: 12288,
    rad: 3,
    shift: 7,
    fftPow2Dif: fftPow2OddDIF,
    outerDif: outerDifRadix3,
    fftPow2Dit: fftPow2OddDIT,
    combineDit: combineDitRadix3,
    unpackBits: unpackShift7,
  }))();

/**
 * HQC-3: NIST security level 3 (`n = 35851, n1 = 56, n2 = 640, k = 24, omega = 101, omega_r = 114`).
 * Key/ciphertext sizes: `publicKey = 4514`, `secretKey = 32`, `cipherText = 8978`, `sharedSecret = 32`.
 */
export const hqc3: KEM = /* @__PURE__ */ (() =>
  createHqc(PARAMS[3], {
    L: 24576,
    rad: 3,
    shift: 7,
    fftPow2Dif: fftPow2EvenDIF,
    outerDif: outerDifRadix3,
    fftPow2Dit: fftPow2EvenDIT,
    combineDit: combineDitRadix3,
    unpackBits: unpackShift7,
  }))();

/**
 * HQC-5: NIST security level 5 (`n = 57637, n1 = 90, n2 = 640, k = 32, omega = 132, omega_r = 150`).
 * Key/ciphertext sizes: `publicKey = 7237`, `secretKey = 32`, `cipherText = 14421`, `sharedSecret = 32`.
 */
export const hqc5: KEM = /* @__PURE__ */ (() =>
  createHqc(PARAMS[5], {
    L: 40960,
    rad: 5,
    shift: 8,
    fftPow2Dif: fftPow2EvenDIF,
    outerDif: outerDifRadix5,
    fftPow2Dit: fftPow2EvenDIT,
    combineDit: combineDitRadix5,
    unpackBits: unpackShift8,
  }))();

// NOTE: for tests only, don't use. Exposes internal HQC arithmetic and coding primitives.
export const __tests: any = /* @__PURE__ */ (() =>
  Object.freeze({
    newSponge,
    cleanSponge,
    xofInit,
    gfMul,
    gfMul4x1,
    gfInverse,
    buildGfExp,
    buildFftTables,
    fftPow2OddDIF,
    fftPow2EvenDIF,
    fftPow2OddDIT,
    fftPow2EvenDIT,
    outerDifRadix3,
    outerDifRadix5,
    combineDitRadix3,
    combineDitRadix5,
    unpackShift7,
    unpackShift8,
    fftForward,
    fftMulInverseReduce,
    barrettReduce,
    bytesToU32,
    u32ToBytes,
    sampleVect,
    sampleFixedWeight1,
    sampleFixedWeight2,
    rmEncode,
    rmDecode,
    buildRSTables,
    rsEncode,
    rsComputeSyndromes,
    rsComputeSigma,
    rsEvalPolyAll,
    gfBatchInverse,
    rsDecode,
    selectKey,
  }))();
