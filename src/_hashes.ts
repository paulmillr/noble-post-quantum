/**
 * Internal SHA-256 compression and bit-interleaved Keccak-p[1600] sponge helpers for SLH-DSA,
 * ML-DSA, ML-KEM, and Falcon. Uses the BI+LC Keccak-p[1600] permutation from `@noble/hashes/sha3.js`.
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { _primeRoots, SHA256_IV } from '@noble/hashes/_md.js';
import { _keccakP1600BI as keccakP1600BI } from '@noble/hashes/sha3.js';

export { keccakP1600BI };

/** Bitmask of lane-complemented lanes in `keccakP1600BI` (lanes 1, 7, 8, 14, 17, 22). */
export const KECCAK_LC_MASK = 0x424182;

/** De-interleave 32 bits into 16 even bits (low half) and 16 odd bits (high half). */
export function unshuffle32(x: number): number {
  let t = (x ^ (x >>> 1)) & 0x22222222;
  x ^= t ^ (t << 1);
  t = (x ^ (x >>> 2)) & 0x0c0c0c0c;
  x ^= t ^ (t << 2);
  t = (x ^ (x >>> 4)) & 0x00f000f0;
  x ^= t ^ (t << 4);
  t = (x ^ (x >>> 8)) & 0x0000ff00;
  return x ^ t ^ (t << 8);
}

/** Interleave 16 even bits (low half) and 16 odd bits (high half) back into 32 bits. */
export function shuffle32(x: number): number {
  let t = (x ^ (x >>> 8)) & 0x0000ff00;
  x ^= t ^ (t << 8);
  t = (x ^ (x >>> 4)) & 0x00f000f0;
  x ^= t ^ (t << 4);
  t = (x ^ (x >>> 2)) & 0x0c0c0c0c;
  x ^= t ^ (t << 2);
  t = (x ^ (x >>> 1)) & 0x22222222;
  return x ^ t ^ (t << 1);
}

/** Initialize a 50-int state to all-zeros in lane-complemented form (lanes 1, 7, 8, 14, 17, 22 = -1). */
export function initLCState(s: Int32Array): void {
  s.fill(0);
  s[2] = -1;
  s[3] = -1;
  s[14] = -1;
  s[15] = -1;
  s[16] = -1;
  s[17] = -1;
  s[28] = -1;
  s[29] = -1;
  s[34] = -1;
  s[35] = -1;
  s[44] = -1;
  s[45] = -1;
}

/**
 * XOR `lanes` 8-byte LE lanes from `src[srcOff..]` into BI+LC state `s[dstWord..]`.
 * Endian-independent byte loads keep the BI+LC engine big-endian safe with zero byte swaps.
 */
export function xorBytesBI(
  s: Int32Array,
  dstWord: number,
  src: Uint8Array,
  srcOff: number,
  lanes: number
): void {
  for (let i = 0; i < lanes; i++, dstWord += 2, srcOff += 8) {
    const lo = unshuffle32(
      src[srcOff] | (src[srcOff + 1] << 8) | (src[srcOff + 2] << 16) | (src[srcOff + 3] << 24)
    );
    const hi = unshuffle32(
      src[srcOff + 4] | (src[srcOff + 5] << 8) | (src[srcOff + 6] << 16) | (src[srcOff + 7] << 24)
    );
    s[dstWord] ^= (lo & 0xffff) | (hi << 16);
    s[dstWord + 1] ^= (lo >>> 16) | (hi & 0xffff0000);
  }
}

/** Write one un-complemented BI lane `(ev, od)` to `dst[dstOff..dstOff+7]` in LE byte order. */
export function writeBILane(dst: Uint8Array, dstOff: number, ev: number, od: number): void {
  const lo = shuffle32((ev & 0xffff) | (od << 16));
  const hi = shuffle32((ev >>> 16) | (od & 0xffff0000));
  dst[dstOff] = lo;
  dst[dstOff + 1] = lo >>> 8;
  dst[dstOff + 2] = lo >>> 16;
  dst[dstOff + 3] = lo >>> 24;
  dst[dstOff + 4] = hi;
  dst[dstOff + 5] = hi >>> 8;
  dst[dstOff + 6] = hi >>> 16;
  dst[dstOff + 7] = hi >>> 24;
}

/**
 * Write the first `nLanes` (2, 3, or 4) lanes of a BI+LC Keccak output `s` to `dst[dstOff..]`.
 * Only lane 1 (words 2..3) is complemented among lanes 0..3.
 */
export function writeBIState(dst: Uint8Array, dstOff: number, s: Int32Array, nLanes: number): void {
  writeBILane(dst, dstOff, s[0], s[1]);
  writeBILane(dst, dstOff + 8, ~s[2], ~s[3]);
  if (nLanes >= 3) writeBILane(dst, dstOff + 16, s[4], s[5]);
  if (nLanes === 4) writeBILane(dst, dstOff + 24, s[6], s[7]);
}

/** Write the first `lanes` lanes of a BI+LC Keccak state `s` to `dst[dstOff..]` in LE byte order. */
export function unpackBILanes(dst: Uint8Array, dstOff: number, s: Int32Array, lanes: number): void {
  for (let lane = 0; lane < lanes; lane++) {
    const m = (KECCAK_LC_MASK >>> lane) & 1 ? -1 : 0;
    writeBILane(dst, dstOff + (lane << 3), s[lane << 1] ^ m, s[(lane << 1) + 1] ^ m);
  }
}

/**
 * Absorb 1..5 byte slices into a fresh BI+LC Keccak sponge, apply domain separator `ds` and final
 * pad bit `0x80` at byte `rate - 1`, and permute once. Caller owns and wipes `s`, `t`, and `buf`.
 */
export function keccakAbsorbBI(
  s: Int32Array,
  t: Int32Array,
  buf: Uint8Array,
  rate: number,
  ds: number,
  in1: Uint8Array,
  in2: Uint8Array | null = null,
  in3: Uint8Array | null = null,
  in4: Uint8Array | null = null,
  in5: Uint8Array | null = null
): void {
  const rateLanes = rate >>> 3;
  initLCState(s);
  let pos = 0;
  const absorb = (src: Uint8Array): void => {
    let off = 0;
    const len = src.length;
    if (pos > 0) {
      const need = rate - pos;
      if (len < need) {
        buf.set(src, pos);
        pos += len;
        return;
      }
      buf.set(src.subarray(0, need), pos);
      xorBytesBI(s, 0, buf, 0, rateLanes);
      keccakP1600BI(s, t);
      off = need;
      pos = 0;
    }
    while (off + rate <= len) {
      xorBytesBI(s, 0, src, off, rateLanes);
      keccakP1600BI(s, t);
      off += rate;
    }
    if (off < len) {
      buf.set(src.subarray(off), 0);
      pos = len - off;
    }
  };
  absorb(in1);
  if (in2 !== null) absorb(in2);
  if (in3 !== null) absorb(in3);
  if (in4 !== null) absorb(in4);
  if (in5 !== null) absorb(in5);
  const tailLanes = (pos + 8) >>> 3;
  buf.fill(0, pos, tailLanes << 3);
  buf[pos] = pos === rate - 1 ? ds | 0x80 : ds;
  xorBytesBI(s, 0, buf, 0, tailLanes);
  if (pos < rate - 1) s[(rateLanes << 1) - 1] ^= 0x80000000 | 0;
  keccakP1600BI(s, t);
}

/**
 * Squeeze `out.length` bytes from an already-permuted BI+LC Keccak sponge, permuting between
 * `rateLanes`-lane blocks as needed.
 */
export function keccakSqueezeBytesBI(
  s: Int32Array,
  t: Int32Array,
  rateLanes: number,
  out: Uint8Array
): void {
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0) keccakP1600BI(s, t);
    for (let lane = 0; lane < rateLanes && pos < len; lane++) {
      const m = (KECCAK_LC_MASK >>> lane) & 1 ? -1 : 0;
      const ev = s[lane << 1] ^ m;
      const od = s[(lane << 1) + 1] ^ m;
      if (len - pos >= 8) {
        writeBILane(out, pos, ev, od);
        pos += 8;
      } else {
        const lo = shuffle32((ev & 0xffff) | (od << 16));
        const hi = shuffle32((ev >>> 16) | (od & 0xffff0000));
        for (let b = 0; pos < len; b++, pos++) {
          out[pos] = b < 4 ? lo >>> (b << 3) : hi >>> ((b - 4) << 3);
        }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Scalar-register 4×16-round SHA-256 compression (FIPS 180-4)
// ---------------------------------------------------------------------------
// BEGIN generated SLH-DSA SHA-256 compression
// Generated by test/misc/unrolled-slhdsa.js from FIPS 180-4. Do not edit by hand.
// Binary `| 0` additions keep JSC in int32; summing H + K + m + Ch before Sigma1(E) keeps them
// off E's critical path.
// prettier-ignore
const SHA256_K = /* @__PURE__ */ _primeRoots(/* @__PURE__ */ new Int32Array(64), Math.cbrt, -366505483);
// prettier-ignore
export function sha256Compress(S: Int32Array, W: Int32Array): void {
  let A = S[0], B = S[1], C = S[2], D = S[3], E = S[4], F = S[5], G = S[6], H = S[7];
  let m0 = W[0], m1 = W[1], m2 = W[2], m3 = W[3], m4 = W[4], m5 = W[5], m6 = W[6], m7 = W[7];
  let m8 = W[8], m9 = W[9], m10 = W[10], m11 = W[11], m12 = W[12], m13 = W[13], m14 = W[14], m15 = W[15];
  const K = SHA256_K;
  let t: number, u: number;
  for (let r = 0; r < 64; r += 16) {
    if (r > 0) {
      m0 = (((m0 + (((m1 >>> 7) | (m1 << 25)) ^ ((m1 >>> 18) | (m1 << 14)) ^ (m1 >>> 3))) | 0) + ((m9 + (((m14 >>> 17) | (m14 << 15)) ^ ((m14 >>> 19) | (m14 << 13)) ^ (m14 >>> 10))) | 0)) | 0;
      m1 = (((m1 + (((m2 >>> 7) | (m2 << 25)) ^ ((m2 >>> 18) | (m2 << 14)) ^ (m2 >>> 3))) | 0) + ((m10 + (((m15 >>> 17) | (m15 << 15)) ^ ((m15 >>> 19) | (m15 << 13)) ^ (m15 >>> 10))) | 0)) | 0;
      m2 = (((m2 + (((m3 >>> 7) | (m3 << 25)) ^ ((m3 >>> 18) | (m3 << 14)) ^ (m3 >>> 3))) | 0) + ((m11 + (((m0 >>> 17) | (m0 << 15)) ^ ((m0 >>> 19) | (m0 << 13)) ^ (m0 >>> 10))) | 0)) | 0;
      m3 = (((m3 + (((m4 >>> 7) | (m4 << 25)) ^ ((m4 >>> 18) | (m4 << 14)) ^ (m4 >>> 3))) | 0) + ((m12 + (((m1 >>> 17) | (m1 << 15)) ^ ((m1 >>> 19) | (m1 << 13)) ^ (m1 >>> 10))) | 0)) | 0;
      m4 = (((m4 + (((m5 >>> 7) | (m5 << 25)) ^ ((m5 >>> 18) | (m5 << 14)) ^ (m5 >>> 3))) | 0) + ((m13 + (((m2 >>> 17) | (m2 << 15)) ^ ((m2 >>> 19) | (m2 << 13)) ^ (m2 >>> 10))) | 0)) | 0;
      m5 = (((m5 + (((m6 >>> 7) | (m6 << 25)) ^ ((m6 >>> 18) | (m6 << 14)) ^ (m6 >>> 3))) | 0) + ((m14 + (((m3 >>> 17) | (m3 << 15)) ^ ((m3 >>> 19) | (m3 << 13)) ^ (m3 >>> 10))) | 0)) | 0;
      m6 = (((m6 + (((m7 >>> 7) | (m7 << 25)) ^ ((m7 >>> 18) | (m7 << 14)) ^ (m7 >>> 3))) | 0) + ((m15 + (((m4 >>> 17) | (m4 << 15)) ^ ((m4 >>> 19) | (m4 << 13)) ^ (m4 >>> 10))) | 0)) | 0;
      m7 = (((m7 + (((m8 >>> 7) | (m8 << 25)) ^ ((m8 >>> 18) | (m8 << 14)) ^ (m8 >>> 3))) | 0) + ((m0 + (((m5 >>> 17) | (m5 << 15)) ^ ((m5 >>> 19) | (m5 << 13)) ^ (m5 >>> 10))) | 0)) | 0;
      m8 = (((m8 + (((m9 >>> 7) | (m9 << 25)) ^ ((m9 >>> 18) | (m9 << 14)) ^ (m9 >>> 3))) | 0) + ((m1 + (((m6 >>> 17) | (m6 << 15)) ^ ((m6 >>> 19) | (m6 << 13)) ^ (m6 >>> 10))) | 0)) | 0;
      m9 = (((m9 + (((m10 >>> 7) | (m10 << 25)) ^ ((m10 >>> 18) | (m10 << 14)) ^ (m10 >>> 3))) | 0) + ((m2 + (((m7 >>> 17) | (m7 << 15)) ^ ((m7 >>> 19) | (m7 << 13)) ^ (m7 >>> 10))) | 0)) | 0;
      m10 = (((m10 + (((m11 >>> 7) | (m11 << 25)) ^ ((m11 >>> 18) | (m11 << 14)) ^ (m11 >>> 3))) | 0) + ((m3 + (((m8 >>> 17) | (m8 << 15)) ^ ((m8 >>> 19) | (m8 << 13)) ^ (m8 >>> 10))) | 0)) | 0;
      m11 = (((m11 + (((m12 >>> 7) | (m12 << 25)) ^ ((m12 >>> 18) | (m12 << 14)) ^ (m12 >>> 3))) | 0) + ((m4 + (((m9 >>> 17) | (m9 << 15)) ^ ((m9 >>> 19) | (m9 << 13)) ^ (m9 >>> 10))) | 0)) | 0;
      m12 = (((m12 + (((m13 >>> 7) | (m13 << 25)) ^ ((m13 >>> 18) | (m13 << 14)) ^ (m13 >>> 3))) | 0) + ((m5 + (((m10 >>> 17) | (m10 << 15)) ^ ((m10 >>> 19) | (m10 << 13)) ^ (m10 >>> 10))) | 0)) | 0;
      m13 = (((m13 + (((m14 >>> 7) | (m14 << 25)) ^ ((m14 >>> 18) | (m14 << 14)) ^ (m14 >>> 3))) | 0) + ((m6 + (((m11 >>> 17) | (m11 << 15)) ^ ((m11 >>> 19) | (m11 << 13)) ^ (m11 >>> 10))) | 0)) | 0;
      m14 = (((m14 + (((m15 >>> 7) | (m15 << 25)) ^ ((m15 >>> 18) | (m15 << 14)) ^ (m15 >>> 3))) | 0) + ((m7 + (((m12 >>> 17) | (m12 << 15)) ^ ((m12 >>> 19) | (m12 << 13)) ^ (m12 >>> 10))) | 0)) | 0;
      m15 = (((m15 + (((m0 >>> 7) | (m0 << 25)) ^ ((m0 >>> 18) | (m0 << 14)) ^ (m0 >>> 3))) | 0) + ((m8 + (((m13 >>> 17) | (m13 << 15)) ^ ((m13 >>> 19) | (m13 << 13)) ^ (m13 >>> 10))) | 0)) | 0;
    }
    t = (((((H + K[r + 0]) | 0) + m0) | 0) + (G ^ (E & (F ^ G)))) | 0;
    t = (t + (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7)))) | 0;
    u = ((((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) + ((A & B) ^ (C & (A ^ B)))) | 0;
    D = (D + t) | 0; H = (t + u) | 0;
    t = (((((G + K[r + 1]) | 0) + m1) | 0) + (F ^ (D & (E ^ F)))) | 0;
    t = (t + (((D >>> 6) | (D << 26)) ^ ((D >>> 11) | (D << 21)) ^ ((D >>> 25) | (D << 7)))) | 0;
    u = ((((H >>> 2) | (H << 30)) ^ ((H >>> 13) | (H << 19)) ^ ((H >>> 22) | (H << 10))) + ((H & A) ^ (B & (H ^ A)))) | 0;
    C = (C + t) | 0; G = (t + u) | 0;
    t = (((((F + K[r + 2]) | 0) + m2) | 0) + (E ^ (C & (D ^ E)))) | 0;
    t = (t + (((C >>> 6) | (C << 26)) ^ ((C >>> 11) | (C << 21)) ^ ((C >>> 25) | (C << 7)))) | 0;
    u = ((((G >>> 2) | (G << 30)) ^ ((G >>> 13) | (G << 19)) ^ ((G >>> 22) | (G << 10))) + ((G & H) ^ (A & (G ^ H)))) | 0;
    B = (B + t) | 0; F = (t + u) | 0;
    t = (((((E + K[r + 3]) | 0) + m3) | 0) + (D ^ (B & (C ^ D)))) | 0;
    t = (t + (((B >>> 6) | (B << 26)) ^ ((B >>> 11) | (B << 21)) ^ ((B >>> 25) | (B << 7)))) | 0;
    u = ((((F >>> 2) | (F << 30)) ^ ((F >>> 13) | (F << 19)) ^ ((F >>> 22) | (F << 10))) + ((F & G) ^ (H & (F ^ G)))) | 0;
    A = (A + t) | 0; E = (t + u) | 0;
    t = (((((D + K[r + 4]) | 0) + m4) | 0) + (C ^ (A & (B ^ C)))) | 0;
    t = (t + (((A >>> 6) | (A << 26)) ^ ((A >>> 11) | (A << 21)) ^ ((A >>> 25) | (A << 7)))) | 0;
    u = ((((E >>> 2) | (E << 30)) ^ ((E >>> 13) | (E << 19)) ^ ((E >>> 22) | (E << 10))) + ((E & F) ^ (G & (E ^ F)))) | 0;
    H = (H + t) | 0; D = (t + u) | 0;
    t = (((((C + K[r + 5]) | 0) + m5) | 0) + (B ^ (H & (A ^ B)))) | 0;
    t = (t + (((H >>> 6) | (H << 26)) ^ ((H >>> 11) | (H << 21)) ^ ((H >>> 25) | (H << 7)))) | 0;
    u = ((((D >>> 2) | (D << 30)) ^ ((D >>> 13) | (D << 19)) ^ ((D >>> 22) | (D << 10))) + ((D & E) ^ (F & (D ^ E)))) | 0;
    G = (G + t) | 0; C = (t + u) | 0;
    t = (((((B + K[r + 6]) | 0) + m6) | 0) + (A ^ (G & (H ^ A)))) | 0;
    t = (t + (((G >>> 6) | (G << 26)) ^ ((G >>> 11) | (G << 21)) ^ ((G >>> 25) | (G << 7)))) | 0;
    u = ((((C >>> 2) | (C << 30)) ^ ((C >>> 13) | (C << 19)) ^ ((C >>> 22) | (C << 10))) + ((C & D) ^ (E & (C ^ D)))) | 0;
    F = (F + t) | 0; B = (t + u) | 0;
    t = (((((A + K[r + 7]) | 0) + m7) | 0) + (H ^ (F & (G ^ H)))) | 0;
    t = (t + (((F >>> 6) | (F << 26)) ^ ((F >>> 11) | (F << 21)) ^ ((F >>> 25) | (F << 7)))) | 0;
    u = ((((B >>> 2) | (B << 30)) ^ ((B >>> 13) | (B << 19)) ^ ((B >>> 22) | (B << 10))) + ((B & C) ^ (D & (B ^ C)))) | 0;
    E = (E + t) | 0; A = (t + u) | 0;
    t = (((((H + K[r + 8]) | 0) + m8) | 0) + (G ^ (E & (F ^ G)))) | 0;
    t = (t + (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7)))) | 0;
    u = ((((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) + ((A & B) ^ (C & (A ^ B)))) | 0;
    D = (D + t) | 0; H = (t + u) | 0;
    t = (((((G + K[r + 9]) | 0) + m9) | 0) + (F ^ (D & (E ^ F)))) | 0;
    t = (t + (((D >>> 6) | (D << 26)) ^ ((D >>> 11) | (D << 21)) ^ ((D >>> 25) | (D << 7)))) | 0;
    u = ((((H >>> 2) | (H << 30)) ^ ((H >>> 13) | (H << 19)) ^ ((H >>> 22) | (H << 10))) + ((H & A) ^ (B & (H ^ A)))) | 0;
    C = (C + t) | 0; G = (t + u) | 0;
    t = (((((F + K[r + 10]) | 0) + m10) | 0) + (E ^ (C & (D ^ E)))) | 0;
    t = (t + (((C >>> 6) | (C << 26)) ^ ((C >>> 11) | (C << 21)) ^ ((C >>> 25) | (C << 7)))) | 0;
    u = ((((G >>> 2) | (G << 30)) ^ ((G >>> 13) | (G << 19)) ^ ((G >>> 22) | (G << 10))) + ((G & H) ^ (A & (G ^ H)))) | 0;
    B = (B + t) | 0; F = (t + u) | 0;
    t = (((((E + K[r + 11]) | 0) + m11) | 0) + (D ^ (B & (C ^ D)))) | 0;
    t = (t + (((B >>> 6) | (B << 26)) ^ ((B >>> 11) | (B << 21)) ^ ((B >>> 25) | (B << 7)))) | 0;
    u = ((((F >>> 2) | (F << 30)) ^ ((F >>> 13) | (F << 19)) ^ ((F >>> 22) | (F << 10))) + ((F & G) ^ (H & (F ^ G)))) | 0;
    A = (A + t) | 0; E = (t + u) | 0;
    t = (((((D + K[r + 12]) | 0) + m12) | 0) + (C ^ (A & (B ^ C)))) | 0;
    t = (t + (((A >>> 6) | (A << 26)) ^ ((A >>> 11) | (A << 21)) ^ ((A >>> 25) | (A << 7)))) | 0;
    u = ((((E >>> 2) | (E << 30)) ^ ((E >>> 13) | (E << 19)) ^ ((E >>> 22) | (E << 10))) + ((E & F) ^ (G & (E ^ F)))) | 0;
    H = (H + t) | 0; D = (t + u) | 0;
    t = (((((C + K[r + 13]) | 0) + m13) | 0) + (B ^ (H & (A ^ B)))) | 0;
    t = (t + (((H >>> 6) | (H << 26)) ^ ((H >>> 11) | (H << 21)) ^ ((H >>> 25) | (H << 7)))) | 0;
    u = ((((D >>> 2) | (D << 30)) ^ ((D >>> 13) | (D << 19)) ^ ((D >>> 22) | (D << 10))) + ((D & E) ^ (F & (D ^ E)))) | 0;
    G = (G + t) | 0; C = (t + u) | 0;
    t = (((((B + K[r + 14]) | 0) + m14) | 0) + (A ^ (G & (H ^ A)))) | 0;
    t = (t + (((G >>> 6) | (G << 26)) ^ ((G >>> 11) | (G << 21)) ^ ((G >>> 25) | (G << 7)))) | 0;
    u = ((((C >>> 2) | (C << 30)) ^ ((C >>> 13) | (C << 19)) ^ ((C >>> 22) | (C << 10))) + ((C & D) ^ (E & (C ^ D)))) | 0;
    F = (F + t) | 0; B = (t + u) | 0;
    t = (((((A + K[r + 15]) | 0) + m15) | 0) + (H ^ (F & (G ^ H)))) | 0;
    t = (t + (((F >>> 6) | (F << 26)) ^ ((F >>> 11) | (F << 21)) ^ ((F >>> 25) | (F << 7)))) | 0;
    u = ((((B >>> 2) | (B << 30)) ^ ((B >>> 13) | (B << 19)) ^ ((B >>> 22) | (B << 10))) + ((B & C) ^ (D & (B ^ C)))) | 0;
    E = (E + t) | 0; A = (t + u) | 0;
  }
  S[0] = (A + S[0]) | 0; S[1] = (B + S[1]) | 0; S[2] = (C + S[2]) | 0; S[3] = (D + S[3]) | 0;
  S[4] = (E + S[4]) | 0; S[5] = (F + S[5]) | 0; S[6] = (G + S[6]) | 0; S[7] = (H + S[7]) | 0;
}
// END generated SLH-DSA SHA-256 compression

/** Copy `n` bytes from `src[srcOff..]` into `dst[dstOff..]`. */
export function copyN(
  dst: Uint8Array,
  dstOff: number,
  src: Uint8Array,
  srcOff: number,
  n: number
): void {
  for (let i = 0; i < n; i++) dst[dstOff + i] = src[srcOff + i];
}

/** Read one big-endian 32-bit word from `src[off..off+3]`. */
export function readWordBE(src: Uint8Array, off: number): number {
  return (src[off] << 24) | (src[off + 1] << 16) | (src[off + 2] << 8) | src[off + 3];
}

/** Write one big-endian 32-bit word `w` into `dst[off..off+3]`. */
export function writeWordBE(dst: Uint8Array, off: number, w: number): void {
  dst[off] = w >>> 24;
  dst[off + 1] = w >>> 16;
  dst[off + 2] = w >>> 8;
  dst[off + 3] = w;
}

/** Write the first `words` big-endian int32 words from `S` into `dst[dstOff..]`. */
export function writeWordsBE(dst: Uint8Array, dstOff: number, S: Int32Array, words: number): void {
  for (let i = 0, p = dstOff; i < words; i++, p += 4) writeWordBE(dst, p, S[i]);
}

/** Copy an 8-word SHA-256 state from `src` to `dst`. */
export function copyState8(dst: Int32Array, src: Int32Array): void {
  for (let i = 0; i < 8; i++) dst[i] = src[i];
}

/** Compute the SHA-256 midstate after compressing `seed[0..4*words-1] || 0^(64 - 4*words)`. */
export function sha256Midstate(seed: Uint8Array, words: number): Int32Array {
  const S = new Int32Array(SHA256_IV);
  const W = new Int32Array(16);
  for (let i = 0; i < words; i++) W[i] = readWordBE(seed, i << 2);
  sha256Compress(S, W);
  W.fill(0);
  return S;
}

/** Pack 22-byte compressed ADRS + `words` BE int32 words + `0x80` pad + bit-length into `W[0..15]`. */
export function packAdrs22Words(
  W: Int32Array,
  addr: Uint8Array,
  S: Int32Array,
  words: number,
  bits: number
): void {
  W[0] = readWordBE(addr, 0);
  W[1] = readWordBE(addr, 4);
  W[2] = readWordBE(addr, 8);
  W[3] = readWordBE(addr, 12);
  W[4] = readWordBE(addr, 16);
  let prev = (addr[20] << 24) | (addr[21] << 16);
  for (let i = 0; i < words; i++) {
    const w = S[i];
    W[5 + i] = prev | (w >>> 16);
    prev = w << 16;
  }
  W[5 + words] = prev | 0x8000;
  for (let i = 6 + words; i < 15; i++) W[i] = 0;
  W[15] = bits;
}

/** Pack optional 22-byte compressed ADRS + `words` BE words from `inp` + `0x80` pad + bit-length into `W[0..15]`. */
export function packAdrs22Bytes(
  W: Int32Array,
  addr: Uint8Array | null,
  inp: Uint8Array,
  inpOff: number,
  words: number,
  bits: number
): void {
  let prev = 0;
  if (addr !== null) {
    W[0] = readWordBE(addr, 0);
    W[1] = readWordBE(addr, 4);
    W[2] = readWordBE(addr, 8);
    W[3] = readWordBE(addr, 12);
    W[4] = readWordBE(addr, 16);
    prev = (addr[20] << 24) | (addr[21] << 16);
  }
  for (let i = 0; i < words; i++) {
    const w = readWordBE(inp, inpOff + (i << 2));
    W[5 + i] = prev | (w >>> 16);
    prev = w << 16;
  }
  W[5 + words] = prev | 0x8000;
  for (let i = 6 + words; i < 15; i++) W[i] = 0;
  W[15] = bits;
}
