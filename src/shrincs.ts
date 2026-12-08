/**
 * SHRINCS (Shrunken SPHINCS): Hybrid stateful/stateless SHA-256 hash-based post-quantum
 * digital signature schemes designed for Bitcoin and constrained environments.
 *
 * Implements three variants referenced on [pqc.rocks](https://pqc.rocks):
 * - {@link shrincs}: **SHRINCS (Draft BIP)** from
 *   [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) — 48 B public key,
 *   82 B secret key, flexible stateful FXMSS (unbalanced UXMSS & balanced BXMSS) with WOTS+C
 *   (548 B min stateful signature) and SLH-DSA-style FORS+WOTS-TW stateless fallback (5,777 B).
 * - {@link shrincs_b}: **SHRINCS-B (UXMSS)** from
 *   [BlockstreamResearch/shrincs-specification](https://github.com/BlockstreamResearch/shrincs-specification)
 *   — 32 B public key, 96 B secret key, `w=256` WOTS+C + right-skewed UXMSS stateful path
 *   (324 B at q=1, +16 B/reuse) and PORS+FP + XMSS hypertree stateless fallback (2,568 B).
 * - {@link shrincs_l}: **SHRINCS-L (UXMSS)** from
 *   [BlockstreamResearch/shrincs-specification](https://github.com/BlockstreamResearch/shrincs-specification)
 *   — 32 B public key, 96 B secret key, `w=4, S_wn=140` WOTS+C + UXMSS stateful path
 *   (1,092 B at q=1) tuned for low verification cost, and PORS+FP stateless fallback (4,104 B).
 * - {@link shrincs_b32}: **SHRINCS-B32 (UXMSS)** — `2^32` stateless signature budget variant
 *   from the same specification (324 B stateful at q=1, 3,680 B stateless).
 *
 * > **WARNING:** All SHRINCS specifications are experimental / draft research proposals and
 * > subject to change. Stateful signing requires strict monotonic counter persistence: reusing
 * > a stateful counter under the same keypair compromises security. When state is uncertain or
 * > restored from static backup, always sign on the stateless path.
 *
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { sha256Compress } from './_hashes.ts';
import {
  abytes,
  checkOptKeys,
  cleanBytes,
  copyBytes,
  equalBytes,
  randomBytes,
  validateVerOpts,
  type SigOpts,
  type VerOpts,
} from './utils.ts';

// ---------------------------------------------------------------------------
// Shared SHA-256 & byte-manipulation primitives
// ---------------------------------------------------------------------------

const SHA256_IV = /* @__PURE__ */ (() =>
  new Int32Array([
    0x6a09e667,
    0xbb67ae85 | 0,
    0x3c6ef372,
    0xa54ff53a | 0,
    0x510e527f,
    0x9b05688c | 0,
    0x1f83d9ab,
    0x5be0cd19,
  ]))();


function readWordBE(b: Uint8Array, o: number): number {
  return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
}

function writeWordBE(out: Uint8Array, o: number, w: number): void {
  out[o] = w >>> 24;
  out[o + 1] = (w >>> 16) & 0xff;
  out[o + 2] = (w >>> 8) & 0xff;
  out[o + 3] = w & 0xff;
}

function writeWordsBE(out: Uint8Array, o: number, S: Int32Array, count: number): void {
  for (let i = 0; i < count; i++) writeWordBE(out, o + i * 4, S[i]);
}

const _0n = /* @__PURE__ */ BigInt(0);
const _1n = /* @__PURE__ */ BigInt(1);
const _8n = /* @__PURE__ */ BigInt(8);
const _32n = /* @__PURE__ */ BigInt(32);
const _0xffn = /* @__PURE__ */ BigInt(0xff);
const _0xffffffffn = /* @__PURE__ */ BigInt(0xffffffff);
const _U64_MAX = /* @__PURE__ */ BigInt('0xffffffffffffffff');

function writeU64BE(out: Uint8Array, o: number, v: bigint): void {
  writeWordBE(out, o, Number((v >> _32n) & _0xffffffffn));
  writeWordBE(out, o + 4, Number(v & _0xffffffffn));
}

function readU64BE(b: Uint8Array, o: number, len: number): bigint {
  let v = _0n;
  for (let i = 0; i < len; i++) v = (v << _8n) | BigInt(b[o + i]);
  return v;
}

function writeUIntBE(out: Uint8Array, o: number, v: bigint, len: number): void {
  for (let i = len - 1; i >= 0; i--) {
    out[o + i] = Number(v & _0xffn);
    v >>= _8n;
  }
}

function ceildiv(a: number, b: number): number {
  return Math.floor((a + b - 1) / b);
}

/** Precompute SHA-256 midstate after compressing `pkSeed(16) || zeros(48)`. */
function precomputeSeedMidstate(pkSeed: Uint8Array): Int32Array {
  const S = new Int32Array(SHA256_IV);
  const W = new Int32Array(16);
  W[0] = readWordBE(pkSeed, 0);
  W[1] = readWordBE(pkSeed, 4);
  W[2] = readWordBE(pkSeed, 8);
  W[3] = readWordBE(pkSeed, 12);
  sha256Compress(S, W);
  return S;
}

function copyState8(dst: Int32Array, src: Int32Array): void {
  dst[0] = src[0];
  dst[1] = src[1];
  dst[2] = src[2];
  dst[3] = src[3];
  dst[4] = src[4];
  dst[5] = src[5];
  dst[6] = src[6];
  dst[7] = src[7];
}

/**
 * Stream `prefix` followed by `data` through SHA-256 starting from a 64-byte-aligned `initS`
 * midstate (already having consumed `prefixBytesConsumed` bytes, always a multiple of 64),
 * and finalize into `S`.
 */
function sha256FinalizeFromMidstate(
  S: Int32Array,
  initS: Int32Array,
  W: Int32Array,
  blk: Uint8Array,
  prefixBytesConsumed: number,
  part1: Uint8Array,
  part2: Uint8Array,
  part2Off = 0,
  part2Len = part2.length - part2Off
): void {
  copyState8(S, initS);
  let pos = 0;

  const feed = (src: Uint8Array, srcOff: number, srcLen: number) => {
    let i = 0;
    while (i < srcLen) {
      const take = Math.min(64 - pos, srcLen - i);
      blk.set(src.subarray(srcOff + i, srcOff + i + take), pos);
      pos += take;
      i += take;
      if (pos === 64) {
        for (let w = 0; w < 16; w++) W[w] = readWordBE(blk, w * 4);
        sha256Compress(S, W);
        pos = 0;
      }
    }
  };

  feed(part1, 0, part1.length);
  feed(part2, part2Off, part2Len);

  const totalBytes = prefixBytesConsumed + part1.length + part2Len;
  blk[pos++] = 0x80;
  if (pos > 56) {
    blk.fill(0, pos, 64);
    for (let w = 0; w < 16; w++) W[w] = readWordBE(blk, w * 4);
    sha256Compress(S, W);
    pos = 0;
  }
  blk.fill(0, pos, 56);
  const bitHi = Math.floor(totalBytes / 0x20000000);
  const bitLo = (totalBytes << 3) >>> 0;
  writeWordBE(blk, 56, bitHi);
  writeWordBE(blk, 60, bitLo);
  for (let w = 0; w < 16; w++) W[w] = readWordBE(blk, w * 4);
  sha256Compress(S, W);
}

/**
 * Decomposes `x` into `outLen` big-endian `b`-bit integers in `[0, 2**b)`.
 * Trailing missing bits are treated as zero (matches `shrincs-bip` `base_2b`).
 */
function base2b(x: Uint8Array, b: number, outLen: number): Uint32Array {
  const out = new Uint32Array(outLen);
  let j = 0;
  let bits = 0;
  let total = 0;
  const mask = (1 << b) - 1;
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) | (j < x.length ? x[j] : 0);
      j++;
      bits += 8;
    }
    bits -= b;
    out[i] = (total >>> bits) & mask;
    total &= (1 << bits) - 1;
  }
  return out;
}

// ===========================================================================
// PART 1: SHRINCS (Draft BIP — SHRINCS/shrincs-bip)
// ===========================================================================

const BIP_N = 16;
const BIP_SEED_LEN = 48;
const BIP_SK_LEN = 82;
const BIP_PK_LEN = 48;

const BIP_WOTS_C_W = 16; // 2^4
const BIP_WOTS_C_CHAIN_COUNT = 32;
const BIP_WOTS_C_CHAINS_SIZE = 512; // 32 * 16
const BIP_WOTS_C_CONSTANT_SUM = 240;

const BIP_WOTS_TW_W = 16; // 2^4
const BIP_WOTS_TW_CHECKSUM_MAX = 480; // 32 * 15
const BIP_WOTS_TW_CHAIN_COUNT = 35; // 32 + 3
const BIP_WOTS_TW_CHAINS_SIZE = 560; // 35 * 16

const BIP_SPHX_LAYER_COUNT = 5;
const BIP_SPHX_XMSS_HEIGHT = 9;
const BIP_SPHX_FORS_HEIGHT = 13;
const BIP_SPHX_FORS_COUNT = 10;
const BIP_FXMSS_HEIGHT = 255;
const BIP_BXMSS_MAX_DEPTH = 64;
const BIP_FXMSS_INDEX_BITS = 64;

const BIP_SPHX_XMSS_SIG_SIZE = 704; // 560 + 16 * 9
const BIP_SF_SIG_MIN = 548; // 1 + 16 + 1 + (2 + 512 + 16)
const BIP_SF_SIG_MAX = 4619; // 1 + 16 + 8 + (2 + 512 + 16 * 255)
const BIP_FORS_DIGEST_SIZE = 17; // ceildiv(10 * 13, 8)
const BIP_FORS_SIG_SIZE = 2240; // 16 * 10 * (13 + 1)
const BIP_SPHX_TREE_INDEX_BITS = 36; // 9 * (5 - 1)
const BIP_SPHX_DIGEST_TREE_SIZE = 5; // ceildiv(36, 8)
const BIP_SL_SIG_SIZE = 5777; // 1 + 16 + 2240 + 5 * 704

const BIP_FXMSS_SHAPE_UNBALANCED = 0;
const BIP_FXMSS_SHAPE_BALANCED = 1;

const BipAdrsType = {
  SL_WOTS_TW_HASH: 0,
  SL_WOTS_TW_PK: 1,
  SL_XMSS_TREE: 2,
  SL_FORS_TREE: 3,
  SL_FORS_ROOTS: 4,
  SL_WOTS_TW_PRF: 5,
  SL_FORS_PRF: 6,
  SF_WOTS_C_HASH: 16,
  SF_WOTS_C_PK: 17,
  SF_FXMSS_TREE: 18,
  SF_WOTS_C_PRF: 21,
  SF_WOTS_C_GRIND: 22,
} as const;

/** FXMSS tree shape for Draft BIP SHRINCS. */
export type ShrincsTreeShape = 'unbalanced' | 'balanced';

/** Key generation options for Draft BIP SHRINCS. */
export type ShrincsKeygenOpts = {
  /** FXMSS tree shape: `'unbalanced'` (UXMSS, default) or `'balanced'` (BXMSS). */
  shape?: ShrincsTreeShape;
  /** FXMSS tree depth (`0..255` for unbalanced, `0..64` for balanced; default `16`). */
  depth?: number;
  /** Explicit 2-byte `sf_structure` (`[shapeByte, depthByte]`), mutually exclusive with `shape`/`depth`. */
  structure?: Uint8Array;
};

/** Signing options for Draft BIP SHRINCS. */
export type ShrincsSignOpts = SigOpts & {
  /**
   * Monotonic 0-based stateful signature counter (`0..2^64-1`).
   * Omit or pass `null` to sign on the stateless fallback path (default, safest).
   * If the counter exceeds the key's stateful budget, signing automatically falls back to stateless.
   */
  stateCounter?: number | bigint | null;
};

/** Selected stateful FXMSS leaf coordinates for Draft BIP SHRINCS. */
export type ShrincsLeafPosition = {
  /** 64-bit left-to-right leaf index within its FXMSS level. */
  index: bigint;
  /** Leaf height (`255 - depth`). */
  height: number;
};

/** Draft BIP SHRINCS signer interface (`SHRINCS/shrincs-bip`). */
export type ShrincsSigner = {
  /** Algorithm metadata. */
  readonly info: { readonly type: 'shrincs-bip' };
  /** Byte lengths for keys, seeds, and signatures. */
  readonly lengths: {
    readonly seed: number;
    readonly secretKey: number;
    readonly publicKey: number;
    readonly signatureMin: number;
    readonly signatureMax: number;
    readonly signatureStateless: number;
    readonly signRand: number;
  };
  /**
   * Generate a Draft BIP SHRINCS secret/public keypair from an optional 48-byte seed.
   * @param seed - Optional 48-byte seed.
   * @param opts - Optional FXMSS tree shape/depth options. See {@link ShrincsKeygenOpts}.
   * @returns Generated secret and public keys.
   */
  keygen: (
    seed?: Uint8Array,
    opts?: ShrincsKeygenOpts
  ) => { secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> };
  /**
   * Extract the 48-byte public key from an 82-byte secret key.
   * @param secretKey - 82-byte SHRINCS secret key.
   * @returns 48-byte SHRINCS public key.
   */
  getPublicKey: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Compute the next stateful FXMSS leaf `(index, height)` for a 2-byte structure and counter.
   * @param structure - 2-byte FXMSS tree structure `[shape, depth]`.
   * @param stateCounter - 0-based stateful signature counter, or `null` for stateless.
   * @returns Leaf coordinates, or `null` when stateless fallback applies.
   */
  selectLeaf: (
    structure: Uint8Array,
    stateCounter?: number | bigint | null
  ) => ShrincsLeafPosition | null;
  /**
   * Sign a message on the stateful FXMSS path (when `stateCounter` is valid) or stateless fallback.
   * @param message - Message bytes to sign.
   * @param secretKey - 82-byte SHRINCS secret key.
   * @param opts - Optional signing options (`stateCounter`, `context`, `extraEntropy`). See {@link ShrincsSignOpts}.
   * @returns Stateful or stateless signature bytes.
   */
  sign: (
    message: Uint8Array,
    secretKey: Uint8Array,
    opts?: ShrincsSignOpts
  ) => Uint8Array<ArrayBuffer>;
  /**
   * Verify a stateful or stateless Draft BIP SHRINCS signature.
   * @param signature - Candidate signature bytes.
   * @param message - Message bytes.
   * @param publicKey - 48-byte SHRINCS public key.
   * @param opts - Optional verification options (`context`). See {@link VerOpts}.
   * @returns `true` if the signature is valid.
   */
  verify: (
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    opts?: VerOpts
  ) => boolean;
};

const BIP_KEYGEN_OPT_KEYS = /* @__PURE__ */ Object.freeze(['shape', 'depth', 'structure'] as const);
const BIP_SIGN_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  'context',
  'extraEntropy',
  'stateCounter',
] as const);

function bipPackAdrs(
  adrs: Uint8Array,
  height: number,
  index: bigint,
  type: number,
  w1 = 0,
  w2 = 0,
  w3 = 0
): void {
  adrs[0] = height & 0xff;
  writeU64BE(adrs, 1, index);
  adrs[9] = type & 0xff;
  writeWordBE(adrs, 10, w1);
  writeWordBE(adrs, 14, w2);
  writeWordBE(adrs, 18, w3);
}

/** Fast precomputed SHA-256 context for Draft BIP SHRINCS (22-byte compressed ADRS). */
class BipSha256Ctx {
  private readonly initS: Int32Array;
  private readonly S = new Int32Array(8);
  private readonly W = new Int32Array(16);
  private readonly blk = new Uint8Array(64);
  private readonly prfW = new Int32Array(16);
  private readonly sk5Lo: number;
  private readonly hasSk: boolean;

  constructor(pkSeed: Uint8Array, skSeed?: Uint8Array) {
    this.initS = precomputeSeedMidstate(pkSeed);
    this.hasSk = skSeed !== undefined;
    if (skSeed !== undefined) {
      const s0 = readWordBE(skSeed, 0);
      const s1 = readWordBE(skSeed, 4);
      const s2 = readWordBE(skSeed, 8);
      const s3 = readWordBE(skSeed, 12);
      this.sk5Lo = s0 >>> 16;
      this.prfW[6] = (s0 << 16) | (s1 >>> 16);
      this.prfW[7] = (s1 << 16) | (s2 >>> 16);
      this.prfW[8] = (s2 << 16) | (s3 >>> 16);
      this.prfW[9] = (s3 << 16) | 0x8000;
      this.prfW[15] = 816; // (64 + 22 + 16) * 8
    } else {
      this.sk5Lo = 0;
    }
  }

  private compressPrf(adrs: Uint8Array): Int32Array {
    if (!this.hasSk) throw new Error('SHRINCS: missing skSeed');
    const { prfW, S } = this;
    prfW[0] = readWordBE(adrs, 0);
    prfW[1] = readWordBE(adrs, 4);
    prfW[2] = readWordBE(adrs, 8);
    prfW[3] = readWordBE(adrs, 12);
    prfW[4] = readWordBE(adrs, 16);
    prfW[5] = (adrs[20] << 24) | (adrs[21] << 16) | this.sk5Lo;
    copyState8(S, this.initS);
    sha256Compress(S, prfW);
    return S;
  }

  prfInto(out: Uint8Array, outOff: number, adrs: Uint8Array): void {
    writeWordsBE(out, outOff, this.compressPrf(adrs), 4);
  }

  /** `F(pk_seed, ADRS(22), M_1(16))` -> 16 bytes (1 compression). */
  fInto(out: Uint8Array, outOff: number, adrs: Uint8Array, inp: Uint8Array, inpOff: number): void {
    const { W, S } = this;
    W[0] = readWordBE(adrs, 0);
    W[1] = readWordBE(adrs, 4);
    W[2] = readWordBE(adrs, 8);
    W[3] = readWordBE(adrs, 12);
    W[4] = readWordBE(adrs, 16);
    const s0 = readWordBE(inp, inpOff);
    const s1 = readWordBE(inp, inpOff + 4);
    const s2 = readWordBE(inp, inpOff + 8);
    const s3 = readWordBE(inp, inpOff + 12);
    W[5] = (adrs[20] << 24) | (adrs[21] << 16) | (s0 >>> 16);
    W[6] = (s0 << 16) | (s1 >>> 16);
    W[7] = (s1 << 16) | (s2 >>> 16);
    W[8] = (s2 << 16) | (s3 >>> 16);
    W[9] = (s3 << 16) | 0x8000;
    W[10] = 0;
    W[11] = 0;
    W[12] = 0;
    W[13] = 0;
    W[14] = 0;
    W[15] = 816;
    copyState8(S, this.initS);
    sha256Compress(S, W);
    writeWordsBE(out, outOff, S, 4);
  }

  /** `H(pk_seed, ADRS(22), left(16) || right(16))` -> 16 bytes (1 compression). */
  hInto(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    left: Uint8Array,
    leftOff: number,
    right: Uint8Array,
    rightOff: number
  ): void {
    const { W, S } = this;
    W[0] = readWordBE(adrs, 0);
    W[1] = readWordBE(adrs, 4);
    W[2] = readWordBE(adrs, 8);
    W[3] = readWordBE(adrs, 12);
    W[4] = readWordBE(adrs, 16);
    const s0 = readWordBE(left, leftOff);
    const s1 = readWordBE(left, leftOff + 4);
    const s2 = readWordBE(left, leftOff + 8);
    const s3 = readWordBE(left, leftOff + 12);
    const s4 = readWordBE(right, rightOff);
    const s5 = readWordBE(right, rightOff + 4);
    const s6 = readWordBE(right, rightOff + 8);
    const s7 = readWordBE(right, rightOff + 12);
    W[5] = (adrs[20] << 24) | (adrs[21] << 16) | (s0 >>> 16);
    W[6] = (s0 << 16) | (s1 >>> 16);
    W[7] = (s1 << 16) | (s2 >>> 16);
    W[8] = (s2 << 16) | (s3 >>> 16);
    W[9] = (s3 << 16) | (s4 >>> 16);
    W[10] = (s4 << 16) | (s5 >>> 16);
    W[11] = (s5 << 16) | (s6 >>> 16);
    W[12] = (s6 << 16) | (s7 >>> 16);
    W[13] = (s7 << 16) | 0x8000;
    W[14] = 0;
    W[15] = 944; // (64 + 22 + 32) * 8
    copyState8(S, this.initS);
    sha256Compress(S, W);
    writeWordsBE(out, outOff, S, 4);
  }

  /** `T_sl` / `T_sf` / `T_k`: `sha256(pk_seed || 0^48 || ADRS(22) || data)[:16]`. */
  tInto(out: Uint8Array, outOff: number, adrs: Uint8Array, data: Uint8Array): void {
    sha256FinalizeFromMidstate(this.S, this.initS, this.W, this.blk, 64, adrs, data);
    writeWordsBE(out, outOff, this.S, 4);
  }

  /** Run a WOTS chain in-register from `start` to `stop` (1 compression per step). */
  chainIterInto(
    out: Uint8Array,
    outOff: number,
    inp: Uint8Array,
    inpOff: number,
    start: number,
    stop: number,
    adrs: Uint8Array
  ): void {
    let s0 = readWordBE(inp, inpOff);
    let s1 = readWordBE(inp, inpOff + 4);
    let s2 = readWordBE(inp, inpOff + 8);
    let s3 = readWordBE(inp, inpOff + 12);
    if (start < stop) {
      const { W, S } = this;
      W[0] = readWordBE(adrs, 0);
      W[1] = readWordBE(adrs, 4);
      W[2] = readWordBE(adrs, 8);
      W[3] = readWordBE(adrs, 12);
      W[4] = readWordBE(adrs, 16);
      W[10] = 0;
      W[11] = 0;
      W[12] = 0;
      W[13] = 0;
      W[14] = 0;
      W[15] = 816;
      for (let j = start; j < stop; j++) {
        W[5] = ((j & 0xffff) << 16) | (s0 >>> 16);
        W[6] = (s0 << 16) | (s1 >>> 16);
        W[7] = (s1 << 16) | (s2 >>> 16);
        W[8] = (s2 << 16) | (s3 >>> 16);
        W[9] = (s3 << 16) | 0x8000;
        copyState8(S, this.initS);
        sha256Compress(S, W);
        s0 = S[0];
        s1 = S[1];
        s2 = S[2];
        s3 = S[3];
      }
    }
    writeWordBE(out, outOff, s0);
    writeWordBE(out, outOff + 4, s1);
    writeWordBE(out, outOff + 8, s2);
    writeWordBE(out, outOff + 12, s3);
  }

  /** Derive WOTS secret preimage via PRF and iterate `stop` steps in-register. */
  prfAndChainInto(
    out: Uint8Array,
    outOff: number,
    prfAdrs: Uint8Array,
    hashAdrs: Uint8Array,
    stop: number
  ): void {
    const S0 = this.compressPrf(prfAdrs);
    let s0 = S0[0];
    let s1 = S0[1];
    let s2 = S0[2];
    let s3 = S0[3];
    if (stop > 0) {
      const { W, S } = this;
      W[0] = readWordBE(hashAdrs, 0);
      W[1] = readWordBE(hashAdrs, 4);
      W[2] = readWordBE(hashAdrs, 8);
      W[3] = readWordBE(hashAdrs, 12);
      W[4] = readWordBE(hashAdrs, 16);
      W[10] = 0;
      W[11] = 0;
      W[12] = 0;
      W[13] = 0;
      W[14] = 0;
      W[15] = 816;
      for (let j = 0; j < stop; j++) {
        W[5] = ((j & 0xffff) << 16) | (s0 >>> 16);
        W[6] = (s0 << 16) | (s1 >>> 16);
        W[7] = (s1 << 16) | (s2 >>> 16);
        W[8] = (s2 << 16) | (s3 >>> 16);
        W[9] = (s3 << 16) | 0x8000;
        copyState8(S, this.initS);
        sha256Compress(S, W);
        s0 = S[0];
        s1 = S[1];
        s2 = S[2];
        s3 = S[3];
      }
    }
    writeWordBE(out, outOff, s0);
    writeWordBE(out, outOff + 4, s1);
    writeWordBE(out, outOff + 8, s2);
    writeWordBE(out, outOff + 12, s3);
  }

  /**
   * Evaluate `H_grind(pk_seed, ADRS[:10], digest(32), counter(u16))` -> 16 bytes
   * (single SHA-256 compression on precomputed `pk_seed || 0^48` midstate).
   */
  private prepareGrindW(nodeHeight: number, nodeIndex: bigint, digest: Uint8Array): void {
    const { W, blk } = this;
    blk[0] = nodeHeight & 0xff;
    writeU64BE(blk, 1, nodeIndex);
    blk[9] = BipAdrsType.SF_WOTS_C_GRIND;
    blk.set(digest, 10);
    blk.fill(0, 42, 52);
    blk[52] = 0x80;
    blk.fill(0, 53, 64);
    for (let i = 0; i < 14; i++) W[i] = readWordBE(blk, i * 4);
    W[14] = 0;
    W[15] = 928; // (64 + 52) * 8
  }

  /** Sum of 32 4-bit nibbles across `S[0..3]`. */
  private sumNibbles4(): number {
    const { S } = this;
    let total = 0;
    for (let i = 0; i < 4; i++) {
      let s = S[i];
      s = (s & 0x0f0f0f0f) + ((s >>> 4) & 0x0f0f0f0f);
      s = (s + (s >>> 8)) & 0x00ff00ff;
      total += (s + (s >>> 16)) & 0xff;
    }
    return total;
  }

  private extractNibbles4(out: Uint8Array): void {
    const { S } = this;
    for (let i = 0; i < 4; i++) {
      const w = S[i];
      const o = i * 8;
      out[o + 0] = (w >>> 28) & 0xf;
      out[o + 1] = (w >>> 24) & 0xf;
      out[o + 2] = (w >>> 20) & 0xf;
      out[o + 3] = (w >>> 16) & 0xf;
      out[o + 4] = (w >>> 12) & 0xf;
      out[o + 5] = (w >>> 8) & 0xf;
      out[o + 6] = (w >>> 4) & 0xf;
      out[o + 7] = w & 0xf;
    }
  }

  wotsCGrind(
    digest: Uint8Array,
    nodeHeight: number,
    nodeIndex: bigint,
    indexesOut: Uint8Array
  ): number {
    this.prepareGrindW(nodeHeight, nodeIndex, digest);
    const { W, S, initS } = this;
    for (let ctr = 0; ctr < 0x10000; ctr++) {
      W[12] = ctr; // bytes 48..49 are 0x00,0x00; bytes 50..51 are be16(ctr)
      copyState8(S, initS);
      sha256Compress(S, W);
      if (this.sumNibbles4() === BIP_WOTS_C_CONSTANT_SUM) {
        this.extractNibbles4(indexesOut);
        return ctr;
      }
    }
    throw new Error('SHRINCS: WOTS+C grinding exhausted');
  }

  wotsCMapDigest(
    digest: Uint8Array,
    nodeHeight: number,
    nodeIndex: bigint,
    ctr: number,
    indexesOut: Uint8Array
  ): boolean {
    this.prepareGrindW(nodeHeight, nodeIndex, digest);
    const { W, S, initS } = this;
    W[12] = ctr & 0xffff;
    copyState8(S, initS);
    sha256Compress(S, W);
    if (this.sumNibbles4() !== BIP_WOTS_C_CONSTANT_SUM) return false;
    this.extractNibbles4(indexesOut);
    return true;
  }

  clean(): void {
    this.initS.fill(0);
    this.S.fill(0);
    this.W.fill(0);
    this.prfW.fill(0);
    this.blk.fill(0);
  }
}

function bipHMsgSl(
  R: Uint8Array,
  pkSeed: Uint8Array,
  slRoot: Uint8Array,
  msg: Uint8Array
): Uint8Array {
  const inner = sha256.create().update(R).update(pkSeed).update(slRoot).update(msg).digest();
  const res = sha256
    .create()
    .update(R)
    .update(pkSeed)
    .update(inner)
    .update(new Uint8Array(4))
    .digest();
  cleanBytes(inner);
  return res;
}

function bipHMsgSf(
  R: Uint8Array,
  pkSeed: Uint8Array,
  sfRoot: Uint8Array,
  leafHeight: number,
  leafIndex: bigint,
  msg: Uint8Array
): Uint8Array {
  const leaf = new Uint8Array(9);
  leaf[0] = leafHeight & 0xff;
  writeU64BE(leaf, 1, leafIndex);
  const inner = sha256
    .create()
    .update(R)
    .update(pkSeed)
    .update(sfRoot)
    .update(leaf)
    .update(msg)
    .digest();
  const res = sha256.create().update(R).update(pkSeed).update(inner).update(leaf).digest();
  cleanBytes(inner);
  return res;
}

function bipPrfMsgSl(skPrf: Uint8Array, optRand: Uint8Array, msg: Uint8Array): Uint8Array {
  const full = hmac.create(sha256, skPrf).update(optRand).update(msg).digest();
  const out = full.slice(0, BIP_N);
  cleanBytes(full);
  return out;
}

function bipPrfMsgSf(
  skPrf: Uint8Array,
  pkSeed: Uint8Array,
  leafHeight: number,
  leafIndex: bigint,
  msg: Uint8Array
): Uint8Array {
  const key = new Uint8Array(64);
  key.fill(0xff);
  key.set(skPrf, 0);
  const leaf = new Uint8Array(9);
  leaf[0] = leafHeight & 0xff;
  writeU64BE(leaf, 1, leafIndex);
  const full = hmac.create(sha256, key).update(pkSeed).update(leaf).update(msg).digest();
  const out = full.slice(0, BIP_N);
  cleanBytes(key, full);
  return out;
}

function bipWotsTwMsgToIndexes(msg: Uint8Array): Uint8Array {
  const idx = new Uint8Array(BIP_WOTS_TW_CHAIN_COUNT);
  let sum = 0;
  for (let i = 0; i < 16; i++) {
    const b = msg[i];
    const hi = b >>> 4;
    const lo = b & 0xf;
    idx[2 * i] = hi;
    idx[2 * i + 1] = lo;
    sum += hi + lo;
  }
  const csum = BIP_WOTS_TW_CHECKSUM_MAX - sum;
  idx[32] = (csum >>> 8) & 0xf;
  idx[33] = (csum >>> 4) & 0xf;
  idx[34] = csum & 0xf;
  return idx;
}

function bipWotsTwPkGen(
  ctx: BipSha256Ctx,
  out: Uint8Array,
  outOff: number,
  layer: number,
  treeAddr: bigint,
  keypairIdx: number,
  tmpPk: Uint8Array,
  prfAdrs: Uint8Array,
  hashAdrs: Uint8Array
): void {
  const steps = BIP_WOTS_TW_W - 1;
  for (let i = 0; i < BIP_WOTS_TW_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PRF, keypairIdx, i, 0);
    bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_HASH, keypairIdx, i, 0);
    ctx.prfAndChainInto(tmpPk, i * BIP_N, prfAdrs, hashAdrs, steps);
  }
  bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PK, keypairIdx, 0, 0);
  ctx.tInto(out, outOff, hashAdrs, tmpPk);
}

function bipWotsTwSign(
  ctx: BipSha256Ctx,
  sigOut: Uint8Array,
  sigOff: number,
  msg: Uint8Array,
  layer: number,
  treeAddr: bigint,
  keypairIdx: number,
  prfAdrs: Uint8Array,
  hashAdrs: Uint8Array
): void {
  const indexes = bipWotsTwMsgToIndexes(msg);
  for (let i = 0; i < BIP_WOTS_TW_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PRF, keypairIdx, i, 0);
    bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_HASH, keypairIdx, i, 0);
    ctx.prfAndChainInto(sigOut, sigOff + i * BIP_N, prfAdrs, hashAdrs, indexes[i]);
  }
}

function bipWotsTwPkFromSig(
  ctx: BipSha256Ctx,
  out: Uint8Array,
  outOff: number,
  sig: Uint8Array,
  sigOff: number,
  msg: Uint8Array,
  layer: number,
  treeAddr: bigint,
  keypairIdx: number,
  tmpPk: Uint8Array,
  adrs: Uint8Array
): void {
  const indexes = bipWotsTwMsgToIndexes(msg);
  const stop = BIP_WOTS_TW_W - 1;
  for (let i = 0; i < BIP_WOTS_TW_CHAIN_COUNT; i++) {
    bipPackAdrs(adrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_HASH, keypairIdx, i, 0);
    ctx.chainIterInto(tmpPk, i * BIP_N, sig, sigOff + i * BIP_N, indexes[i], stop, adrs);
  }
  bipPackAdrs(adrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PK, keypairIdx, 0, 0);
  ctx.tInto(out, outOff, adrs, tmpPk);
}

/**
 * Iterative single-pass XMSS tree computation: computes the XMSS root at `layer`/`treeAddr`
 * and (if `authOut` is provided with `leafIdx >= 0`) captures the `SPHX_XMSS_HEIGHT` sibling nodes.
 */
function bipXmssTree(
  ctx: BipSha256Ctx,
  rootOut: Uint8Array,
  rootOff: number,
  layer: number,
  treeAddr: bigint,
  leafIdx = -1,
  authOut: Uint8Array | null = null,
  authOff = 0
): void {
  const H = BIP_SPHX_XMSS_HEIGHT;
  const leaves = 1 << H;
  const stack = new Uint8Array((H + 1) * BIP_N);
  const tmpPk = new Uint8Array(BIP_WOTS_TW_CHAINS_SIZE);
  const prfAdrs = new Uint8Array(22);
  const hashAdrs = new Uint8Array(22);
  const node = new Uint8Array(BIP_N);
  for (let i = 0; i < leaves; i++) {
    bipWotsTwPkGen(ctx, node, 0, layer, treeAddr, i, tmpPk, prfAdrs, hashAdrs);
    let h = 0;
    let pos = i;
    while (true) {
      if (authOut !== null && pos === ((leafIdx >>> h) ^ 1)) {
        authOut.set(node, authOff + h * BIP_N);
      }
      if (h === H) {
        rootOut.set(node, rootOff);
        break;
      }
      if ((pos & 1) === 0) {
        stack.set(node, h * BIP_N);
        break;
      }
      const parentIdx = pos >>> 1;
      bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_XMSS_TREE, 0, h + 1, parentIdx);
      ctx.hInto(node, 0, hashAdrs, stack, h * BIP_N, node, 0);
      h++;
      pos = parentIdx;
    }
  }
  cleanBytes(stack, tmpPk, node);
}

function bipXmssPkFromSig(
  ctx: BipSha256Ctx,
  out: Uint8Array,
  keypairIdx: number,
  sig: Uint8Array,
  sigOff: number,
  msg: Uint8Array,
  layer: number,
  treeAddr: bigint,
  tmpPk: Uint8Array,
  adrs: Uint8Array
): void {
  bipWotsTwPkFromSig(ctx, out, 0, sig, sigOff, msg, layer, treeAddr, keypairIdx, tmpPk, adrs);
  const authStart = sigOff + BIP_WOTS_TW_CHAINS_SIZE;
  for (let k = 0; k < BIP_SPHX_XMSS_HEIGHT; k++) {
    bipPackAdrs(adrs, layer, treeAddr, BipAdrsType.SL_XMSS_TREE, 0, k + 1, keypairIdx >>> (k + 1));
    const sibOff = authStart + k * BIP_N;
    if (((keypairIdx >>> k) & 1) === 1) {
      ctx.hInto(out, 0, adrs, sig, sibOff, out, 0);
    } else {
      ctx.hInto(out, 0, adrs, out, 0, sig, sibOff);
    }
  }
}

function bipForsSignAndPk(
  ctx: BipSha256Ctx,
  sigOut: Uint8Array,
  sigOff: number,
  pkOut: Uint8Array,
  digest: Uint8Array,
  treeAddr: bigint,
  keypairIdx: number
): void {
  const A = BIP_SPHX_FORS_HEIGHT;
  const K = BIP_SPHX_FORS_COUNT;
  const treeLeaves = 1 << A;
  const indexSet = base2b(digest, A, K);
  const roots = new Uint8Array(K * BIP_N);
  const stack = new Uint8Array((A + 1) * BIP_N);
  const adrs = new Uint8Array(22);
  const node = new Uint8Array(BIP_N);
  const skBuf = new Uint8Array(BIP_N);

  for (let t = 0; t < K; t++) {
    const baseOff = sigOff + t * BIP_N * (A + 1);
    const baseLeaf = t * treeLeaves;
    const target = indexSet[t];
    for (let i = 0; i < treeLeaves; i++) {
      const forestLeaf = baseLeaf + i;
      bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_PRF, keypairIdx, 0, forestLeaf);
      ctx.prfInto(skBuf, 0, adrs);
      if (i === target) sigOut.set(skBuf, baseOff);
      bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_TREE, keypairIdx, 0, forestLeaf);
      ctx.fInto(node, 0, adrs, skBuf, 0);
      let h = 0;
      let pos = i;
      while (true) {
        if (pos === ((target >>> h) ^ 1)) {
          sigOut.set(node, baseOff + (h + 1) * BIP_N);
        }
        if (h === A) {
          roots.set(node, t * BIP_N);
          break;
        }
        if ((pos & 1) === 0) {
          stack.set(node, h * BIP_N);
          break;
        }
        const parentLocal = pos >>> 1;
        const parentForest = (t << (A - h - 1)) + parentLocal;
        bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_TREE, keypairIdx, h + 1, parentForest);
        ctx.hInto(node, 0, adrs, stack, h * BIP_N, node, 0);
        h++;
        pos = parentLocal;
      }
    }
  }
  bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_ROOTS, keypairIdx, 0, 0);
  ctx.tInto(pkOut, 0, adrs, roots);
  cleanBytes(roots, stack, node, skBuf);
}

function bipForsPkFromSig(
  ctx: BipSha256Ctx,
  pkOut: Uint8Array,
  sig: Uint8Array,
  sigOff: number,
  digest: Uint8Array,
  treeAddr: bigint,
  keypairIdx: number
): void {
  const A = BIP_SPHX_FORS_HEIGHT;
  const K = BIP_SPHX_FORS_COUNT;
  const treeLeaves = 1 << A;
  const indexSet = base2b(digest, A, K);
  const roots = new Uint8Array(K * BIP_N);
  const adrs = new Uint8Array(22);
  const node = new Uint8Array(BIP_N);

  for (let t = 0; t < K; t++) {
    const baseOff = sigOff + t * BIP_N * (A + 1);
    const treeIdx = t * treeLeaves + indexSet[t];
    bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_TREE, keypairIdx, 0, treeIdx);
    ctx.fInto(node, 0, adrs, sig, baseOff);
    for (let j = 0; j < A; j++) {
      bipPackAdrs(
        adrs,
        0,
        treeAddr,
        BipAdrsType.SL_FORS_TREE,
        keypairIdx,
        j + 1,
        treeIdx >>> (j + 1)
      );
      const sibOff = baseOff + BIP_N * (j + 1);
      if (((treeIdx >>> j) & 1) === 1) {
        ctx.hInto(node, 0, adrs, sig, sibOff, node, 0);
      } else {
        ctx.hInto(node, 0, adrs, node, 0, sig, sibOff);
      }
    }
    roots.set(node, t * BIP_N);
  }
  bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_ROOTS, keypairIdx, 0, 0);
  ctx.tInto(pkOut, 0, adrs, roots);
  cleanBytes(roots, node);
}

function bipWotsCPkGen(
  ctx: BipSha256Ctx,
  out: Uint8Array,
  outOff: number,
  nodeHeight: number,
  nodeIndex: bigint,
  treeBalanced: boolean,
  treeDepth: number,
  tmpPk: Uint8Array,
  prfAdrs: Uint8Array,
  hashAdrs: Uint8Array
): void {
  const w1 = ((treeBalanced ? 1 : 0) << 24) | ((treeDepth & 0xff) << 16);
  const steps = BIP_WOTS_C_W - 1;
  for (let i = 0; i < BIP_WOTS_C_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PRF, w1, i, 0);
    bipPackAdrs(hashAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_HASH, 0, i, 0);
    ctx.prfAndChainInto(tmpPk, i * BIP_N, prfAdrs, hashAdrs, steps);
  }
  bipPackAdrs(hashAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PK, 0, 0, 0);
  ctx.tInto(out, outOff, hashAdrs, tmpPk);
}

function bipWotsCSign(
  ctx: BipSha256Ctx,
  sigOut: Uint8Array,
  sigOff: number,
  digest: Uint8Array,
  nodeHeight: number,
  nodeIndex: bigint,
  treeBalanced: boolean,
  treeDepth: number
): void {
  const indexes = new Uint8Array(BIP_WOTS_C_CHAIN_COUNT);
  const ctr = ctx.wotsCGrind(digest, nodeHeight, nodeIndex, indexes);
  sigOut[sigOff] = (ctr >>> 8) & 0xff;
  sigOut[sigOff + 1] = ctr & 0xff;
  const w1 = ((treeBalanced ? 1 : 0) << 24) | ((treeDepth & 0xff) << 16);
  const prfAdrs = new Uint8Array(22);
  const hashAdrs = new Uint8Array(22);
  for (let i = 0; i < BIP_WOTS_C_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PRF, w1, i, 0);
    bipPackAdrs(hashAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_HASH, 0, i, 0);
    ctx.prfAndChainInto(sigOut, sigOff + 2 + i * BIP_N, prfAdrs, hashAdrs, indexes[i]);
  }
}

function bipWotsCPkFromSig(
  ctx: BipSha256Ctx,
  out: Uint8Array,
  sig: Uint8Array,
  sigOff: number,
  digest: Uint8Array,
  nodeHeight: number,
  nodeIndex: bigint
): boolean {
  const ctr = (sig[sigOff] << 8) | sig[sigOff + 1];
  const indexes = new Uint8Array(BIP_WOTS_C_CHAIN_COUNT);
  if (!ctx.wotsCMapDigest(digest, nodeHeight, nodeIndex, ctr, indexes)) return false;
  const tmpPk = new Uint8Array(BIP_WOTS_C_CHAINS_SIZE);
  const adrs = new Uint8Array(22);
  const stop = BIP_WOTS_C_W - 1;
  for (let i = 0; i < BIP_WOTS_C_CHAIN_COUNT; i++) {
    bipPackAdrs(adrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_HASH, 0, i, 0);
    ctx.chainIterInto(tmpPk, i * BIP_N, sig, sigOff + 2 + i * BIP_N, indexes[i], stop, adrs);
  }
  bipPackAdrs(adrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PK, 0, 0, 0);
  ctx.tInto(out, 0, adrs, tmpPk);
  cleanBytes(tmpPk);
  return true;
}

/**
 * Iterative FXMSS node computation (handles both unbalanced UXMSS up to depth 255
 * and balanced BXMSS without recursion).
 */
function bipFxmssNode(
  ctx: BipSha256Ctx,
  out: Uint8Array,
  outOff: number,
  nodeIndex: bigint,
  nodeHeight: number,
  treeBalanced: boolean,
  treeDepth: number
): void {
  const nodeDepth = BIP_FXMSS_HEIGHT - nodeHeight;
  const tmpPk = new Uint8Array(BIP_WOTS_C_CHAINS_SIZE);
  const prfAdrs = new Uint8Array(22);
  const hashAdrs = new Uint8Array(22);

  if (nodeDepth === treeDepth || (!treeBalanced && nodeIndex === _1n)) {
    bipWotsCPkGen(
      ctx,
      out,
      outOff,
      nodeHeight,
      nodeIndex,
      treeBalanced,
      treeDepth,
      tmpPk,
      prfAdrs,
      hashAdrs
    );
    cleanBytes(tmpPk);
    return;
  }

  if (!treeBalanced) {
    // Unbalanced spine: left child continues down to `treeDepth`, right child is always leaf index 1.
    const cur = new Uint8Array(BIP_N);
    const right = new Uint8Array(BIP_N);
    bipWotsCPkGen(
      ctx,
      cur,
      0,
      BIP_FXMSS_HEIGHT - treeDepth,
      _0n,
      false,
      treeDepth,
      tmpPk,
      prfAdrs,
      hashAdrs
    );
    for (let d = treeDepth - 1; d >= nodeDepth; d--) {
      bipWotsCPkGen(
        ctx,
        right,
        0,
        BIP_FXMSS_HEIGHT - d - 1,
        _1n,
        false,
        treeDepth,
        tmpPk,
        prfAdrs,
        hashAdrs
      );
      bipPackAdrs(hashAdrs, BIP_FXMSS_HEIGHT - d, _0n, BipAdrsType.SF_FXMSS_TREE);
      ctx.hInto(cur, 0, hashAdrs, cur, 0, right, 0);
    }
    out.set(cur, outOff);
    cleanBytes(tmpPk, cur, right);
    return;
  }

  // Balanced BXMSS subtree of height `subH = treeDepth - nodeDepth`.
  const subH = treeDepth - nodeDepth;
  const leafHeight = BIP_FXMSS_HEIGHT - treeDepth;
  const startLeaf = nodeIndex << BigInt(subH);
  const count = _1n << BigInt(subH);
  const stack = new Uint8Array((subH + 1) * BIP_N);
  const node = new Uint8Array(BIP_N);
  for (let i = _0n; i < count; i++) {
    bipWotsCPkGen(
      ctx,
      node,
      0,
      leafHeight,
      startLeaf + i,
      true,
      treeDepth,
      tmpPk,
      prfAdrs,
      hashAdrs
    );
    let h = 0;
    let pos = i;
    while (true) {
      if (h === subH) {
        out.set(node, outOff);
        break;
      }
      if ((pos & _1n) === _0n) {
        stack.set(node, h * BIP_N);
        break;
      }
      const parentLocal = pos >> _1n;
      const parentAbs = (startLeaf + i) >> BigInt(h + 1);
      bipPackAdrs(hashAdrs, leafHeight + h + 1, parentAbs, BipAdrsType.SF_FXMSS_TREE);
      ctx.hInto(node, 0, hashAdrs, stack, h * BIP_N, node, 0);
      h++;
      pos = parentLocal;
    }
  }
  cleanBytes(tmpPk, stack, node);
}

function bipValidateStructure(sfStructure: Uint8Array): { balanced: boolean; depth: number } {
  abytes(sfStructure, 2, 'sfStructure');
  const shape = sfStructure[0];
  const depth = sfStructure[1];
  if (shape !== BIP_FXMSS_SHAPE_UNBALANCED && shape !== BIP_FXMSS_SHAPE_BALANCED) {
    throw new RangeError(`SHRINCS: invalid FXMSS tree shape ${shape}`);
  }
  const balanced = shape === BIP_FXMSS_SHAPE_BALANCED;
  if (balanced && depth > BIP_BXMSS_MAX_DEPTH) {
    throw new RangeError(
      `SHRINCS: balanced FXMSS depth ${depth} exceeds max ${BIP_BXMSS_MAX_DEPTH}`
    );
  }
  return { balanced, depth };
}

function bipParseStateCounter(stateCounter: number | bigint | null | undefined): bigint | null {
  if (stateCounter === undefined || stateCounter === null) return null;
  if (typeof stateCounter === 'number') {
    if (!Number.isSafeInteger(stateCounter) || stateCounter < 0) {
      throw new RangeError('SHRINCS: stateCounter must be a non-negative safe integer or bigint');
    }
    return BigInt(stateCounter);
  }
  if (typeof stateCounter === 'bigint') {
    if (stateCounter < _0n || stateCounter > _U64_MAX) {
      throw new RangeError('SHRINCS: stateCounter must be in [0, 2^64 - 1]');
    }
    return stateCounter;
  }
  throw new TypeError('SHRINCS: stateCounter must be a number, bigint, or null');
}

function bipSelectLeaf(
  sfStructure: Uint8Array,
  stateCounter?: number | bigint | null
): ShrincsLeafPosition | null {
  const { balanced, depth } = bipValidateStructure(sfStructure);
  const ctr = bipParseStateCounter(stateCounter);
  if (ctr === null || depth === 0) return null;
  if (!balanced) {
    const dBig = BigInt(depth);
    if (ctr === dBig) return { index: _0n, height: BIP_FXMSS_HEIGHT - depth };
    if (ctr < dBig) return { index: _1n, height: BIP_FXMSS_HEIGHT - 1 - Number(ctr) };
    return null;
  }
  if (depth >= BIP_FXMSS_INDEX_BITS || ctr < _1n << BigInt(depth)) {
    return { index: ctr, height: BIP_FXMSS_HEIGHT - depth };
  }
  return null;
}

function bipContextualize(msg: Uint8Array, ctxBytes: Uint8Array, prefix?: Uint8Array): Uint8Array {
  if (ctxBytes.length > 255) {
    throw new RangeError(`SHRINCS: context length ${ctxBytes.length} exceeds 255`);
  }
  const header = new Uint8Array(2 + ctxBytes.length + (prefix ? prefix.length : 0));
  header[0] = 0;
  header[1] = ctxBytes.length;
  header.set(ctxBytes, 2);
  if (prefix) header.set(prefix, 2 + ctxBytes.length);
  return concatBytes(header, msg);
}

function bipSlhDigestMessage(
  R: Uint8Array,
  pkSeed: Uint8Array,
  slRoot: Uint8Array,
  contextualizedMsg: Uint8Array
): { forsDigest: Uint8Array; treeIndex: bigint; leafIndex: number } {
  const digest = bipHMsgSl(R, pkSeed, slRoot, contextualizedMsg);
  const forsDigest = digest.subarray(0, BIP_FORS_DIGEST_SIZE);
  const treeMask = (_1n << BigInt(BIP_SPHX_TREE_INDEX_BITS)) - _1n;
  const treeIndex = readU64BE(digest, BIP_FORS_DIGEST_SIZE, BIP_SPHX_DIGEST_TREE_SIZE) & treeMask;
  const leafMask = (1 << BIP_SPHX_XMSS_HEIGHT) - 1;
  const leafOff = BIP_FORS_DIGEST_SIZE + BIP_SPHX_DIGEST_TREE_SIZE;
  const leafIndex = ((digest[leafOff] << 8) | digest[leafOff + 1]) & leafMask;
  return { forsDigest, treeIndex, leafIndex };
}

/**
 * SHRINCS (Draft BIP — `SHRINCS/shrincs-bip`).
 *
 * Hybrid stateful/stateless SHA-256 signature scheme with 48-byte public keys, 82-byte secret keys,
 * flexible stateful FXMSS trees (UXMSS / BXMSS, 548 B min signature), and an SLH-DSA-compatible
 * stateless fallback path (5,777 B signature).
 */
export const shrincs: ShrincsSigner = /* @__PURE__ */ (() =>
  Object.freeze({
    info: Object.freeze({ type: 'shrincs-bip' as const }),
    lengths: Object.freeze({
      seed: BIP_SEED_LEN,
      secretKey: BIP_SK_LEN,
      publicKey: BIP_PK_LEN,
      signatureMin: BIP_SF_SIG_MIN,
      signatureMax: BIP_SL_SIG_SIZE,
      signatureStateless: BIP_SL_SIG_SIZE,
      signRand: BIP_N,
    }),

    keygen(
      seed?: Uint8Array,
      opts: ShrincsKeygenOpts = {}
    ): { secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> } {
      const cleanOpts = checkOptKeys(opts, BIP_KEYGEN_OPT_KEYS);
      const ownSeed = seed === undefined;
      const s = ownSeed ? randomBytes(BIP_SEED_LEN) : abytes(seed, BIP_SEED_LEN, 'seed');

      let sfStructure: Uint8Array;
      if (cleanOpts.structure !== undefined) {
        if (cleanOpts.shape !== undefined || cleanOpts.depth !== undefined) {
          throw new TypeError('SHRINCS: specify either opts.structure or opts.shape/opts.depth');
        }
        sfStructure = copyBytes(abytes(cleanOpts.structure, 2, 'opts.structure'));
      } else {
        const shape = cleanOpts.shape ?? 'unbalanced';
        if (shape !== 'unbalanced' && shape !== 'balanced') {
          throw new TypeError('SHRINCS: opts.shape must be "unbalanced" or "balanced"');
        }
        const depth = cleanOpts.depth ?? 16;
        if (!Number.isInteger(depth) || depth < 0 || depth > 255) {
          throw new RangeError('SHRINCS: opts.depth must be an integer in [0, 255]');
        }
        sfStructure = new Uint8Array([
          shape === 'balanced' ? BIP_FXMSS_SHAPE_BALANCED : BIP_FXMSS_SHAPE_UNBALANCED,
          depth,
        ]);
      }
      const { balanced, depth } = bipValidateStructure(sfStructure);

      const skSeed = s.subarray(0, BIP_N);
      const skPrf = s.subarray(BIP_N, 2 * BIP_N);
      const pkSeed = s.subarray(2 * BIP_N, 3 * BIP_N);

      const ctx = new BipSha256Ctx(pkSeed, skSeed);
      const slRoot = new Uint8Array(BIP_N);
      const sfRoot = new Uint8Array(BIP_N);
      try {
        bipXmssTree(ctx, slRoot, 0, BIP_SPHX_LAYER_COUNT - 1, _0n);
        bipFxmssNode(ctx, sfRoot, 0, _0n, BIP_FXMSS_HEIGHT, balanced, depth);

        const secretKey = new Uint8Array(BIP_SK_LEN);
        secretKey.set(skSeed, 0);
        secretKey.set(skPrf, 16);
        secretKey.set(pkSeed, 32);
        secretKey.set(slRoot, 48);
        secretKey.set(sfStructure, 64);
        secretKey.set(sfRoot, 66);

        const publicKey = new Uint8Array(BIP_PK_LEN);
        publicKey.set(pkSeed, 0);
        publicKey.set(slRoot, 16);
        publicKey.set(sfRoot, 32);

        return { secretKey, publicKey };
      } finally {
        ctx.clean();
        cleanBytes(slRoot, sfRoot);
        if (ownSeed) cleanBytes(s);
      }
    },

    getPublicKey(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
      abytes(secretKey, BIP_SK_LEN, 'secretKey');
      const pk = new Uint8Array(BIP_PK_LEN);
      pk.set(secretKey.subarray(32, 64), 0);
      pk.set(secretKey.subarray(66, 82), 32);
      return pk;
    },

    selectLeaf(
      structure: Uint8Array,
      stateCounter?: number | bigint | null
    ): ShrincsLeafPosition | null {
      return bipSelectLeaf(structure, stateCounter);
    },

    sign(
      message: Uint8Array,
      secretKey: Uint8Array,
      opts: ShrincsSignOpts = {}
    ): Uint8Array<ArrayBuffer> {
      abytes(message, undefined, 'message');
      abytes(secretKey, BIP_SK_LEN, 'secretKey');
      const cleanOpts = checkOptKeys(opts, BIP_SIGN_OPT_KEYS);
      const ctxBytes =
        cleanOpts.context !== undefined
          ? abytes(cleanOpts.context, undefined, 'opts.context')
          : new Uint8Array(0);
      if (ctxBytes.length > 255) {
        throw new RangeError(`SHRINCS: context length ${ctxBytes.length} exceeds 255`);
      }

      const skSeed = secretKey.subarray(0, 16);
      const skPrf = secretKey.subarray(16, 32);
      const pkSeed = secretKey.subarray(32, 48);
      const slRoot = secretKey.subarray(48, 64);
      const sfStructure = secretKey.subarray(64, 66);
      const sfRoot = secretKey.subarray(66, 82);

      const { balanced, depth } = bipValidateStructure(sfStructure);
      const leafPos = bipSelectLeaf(sfStructure, cleanOpts.stateCounter);

      const ctx = new BipSha256Ctx(pkSeed, skSeed);
      try {
        // Stateless fallback path
        if (leafPos === null) {
          const extraEntropy = cleanOpts.extraEntropy;
          const ownRand = extraEntropy === undefined;
          const optRand =
            extraEntropy === false
              ? pkSeed
              : ownRand
                ? randomBytes(BIP_N)
                : abytes(extraEntropy, BIP_N, 'opts.extraEntropy');
          const contextualized = bipContextualize(message, ctxBytes, sfRoot);
          const R = bipPrfMsgSl(skPrf, optRand, contextualized);
          const { forsDigest, treeIndex, leafIndex } = bipSlhDigestMessage(
            R,
            pkSeed,
            slRoot,
            contextualized
          );

          const sig = new Uint8Array(BIP_SL_SIG_SIZE);
          sig[0] = BIP_FXMSS_HEIGHT;
          sig.set(R, 1);

          const msgBuf = new Uint8Array(BIP_N);
          bipForsSignAndPk(ctx, sig, 1 + BIP_N, msgBuf, forsDigest, treeIndex, leafIndex);

          const prfAdrs = new Uint8Array(22);
          const hashAdrs = new Uint8Array(22);
          const nextRoot = new Uint8Array(BIP_N);
          let curTree = treeIndex;
          let curLeaf = leafIndex;
          let htOff = 1 + BIP_N + BIP_FORS_SIG_SIZE;
          const leafMask = BigInt((1 << BIP_SPHX_XMSS_HEIGHT) - 1);

          for (let j = 0; j < BIP_SPHX_LAYER_COUNT; j++) {
            bipWotsTwSign(ctx, sig, htOff, msgBuf, j, curTree, curLeaf, prfAdrs, hashAdrs);
            bipXmssTree(
              ctx,
              nextRoot,
              0,
              j,
              curTree,
              curLeaf,
              sig,
              htOff + BIP_WOTS_TW_CHAINS_SIZE
            );
            msgBuf.set(nextRoot);
            curLeaf = Number(curTree & leafMask);
            curTree >>= BigInt(BIP_SPHX_XMSS_HEIGHT);
            htOff += BIP_SPHX_XMSS_SIG_SIZE;
          }

          cleanBytes(contextualized, R, msgBuf, nextRoot);
          if (ownRand) cleanBytes(optRand);
          return sig;
        }

        // Stateful FXMSS path
        const { index: leafIndex, height: leafHeight } = leafPos;
        const leafDepth = BIP_FXMSS_HEIGHT - leafHeight;
        const boundMsg = bipContextualize(message, ctxBytes, slRoot);
        const R = bipPrfMsgSf(skPrf, pkSeed, leafHeight, leafIndex, boundMsg);
        const digest = bipHMsgSf(R, pkSeed, sfRoot, leafHeight, leafIndex, boundMsg);

        const leafIndexSize = ceildiv(Math.min(leafDepth, BIP_FXMSS_INDEX_BITS), 8);
        const fxmssLen = 2 + BIP_WOTS_C_CHAINS_SIZE + leafDepth * BIP_N;
        const sig = new Uint8Array(1 + BIP_N + leafIndexSize + fxmssLen);
        sig[0] = leafHeight;
        sig.set(R, 1);
        writeUIntBE(sig, 1 + BIP_N, leafIndex, leafIndexSize);

        const fxOff = 1 + BIP_N + leafIndexSize;
        bipWotsCSign(ctx, sig, fxOff, digest, leafHeight, leafIndex, balanced, depth);

        let authOff = fxOff + 2 + BIP_WOTS_C_CHAINS_SIZE;
        for (let level = 0; level < leafDepth; level++) {
          const siblingIndex = (leafIndex >> BigInt(level)) ^ _1n;
          const siblingHeight = leafHeight + level;
          bipFxmssNode(ctx, sig, authOff, siblingIndex, siblingHeight, balanced, depth);
          authOff += BIP_N;
        }

        cleanBytes(boundMsg, R, digest);
        return sig;
      } finally {
        ctx.clean();
      }
    },

    verify(
      signature: Uint8Array,
      message: Uint8Array,
      publicKey: Uint8Array,
      opts: VerOpts = {}
    ): boolean {
      const cleanOpts = validateVerOpts(opts);
      abytes(signature, undefined, 'signature');
      abytes(message, undefined, 'message');
      abytes(publicKey, BIP_PK_LEN, 'publicKey');
      const ctxBytes = cleanOpts.context ?? new Uint8Array(0);
      if (ctxBytes.length > 255) {
        throw new RangeError(`SHRINCS: context length ${ctxBytes.length} exceeds 255`);
      }
      if (signature.length === 0) return false;

      const pkSeed = publicKey.subarray(0, 16);
      const slRoot = publicKey.subarray(16, 32);
      const sfRoot = publicKey.subarray(32, 48);
      const indicator = signature[0];
      const ctx = new BipSha256Ctx(pkSeed);

      try {
        // Stateless verification path
        if (indicator === BIP_FXMSS_HEIGHT) {
          if (signature.length !== BIP_SL_SIG_SIZE) return false;
          const contextualized = bipContextualize(message, ctxBytes, sfRoot);
          const R = signature.subarray(1, 1 + BIP_N);
          const { forsDigest, treeIndex, leafIndex } = bipSlhDigestMessage(
            R,
            pkSeed,
            slRoot,
            contextualized
          );
          const node = new Uint8Array(BIP_N);
          bipForsPkFromSig(ctx, node, signature, 1 + BIP_N, forsDigest, treeIndex, leafIndex);

          const tmpPk = new Uint8Array(BIP_WOTS_TW_CHAINS_SIZE);
          const adrs = new Uint8Array(22);
          let curTree = treeIndex;
          let curLeaf = leafIndex;
          let htOff = 1 + BIP_N + BIP_FORS_SIG_SIZE;
          const leafMask = BigInt((1 << BIP_SPHX_XMSS_HEIGHT) - 1);

          for (let j = 0; j < BIP_SPHX_LAYER_COUNT; j++) {
            bipXmssPkFromSig(ctx, node, curLeaf, signature, htOff, node, j, curTree, tmpPk, adrs);
            curLeaf = Number(curTree & leafMask);
            curTree >>= BigInt(BIP_SPHX_XMSS_HEIGHT);
            htOff += BIP_SPHX_XMSS_SIG_SIZE;
          }
          return equalBytes(node, slRoot);
        }

        // Stateful verification path
        if (signature.length < BIP_SF_SIG_MIN || signature.length > BIP_SF_SIG_MAX) return false;
        const leafHeight = indicator;
        const leafDepth = BIP_FXMSS_HEIGHT - leafHeight;
        const leafIndexSize = ceildiv(Math.min(leafDepth, BIP_FXMSS_INDEX_BITS), 8);
        const expectedLen =
          1 + BIP_N + leafIndexSize + 2 + BIP_WOTS_C_CHAINS_SIZE + leafDepth * BIP_N;
        if (signature.length !== expectedLen) return false;

        const R = signature.subarray(1, 1 + BIP_N);
        const leafIndex = readU64BE(signature, 1 + BIP_N, leafIndexSize);
        if (leafDepth < BIP_FXMSS_INDEX_BITS && leafIndex >= _1n << BigInt(leafDepth)) {
          return false;
        }

        const boundMsg = bipContextualize(message, ctxBytes, slRoot);
        const digest = bipHMsgSf(R, pkSeed, sfRoot, leafHeight, leafIndex, boundMsg);

        const fxOff = 1 + BIP_N + leafIndexSize;
        const node = new Uint8Array(BIP_N);
        if (!bipWotsCPkFromSig(ctx, node, signature, fxOff, digest, leafHeight, leafIndex)) {
          return false;
        }

        const adrs = new Uint8Array(22);
        const authBase = fxOff + 2 + BIP_WOTS_C_CHAINS_SIZE;
        for (let level = 0; level < leafDepth; level++) {
          const ancestorIdx = leafIndex >> BigInt(level);
          bipPackAdrs(adrs, leafHeight + level + 1, ancestorIdx >> _1n, BipAdrsType.SF_FXMSS_TREE);
          const sibOff = authBase + level * BIP_N;
          if ((ancestorIdx & _1n) === _0n) {
            ctx.hInto(node, 0, adrs, node, 0, signature, sibOff);
          } else {
            ctx.hInto(node, 0, adrs, signature, sibOff, node, 0);
          }
        }
        return equalBytes(node, sfRoot);
      } finally {
        ctx.clean();
      }
    },
  }))();

// ===========================================================================
// PART 2: SHRINCS-B, SHRINCS-L, SHRINCS-B32 (BlockstreamResearch/shrincs-specification)
// ===========================================================================

/** Parameter set for BlockstreamResearch UXMSS+PORS+FP SHRINCS variants. */
export type ShrincsUxmssParams = {
  /** Variant name (e.g. `'SHRINCS-B'`, `'SHRINCS-L'`, `'SHRINCS-B32'`). */
  readonly name: string;
  /** Security parameter in bytes (16). */
  readonly N: number;
  /** Randomness length in bytes (32). */
  readonly R_LEN: number;
  /** Winternitz parameter (256 for B/B32, 4 for L). */
  readonly W: number;
  /** Number of WOTS+C chains (16 for B/B32, 64 for L). */
  readonly L: number;
  /** Target base-w digit sum for WOTS+C (2040 for B/B32, 140 for L). */
  readonly SWN: number;
  /** Maximum stateful UXMSS tree height (supports `HSF + 1` stateful signatures). */
  readonly HSF: number;
  /** Total stateless hypertree height. */
  readonly HSL: number;
  /** Number of stateless hypertree layers. */
  readonly D: number;
  /** Number of secret leaves in the PORS+FP tree. */
  readonly T: number;
  /** PORS+FP tree height `ceil(log2(T))`. */
  readonly B: number;
  /** Number of PORS+FP revealed leaves. */
  readonly K: number;
  /** Maximum Octopus authentication set size (forced pruning bound). */
  readonly M_MAX: number;
  /** XOF rejection-sampling margin. */
  readonly MARGIN: number;
};

/** Stateful signing counter for SHRINCS-B / SHRINCS-L / SHRINCS-B32. */
export type ShrincsUxmssState = {
  /** Number of stateful signatures already issued (`0..HSF+1`). Next signature uses `q + 1`. */
  q: number;
  /** Whether stateful signing is permitted (`false` after static seed recovery via `restore`). */
  valid: boolean;
};

/** Signing options for `signStateful` / `signStateless`. */
export type ShrincsUxmssSignOpts = {
  /** Optional 16-byte extra entropy, or `false` for deterministic signing (`opt_rand = PK.seed`). */
  extraEntropy?: Uint8Array | false;
};

/** Signing options for the unified `sign` method. */
export type ShrincsUxmssUnifiedSignOpts = ShrincsUxmssSignOpts & {
  /** Optional stateful counter state (uses `state.q + 1` if valid and within budget). */
  state?: ShrincsUxmssState;
  /** Explicit 1-based stateful signature index (`1..HSF+1`), mutually exclusive with `state`. */
  q?: number;
};

/** UXMSS+PORS+FP SHRINCS signer interface (SHRINCS-B, SHRINCS-L, SHRINCS-B32). */
export type ShrincsUxmssSigner = {
  /** Algorithm and variant metadata. */
  readonly info: { readonly type: 'shrincs-uxmss'; readonly variant: string };
  /** Parameter set values for this variant. */
  readonly params: ShrincsUxmssParams;
  /** Byte lengths and stateful capacity limits for this variant. */
  readonly lengths: {
    readonly seed: number;
    readonly secretKey: number;
    readonly publicKey: number;
    readonly signatureMin: number;
    readonly signatureStatefulMax: number;
    readonly signatureStateless: number;
    readonly signatureMax: number;
    readonly maxStatefulSignatures: number;
    readonly signRand: number;
  };
  /**
   * Generate a fresh keypair and valid initial stateful counter `{ q: 0, valid: true }`.
   * @param seed - Optional 48-byte seed.
   * @returns Generated secret key, public key, and initial stateful counter.
   */
  keygen: (seed?: Uint8Array) => {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
    state: ShrincsUxmssState;
  };
  /**
   * Recover a keypair from a 48-byte backup seed with stateful signing disabled (`valid: false`).
   * @param seed - 48-byte backup seed.
   * @returns Recovered secret key, public key, and disabled stateful counter.
   */
  restore: (seed: Uint8Array) => {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
    state: ShrincsUxmssState;
  };
  /**
   * Extract the 32-byte public key from a 96-byte secret key.
   * @param secretKey - 96-byte SHRINCS secret key.
   * @returns 32-byte SHRINCS public key.
   */
  getPublicKey: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Sign on the compact stateful UXMSS path and return the signature with the incremented state.
   * @param message - Message bytes to sign.
   * @param secretKey - 96-byte SHRINCS secret key.
   * @param state - Current stateful counter (`state.valid` must be `true`).
   * @param opts - Optional signing options (`extraEntropy`). See {@link ShrincsUxmssSignOpts}.
   * @returns Stateful signature and updated state counter.
   */
  signStateful: (
    message: Uint8Array,
    secretKey: Uint8Array,
    state: ShrincsUxmssState,
    opts?: ShrincsUxmssSignOpts
  ) => { signature: Uint8Array<ArrayBuffer>; state: ShrincsUxmssState };
  /**
   * Sign on the stateless PORS+FP + XMSS hypertree fallback path.
   * @param message - Message bytes to sign.
   * @param secretKey - 96-byte SHRINCS secret key.
   * @param opts - Optional signing options (`extraEntropy`). See {@link ShrincsUxmssSignOpts}.
   * @returns Stateless fallback signature bytes.
   */
  signStateless: (
    message: Uint8Array,
    secretKey: Uint8Array,
    opts?: ShrincsUxmssSignOpts
  ) => Uint8Array<ArrayBuffer>;
  /**
   * Unified signing helper: uses stateful path if `opts.q` or valid `opts.state` is provided, otherwise stateless.
   * @param message - Message bytes to sign.
   * @param secretKey - 96-byte SHRINCS secret key.
   * @param opts - Optional signing options (`state`, `q`, `extraEntropy`). See {@link ShrincsUxmssUnifiedSignOpts}.
   * @returns Stateful or stateless signature bytes.
   */
  sign: (
    message: Uint8Array,
    secretKey: Uint8Array,
    opts?: ShrincsUxmssUnifiedSignOpts
  ) => Uint8Array<ArrayBuffer>;
  /**
   * Verify a stateful UXMSS signature.
   * @param signature - Stateful signature bytes.
   * @param message - Message bytes.
   * @param publicKey - 32-byte SHRINCS public key.
   * @returns `true` if the stateful signature is valid.
   */
  verifyStateful: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
  /**
   * Verify a stateless PORS+FP + XMSS hypertree signature.
   * @param signature - Stateless signature bytes.
   * @param message - Message bytes.
   * @param publicKey - 32-byte SHRINCS public key.
   * @returns `true` if the stateless signature is valid.
   */
  verifyStateless: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
  /**
   * Verify either a stateful or stateless signature (auto-dispatched by signature length).
   * @param signature - Candidate signature bytes.
   * @param message - Message bytes.
   * @param publicKey - 32-byte SHRINCS public key.
   * @returns `true` if the signature is valid.
   */
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
};

/** Official parameter sets from `BlockstreamResearch/shrincs-specification` & `shrincs-cpp`. */
export const UXMSS_PARAMS: Readonly<{
  B: ShrincsUxmssParams;
  L: ShrincsUxmssParams;
  B32: ShrincsUxmssParams;
}> = /* @__PURE__ */ (() =>
  Object.freeze({
    B: Object.freeze({
      name: 'SHRINCS-B',
      N: 16,
      R_LEN: 32,
      W: 256,
      L: 16,
      SWN: 2040,
      HSF: 141,
      HSL: 24,
      D: 2,
      T: 9245141,
      B: 24,
      K: 6,
      M_MAX: 91,
      MARGIN: 7,
    }),
    L: Object.freeze({
      name: 'SHRINCS-L',
      N: 16,
      R_LEN: 32,
      W: 4,
      L: 64,
      SWN: 140,
      HSF: 189,
      HSL: 24,
      D: 2,
      T: 9245141,
      B: 24,
      K: 6,
      M_MAX: 91,
      MARGIN: 7,
    }),
    B32: Object.freeze({
      name: 'SHRINCS-B32',
      N: 16,
      R_LEN: 32,
      W: 256,
      L: 16,
      SWN: 2040,
      HSF: 210,
      HSL: 32,
      D: 4,
      T: 109571,
      B: 17,
      K: 11,
      M_MAX: 111,
      MARGIN: 10,
    }),
  }))();

const UxmssAdrsType = {
  SF_WOTS_HASH: 0x00,
  SF_WOTS_PK: 0x01,
  SF_TREE: 0x02,
  SF_WOTS_GRIND: 0x03,
  SF_H_MSG: 0x04,
  SF_WOTS_PRF: 0x05,
  PORS_HASH: 0x06,
  PORS_TREE: 0x07,
  PORS_PK: 0x08,
  PORS_PRF: 0x09,
  PORS_XOF: 0x0a,
  SL_WOTS_HASH: 0x0b,
  SL_WOTS_PK: 0x0c,
  SL_TREE: 0x0d,
  SL_WOTS_GRIND: 0x0e,
  SL_H_MSG: 0x0f,
  SL_WOTS_PRF: 0x10,
  ROOT: 0x11,
} as const;

const UXMSS_SIGN_OPT_KEYS = /* @__PURE__ */ Object.freeze(['extraEntropy'] as const);
const UXMSS_UNIFIED_SIGN_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  'extraEntropy',
  'state',
  'q',
] as const);

function uxSetLayer(adrs: Uint8Array, layer: number): void {
  writeWordBE(adrs, 0, layer);
}

function uxSetTree(adrs: Uint8Array, treeAddr: bigint): void {
  writeWordBE(adrs, 4, 0);
  writeU64BE(adrs, 8, treeAddr);
}

function uxSetTypeAndClear(adrs: Uint8Array, type: number): void {
  writeWordBE(adrs, 16, type);
  adrs.fill(0, 20, 32);
}

function uxSetKeyPair(adrs: Uint8Array, keypair: number): void {
  writeWordBE(adrs, 20, keypair);
}

function uxSetChain(adrs: Uint8Array, chain: number): void {
  writeWordBE(adrs, 24, chain);
}

function uxSetTreeHeight(adrs: Uint8Array, height: number): void {
  writeWordBE(adrs, 24, height);
}

function uxSetTreeIndex(adrs: Uint8Array, index: number): void {
  writeWordBE(adrs, 28, index);
}

/** Fast precomputed SHA-256 context for 32-byte-ADRS UXMSS SHRINCS variants (`N = 16`). */
class UxmssSha256Ctx {
  private readonly initS: Int32Array;
  private readonly S = new Int32Array(8);
  private readonly W = new Int32Array(16);
  private readonly blk = new Uint8Array(64);
  private readonly prfW = new Int32Array(16);
  private readonly padBlockW = new Int32Array(16);
  private readonly hasSk: boolean;

  constructor(pkSeed: Uint8Array, skSeed?: Uint8Array) {
    this.initS = precomputeSeedMidstate(pkSeed);
    this.padBlockW[0] = 0x80000000 | 0;
    this.padBlockW[15] = 1024; // (64 + 64) * 8
    this.hasSk = skSeed !== undefined;
    if (skSeed !== undefined) {
      this.prfW[8] = readWordBE(skSeed, 0);
      this.prfW[9] = readWordBE(skSeed, 4);
      this.prfW[10] = readWordBE(skSeed, 8);
      this.prfW[11] = readWordBE(skSeed, 12);
      this.prfW[12] = 0x80000000 | 0;
      this.prfW[15] = 896; // (64 + 32 + 16) * 8
    }
  }

  private compressPrf(adrs: Uint8Array): Int32Array {
    if (!this.hasSk) throw new Error('SHRINCS: missing skSeed');
    const { prfW, S } = this;
    prfW[0] = readWordBE(adrs, 0);
    prfW[1] = readWordBE(adrs, 4);
    prfW[2] = readWordBE(adrs, 8);
    prfW[3] = readWordBE(adrs, 12);
    prfW[4] = readWordBE(adrs, 16);
    prfW[5] = readWordBE(adrs, 20);
    prfW[6] = readWordBE(adrs, 24);
    prfW[7] = readWordBE(adrs, 28);
    copyState8(S, this.initS);
    sha256Compress(S, prfW);
    return S;
  }

  prfInto(out: Uint8Array, outOff: number, adrs: Uint8Array): void {
    writeWordsBE(out, outOff, this.compressPrf(adrs), 4);
  }

  /** `Tw(PK.seed, ADRS(32), M1(16))` -> 16 bytes (1 compression). */
  tw1Into(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
    inpOff: number
  ): void {
    const { W, S } = this;
    W[0] = readWordBE(adrs, 0);
    W[1] = readWordBE(adrs, 4);
    W[2] = readWordBE(adrs, 8);
    W[3] = readWordBE(adrs, 12);
    W[4] = readWordBE(adrs, 16);
    W[5] = readWordBE(adrs, 20);
    W[6] = readWordBE(adrs, 24);
    W[7] = readWordBE(adrs, 28);
    W[8] = readWordBE(inp, inpOff);
    W[9] = readWordBE(inp, inpOff + 4);
    W[10] = readWordBE(inp, inpOff + 8);
    W[11] = readWordBE(inp, inpOff + 12);
    W[12] = 0x80000000 | 0;
    W[13] = 0;
    W[14] = 0;
    W[15] = 896;
    copyState8(S, this.initS);
    sha256Compress(S, W);
    writeWordsBE(out, outOff, S, 4);
  }

  /** `Tw(PK.seed, ADRS(32), left(16) || right(16))` -> 16 bytes (2 compressions). */
  tw2Into(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    left: Uint8Array,
    leftOff: number,
    right: Uint8Array,
    rightOff: number
  ): void {
    const { W, S } = this;
    W[0] = readWordBE(adrs, 0);
    W[1] = readWordBE(adrs, 4);
    W[2] = readWordBE(adrs, 8);
    W[3] = readWordBE(adrs, 12);
    W[4] = readWordBE(adrs, 16);
    W[5] = readWordBE(adrs, 20);
    W[6] = readWordBE(adrs, 24);
    W[7] = readWordBE(adrs, 28);
    W[8] = readWordBE(left, leftOff);
    W[9] = readWordBE(left, leftOff + 4);
    W[10] = readWordBE(left, leftOff + 8);
    W[11] = readWordBE(left, leftOff + 12);
    W[12] = readWordBE(right, rightOff);
    W[13] = readWordBE(right, rightOff + 4);
    W[14] = readWordBE(right, rightOff + 8);
    W[15] = readWordBE(right, rightOff + 12);
    copyState8(S, this.initS);
    sha256Compress(S, W);
    sha256Compress(S, this.padBlockW);
    writeWordsBE(out, outOff, S, 4);
  }

  /** `Tw(PK.seed, ADRS(32), data)` -> 16 bytes (streaming multi-block). */
  twManyInto(out: Uint8Array, outOff: number, adrs: Uint8Array, data: Uint8Array): void {
    sha256FinalizeFromMidstate(this.S, this.initS, this.W, this.blk, 64, adrs, data);
    writeWordsBE(out, outOff, this.S, 4);
  }

  /** `PORS_PRF(leafIdx)` -> `PORS_HASH(leafIdx)` fused in-register (2 compressions). */
  porsLeafInto(out: Uint8Array, outOff: number, adrs: Uint8Array, leafIdx: number): void {
    uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_PRF);
    uxSetTreeIndex(adrs, leafIdx);
    const S0 = this.compressPrf(adrs);
    const { W, S } = this;
    W[0] = readWordBE(adrs, 0);
    W[1] = readWordBE(adrs, 4);
    W[2] = readWordBE(adrs, 8);
    W[3] = readWordBE(adrs, 12);
    W[4] = UxmssAdrsType.PORS_HASH;
    W[5] = 0;
    W[6] = 0;
    W[7] = leafIdx;
    W[8] = S0[0];
    W[9] = S0[1];
    W[10] = S0[2];
    W[11] = S0[3];
    W[12] = 0x80000000 | 0;
    W[13] = 0;
    W[14] = 0;
    W[15] = 896;
    copyState8(S, this.initS);
    sha256Compress(S, W);
    writeWordsBE(out, outOff, S, 4);
  }

  /** Derive WOTS+C secret preimage and iterate `steps` chain steps in-register. */
  prfAndChainInto(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    prfType: number,
    hashType: number,
    keypair: number,
    chainIdx: number,
    steps: number
  ): void {
    uxSetTypeAndClear(adrs, prfType);
    uxSetKeyPair(adrs, keypair);
    uxSetChain(adrs, chainIdx);
    const S0 = this.compressPrf(adrs);
    let s0 = S0[0];
    let s1 = S0[1];
    let s2 = S0[2];
    let s3 = S0[3];
    if (steps > 0) {
      const { W, S, initS } = this;
      W[0] = readWordBE(adrs, 0);
      W[1] = readWordBE(adrs, 4);
      W[2] = readWordBE(adrs, 8);
      W[3] = readWordBE(adrs, 12);
      W[4] = hashType;
      W[5] = keypair;
      W[6] = chainIdx;
      W[12] = 0x80000000 | 0;
      W[13] = 0;
      W[14] = 0;
      W[15] = 896;
      for (let i = 0; i < steps; i++) {
        W[7] = i;
        W[8] = s0;
        W[9] = s1;
        W[10] = s2;
        W[11] = s3;
        copyState8(S, initS);
        sha256Compress(S, W);
        s0 = S[0];
        s1 = S[1];
        s2 = S[2];
        s3 = S[3];
      }
    }
    writeWordBE(out, outOff, s0);
    writeWordBE(out, outOff + 4, s1);
    writeWordBE(out, outOff + 8, s2);
    writeWordBE(out, outOff + 12, s3);
  }

  /** Advance a WOTS+C chain from `start` for `steps` iterations in-register. */
  chainIterInto(
    out: Uint8Array,
    outOff: number,
    inp: Uint8Array,
    inpOff: number,
    adrs: Uint8Array,
    start: number,
    steps: number
  ): void {
    let s0 = readWordBE(inp, inpOff);
    let s1 = readWordBE(inp, inpOff + 4);
    let s2 = readWordBE(inp, inpOff + 8);
    let s3 = readWordBE(inp, inpOff + 12);
    if (steps > 0) {
      const { W, S, initS } = this;
      W[0] = readWordBE(adrs, 0);
      W[1] = readWordBE(adrs, 4);
      W[2] = readWordBE(adrs, 8);
      W[3] = readWordBE(adrs, 12);
      W[4] = readWordBE(adrs, 16);
      W[5] = readWordBE(adrs, 20);
      W[6] = readWordBE(adrs, 24);
      W[12] = 0x80000000 | 0;
      W[13] = 0;
      W[14] = 0;
      W[15] = 896;
      const end = start + steps;
      for (let i = start; i < end; i++) {
        W[7] = i;
        W[8] = s0;
        W[9] = s1;
        W[10] = s2;
        W[11] = s3;
        copyState8(S, initS);
        sha256Compress(S, W);
        s0 = S[0];
        s1 = S[1];
        s2 = S[2];
        s3 = S[3];
      }
    }
    writeWordBE(out, outOff, s0);
    writeWordBE(out, outOff + 4, s1);
    writeWordBE(out, outOff + 8, s2);
    writeWordBE(out, outOff + 12, s3);
  }

  /**
   * `H_msg` (Phase 1): `SHA-256(PK.seed* || ADRS(32) || R(32) || PK.root(16) || msg)`.
   * Writes `outWords` 32-bit words (4 = 16 B for WOTS+C, 8 = 32 B for PORS+FP).
   */
  hMsgInto(
    out: Uint8Array,
    outWords: number,
    adrs: Uint8Array,
    R: Uint8Array,
    pkRoot: Uint8Array,
    msg: Uint8Array
  ): void {
    const { S, W, blk } = this;
    // Block 1: ADRS(32) || R(32) is an exact 64-byte block.
    copyState8(S, this.initS);
    for (let i = 0; i < 8; i++) W[i] = readWordBE(adrs, i * 4);
    for (let i = 0; i < 8; i++) W[8 + i] = readWordBE(R, i * 4);
    sha256Compress(S, W);
    // Stream remaining PK.root(16) || msg starting from S (128 bytes already consumed).
    const midS = new Int32Array(S);
    sha256FinalizeFromMidstate(S, midS, W, blk, 128, pkRoot, msg);
    writeWordsBE(out, 0, S, outWords);
  }

  /**
   * Fast `H_grind(ADRS(32), PK.seed, digest(16), ctr(u32))` grinding loop.
   * Uses a single SHA-256 compression per counter and SWAR base-w digit summation.
   */
  wotsGrind(
    digest: Uint8Array,
    adrs: Uint8Array,
    keypair: number,
    sf: boolean,
    Wparam: number,
    SWN: number,
    msgOut: Uint8Array
  ): number {
    uxSetTypeAndClear(adrs, sf ? UxmssAdrsType.SF_WOTS_GRIND : UxmssAdrsType.SL_WOTS_GRIND);
    uxSetKeyPair(adrs, keypair);
    const { W, S, initS } = this;
    for (let i = 0; i < 8; i++) W[i] = readWordBE(adrs, i * 4);
    W[8] = readWordBE(digest, 0);
    W[9] = readWordBE(digest, 4);
    W[10] = readWordBE(digest, 8);
    W[11] = readWordBE(digest, 12);
    W[13] = 0x80000000 | 0;
    W[14] = 0;
    W[15] = 928; // (64 + 32 + 16 + 4) * 8

    if (Wparam === 256) {
      for (let ctr = 0; ctr <= 0xffffffff; ctr++) {
        W[12] = ctr | 0;
        copyState8(S, initS);
        sha256Compress(S, W);
        let sum = 0;
        for (let i = 0; i < 4; i++) {
          const w = S[i];
          sum += ((w >>> 24) & 0xff) + ((w >>> 16) & 0xff) + ((w >>> 8) & 0xff) + (w & 0xff);
        }
        if (sum === SWN) {
          writeWordsBE(msgOut, 0, S, 4);
          return ctr;
        }
      }
    } else if (Wparam === 4) {
      for (let ctr = 0; ctr <= 0xffffffff; ctr++) {
        W[12] = ctr | 0;
        copyState8(S, initS);
        sha256Compress(S, W);
        let sum = 0;
        for (let i = 0; i < 4; i++) {
          let s = S[i];
          s = (s & 0x33333333) + ((s >>> 2) & 0x33333333);
          s = (s & 0x0f0f0f0f) + ((s >>> 4) & 0x0f0f0f0f);
          s = (s + (s >>> 8)) & 0x00ff00ff;
          sum += (s + (s >>> 16)) & 0xff;
        }
        if (sum === SWN) {
          for (let i = 0; i < 4; i++) {
            const w = S[i];
            const o = i * 16;
            for (let k = 0; k < 16; k++) msgOut[o + k] = (w >>> (30 - k * 2)) & 3;
          }
          return ctr;
        }
      }
    } else {
      const wLog = Math.log2(Wparam) | 0;
      const wMod = Wparam - 1;
      const L = (128 / wLog) | 0;
      const hashBytes = new Uint8Array(16);
      for (let ctr = 0; ctr <= 0xffffffff; ctr++) {
        W[12] = ctr | 0;
        copyState8(S, initS);
        sha256Compress(S, W);
        writeWordsBE(hashBytes, 0, S, 4);
        let sum = 0;
        let inIdx = 0;
        let bits = 0;
        let total = 0;
        for (let i = 0; i < L; i++) {
          if (bits === 0) {
            total = hashBytes[inIdx++];
            bits = 8;
          }
          bits -= wLog;
          const d = (total >>> bits) & wMod;
          msgOut[i] = d;
          sum += d;
        }
        if (sum === SWN) return ctr;
      }
    }
    throw new Error('SHRINCS: unable to find valid WOTS+C grinding counter');
  }

  /** Verify `H_grind` counter and populate `msgOut` with base-w digits. */
  wotsDigest(
    digest: Uint8Array,
    ctr: number,
    adrs: Uint8Array,
    keypair: number,
    sf: boolean,
    Wparam: number,
    SWN: number,
    msgOut: Uint8Array
  ): boolean {
    uxSetTypeAndClear(adrs, sf ? UxmssAdrsType.SF_WOTS_GRIND : UxmssAdrsType.SL_WOTS_GRIND);
    uxSetKeyPair(adrs, keypair);
    const { W, S, initS } = this;
    for (let i = 0; i < 8; i++) W[i] = readWordBE(adrs, i * 4);
    W[8] = readWordBE(digest, 0);
    W[9] = readWordBE(digest, 4);
    W[10] = readWordBE(digest, 8);
    W[11] = readWordBE(digest, 12);
    W[12] = ctr | 0;
    W[13] = 0x80000000 | 0;
    W[14] = 0;
    W[15] = 928;
    copyState8(S, initS);
    sha256Compress(S, W);
    let sum = 0;
    if (Wparam === 256) {
      writeWordsBE(msgOut, 0, S, 4);
      for (let i = 0; i < 16; i++) sum += msgOut[i];
    } else if (Wparam === 4) {
      for (let i = 0; i < 4; i++) {
        const w = S[i];
        const o = i * 16;
        for (let k = 0; k < 16; k++) {
          const d = (w >>> (30 - k * 2)) & 3;
          msgOut[o + k] = d;
          sum += d;
        }
      }
    } else {
      const wLog = Math.log2(Wparam) | 0;
      const wMod = Wparam - 1;
      const L = (128 / wLog) | 0;
      const hashBytes = new Uint8Array(16);
      writeWordsBE(hashBytes, 0, S, 4);
      let inIdx = 0;
      let bits = 0;
      let total = 0;
      for (let i = 0; i < L; i++) {
        if (bits === 0) {
          total = hashBytes[inIdx++];
          bits = 8;
        }
        bits -= wLog;
        const d = (total >>> bits) & wMod;
        msgOut[i] = d;
        sum += d;
      }
    }
    return sum === SWN;
  }

  /** Precompute `PK.seed* || ADRS(PORS_XOF)(32) || digest(32)` midstate into `xofS`. */
  preparePorsXof(xofS: Int32Array, adrs: Uint8Array, digest32: Uint8Array): void {
    uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_XOF);
    const { W } = this;
    for (let i = 0; i < 8; i++) W[i] = readWordBE(adrs, i * 4);
    for (let i = 0; i < 8; i++) W[8 + i] = readWordBE(digest32, i * 4);
    copyState8(xofS, this.initS);
    sha256Compress(xofS, W);
  }

  /** Compress one PORS XOF block `blk` from precomputed `xofS` into `this.S` (8 words = 32 B). */
  porsXofBlock(xofS: Int32Array, blkIdx: number): Int32Array {
    const { W, S } = this;
    W[0] = blkIdx | 0;
    W[1] = 0x80000000 | 0;
    W[2] = 0;
    W[3] = 0;
    W[4] = 0;
    W[5] = 0;
    W[6] = 0;
    W[7] = 0;
    W[8] = 0;
    W[9] = 0;
    W[10] = 0;
    W[11] = 0;
    W[12] = 0;
    W[13] = 0;
    W[14] = 0;
    W[15] = 1056; // (64 + 32 + 32 + 4) * 8
    copyState8(S, xofS);
    sha256Compress(S, W);
    return S;
  }

  getInitS(): Int32Array {
    return this.initS;
  }

  clean(): void {
    this.initS.fill(0);
    this.S.fill(0);
    this.W.fill(0);
    this.prfW.fill(0);
    this.blk.fill(0);
  }
}

/** Extract `bitsAmount` (<= 32) big-endian bits starting at `startBit` from byte array `buf`. */
function extractBitsBE(buf: Uint8Array, startBit: number, bitsAmount: number): number {
  let res = 0;
  for (let i = 0; i < bitsAmount; i++) {
    const bitIdx = startBit + i;
    const bit = (buf[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
    res = ((res << 1) | bit) >>> 0;
  }
  return res >>> 0;
}

/** Extract `bitsAmount` (<= 24) big-endian bits from 8 big-endian Int32 words `S`. */
function extractBitsFromWords(S: Int32Array, startBit: number, bitsAmount: number): number {
  const wIdx = startBit >>> 5;
  const bitOff = startBit & 31;
  const rem = 32 - bitOff;
  const mask = (1 << bitsAmount) - 1;
  if (rem >= bitsAmount) {
    return (S[wIdx] >>> (rem - bitsAmount)) & mask;
  }
  const hi = (S[wIdx] << (bitsAmount - rem)) & mask;
  const lo = S[wIdx + 1] >>> (32 - (bitsAmount - rem));
  return (hi | lo) >>> 0;
}

/**
 * `PRF_msg` per `shrincs-specification` §5.3:
 * `HMAC-SHA-256(SK.prf, PK.seed || opt_rand || m)[0:R_LEN]`.
 */
function uxPrfMsg(
  skPrf: Uint8Array,
  pkSeed: Uint8Array,
  optRand: Uint8Array,
  msg: Uint8Array
): Uint8Array {
  return hmac.create(sha256, skPrf).update(pkSeed).update(optRand).update(msg).digest();
}

/**
 * Create a UXMSS+PORS+FP SHRINCS signer for a given parameter set (`SHRINCS-B`, `SHRINCS-L`, `SHRINCS-B32`).
 * @param params - Parameter set configuration. See {@link ShrincsUxmssParams}.
 * @returns Configured SHRINCS signer instance.
 * @throws On unsupported parameter values. {@link RangeError}
 * @example
 * Create a SHRINCS signer from a parameter set.
 * ```ts
 * import { createShrincsUxmss, UXMSS_PARAMS } from '@noble/post-quantum/shrincs.js';
 * const signer = createShrincsUxmss(UXMSS_PARAMS.B32);
 * ```
 */
export function createShrincsUxmss(params: ShrincsUxmssParams): ShrincsUxmssSigner {
  const { N, R_LEN, W, L, SWN, HSF, HSL, D, T, B, K, M_MAX, MARGIN } = params;
  if (N !== 16 || R_LEN !== 32) {
    throw new RangeError('SHRINCS: only N=16, R_LEN=32 parameter sets are supported');
  }
  if (HSL % D !== 0) throw new RangeError('SHRINCS: HSL must be divisible by D');
  const H_PRIME = HSL / D;
  const WOTS_SIGN_LEN = R_LEN + 4 + L * N;
  const XMSS_SIGN_LEN = WOTS_SIGN_LEN + H_PRIME * N;
  const PORS_SIGN_LEN = R_LEN + (K + M_MAX) * N;
  const MAX_SF_SIZE = N + WOTS_SIGN_LEN + HSF * N;
  const SL_SIZE = N + PORS_SIGN_LEN + XMSS_SIGN_LEN * D;
  const MIN_SF_SIZE = N + WOTS_SIGN_LEN + N;
  const SEED_LEN = 3 * N; // 48
  const SK_LEN = 6 * N; // 96
  const PK_LEN = 2 * N; // 32
  const PORS_S = T - (1 << (B - 1));
  const C_PER_BLK = Math.floor(256 / B);
  const XOF_OFFSET_BITS = (Math.floor(((1 << B) * K + T - 1) / T) + MARGIN) * B + 16;
  const XOF_BLOCK_IDX = (XOF_OFFSET_BITS + 32 + 255) >>> 8;

  // --- WOTS+C ---
  function wotsPkGen(
    ctx: UxmssSha256Ctx,
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    keypair: number,
    sf: boolean,
    tmpPk: Uint8Array
  ): void {
    const hashType = sf ? UxmssAdrsType.SF_WOTS_HASH : UxmssAdrsType.SL_WOTS_HASH;
    const pkType = sf ? UxmssAdrsType.SF_WOTS_PK : UxmssAdrsType.SL_WOTS_PK;
    const prfType = sf ? UxmssAdrsType.SF_WOTS_PRF : UxmssAdrsType.SL_WOTS_PRF;
    const steps = W - 1;
    for (let i = 0; i < L; i++) {
      ctx.prfAndChainInto(tmpPk, i * N, adrs, prfType, hashType, keypair, i, steps);
    }
    uxSetTypeAndClear(adrs, pkType);
    uxSetKeyPair(adrs, keypair);
    ctx.twManyInto(out, outOff, adrs, tmpPk);
  }

  function wotsSign(
    ctx: UxmssSha256Ctx,
    sigOut: Uint8Array,
    sigOff: number,
    msg: Uint8Array,
    skPrf: Uint8Array,
    pkSeed: Uint8Array,
    pkRoot: Uint8Array,
    optRand: Uint8Array,
    adrs: Uint8Array,
    keypair: number,
    sf: boolean,
    isInternal: boolean
  ): void {
    const hashType = sf ? UxmssAdrsType.SF_WOTS_HASH : UxmssAdrsType.SL_WOTS_HASH;
    const prfType = sf ? UxmssAdrsType.SF_WOTS_PRF : UxmssAdrsType.SL_WOTS_PRF;
    const hMsgType = sf ? UxmssAdrsType.SF_H_MSG : UxmssAdrsType.SL_H_MSG;

    const r = uxPrfMsg(skPrf, pkSeed, optRand, msg);
    const digest = new Uint8Array(N);
    if (isInternal) {
      digest.set(msg.subarray(0, N));
    } else {
      uxSetTypeAndClear(adrs, hMsgType);
      ctx.hMsgInto(digest, 4, adrs, r, pkRoot, msg);
    }

    const digits = new Uint8Array(L);
    const ctr = ctx.wotsGrind(digest, adrs, keypair, sf, W, SWN, digits);

    sigOut.set(r, sigOff);
    writeWordBE(sigOut, sigOff + R_LEN, ctr);
    let off = sigOff + R_LEN + 4;
    for (let i = 0; i < L; i++) {
      ctx.prfAndChainInto(sigOut, off, adrs, prfType, hashType, keypair, i, digits[i]);
      off += N;
    }
    cleanBytes(r, digest, digits);
  }

  function wotsPkFromSig(
    ctx: UxmssSha256Ctx,
    out: Uint8Array,
    outOff: number,
    sig: Uint8Array,
    sigOff: number,
    msg: Uint8Array,
    pkRoot: Uint8Array,
    adrs: Uint8Array,
    keypair: number,
    sf: boolean,
    isInternal: boolean,
    tmpPk: Uint8Array
  ): boolean {
    const hashType = sf ? UxmssAdrsType.SF_WOTS_HASH : UxmssAdrsType.SL_WOTS_HASH;
    const pkType = sf ? UxmssAdrsType.SF_WOTS_PK : UxmssAdrsType.SL_WOTS_PK;
    const hMsgType = sf ? UxmssAdrsType.SF_H_MSG : UxmssAdrsType.SL_H_MSG;

    const r = sig.subarray(sigOff, sigOff + R_LEN);
    const ctr = readWordBE(sig, sigOff + R_LEN) >>> 0;

    const digest = new Uint8Array(N);
    if (isInternal) {
      digest.set(msg.subarray(0, N));
    } else {
      uxSetTypeAndClear(adrs, hMsgType);
      ctx.hMsgInto(digest, 4, adrs, r, pkRoot, msg);
    }

    const digits = new Uint8Array(L);
    if (!ctx.wotsDigest(digest, ctr, adrs, keypair, sf, W, SWN, digits)) return false;

    const toStep = W - 1;
    let off = sigOff + R_LEN + 4;
    for (let i = 0; i < L; i++) {
      uxSetTypeAndClear(adrs, hashType);
      uxSetKeyPair(adrs, keypair);
      uxSetChain(adrs, i);
      ctx.chainIterInto(tmpPk, i * N, sig, off, adrs, digits[i], toStep - digits[i]);
      off += N;
    }
    uxSetTypeAndClear(adrs, pkType);
    uxSetKeyPair(adrs, keypair);
    ctx.twManyInto(out, outOff, adrs, tmpPk);
    return true;
  }

  // --- UXMSS (Stateful Right-Skewed Tree) ---
  function uxmssTreehash(
    ctx: UxmssSha256Ctx,
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    targetLevel: number,
    tmpPk: Uint8Array
  ): void {
    const cur = new Uint8Array(N);
    const left = new Uint8Array(N);
    // Bottommost internal node at level = HSF - 1 has leaves (HSF, HSF + 1).
    wotsPkGen(ctx, left, 0, adrs, HSF, true, tmpPk);
    wotsPkGen(ctx, cur, 0, adrs, HSF + 1, true, tmpPk);
    uxSetTypeAndClear(adrs, UxmssAdrsType.SF_TREE);
    uxSetTreeHeight(adrs, 1);
    uxSetTreeIndex(adrs, 0);
    ctx.tw2Into(cur, 0, adrs, left, 0, cur, 0);

    for (let level = HSF - 2; level >= targetLevel; level--) {
      wotsPkGen(ctx, left, 0, adrs, level + 1, true, tmpPk);
      uxSetTypeAndClear(adrs, UxmssAdrsType.SF_TREE);
      uxSetTreeHeight(adrs, HSF - level);
      uxSetTreeIndex(adrs, 0);
      ctx.tw2Into(cur, 0, adrs, left, 0, cur, 0);
    }
    out.set(cur, outOff);
    cleanBytes(cur, left);
  }

  function uxmssAuthPath(
    ctx: UxmssSha256Ctx,
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    q: number,
    tmpPk: Uint8Array
  ): void {
    uxSetLayer(adrs, 0);
    uxSetTree(adrs, _0n);
    if (q <= HSF) {
      if (q === HSF) {
        wotsPkGen(ctx, out, outOff, adrs, HSF + 1, true, tmpPk);
      } else {
        uxmssTreehash(ctx, out, outOff, adrs, q, tmpPk);
      }
      for (let i = 1; i < q; i++) {
        wotsPkGen(ctx, out, outOff + i * N, adrs, q - i, true, tmpPk);
      }
    } else {
      for (let i = 0; i < HSF; i++) {
        wotsPkGen(ctx, out, outOff + i * N, adrs, HSF - i, true, tmpPk);
      }
    }
  }

  function uxmssPkFromSig(
    ctx: UxmssSha256Ctx,
    out: Uint8Array,
    wotsSig: Uint8Array,
    wotsOff: number,
    auth: Uint8Array,
    authOff: number,
    msg: Uint8Array,
    pkRoot: Uint8Array,
    adrs: Uint8Array,
    q: number,
    tmpPk: Uint8Array
  ): boolean {
    uxSetLayer(adrs, 0);
    uxSetTree(adrs, _0n);
    if (!wotsPkFromSig(ctx, out, 0, wotsSig, wotsOff, msg, pkRoot, adrs, q, true, false, tmpPk)) {
      return false;
    }
    uxSetTypeAndClear(adrs, UxmssAdrsType.SF_TREE);
    if (q <= HSF) {
      uxSetTreeHeight(adrs, HSF - (q - 1));
      uxSetTreeIndex(adrs, 0);
      ctx.tw2Into(out, 0, adrs, out, 0, auth, authOff);
      for (let i = 1; i < q; i++) {
        uxSetTreeHeight(adrs, HSF - (q - 1 - i));
        uxSetTreeIndex(adrs, 0);
        ctx.tw2Into(out, 0, adrs, auth, authOff + i * N, out, 0);
      }
    } else {
      for (let i = 0; i < HSF; i++) {
        uxSetTreeHeight(adrs, i + 1);
        uxSetTreeIndex(adrs, 0);
        ctx.tw2Into(out, 0, adrs, auth, authOff + i * N, out, 0);
      }
    }
    return true;
  }

  // --- XMSS (Balanced Stateless Hypertree Layers) ---
  function xmssTree(
    ctx: UxmssSha256Ctx,
    rootOut: Uint8Array,
    rootOff: number,
    adrs: Uint8Array,
    leafIdx = -1,
    authOut: Uint8Array | null = null,
    authOff = 0
  ): void {
    const leaves = 1 << H_PRIME;
    const stack = new Uint8Array((H_PRIME + 1) * N);
    const tmpPk = new Uint8Array(L * N);
    const node = new Uint8Array(N);
    for (let i = 0; i < leaves; i++) {
      wotsPkGen(ctx, node, 0, adrs, i, false, tmpPk);
      let h = 0;
      let pos = i;
      while (true) {
        if (authOut !== null && pos === ((leafIdx >>> h) ^ 1)) {
          authOut.set(node, authOff + h * N);
        }
        if (h === H_PRIME) {
          rootOut.set(node, rootOff);
          break;
        }
        if ((pos & 1) === 0) {
          stack.set(node, h * N);
          break;
        }
        const parentIdx = pos >>> 1;
        uxSetTypeAndClear(adrs, UxmssAdrsType.SL_TREE);
        uxSetTreeHeight(adrs, h + 1);
        uxSetTreeIndex(adrs, parentIdx);
        ctx.tw2Into(node, 0, adrs, stack, h * N, node, 0);
        h++;
        pos = parentIdx;
      }
    }
    cleanBytes(stack, tmpPk, node);
  }

  function xmssPkFromSig(
    ctx: UxmssSha256Ctx,
    out: Uint8Array,
    sig: Uint8Array,
    sigOff: number,
    msg: Uint8Array,
    pkRoot: Uint8Array,
    adrs: Uint8Array,
    idx: number,
    tmpPk: Uint8Array
  ): boolean {
    if (!wotsPkFromSig(ctx, out, 0, sig, sigOff, msg, pkRoot, adrs, idx, false, true, tmpPk)) {
      return false;
    }
    const authBase = sigOff + WOTS_SIGN_LEN;
    let cur = idx;
    for (let i = 0; i < H_PRIME; i++) {
      uxSetTypeAndClear(adrs, UxmssAdrsType.SL_TREE);
      uxSetTreeHeight(adrs, i + 1);
      uxSetTreeIndex(adrs, cur >>> 1);
      const sibOff = authBase + i * N;
      if ((cur & 1) === 0) {
        ctx.tw2Into(out, 0, adrs, out, 0, sig, sibOff);
      } else {
        ctx.tw2Into(out, 0, adrs, sig, sibOff, out, 0);
      }
      cur >>>= 1;
    }
    return true;
  }

  // --- PORS+FP (Stateless Few-Time Signature with Octopus Forced Pruning) ---
  function sortIndicesAsc(arr: Uint32Array): void {
    // Insertion sort for small K (K = 6 or 11): zero allocations, very fast.
    for (let i = 1; i < K; i++) {
      const v = arr[i];
      let j = i - 1;
      while (j >= 0 && arr[j] > v) {
        arr[j + 1] = arr[j];
        j--;
      }
      arr[j + 1] = v;
    }
  }

  function porsMsgToIndices(
    ctx: UxmssSha256Ctx,
    digest32: Uint8Array,
    adrs: Uint8Array,
    indicesOut: Uint32Array,
    xofOut: Uint8Array | null
  ): void {
    const xofS = new Int32Array(8);
    ctx.preparePorsXof(xofS, adrs, digest32);
    let count = 0;
    for (let blk = 0; blk <= 0xffffffff; blk++) {
      const S = ctx.porsXofBlock(xofS, blk);
      if (xofOut !== null && blk < XOF_BLOCK_IDX) {
        writeWordsBE(xofOut, blk * 32, S, 8);
      }
      for (let i = 0; i < C_PER_BLK && count < K; i++) {
        const cand = extractBitsFromWords(S, i * B, B);
        if (cand < T) {
          let dup = false;
          for (let j = 0; j < count; j++) {
            if (indicesOut[j] === cand) {
              dup = true;
              break;
            }
          }
          if (!dup) indicesOut[count++] = cand;
        }
      }
      if (count === K && (xofOut === null || blk >= XOF_BLOCK_IDX - 1)) {
        sortIndicesAsc(indicesOut);
        return;
      }
    }
    throw new Error('SHRINCS: unable to extract PORS+FP indices');
  }

  /**
   * Octopus authentication node selector.
   * When `aLvls` and `aIdxs` are provided, records each `(lvl, idx)` pair; returns `-1` if `|A| > M_MAX`.
   */
  function porsOctopus(
    indices: Uint32Array,
    bufI: Uint32Array,
    bufP: Uint32Array,
    bufNext: Uint32Array,
    aLvls: Uint32Array | null,
    aIdxs: Uint32Array | null
  ): number {
    let iLen = 0;
    let pLen = 0;
    const twoS = 2 * PORS_S;
    for (let j = 0; j < K; j++) {
      const idx = indices[j];
      if (idx < twoS) bufI[iLen++] = idx;
      else bufP[pLen++] = idx - PORS_S;
    }

    let aLen = 0;
    for (let lvl = 0; lvl < B; lvl++) {
      let nextLen = 0;
      let i = 0;
      while (i < iLen) {
        const idx = bufI[i];
        const sib = idx ^ 1;
        if (i + 1 < iLen && bufI[i + 1] === sib) {
          i += 2;
        } else {
          if (aLen === M_MAX) return -1;
          if (aLvls !== null && aIdxs !== null) {
            aLvls[aLen] = lvl;
            aIdxs[aLen] = sib;
          }
          aLen++;
          i++;
        }
        bufNext[nextLen++] = idx >>> 1;
      }
      // Next level's I = next_P || P (only level 0 merges P at level 1).
      for (let j = 0; j < nextLen; j++) bufI[j] = bufNext[j];
      for (let j = 0; j < pLen; j++) bufI[nextLen + j] = bufP[j];
      iLen = nextLen + pLen;
      pLen = 0;
      if (iLen === 1 && bufI[0] === 0) break;
    }
    return aLen;
  }

  /**
   * Zero-allocation PORS+FP forced-pruning grinder: searches `ctr = 0..2^32-1` for `R` such that
   * `|porsOctopus(indices)| <= M_MAX`, using precomputed HMAC-SHA-256 and `H_msg_pors` midstates.
   */
  function porsGrind(
    ctx: UxmssSha256Ctx,
    msg: Uint8Array,
    skPrf: Uint8Array,
    pkSeed: Uint8Array,
    pkRoot: Uint8Array,
    optRand: Uint8Array,
    adrs: Uint8Array,
    indicesOut: Uint32Array,
    digestOut: Uint8Array,
    rOut: Uint8Array
  ): void {
    // Precompute HMAC-SHA-256(SK.prf, ...) inner and outer block midstates.
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    ipad.fill(0x36);
    opad.fill(0x5c);
    for (let i = 0; i < N; i++) {
      ipad[i] ^= skPrf[i];
      opad[i] ^= skPrf[i];
    }
    const W = new Int32Array(16);
    const hmacInInit = new Int32Array(SHA256_IV);
    for (let i = 0; i < 16; i++) W[i] = readWordBE(ipad, i * 4);
    sha256Compress(hmacInInit, W);
    const hmacOutInit = new Int32Array(SHA256_IV);
    for (let i = 0; i < 16; i++) W[i] = readWordBE(opad, i * 4);
    sha256Compress(hmacOutInit, W);

    // Pre-build HMAC inner payload: PK.seed(16) || opt_rand(16) || ctr(4) || msg
    const hmacPrefix = new Uint8Array(36);
    hmacPrefix.set(pkSeed, 0);
    hmacPrefix.set(optRand, 16);

    // Precompute SL_H_MSG address words.
    uxSetTypeAndClear(adrs, UxmssAdrsType.SL_H_MSG);
    const slHMsgAdrsW = new Int32Array(8);
    for (let i = 0; i < 8; i++) slHMsgAdrsW[i] = readWordBE(adrs, i * 4);

    // Precompute PORS_XOF address words (same layer=0, tree=0).
    const xofAdrsW = new Int32Array(8);
    for (let i = 0; i < 4; i++) xofAdrsW[i] = slHMsgAdrsW[i];
    xofAdrsW[4] = UxmssAdrsType.PORS_XOF;

    const initS = ctx.getInitS();
    const S = new Int32Array(8);
    const hmsgMidS = new Int32Array(8);
    const xofS = new Int32Array(8);
    const blk = new Uint8Array(64);
    const bufI = new Uint32Array(K);
    const bufP = new Uint32Array(K);
    const bufNext = new Uint32Array(K);

    // Pre-build outer HMAC constant padding words (W[8..15]).
    const outerW = new Int32Array(16);
    outerW[8] = 0x80000000 | 0;
    outerW[15] = 768; // (64 + 32) * 8

    try {
      for (let ctr = 0; ctr <= 0xffffffff; ctr++) {
        // 1. R = HMAC-SHA-256(SK.prf, PK.seed || opt_rand || be32(ctr) || msg)
        writeWordBE(hmacPrefix, 32, ctr);
        sha256FinalizeFromMidstate(S, hmacInInit, W, blk, 64, hmacPrefix, msg);
        for (let i = 0; i < 8; i++) outerW[i] = S[i];
        copyState8(S, hmacOutInit);
        sha256Compress(S, outerW);
        // S[0..7] now holds R (32 bytes)!

        // 2. digest = SHA-256(PK.seed* || ADRS(SL_H_MSG) || R(32) || PK.root(16) || msg)
        for (let i = 0; i < 8; i++) W[i] = slHMsgAdrsW[i];
        for (let i = 0; i < 8; i++) W[8 + i] = S[i];
        copyState8(hmsgMidS, initS);
        sha256Compress(hmsgMidS, W);
        // Save R words in outerW[0..7] while finalizing digest into S.
        for (let i = 0; i < 8; i++) outerW[i] = W[8 + i];
        sha256FinalizeFromMidstate(S, hmsgMidS, W, blk, 128, pkRoot, msg);
        // S[0..7] now holds digest (32 bytes)!

        // 3. PORS XOF midstate: PK.seed* || ADRS(PORS_XOF) || digest(32)
        for (let i = 0; i < 8; i++) W[i] = xofAdrsW[i];
        for (let i = 0; i < 8; i++) W[8 + i] = S[i];
        copyState8(xofS, initS);
        sha256Compress(xofS, W);
        // Save digest words in hmsgMidS[0..7].
        copyState8(hmsgMidS, S);

        // 4. Extract K distinct indices < T from XOF blocks.
        let count = 0;
        for (let bIdx = 0; count < K; bIdx++) {
          const xS = ctx.porsXofBlock(xofS, bIdx);
          for (let i = 0; i < C_PER_BLK && count < K; i++) {
            const cand = extractBitsFromWords(xS, i * B, B);
            if (cand < T) {
              let dup = false;
              for (let j = 0; j < count; j++) {
                if (indicesOut[j] === cand) {
                  dup = true;
                  break;
                }
              }
              if (!dup) indicesOut[count++] = cand;
            }
          }
        }
        sortIndicesAsc(indicesOut);

        // 5. Check forced-pruning condition |A| <= M_MAX.
        if (porsOctopus(indicesOut, bufI, bufP, bufNext, null, null) >= 0) {
          writeWordsBE(rOut, 0, outerW, 8);
          writeWordsBE(digestOut, 0, hmsgMidS, 8);
          return;
        }
      }
      throw new Error('SHRINCS: unable to find valid PORS+FP grinding counter');
    } finally {
      cleanBytes(ipad, opad, hmacPrefix, blk);
      hmacInInit.fill(0);
      hmacOutInit.fill(0);
      outerW.fill(0);
    }
  }

  /**
   * Iterative PORS+FP subtree hash (zero recursion, zero per-node allocations).
   * At height 1, the left-filled T-leaf tree is a perfect binary tree of `2^(B-1)` nodes:
   * height-1 node `j < s` is `PORS_TREE(1, j, leaf(2j) || leaf(2j+1))`, while `j >= s` is `leaf(s + j)`.
   */
  function porsTreehashInto(
    ctx: UxmssSha256Ctx,
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    targetHeight: number,
    idx: number,
    stack: Uint8Array,
    leftLeaf: Uint8Array,
    rightLeaf: Uint8Array
  ): void {
    if (targetHeight === 0) {
      ctx.porsLeafInto(out, outOff, adrs, idx);
      return;
    }
    if (targetHeight === 1 && idx >= PORS_S) {
      ctx.porsLeafInto(out, outOff, adrs, PORS_S + idx);
      return;
    }

    const start1 = idx << (targetHeight - 1);
    const end1 = (idx + 1) << (targetHeight - 1);
    const node = rightLeaf; // reuse scratch buffer
    for (let j = start1; j < end1; j++) {
      if (j < PORS_S) {
        ctx.porsLeafInto(leftLeaf, 0, adrs, 2 * j);
        ctx.porsLeafInto(rightLeaf, 0, adrs, 2 * j + 1);
        uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_TREE);
        uxSetTreeHeight(adrs, 1);
        uxSetTreeIndex(adrs, j);
        ctx.tw2Into(node, 0, adrs, leftLeaf, 0, rightLeaf, 0);
      } else {
        ctx.porsLeafInto(node, 0, adrs, PORS_S + j);
      }
      let h = 1;
      let pos = j;
      while (true) {
        if (h === targetHeight) {
          out.set(node, outOff);
          break;
        }
        if ((pos & 1) === 0) {
          stack.set(node, h * N);
          break;
        }
        const parentIdx = pos >>> 1;
        uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_TREE);
        uxSetTreeHeight(adrs, h + 1);
        uxSetTreeIndex(adrs, parentIdx);
        ctx.tw2Into(node, 0, adrs, stack, h * N, node, 0);
        h++;
        pos = parentIdx;
      }
    }
  }

  function porsPkFromSig(
    ctx: UxmssSha256Ctx,
    pkOut: Uint8Array,
    porsSig: Uint8Array,
    porsSigOff: number,
    indices: Uint32Array,
    adrs: Uint8Array
  ): void {
    const twoS = 2 * PORS_S;
    const iIdxs = new Uint32Array(K);
    const iVals = new Uint8Array(K * N);
    const pIdxs = new Uint32Array(K);
    const pVals = new Uint8Array(K * N);
    let iLen = 0;
    let pLen = 0;

    let off = porsSigOff + R_LEN;
    const tmpVal = new Uint8Array(N);
    for (let i = 0; i < K; i++) {
      uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_HASH);
      uxSetTreeHeight(adrs, 0);
      uxSetTreeIndex(adrs, indices[i]);
      ctx.tw1Into(tmpVal, 0, adrs, porsSig, off);
      off += N;
      if (indices[i] < twoS) {
        iIdxs[iLen] = indices[i];
        iVals.set(tmpVal, iLen * N);
        iLen++;
      } else {
        pIdxs[pLen] = indices[i] - PORS_S;
        pVals.set(tmpVal, pLen * N);
        pLen++;
      }
    }

    const nextIdxs = new Uint32Array(K);
    const nextVals = new Uint8Array(K * N);
    const paired = new Uint8Array(K);

    for (let curLvl = 0; curLvl < B; curLvl++) {
      paired.fill(0, 0, iLen);
      for (let i = 0; i < iLen; i++) {
        if (i + 1 < iLen && iIdxs[i + 1] === (iIdxs[i] ^ 1)) {
          paired[i] = 1;
          paired[i + 1] = 1;
        }
      }
      let nextLen = 0;
      for (let i = 0; i < iLen; i++) {
        const idx = iIdxs[i];
        if (paired[i] && (idx & 1) === 0) continue;
        uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_TREE);
        uxSetTreeHeight(adrs, curLvl + 1);
        uxSetTreeIndex(adrs, idx >>> 1);
        if (paired[i]) {
          ctx.tw2Into(nextVals, nextLen * N, adrs, iVals, (i - 1) * N, iVals, i * N);
        } else {
          if ((idx & 1) === 0) {
            ctx.tw2Into(nextVals, nextLen * N, adrs, iVals, i * N, porsSig, off);
          } else {
            ctx.tw2Into(nextVals, nextLen * N, adrs, porsSig, off, iVals, i * N);
          }
          off += N;
        }
        nextIdxs[nextLen++] = idx >>> 1;
      }
      for (let j = 0; j < nextLen; j++) {
        iIdxs[j] = nextIdxs[j];
        iVals.set(nextVals.subarray(j * N, (j + 1) * N), j * N);
      }
      for (let j = 0; j < pLen; j++) {
        iIdxs[nextLen + j] = pIdxs[j];
        iVals.set(pVals.subarray(j * N, (j + 1) * N), (nextLen + j) * N);
      }
      iLen = nextLen + pLen;
      pLen = 0;
      if (iLen === 1 && iIdxs[0] === 0) break;
    }

    uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_PK);
    ctx.tw1Into(pkOut, 0, adrs, iVals, 0);
    cleanBytes(iVals, pVals, nextVals, tmpVal);
  }

  function parseHtIdx(xofOut: Uint8Array): { treeIdx: Uint32Array; leafIdx: Uint32Array } {
    let idx = extractBitsBE(xofOut, XOF_OFFSET_BITS, HSL);
    const treeIdx = new Uint32Array(D);
    const leafIdx = new Uint32Array(D);
    const leafMask = (1 << H_PRIME) - 1;
    for (let layer = 0; layer < D; layer++) {
      leafIdx[layer] = idx & leafMask;
      idx >>>= H_PRIME;
      treeIdx[layer] = idx;
    }
    return { treeIdx, leafIdx };
  }

  function deriveFromSeed(
    seed: Uint8Array,
    stateValid: boolean
  ): {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
    state: ShrincsUxmssState;
  } {
    const skSeed = seed.subarray(0, N);
    const skPrf = seed.subarray(N, 2 * N);
    const pkSeed = seed.subarray(2 * N, 3 * N);
    const ctx = new UxmssSha256Ctx(pkSeed, skSeed);
    const adrs = new Uint8Array(32);
    const tmpPk = new Uint8Array(L * N);
    const pkSf = new Uint8Array(N);
    const pkSl = new Uint8Array(N);
    const pkRoot = new Uint8Array(N);

    try {
      uxSetLayer(adrs, 0);
      uxSetTree(adrs, _0n);
      uxmssTreehash(ctx, pkSf, 0, adrs, 0, tmpPk);

      uxSetLayer(adrs, D - 1);
      uxSetTree(adrs, _0n);
      xmssTree(ctx, pkSl, 0, adrs);

      uxSetLayer(adrs, 0);
      uxSetTree(adrs, _0n);
      uxSetTypeAndClear(adrs, UxmssAdrsType.ROOT);
      ctx.tw2Into(pkRoot, 0, adrs, pkSf, 0, pkSl, 0);

      const secretKey = new Uint8Array(SK_LEN);
      secretKey.set(skSeed, 0);
      secretKey.set(skPrf, N);
      secretKey.set(pkSeed, 2 * N);
      secretKey.set(pkSf, 3 * N);
      secretKey.set(pkSl, 4 * N);
      secretKey.set(pkRoot, 5 * N);

      const publicKey = new Uint8Array(PK_LEN);
      publicKey.set(pkSeed, 0);
      publicKey.set(pkRoot, N);

      return { secretKey, publicKey, state: { q: 0, valid: stateValid } };
    } finally {
      ctx.clean();
      cleanBytes(tmpPk, pkSf, pkSl, pkRoot);
    }
  }

  function signStatefulWithQ(
    message: Uint8Array,
    secretKey: Uint8Array,
    q: number,
    extraEntropy?: Uint8Array | false
  ): Uint8Array<ArrayBuffer> {
    if (!Number.isInteger(q) || q < 1 || q > HSF + 1) {
      throw new RangeError(`SHRINCS: stateful index q=${q} must be in [1, ${HSF + 1}]`);
    }
    const skSeed = secretKey.subarray(0, N);
    const skPrf = secretKey.subarray(N, 2 * N);
    const pkSeed = secretKey.subarray(2 * N, 3 * N);
    const pkSl = secretKey.subarray(4 * N, 5 * N);
    const pkRoot = secretKey.subarray(5 * N, 6 * N);

    const ownRand = extraEntropy === undefined;
    const optRand =
      extraEntropy === false
        ? pkSeed
        : ownRand
          ? randomBytes(N)
          : abytes(extraEntropy, N, 'opts.extraEntropy');

    const ctx = new UxmssSha256Ctx(pkSeed, skSeed);
    const adrs = new Uint8Array(32);
    const tmpPk = new Uint8Array(L * N);
    try {
      const authNodes = q > HSF ? HSF : q;
      const sig = new Uint8Array(N + WOTS_SIGN_LEN + authNodes * N);
      sig.set(pkSl, 0);
      uxSetLayer(adrs, 0);
      uxSetTree(adrs, _0n);
      wotsSign(ctx, sig, N, message, skPrf, pkSeed, pkRoot, optRand, adrs, q, true, false);
      uxmssAuthPath(ctx, sig, N + WOTS_SIGN_LEN, adrs, q, tmpPk);
      return sig;
    } finally {
      ctx.clean();
      cleanBytes(tmpPk);
      if (ownRand) cleanBytes(optRand);
    }
  }

  function signStatelessImpl(
    message: Uint8Array,
    secretKey: Uint8Array,
    extraEntropy?: Uint8Array | false
  ): Uint8Array<ArrayBuffer> {
    const skSeed = secretKey.subarray(0, N);
    const skPrf = secretKey.subarray(N, 2 * N);
    const pkSeed = secretKey.subarray(2 * N, 3 * N);
    const pkSf = secretKey.subarray(3 * N, 4 * N);
    const pkRoot = secretKey.subarray(5 * N, 6 * N);

    const ownRand = extraEntropy === undefined;
    const optRand =
      extraEntropy === false
        ? pkSeed
        : ownRand
          ? randomBytes(N)
          : abytes(extraEntropy, N, 'opts.extraEntropy');

    const ctx = new UxmssSha256Ctx(pkSeed, skSeed);
    const adrs = new Uint8Array(32);
    const indices = new Uint32Array(K);
    const digest = new Uint8Array(32);
    const r = new Uint8Array(R_LEN);
    const xofOut = new Uint8Array(XOF_BLOCK_IDX * 32);
    const bufI = new Uint32Array(K);
    const bufP = new Uint32Array(K);
    const bufNext = new Uint32Array(K);
    const aLvls = new Uint32Array(M_MAX);
    const aIdxs = new Uint32Array(M_MAX);
    const porsStack = new Uint8Array((B + 1) * N);
    const leftLeaf = new Uint8Array(N);
    const rightLeaf = new Uint8Array(N);
    const curMsg = new Uint8Array(N);
    const nextRoot = new Uint8Array(N);

    try {
      uxSetLayer(adrs, 0);
      uxSetTree(adrs, _0n);
      porsGrind(ctx, message, skPrf, pkSeed, pkRoot, optRand, adrs, indices, digest, r);
      porsMsgToIndices(ctx, digest, adrs, indices, xofOut);
      const { treeIdx, leafIdx } = parseHtIdx(xofOut);

      // Bind PORS leaves and auth path to the selected bottom-layer hypertree leaf address
      // (pors_pk_from_sig uses the exact same address, keeping full verifier interoperability).
      const porsTreeAddr = (BigInt(treeIdx[0]) << BigInt(H_PRIME)) | BigInt(leafIdx[0]);
      uxSetLayer(adrs, 0);
      uxSetTree(adrs, porsTreeAddr);

      const sig = new Uint8Array(SL_SIZE);
      sig.set(pkSf, 0);
      const porsOff = N;
      sig.set(r, porsOff);

      let off = porsOff + R_LEN;
      for (let i = 0; i < K; i++) {
        uxSetTypeAndClear(adrs, UxmssAdrsType.PORS_PRF);
        uxSetTreeIndex(adrs, indices[i]);
        ctx.prfInto(sig, off, adrs);
        off += N;
      }

      const aLen = porsOctopus(indices, bufI, bufP, bufNext, aLvls, aIdxs);
      for (let i = 0; i < aLen; i++) {
        porsTreehashInto(ctx, sig, off, adrs, aLvls[i], aIdxs[i], porsStack, leftLeaf, rightLeaf);
        off += N;
      }
      // Remaining padding bytes up to M_MAX are already zeroed in `sig`.

      uxSetLayer(adrs, 0);
      uxSetTree(adrs, porsTreeAddr);
      porsPkFromSig(ctx, curMsg, sig, porsOff, indices, adrs);

      let htOff = N + PORS_SIGN_LEN;
      for (let layer = 0; layer < D; layer++) {
        uxSetLayer(adrs, layer);
        uxSetTree(adrs, BigInt(treeIdx[layer]));
        wotsSign(
          ctx,
          sig,
          htOff,
          curMsg,
          skPrf,
          pkSeed,
          pkRoot,
          optRand,
          adrs,
          leafIdx[layer],
          false,
          true
        );
        xmssTree(ctx, nextRoot, 0, adrs, leafIdx[layer], sig, htOff + WOTS_SIGN_LEN);
        curMsg.set(nextRoot);
        htOff += XMSS_SIGN_LEN;
      }
      return sig;
    } finally {
      ctx.clean();
      cleanBytes(digest, r, xofOut, porsStack, leftLeaf, rightLeaf, curMsg, nextRoot);
      if (ownRand) cleanBytes(optRand);
    }
  }

  function verifyStatefulImpl(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array
  ): boolean {
    if (signature.length < MIN_SF_SIZE || signature.length > MAX_SF_SIZE) return false;
    const authLen = signature.length - N - WOTS_SIGN_LEN;
    if (authLen % N !== 0) return false;
    const qRaw = authLen / N;
    if (qRaw < 1 || qRaw > HSF) return false;

    const pkSeed = publicKey.subarray(0, N);
    const pkRoot = publicKey.subarray(N, PK_LEN);
    const pkSl = signature.subarray(0, N);

    const ctx = new UxmssSha256Ctx(pkSeed);
    const adrs = new Uint8Array(32);
    const tmpPk = new Uint8Array(L * N);
    const sfRoot = new Uint8Array(N);
    const computedRoot = new Uint8Array(N);

    try {
      const candidates = qRaw < HSF ? [qRaw] : [HSF, HSF + 1];
      for (const q of candidates) {
        adrs.fill(0);
        if (
          !uxmssPkFromSig(
            ctx,
            sfRoot,
            signature,
            N,
            signature,
            N + WOTS_SIGN_LEN,
            message,
            pkRoot,
            adrs,
            q,
            tmpPk
          )
        ) {
          continue;
        }
        uxSetLayer(adrs, 0);
        uxSetTree(adrs, _0n);
        uxSetTypeAndClear(adrs, UxmssAdrsType.ROOT);
        ctx.tw2Into(computedRoot, 0, adrs, sfRoot, 0, pkSl, 0);
        if (equalBytes(computedRoot, pkRoot)) return true;
      }
      return false;
    } finally {
      ctx.clean();
      cleanBytes(tmpPk, sfRoot, computedRoot);
    }
  }

  function verifyStatelessImpl(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array
  ): boolean {
    if (signature.length !== SL_SIZE) return false;
    const pkSeed = publicKey.subarray(0, N);
    const pkRoot = publicKey.subarray(N, PK_LEN);
    const pkSf = signature.subarray(0, N);
    const porsOff = N;
    const r = signature.subarray(porsOff, porsOff + R_LEN);

    const ctx = new UxmssSha256Ctx(pkSeed);
    const adrs = new Uint8Array(32);
    const digest = new Uint8Array(32);
    const indices = new Uint32Array(K);
    const xofOut = new Uint8Array(XOF_BLOCK_IDX * 32);
    const bufI = new Uint32Array(K);
    const bufP = new Uint32Array(K);
    const bufNext = new Uint32Array(K);
    const curMsg = new Uint8Array(N);
    const tmpPk = new Uint8Array(L * N);
    const computedRoot = new Uint8Array(N);

    try {
      uxSetTypeAndClear(adrs, UxmssAdrsType.SL_H_MSG);
      ctx.hMsgInto(digest, 8, adrs, r, pkRoot, message);
      porsMsgToIndices(ctx, digest, adrs, indices, xofOut);

      const aLen = porsOctopus(indices, bufI, bufP, bufNext, null, null);
      if (aLen < 0) return false;

      // Enforce zero-padding on unused Octopus slots (m_max - |A| trailing nodes).
      const padStart = porsOff + R_LEN + (K + aLen) * N;
      const padEnd = porsOff + PORS_SIGN_LEN;
      let padOr = 0;
      for (let i = padStart; i < padEnd; i++) padOr |= signature[i];
      if (padOr !== 0) return false;

      const { treeIdx, leafIdx } = parseHtIdx(xofOut);
      const porsTreeAddr = (BigInt(treeIdx[0]) << BigInt(H_PRIME)) | BigInt(leafIdx[0]);
      uxSetLayer(adrs, 0);
      uxSetTree(adrs, porsTreeAddr);
      porsPkFromSig(ctx, curMsg, signature, porsOff, indices, adrs);

      let htOff = N + PORS_SIGN_LEN;
      for (let layer = 0; layer < D; layer++) {
        uxSetLayer(adrs, layer);
        uxSetTree(adrs, BigInt(treeIdx[layer]));
        if (
          !xmssPkFromSig(ctx, curMsg, signature, htOff, curMsg, pkRoot, adrs, leafIdx[layer], tmpPk)
        ) {
          return false;
        }
        htOff += XMSS_SIGN_LEN;
      }

      uxSetLayer(adrs, 0);
      uxSetTree(adrs, _0n);
      uxSetTypeAndClear(adrs, UxmssAdrsType.ROOT);
      ctx.tw2Into(computedRoot, 0, adrs, pkSf, 0, curMsg, 0);
      return equalBytes(computedRoot, pkRoot);
    } finally {
      ctx.clean();
      cleanBytes(digest, xofOut, curMsg, tmpPk, computedRoot);
    }
  }

  return Object.freeze({
    info: Object.freeze({ type: 'shrincs-uxmss' as const, variant: params.name }),
    params: Object.freeze({ ...params }),
    lengths: Object.freeze({
      seed: SEED_LEN,
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      signatureMin: MIN_SF_SIZE,
      signatureStatefulMax: MAX_SF_SIZE,
      signatureStateless: SL_SIZE,
      signatureMax: SL_SIZE,
      maxStatefulSignatures: HSF + 1,
      signRand: N,
    }),

    keygen(seed?: Uint8Array) {
      const ownSeed = seed === undefined;
      const s = ownSeed ? randomBytes(SEED_LEN) : abytes(seed, SEED_LEN, 'seed');
      try {
        return deriveFromSeed(s, true);
      } finally {
        if (ownSeed) cleanBytes(s);
      }
    },

    restore(seed: Uint8Array) {
      abytes(seed, SEED_LEN, 'seed');
      return deriveFromSeed(seed, false);
    },

    getPublicKey(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
      abytes(secretKey, SK_LEN, 'secretKey');
      const pk = new Uint8Array(PK_LEN);
      pk.set(secretKey.subarray(2 * N, 3 * N), 0);
      pk.set(secretKey.subarray(5 * N, 6 * N), N);
      return pk;
    },

    signStateful(
      message: Uint8Array,
      secretKey: Uint8Array,
      state: ShrincsUxmssState,
      opts: ShrincsUxmssSignOpts = {}
    ): { signature: Uint8Array<ArrayBuffer>; state: ShrincsUxmssState } {
      abytes(message, undefined, 'message');
      abytes(secretKey, SK_LEN, 'secretKey');
      const cleanOpts = checkOptKeys(opts, UXMSS_SIGN_OPT_KEYS);
      if (state === null || typeof state !== 'object') {
        throw new TypeError('SHRINCS: state must be an object');
      }
      if (!state.valid) {
        throw new Error('SHRINCS: stateful signing disabled (invalid or restored state)');
      }
      if (!Number.isInteger(state.q) || state.q < 0) {
        throw new RangeError('SHRINCS: state.q must be a non-negative integer');
      }
      const nextQ = state.q + 1;
      if (nextQ > HSF + 1) {
        throw new RangeError(`SHRINCS: stateful signature budget exhausted (max ${HSF + 1})`);
      }
      const signature = signStatefulWithQ(message, secretKey, nextQ, cleanOpts.extraEntropy);
      return { signature, state: { q: nextQ, valid: true } };
    },

    signStateless(
      message: Uint8Array,
      secretKey: Uint8Array,
      opts: ShrincsUxmssSignOpts = {}
    ): Uint8Array<ArrayBuffer> {
      abytes(message, undefined, 'message');
      abytes(secretKey, SK_LEN, 'secretKey');
      const cleanOpts = checkOptKeys(opts, UXMSS_SIGN_OPT_KEYS);
      return signStatelessImpl(message, secretKey, cleanOpts.extraEntropy);
    },

    sign(
      message: Uint8Array,
      secretKey: Uint8Array,
      opts: ShrincsUxmssUnifiedSignOpts = {}
    ): Uint8Array<ArrayBuffer> {
      abytes(message, undefined, 'message');
      abytes(secretKey, SK_LEN, 'secretKey');
      const cleanOpts = checkOptKeys(opts, UXMSS_UNIFIED_SIGN_OPT_KEYS);
      if (cleanOpts.state !== undefined && cleanOpts.q !== undefined) {
        throw new TypeError('SHRINCS: specify either opts.state or opts.q, not both');
      }
      if (cleanOpts.q !== undefined) {
        return signStatefulWithQ(message, secretKey, cleanOpts.q, cleanOpts.extraEntropy);
      }
      if (cleanOpts.state !== undefined) {
        const st = cleanOpts.state;
        if (st.valid && Number.isInteger(st.q) && st.q >= 0 && st.q < HSF + 1) {
          return signStatefulWithQ(message, secretKey, st.q + 1, cleanOpts.extraEntropy);
        }
      }
      return signStatelessImpl(message, secretKey, cleanOpts.extraEntropy);
    },

    verifyStateful(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
      abytes(signature, undefined, 'signature');
      abytes(message, undefined, 'message');
      abytes(publicKey, PK_LEN, 'publicKey');
      return verifyStatefulImpl(signature, message, publicKey);
    },

    verifyStateless(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
      abytes(signature, undefined, 'signature');
      abytes(message, undefined, 'message');
      abytes(publicKey, PK_LEN, 'publicKey');
      return verifyStatelessImpl(signature, message, publicKey);
    },

    verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
      abytes(signature, undefined, 'signature');
      abytes(message, undefined, 'message');
      abytes(publicKey, PK_LEN, 'publicKey');
      if (signature.length <= MAX_SF_SIZE) {
        return verifyStatefulImpl(signature, message, publicKey);
      }
      return verifyStatelessImpl(signature, message, publicKey);
    },
  });
}

/**
 * SHRINCS-B (UXMSS): Compact Bitcoin profile (`w=256, l=16, S_wn=2040, hsf=141, hsl=24, d=2`).
 * 32 B public key, 324 B stateful signature at `q=1` (+16 B/reuse), 2,568 B stateless fallback.
 */
export const shrincs_b: ShrincsUxmssSigner = /* @__PURE__ */ (() =>
  createShrincsUxmss(UXMSS_PARAMS.B))();

/**
 * SHRINCS-L (UXMSS): Low-verification-cost profile (`w=4, l=64, S_wn=140, hsf=189, hsl=24, d=2`).
 * 32 B public key, 1,092 B stateful signature at `q=1` (+16 B/reuse), 4,104 B stateless fallback.
 */
export const shrincs_l: ShrincsUxmssSigner = /* @__PURE__ */ (() =>
  createShrincsUxmss(UXMSS_PARAMS.L))();

/**
 * SHRINCS-B32 (UXMSS): `2^32` stateless signature budget profile
 * (`w=256, l=16, S_wn=2040, hsf=210, hsl=32, d=4, t=109571, b=17, k=11, m_max=111`).
 * 32 B public key, 324 B stateful signature at `q=1`, 3,680 B stateless fallback.
 */
export const shrincs_b32: ShrincsUxmssSigner = /* @__PURE__ */ (() =>
  createShrincsUxmss(UXMSS_PARAMS.B32))();
