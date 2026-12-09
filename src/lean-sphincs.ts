/**
 * leanSPHINCS: Stateless hash-based signature scheme designed for Ethereum with a
 * Lean 4 formal security proof (160-bit SUF-CMA in the random permutation model,
 * parameter set `leanSPHINCS:160-v1`).
 *
 * Construction:
 * - Hash primitive: Keccak-256 and SHAKE256 over Keccak-f[1600], truncated to `n = 20` bytes
 * - FORS: `k = 17` trees of height `a = 10`
 * - Hypertree: 3 layers of heights `5, 5, 20` (bottom first; total `h = 30`)
 * - WOTS+C: `v = 40` chains of length `w = 16`, digit sum `T = 375`
 * - Sizes: 32 B seed, 40 B public key, 40 B message, 6,772 B signature
 *
 * Two pruning profiles are exported (verification is profile-independent):
 * - {@link lean_sphincs_standard}: keeps the first `2^10` top-tree leaves (41,244 B secret key,
 *   up to 130,687 signatures)
 * - {@link lean_sphincs_automated}: keeps all `2^20` top-tree leaves (41,943,124 B secret key,
 *   up to 33,981,680 signatures)
 *
 * > **WARNING:** leanSPHINCS is currently under audit and may change for security reasons.
 * > Do not use in production.
 *
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  copyN,
  initLCState,
  keccakAbsorbBI,
  keccakP1600BI,
  keccakSqueezeBytesBI,
  readWordBE,
  shuffle32,
  writeBILane,
  writeBIState,
  writeWordBE,
  xorBytesBI,
} from './_hashes.ts';
import {
  abytes,
  cleanBytes,
  copyBytes,
  equalBytes,
  randomBytes,
  type CryptoKeys,
} from './utils.ts';

// ---------------------------------------------------------------------------
// Normative parameters (formal/Scheme/Spec.lean)
// ---------------------------------------------------------------------------

const N = 20; // bytes of a hash value
const LAYER0 = 5;
const LAYER1 = 5;
const LAYER2 = 20;
const LAYERS: readonly [number, number, number] = /* @__PURE__ */ Object.freeze([
  LAYER0,
  LAYER1,
  LAYER2,
] as const);
const K = 17; // FORS trees
const A = 10; // FORS tree height
const FORS_LEAVES = 1 << A; // 1024
const V = 40; // WOTS+C chains
const W = 16; // Winternitz base (steps 0..14)
const T = 375; // WOTS+C target digit sum
const MSG_LEN = 40;
const SEED_LEN = 32;
const PRF_LEN = 32;
const PK_LEN = 2 * N; // 40
const FORS_OPENING_LEN = (A + 1) * N; // 220
const FORS_SIG_LEN = K * FORS_OPENING_LEN; // 3740
const WOTS_SIG_LEN = 4 + V * N; // 804
const LAYER0_SIG_LEN = WOTS_SIG_LEN + LAYER0 * N; // 904
const LAYER1_SIG_LEN = WOTS_SIG_LEN + LAYER1 * N; // 904
const LAYER2_SIG_LEN = WOTS_SIG_LEN + LAYER2 * N; // 1204
const SIG_LEN = N + FORS_SIG_LEN + LAYER0_SIG_LEN + LAYER1_SIG_LEN + LAYER2_SIG_LEN; // 6772
const ATTEMPTS = 0x100000000; // 2^32 max attempts per signer search
const ADDR_LEN = 22;
const PAYLOAD_OFF = N + ADDR_LEN; // 42
const ADRS_WORD2_LSB = N + 17; // 37
const ADRS_WORD3_OFF = N + 18; // 38
const ADRS_WORD3_LO2 = N + 20; // 40
const ADRS_WORD3_LSB = N + 21; // 41

// SecretKey byte layout: S (32) || prf (32) || P (20) || root (20) || kept || surrogates
const OFF_S = 0;
const OFF_PRF = SEED_LEN; // 32
const OFF_P = OFF_PRF + PRF_LEN; // 64
const OFF_ROOT = OFF_P + N; // 84
const SK_HEADER_LEN = OFF_ROOT + N; // 104

const TAG: Uint8Array = /* @__PURE__ */ (() => utf8ToBytes('leanSPHINCS'))();
const CONTEXT: Uint8Array = /* @__PURE__ */ (() => utf8ToBytes('leanSPHINCS:160-v1'))();
const FRAME: Uint8Array = /* @__PURE__ */ (() => {
  const out = new Uint8Array(2 + CONTEXT.length);
  out[0] = 0x00;
  out[1] = CONTEXT.length; // 0x12 = 18
  out.set(CONTEXT, 2);
  return out;
})();

const AddressType = /* @__PURE__ */ Object.freeze({
  CHAIN: 0,
  WOTS_PK: 1,
  TREE: 2,
  FORS_TREE: 3,
  FORS_ROOTS: 4,
  WOTS_PRF: 5,
  FORS_PRF: 6,
  ENCODING: 7,
  SURROGATE: 8,
  KEYS: 9,
} as const);

/** Pruning profile identifier for leanSPHINCS. */
export type LeanSphincsProfile = 'standard' | 'automated';

/** Public leanSPHINCS signer interface. */
export type LeanSphincsSigner = CryptoKeys & {
  /** Metadata identifying the algorithm and pruning profile. */
  readonly info: { readonly type: 'lean-sphincs'; readonly profile: LeanSphincsProfile };
  /** Fixed byte lengths for keys, messages, and signatures. */
  readonly lengths: {
    readonly seed: number;
    readonly publicKey: number;
    readonly secretKey: number;
    readonly signature: number;
    readonly message: number;
  };
  /** Maximum number of signatures proved secure at 160 bits for this profile. */
  readonly maxSignatures: number;
  /**
   * Deterministically sign one 40-byte message.
   * @param msg - 40-byte message to sign.
   * @param secretKey - Secret key bytes produced by {@link LeanSphincsSigner.keygen}.
   * @returns 6,772-byte signature.
   */
  sign: (msg: Uint8Array, secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Verify one 6,772-byte signature against a 40-byte message and 40-byte public key.
   * Verification is independent of the signer's pruning profile.
   * @param sig - 6,772-byte signature.
   * @param msg - 40-byte signed message.
   * @param publicKey - 40-byte public key (`P || root`).
   * @returns `true` if the signature is valid, `false` otherwise.
   */
  verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean;
};

// ---------------------------------------------------------------------------
// Low-level helpers & per-call hash context
// ---------------------------------------------------------------------------

/**
 * Writes the 22-byte FIPS 205 compressed address (`ADRSc`) at `dst[off..off+21]`:
 * layer (1 B) || tree (8 B BE) || type (1 B) || keypair (4 B BE) || word2 (4 B BE) || word3 (4 B BE).
 */
function writeAdrsAt(
  dst: Uint8Array,
  off: number,
  layer: number,
  tree: number,
  typ: number,
  keypair: number,
  word2: number,
  word3: number
): void {
  dst[off] = layer;
  dst[off + 1] = 0;
  dst[off + 2] = 0;
  dst[off + 3] = 0;
  dst[off + 4] = 0;
  writeWordBE(dst, off + 5, tree);
  dst[off + 9] = typ;
  writeWordBE(dst, off + 10, keypair);
  writeWordBE(dst, off + 14, word2);
  writeWordBE(dst, off + 18, word3);
}

function decodeForsIndices(d: Uint8Array, indicesOut: Uint16Array): void {
  for (let g = 0; g < 4; g++) {
    const o = g * 5;
    const b0 = d[o];
    const b1 = d[o + 1];
    const b2 = d[o + 2];
    const b3 = d[o + 3];
    const b4 = d[o + 4];
    const base = g * 4;
    indicesOut[base] = ((b0 << 2) | (b1 >>> 6)) & 0x3ff;
    indicesOut[base + 1] = ((b1 << 4) | (b2 >>> 4)) & 0x3ff;
    indicesOut[base + 2] = ((b2 << 6) | (b3 >>> 2)) & 0x3ff;
    indicesOut[base + 3] = ((b3 << 8) | b4) & 0x3ff;
  }
  indicesOut[16] = ((d[20] << 2) | (d[21] >>> 6)) & 0x3ff;
}

function position(index: number, layer: number): [tree: number, leaf: number] {
  if (layer === 0) return [index >>> 5, index & 0x1f];
  if (layer === 1) return [index >>> 10, (index >>> 5) & 0x1f];
  return [0, index >>> 10];
}

/** Write the first `N = 20` bytes of a permuted BI+LC Keccak state `s` to `dst[dstOff..]`. */
function write20(dst: Uint8Array, dstOff: number, s: Int32Array): void {
  writeBILane(dst, dstOff, s[0], s[1]);
  writeBILane(dst, dstOff + 8, ~s[2], ~s[3]);
  const lo2 = shuffle32((s[4] & 0xffff) | (s[5] << 16));
  dst[dstOff + 16] = lo2;
  dst[dstOff + 17] = lo2 >>> 8;
  dst[dstOff + 18] = lo2 >>> 16;
  dst[dstOff + 19] = lo2 >>> 24;
}

/**
 * Per-call hash context backed by BI+LC Keccak-p[1600] from `_hashes.ts`.
 * Pre-fills `P` (and `S` when signing/generating keys) into fixed-length padded input buffers
 * and a precomputed BI+LC base state so hot loops only XOR changed lanes and write `N = 20`
 * digest bytes directly with zero per-hash allocations.
 */
function createCtx(P: Uint8Array, S?: Uint8Array) {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const baseP = new Int32Array(50);
  const block136 = new Uint8Array(136);
  const tmp20 = new Uint8Array(N);

  // Single-block Keccak-256 buffers (padded to 8-byte lane boundaries with ds = 0x01).
  const buf62 = new Uint8Array(64); // P || adrs || val (62 B) + 0x01 at [62]
  const buf66 = new Uint8Array(72); // P || adrs || M || counter (66 B) + 0x01 at [66]
  const buf74 = new Uint8Array(PAYLOAD_OFF + SEED_LEN); // P || adrs || S (74 B, SHAKE256)
  const buf82 = new Uint8Array(88); // P || adrs || left || right (82 B) + 0x01 at [82]
  const buf382 = new Uint8Array(PAYLOAD_OFF + K * N); // P || adrs || forsRoots (382 B)
  const buf842 = new Uint8Array(PAYLOAD_OFF + V * N); // P || adrs || wotsEnds (842 B)

  buf62.set(P, 0);
  buf62[62] = 0x01;
  buf66.set(P, 0);
  buf66[66] = 0x01;
  buf74.set(P, 0);
  buf82.set(P, 0);
  buf82[82] = 0x01;
  buf382.set(P, 0);
  buf842.set(P, 0);
  if (S !== undefined) buf74.set(S, PAYLOAD_OFF);

  // Precompute BI+LC state with P[0..15] (lanes 0..1) and Keccak-256 closing pad bit 0x80 at byte 135.
  initLCState(baseP);
  xorBytesBI(baseP, 0, P, 0, 2);
  baseP[33] ^= 0x80000000 | 0;

  const keccak62Into = (out: Uint8Array, outOff: number): void => {
    s.set(baseP);
    xorBytesBI(s, 4, buf62, 16, 6);
    keccakP1600BI(s, t);
    write20(out, outOff, s);
  };

  const keccak66ToTmp20 = (): void => {
    s.set(baseP);
    xorBytesBI(s, 4, buf66, 16, 7);
    keccakP1600BI(s, t);
    write20(tmp20, 0, s);
  };

  const keccak82Into = (out: Uint8Array, outOff: number): void => {
    s.set(baseP);
    xorBytesBI(s, 4, buf82, 16, 9);
    keccakP1600BI(s, t);
    write20(out, outOff, s);
  };

  const keccakMultiInto = (out: Uint8Array, outOff: number, inp: Uint8Array): void => {
    keccakAbsorbBI(s, t, block136, 136, 0x01, inp);
    write20(out, outOff, s);
  };

  /** Derive `out.length` bytes via SHAKE256(P || adrs || S). */
  const secretsInto = (
    out: Uint8Array,
    layer: number,
    tree: number,
    typ: number,
    keypair: number,
    word2: number,
    word3: number
  ): void => {
    writeAdrsAt(buf74, N, layer, tree, typ, keypair, word2, word3);
    keccakAbsorbBI(s, t, block136, 136, 0x1f, buf74);
    keccakSqueezeBytesBI(s, t, 17, out);
  };

  /** Compute a single WOTS+C chain from `start` to `stop`, using `buf62` with `CHAIN` adrs preset. */
  const runChainInto = (
    out: Uint8Array,
    outOff: number,
    inp: Uint8Array,
    inpOff: number,
    start: number,
    stop: number
  ): void => {
    if (start >= stop) {
      if (out !== inp || outOff !== inpOff) copyN(out, outOff, inp, inpOff, N);
      return;
    }
    copyN(buf62, PAYLOAD_OFF, inp, inpOff, N);
    for (let j = start; j < stop; j++) {
      buf62[ADRS_WORD3_LSB] = j;
      keccak62Into(buf62, PAYLOAD_OFF);
    }
    copyN(out, outOff, buf62, PAYLOAD_OFF, N);
  };

  /** Compute WOTS+C public key at `(layer, tree, leaf)` from `S` into `out[outOff..]`. */
  const wotsPkInto = (
    out: Uint8Array,
    outOff: number,
    layer: number,
    tree: number,
    leaf: number
  ): void => {
    const ends = buf842.subarray(PAYLOAD_OFF);
    secretsInto(ends, layer, tree, AddressType.WOTS_PRF, leaf, 0, 0);
    writeAdrsAt(buf62, N, layer, tree, AddressType.CHAIN, leaf, 0, 0);
    for (let i = 0; i < V; i++) {
      buf62[ADRS_WORD2_LSB] = i;
      runChainInto(buf842, PAYLOAD_OFF + i * N, buf842, PAYLOAD_OFF + i * N, 0, W - 1);
    }
    writeAdrsAt(buf842, N, layer, tree, AddressType.WOTS_PK, leaf, 0, 0);
    keccakMultiInto(out, outOff, buf842);
  };

  /**
   * Complete a WOTS+C public key from intermediate chain values at `sig[sigOff + 4..]` with known
   * `digits`, running only steps `digits[i]..14`. Shared by verifier and lower-tree leaf reuse.
   */
  const wotsPkFinishInto = (
    out: Uint8Array,
    outOff: number,
    layer: number,
    tree: number,
    leaf: number,
    sig: Uint8Array,
    sigOff: number,
    digits: Uint8Array
  ): void => {
    writeAdrsAt(buf62, N, layer, tree, AddressType.CHAIN, leaf, 0, 0);
    for (let i = 0; i < V; i++) {
      buf62[ADRS_WORD2_LSB] = i;
      runChainInto(buf842, PAYLOAD_OFF + i * N, sig, sigOff + 4 + i * N, digits[i], W - 1);
    }
    writeAdrsAt(buf842, N, layer, tree, AddressType.WOTS_PK, leaf, 0, 0);
    keccakMultiInto(out, outOff, buf842);
  };

  /** Evaluate `digits(P, layer, tree, leaf, M, counter)` sum; fills `digitsOut` when `sum === T`. */
  const wotsDigitsSum = (
    layer: number,
    tree: number,
    leaf: number,
    M: Uint8Array,
    counter: number,
    digitsOut: Uint8Array | null
  ): number => {
    writeAdrsAt(buf66, N, layer, tree, AddressType.ENCODING, leaf, 0, 0);
    copyN(buf66, PAYLOAD_OFF, M, 0, N);
    writeWordBE(buf66, PAYLOAD_OFF + N, counter);
    keccak66ToTmp20();
    let sum = 0;
    for (let i = 0; i < N; i++) {
      const b = tmp20[i];
      sum += (b >>> 4) + (b & 0x0f);
    }
    if (sum === T && digitsOut !== null) {
      for (let i = 0; i < N; i++) {
        const b = tmp20[i];
        digitsOut[2 * i] = b >>> 4;
        digitsOut[2 * i + 1] = b & 0x0f;
      }
    }
    return sum;
  };

  /** Sign `M` with WOTS+C at `(layer, tree, leaf)`, writing signature to `sigOut[sigOff..]` and digits to `digitsOut`. */
  const wotsSignInto = (
    sigOut: Uint8Array,
    sigOff: number,
    layer: number,
    tree: number,
    leaf: number,
    M: Uint8Array,
    digitsOut: Uint8Array
  ): void => {
    writeAdrsAt(buf66, N, layer, tree, AddressType.ENCODING, leaf, 0, 0);
    copyN(buf66, PAYLOAD_OFF, M, 0, N);
    let found = -1;
    for (let c = 0; c < ATTEMPTS; c++) {
      writeWordBE(buf66, PAYLOAD_OFF + N, c);
      keccak66ToTmp20();
      let sum = 0;
      for (let i = 0; i < N; i++) {
        const b = tmp20[i];
        sum += (b >>> 4) + (b & 0x0f);
      }
      if (sum === T) {
        for (let i = 0; i < N; i++) {
          const b = tmp20[i];
          digitsOut[2 * i] = b >>> 4;
          digitsOut[2 * i + 1] = b & 0x0f;
        }
        found = c;
        break;
      }
    }
    if (found < 0) throw new Error('leanSPHINCS: WOTS+C counter search exhausted');
    writeWordBE(sigOut, sigOff, found);
    const starts = buf842.subarray(PAYLOAD_OFF);
    secretsInto(starts, layer, tree, AddressType.WOTS_PRF, leaf, 0, 0);
    writeAdrsAt(buf62, N, layer, tree, AddressType.CHAIN, leaf, 0, 0);
    for (let i = 0; i < V; i++) {
      buf62[ADRS_WORD2_LSB] = i;
      runChainInto(sigOut, sigOff + 4 + i * N, buf842, PAYLOAD_OFF + i * N, 0, digitsOut[i]);
    }
  };

  /** Verify WOTS+C signature at `sig[sigOff..]` and write recovered PK to `out[0..N-1]`. */
  const wotsPkFromSigInto = (
    out: Uint8Array,
    layer: number,
    tree: number,
    leaf: number,
    M: Uint8Array,
    sig: Uint8Array,
    sigOff: number,
    digits: Uint8Array
  ): boolean => {
    const counter = readWordBE(sig, sigOff) >>> 0;
    if (wotsDigitsSum(layer, tree, leaf, M, counter, digits) !== T) return false;
    wotsPkFinishInto(out, 0, layer, tree, leaf, sig, sigOff, digits);
    return true;
  };

  /** Hash two 20 B Merkle children using `buf82` with `layer/tree/typ/keypair` preset. */
  const hashNodeInBuf82 = (
    out: Uint8Array,
    outOff: number,
    left: Uint8Array,
    leftOff: number,
    right: Uint8Array,
    rightOff: number
  ): void => {
    copyN(buf82, PAYLOAD_OFF, left, leftOff, N);
    copyN(buf82, PAYLOAD_OFF + N, right, rightOff, N);
    keccak82Into(out, outOff);
  };

  /** Hash one Merkle node at `(layer, tree, TREE, 0, z, idx)` directly into `out[outOff..]`. */
  const treeNodeInto = (
    out: Uint8Array,
    outOff: number,
    layer: number,
    tree: number,
    z: number,
    idx: number,
    left: Uint8Array,
    leftOff: number,
    right: Uint8Array,
    rightOff: number
  ): void => {
    writeAdrsAt(buf82, N, layer, tree, AddressType.TREE, 0, z, idx);
    hashNodeInBuf82(out, outOff, left, leftOff, right, rightOff);
  };

  /** Sign FORS at bottom layer `(tree, leaf)`, writing PK to `pkOut` and openings to `sigOut[sigOff..]`. */
  const forsSignInto = (
    pkOut: Uint8Array,
    sigOut: Uint8Array,
    sigOff: number,
    tree: number,
    leaf: number,
    indices: Uint16Array
  ): void => {
    const sk = new Uint8Array(FORS_LEAVES * N);
    const stack = new Uint8Array(A * N);
    const cur = new Uint8Array(N);
    try {
      writeAdrsAt(buf62, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      writeAdrsAt(buf82, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      for (let c = 0; c < K; c++) {
        const s = indices[c];
        const openOff = sigOff + c * FORS_OPENING_LEN;
        secretsInto(sk, 0, tree, AddressType.FORS_PRF, leaf, 0, c << A);
        copyN(sigOut, openOff, sk, s * N, N);

        const cBase = c << A;
        for (let j = 0; j < FORS_LEAVES; j++) {
          const leafWord3 = cBase + j;
          buf62[ADRS_WORD3_LO2] = leafWord3 >>> 8;
          buf62[ADRS_WORD3_LSB] = leafWord3;
          copyN(buf62, PAYLOAD_OFF, sk, j * N, N);
          keccak62Into(cur, 0);

          let idx = j;
          let z = 0;
          while (true) {
            if (z < A && idx === ((s >>> z) ^ 1)) {
              copyN(sigOut, openOff + (1 + z) * N, cur, 0, N);
            }
            if (z === A) {
              copyN(buf382, PAYLOAD_OFF + c * N, cur, 0, N);
              break;
            }
            if ((idx & 1) === 0) {
              copyN(stack, z * N, cur, 0, N);
              break;
            }
            idx >>>= 1;
            z++;
            const nodeWord3 = (c << (A - z)) + idx;
            buf82[ADRS_WORD2_LSB] = z;
            buf82[ADRS_WORD3_LO2] = nodeWord3 >>> 8;
            buf82[ADRS_WORD3_LSB] = nodeWord3;
            hashNodeInBuf82(cur, 0, stack, (z - 1) * N, cur, 0);
          }
        }
      }
      writeAdrsAt(buf382, N, 0, tree, AddressType.FORS_ROOTS, leaf, 0, 0);
      keccakMultiInto(pkOut, 0, buf382);
    } finally {
      cleanBytes(sk, stack, cur);
    }
  };

  /** Recover FORS PK at bottom layer `(tree, leaf)` from `sig[sigOff..]` into `pkOut`. */
  const forsPkFromSigInto = (
    pkOut: Uint8Array,
    tree: number,
    leaf: number,
    indices: Uint16Array,
    sig: Uint8Array,
    sigOff: number
  ): void => {
    const cur = new Uint8Array(N);
    try {
      writeAdrsAt(buf62, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      writeAdrsAt(buf82, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      for (let c = 0; c < K; c++) {
        let idx = indices[c];
        const openOff = sigOff + c * FORS_OPENING_LEN;
        const leafWord3 = (c << A) + idx;
        buf62[ADRS_WORD3_LO2] = leafWord3 >>> 8;
        buf62[ADRS_WORD3_LSB] = leafWord3;
        copyN(buf62, PAYLOAD_OFF, sig, openOff, N);
        keccak62Into(cur, 0);

        for (let z = 1; z <= A; z++) {
          const sibOff = openOff + z * N;
          const isRight = (idx & 1) === 1;
          idx >>>= 1;
          const nodeWord3 = (c << (A - z)) + idx;
          buf82[ADRS_WORD2_LSB] = z;
          buf82[ADRS_WORD3_LO2] = nodeWord3 >>> 8;
          buf82[ADRS_WORD3_LSB] = nodeWord3;
          if (isRight) hashNodeInBuf82(cur, 0, sig, sibOff, cur, 0);
          else hashNodeInBuf82(cur, 0, cur, 0, sig, sibOff);
        }
        copyN(buf382, PAYLOAD_OFF + c * N, cur, 0, N);
      }
      writeAdrsAt(buf382, N, 0, tree, AddressType.FORS_ROOTS, leaf, 0, 0);
      keccakMultiInto(pkOut, 0, buf382);
    } finally {
      cleanBytes(cur);
    }
  };

  /**
   * Rebuilds a lower hypertree of height `height` (5), writes its authentication path for `leaf`
   * into `authOut[authOff..]`, and writes the tree root into `rootOut`. Reuses the WOTS+C chain
   * values already computed at `wotsSigOff` for `j === leaf` instead of restarting from step 0.
   */
  const buildLowerTreeInto = (
    rootOut: Uint8Array,
    authOut: Uint8Array,
    authOff: number,
    layer: number,
    tree: number,
    leaf: number,
    height: number,
    wotsSigOff: number,
    leafDigits: Uint8Array
  ): void => {
    const stack = new Uint8Array(height * N);
    const cur = new Uint8Array(N);
    const leafCount = 1 << height;
    try {
      writeAdrsAt(buf82, N, layer, tree, AddressType.TREE, 0, 0, 0);
      for (let j = 0; j < leafCount; j++) {
        if (j === leaf) {
          wotsPkFinishInto(cur, 0, layer, tree, leaf, authOut, wotsSigOff, leafDigits);
        } else {
          wotsPkInto(cur, 0, layer, tree, j);
        }
        let idx = j;
        let z = 0;
        while (true) {
          if (z < height && idx === ((leaf >>> z) ^ 1)) {
            copyN(authOut, authOff + z * N, cur, 0, N);
          }
          if (z === height) {
            copyN(rootOut, 0, cur, 0, N);
            break;
          }
          if ((idx & 1) === 0) {
            copyN(stack, z * N, cur, 0, N);
            break;
          }
          idx >>>= 1;
          z++;
          buf82[ADRS_WORD2_LSB] = z;
          buf82[ADRS_WORD3_LSB] = idx;
          hashNodeInBuf82(cur, 0, stack, (z - 1) * N, cur, 0);
        }
      }
    } finally {
      cleanBytes(stack, cur);
    }
  };

  /** Climb a hypertree authentication path in place from leaf value `val`. */
  const climbTreeInPlace = (
    val: Uint8Array,
    layer: number,
    tree: number,
    leaf: number,
    height: number,
    path: Uint8Array,
    pathOff: number
  ): void => {
    writeAdrsAt(buf82, N, layer, tree, AddressType.TREE, 0, 0, 0);
    let idx = leaf;
    for (let z = 1; z <= height; z++) {
      const sibOff = pathOff + (z - 1) * N;
      const isRight = (idx & 1) === 1;
      idx >>>= 1;
      buf82[ADRS_WORD2_LSB] = z;
      writeWordBE(buf82, ADRS_WORD3_OFF, idx);
      if (isRight) hashNodeInBuf82(val, 0, path, sibOff, val, 0);
      else hashNodeInBuf82(val, 0, val, 0, path, sibOff);
    }
  };

  const clean = (): void => {
    s.fill(0);
    t.fill(0);
    baseP.fill(0);
    cleanBytes(block136, tmp20, buf62, buf66, buf74, buf82, buf382, buf842);
  };

  return {
    secretsInto,
    wotsPkInto,
    wotsDigitsSum,
    wotsSignInto,
    wotsPkFromSigInto,
    treeNodeInto,
    forsSignInto,
    forsPkFromSigInto,
    buildLowerTreeInto,
    climbTreeInPlace,
    clean,
  };
}

/** Single-block Keccak-256: `prf (32) || P (20) || FRAME (20) || msg (40)` = 112 B -> N bytes. */
function prfMsgInto(out: Uint8Array, prf: Uint8Array, P: Uint8Array, msg: Uint8Array): void {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const buf = new Uint8Array(136);
  try {
    buf.set(prf, 0);
    buf.set(P, PRF_LEN);
    buf.set(FRAME, PRF_LEN + N);
    buf.set(msg, PRF_LEN + N + FRAME.length);
    buf[112] = 0x01;
    initLCState(s);
    xorBytesBI(s, 0, buf, 0, 15);
    s[33] ^= 0x80000000 | 0;
    keccakP1600BI(s, t);
    write20(out, 0, s);
  } finally {
    s.fill(0);
    t.fill(0);
    cleanBytes(buf);
  }
}

/** Single-block Keccak-256: `R (20) || P (20) || root (20) || FRAME (20) || msg (40)` = 120 B. */
function digestMessage(
  R: Uint8Array,
  P: Uint8Array,
  root: Uint8Array,
  msg: Uint8Array,
  indicesOut: Uint16Array | null
): number {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const buf = new Uint8Array(136);
  const d = new Uint8Array(32);
  buf.set(R, 0);
  buf.set(P, N);
  buf.set(root, 2 * N);
  buf.set(FRAME, 3 * N);
  buf.set(msg, 3 * N + FRAME.length);
  buf[120] = 0x01;
  initLCState(s);
  xorBytesBI(s, 0, buf, 0, 16);
  s[33] ^= 0x80000000 | 0;
  keccakP1600BI(s, t);
  writeBIState(d, 0, s, 4);
  const tree0 = ((d[22] & 0x01) << 24) | (d[23] << 16) | (d[24] << 8) | d[25];
  const leaf0 = d[26] & 0x1f;
  if (indicesOut !== null) decodeForsIndices(d, indicesOut);
  return ((tree0 << 5) | leaf0) >>> 0;
}

/** Grind `R = (R0 + i) mod 2^(8N)` in `R` until `topLeaf < keptLeaves`, returning `index`. */
function grindRandomizer(
  R: Uint8Array,
  P: Uint8Array,
  root: Uint8Array,
  msg: Uint8Array,
  keptLeaves: number,
  indicesOut: Uint16Array
): number {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const base = new Int32Array(50);
  const buf = new Uint8Array(136);
  const d = new Uint8Array(32);
  try {
    buf.set(R, 0);
    buf.set(P, N);
    buf.set(root, 2 * N);
    buf.set(FRAME, 3 * N);
    buf.set(msg, 3 * N + FRAME.length);
    buf[120] = 0x01;
    // Lanes 3..15 (bytes 24..127) are invariant across grinding attempts; only lanes 0..2 vary.
    initLCState(base);
    xorBytesBI(base, 6, buf, 24, 13);
    base[33] ^= 0x80000000 | 0;
    for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
      s.set(base);
      xorBytesBI(s, 0, buf, 0, 3);
      keccakP1600BI(s, t);
      writeBIState(d, 0, s, 4);
      const tree0 = ((d[22] & 0x01) << 24) | (d[23] << 16) | (d[24] << 8) | d[25];
      if (tree0 >>> 5 < keptLeaves) {
        copyN(R, 0, buf, 0, N);
        decodeForsIndices(d, indicesOut);
        return ((tree0 << 5) | (d[26] & 0x1f)) >>> 0;
      }
      // Big-endian increment mod 2^160 in place at buf[0..19]
      for (let k = N - 1; k >= 0; k--) {
        const v = (buf[k] + 1) & 0xff;
        buf[k] = v;
        if (v !== 0) break;
      }
    }
    throw new Error('leanSPHINCS: randomizer search exhausted');
  } finally {
    s.fill(0);
    t.fill(0);
    base.fill(0);
    cleanBytes(buf, d);
  }
}

// ---------------------------------------------------------------------------
// Profile-independent verifier
// ---------------------------------------------------------------------------

function verifyImpl(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean {
  abytes(sig, SIG_LEN, 'signature');
  abytes(msg, MSG_LEN, 'msg');
  abytes(publicKey, PK_LEN, 'publicKey');
  // Owned snapshots prevent TOCTOU mutations on SharedArrayBuffer-backed inputs.
  const sigCopy = copyBytes(sig);
  const msgCopy = copyBytes(msg);
  const pkCopy = copyBytes(publicKey);
  const P = pkCopy.subarray(0, N);
  const root = pkCopy.subarray(N, PK_LEN);
  const ctx = createCtx(P);
  const indices = new Uint16Array(K);
  const M = new Uint8Array(N);
  const digits = new Uint8Array(V);
  try {
    const R = sigCopy.subarray(0, N);
    const index = digestMessage(R, P, root, msgCopy, indices);
    const [tree0, leaf0] = position(index, 0);
    ctx.forsPkFromSigInto(M, tree0, leaf0, indices, sigCopy, N);
    let at = N + FORS_SIG_LEN;
    for (let layer = 0; layer < 3; layer++) {
      const height = LAYERS[layer];
      const [tree, leaf] = position(index, layer);
      if (!ctx.wotsPkFromSigInto(M, layer, tree, leaf, M, sigCopy, at, digits)) {
        return false;
      }
      at += WOTS_SIG_LEN;
      ctx.climbTreeInPlace(M, layer, tree, leaf, height, sigCopy, at);
      at += height * N;
    }
    return equalBytes(M, root);
  } finally {
    ctx.clean();
    cleanBytes(sigCopy, msgCopy, pkCopy, indices, M, digits);
  }
}

// ---------------------------------------------------------------------------
// Profile factory
// ---------------------------------------------------------------------------

function createLeanSphincs(
  profile: LeanSphincsProfile,
  b: number,
  maxSignatures: number
): LeanSphincsSigner {
  const keptLeaves = 1 << b;
  const keptNodes = (1 << (b + 1)) - 1;
  const keptBytes = keptNodes * N;
  const surrogateCount = LAYER2 - b;
  const surrogateBytes = surrogateCount * N;
  const offKept = SK_HEADER_LEN;
  const offSurrogates = offKept + keptBytes;
  const skLen = offSurrogates + surrogateBytes;

  // Byte offset of level `z` (0 <= z <= b) inside `secretKey`.
  const levelByteOffset = (z: number): number =>
    offKept + ((1 << (b + 1)) - (1 << (b + 1 - z))) * N;

  const lengths = Object.freeze({
    seed: SEED_LEN,
    publicKey: PK_LEN,
    secretKey: skLen,
    signature: SIG_LEN,
    message: MSG_LEN,
  });

  const info = Object.freeze({ type: 'lean-sphincs' as const, profile });

  const keygen = (
    seed?: Uint8Array
  ): { secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> } => {
    const ownSeed = seed === undefined;
    const S = ownSeed ? randomBytes(SEED_LEN) : copyBytes(abytes(seed, SEED_LEN, 'seed'));
    const keyBuf = new Uint8Array(PAYLOAD_OFF + SEED_LEN);
    const derived = new Uint8Array(N + PRF_LEN);
    const root = new Uint8Array(N);
    let ctx: ReturnType<typeof createCtx> | null = null;
    try {
      // TAG (11) || 0^8 (8) || b (1) || adrs(0, 0, KEYS) (22) || S (32) = 74 bytes
      keyBuf.set(TAG, 0);
      keyBuf[N - 1] = b;
      writeAdrsAt(keyBuf, N, 0, 0, AddressType.KEYS, 0, 0, 0);
      keyBuf.set(S, PAYLOAD_OFF);
      const ks = new Int32Array(50);
      const kt = new Int32Array(50);
      const kb = new Uint8Array(136);
      try {
        keccakAbsorbBI(ks, kt, kb, 136, 0x1f, keyBuf);
        keccakSqueezeBytesBI(ks, kt, 17, derived);
      } finally {
        ks.fill(0);
        kt.fill(0);
        cleanBytes(kb);
      }
      const P = derived.subarray(0, N);
      const prf = derived.subarray(N, N + PRF_LEN);
      ctx = createCtx(P, S);

      const secretKey = new Uint8Array(skLen);
      secretKey.set(S, OFF_S);
      secretKey.set(prf, OFF_PRF);
      secretKey.set(P, OFF_P);

      // Build kept subtree levels 0..b in-place inside `secretKey`.
      for (let j = 0; j < keptLeaves; j++) {
        ctx.wotsPkInto(secretKey, offKept + j * N, 2, 0, j);
      }
      for (let z = 1; z <= b; z++) {
        const prevOff = levelByteOffset(z - 1);
        const curOff = levelByteOffset(z);
        const count = 1 << (b - z);
        for (let i = 0; i < count; i++) {
          ctx.treeNodeInto(
            secretKey,
            curOff + i * N,
            2,
            0,
            z,
            i,
            secretKey,
            prevOff + 2 * i * N,
            secretKey,
            prevOff + (2 * i + 1) * N
          );
        }
      }

      // Compute surrogates above the kept subtree (if b < 20) and climb to the top root.
      copyN(root, 0, secretKey, levelByteOffset(b), N);
      if (surrogateCount > 0) {
        const surr = new Uint8Array(surrogateBytes);
        try {
          ctx.secretsInto(surr, 2, 0, AddressType.SURROGATE, 0, 0, 0);
          secretKey.set(surr, offSurrogates);
          for (let j = 0; j < surrogateCount; j++) {
            ctx.treeNodeInto(root, 0, 2, 0, b + j + 1, 0, root, 0, surr, j * N);
          }
        } finally {
          cleanBytes(surr);
        }
      }
      secretKey.set(root, OFF_ROOT);

      const publicKey = new Uint8Array(PK_LEN);
      publicKey.set(P, 0);
      publicKey.set(root, N);
      return { secretKey, publicKey };
    } finally {
      if (ctx !== null) ctx.clean();
      cleanBytes(S, keyBuf, derived, root);
    }
  };

  const getPublicKey = (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
    abytes(secretKey, skLen, 'secretKey');
    const pk = new Uint8Array(PK_LEN);
    copyN(pk, 0, secretKey, OFF_P, PK_LEN);
    return pk;
  };

  const sign = (msg: Uint8Array, secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
    abytes(msg, MSG_LEN, 'msg');
    abytes(secretKey, skLen, 'secretKey');
    const msgCopy = copyBytes(msg);
    const header = new Uint8Array(SK_HEADER_LEN);
    copyN(header, 0, secretKey, 0, SK_HEADER_LEN);
    const S = header.subarray(OFF_S, OFF_S + SEED_LEN);
    const prf = header.subarray(OFF_PRF, OFF_PRF + PRF_LEN);
    const P = header.subarray(OFF_P, OFF_P + N);
    const root = header.subarray(OFF_ROOT, OFF_ROOT + N);

    const ctx = createCtx(P, S);
    const R = new Uint8Array(N);
    const indices = new Uint16Array(K);
    const M = new Uint8Array(N);
    const digits = new Uint8Array(V);
    try {
      // Derive base randomizer R0 and grind R = (R0 + i) mod 2^(8N) until top leaf < 2^b.
      prfMsgInto(R, prf, P, msgCopy);
      const index = grindRandomizer(R, P, root, msgCopy, keptLeaves, indices);

      const sig = new Uint8Array(SIG_LEN);
      sig.set(R, 0);

      // FORS signature at bottom layer (tree0, leaf0)
      const [tree0, leaf0] = position(index, 0);
      ctx.forsSignInto(M, sig, N, tree0, leaf0, indices);

      // Layer 0 (height 5, rebuilt; reuses WOTS+C chain values for leaf0)
      let at = N + FORS_SIG_LEN;
      const wots0Off = at;
      ctx.wotsSignInto(sig, at, 0, tree0, leaf0, M, digits);
      at += WOTS_SIG_LEN;
      ctx.buildLowerTreeInto(M, sig, at, 0, tree0, leaf0, LAYER0, wots0Off, digits);
      at += LAYER0 * N;

      // Layer 1 (height 5, rebuilt; reuses WOTS+C chain values for leaf1)
      const [tree1, leaf1] = position(index, 1);
      const wots1Off = at;
      ctx.wotsSignInto(sig, at, 1, tree1, leaf1, M, digits);
      at += WOTS_SIG_LEN;
      ctx.buildLowerTreeInto(M, sig, at, 1, tree1, leaf1, LAYER1, wots1Off, digits);
      at += LAYER1 * N;

      // Layer 2 (height 20: b siblings from kept subtree + 20-b surrogates)
      const [, leaf2] = position(index, 2);
      ctx.wotsSignInto(sig, at, 2, 0, leaf2, M, digits);
      at += WOTS_SIG_LEN;
      for (let z = 0; z < b; z++) {
        const sibOff = levelByteOffset(z) + ((leaf2 >>> z) ^ 1) * N;
        copyN(sig, at + z * N, secretKey, sibOff, N);
      }
      if (surrogateBytes > 0) {
        copyN(sig, at + b * N, secretKey, offSurrogates, surrogateBytes);
      }

      return sig;
    } finally {
      ctx.clean();
      cleanBytes(msgCopy, header, R, indices, M, digits);
    }
  };

  return Object.freeze({
    info,
    lengths,
    maxSignatures,
    keygen,
    getPublicKey,
    sign,
    verify: verifyImpl,
  });
}

/**
 * leanSPHINCS standard-user profile (`b = 10`, keeps `2^10` top-tree leaves).
 * Sizes: `seed = 32`, `publicKey = 40`, `secretKey = 41244`, `message = 40`, `signature = 6772`.
 * Proved secure up to 130,687 signatures at 160 bits (`leanSPHINCS:160-v1`).
 * @example
 * Generate deterministic leanSPHINCS keys, sign a 40-byte message, and verify it.
 * ```ts
 * import { lean_sphincs_standard } from '@noble/post-quantum/lean-sphincs.js';
 * const seed = new Uint8Array(lean_sphincs_standard.lengths.seed);
 * const { secretKey, publicKey } = lean_sphincs_standard.keygen(seed);
 * const msg = new Uint8Array(lean_sphincs_standard.lengths.message);
 * const sig = lean_sphincs_standard.sign(msg, secretKey);
 * const isValid = lean_sphincs_standard.verify(sig, msg, publicKey);
 * ```
 */
export const lean_sphincs_standard: LeanSphincsSigner = /* @__PURE__ */ (() =>
  createLeanSphincs('standard', 10, 130_687))();

/**
 * leanSPHINCS automated-user profile (`b = 20`, keeps all `2^20` top-tree leaves).
 * Sizes: `seed = 32`, `publicKey = 40`, `secretKey = 41943124`, `message = 40`, `signature = 6772`.
 * Proved secure up to 33,981,680 signatures at 160 bits (`leanSPHINCS:160-v1`).
 * Note: key generation builds all `2^20` top-tree leaves (~630M Keccak-f permutations).
 */
export const lean_sphincs_automated: LeanSphincsSigner = /* @__PURE__ */ (() =>
  createLeanSphincs('automated', 20, 33_981_680))();

// NOTE: for tests only, don't use.
export const __tests: any = /* @__PURE__ */ (() =>
  Object.freeze({
    N,
    LAYERS,
    K,
    A,
    V,
    W,
    T,
    MSG_LEN,
    SIG_LEN,
    TAG,
    CONTEXT,
    FRAME,
    AddressType,
    writeAdrsAt,
    position,
    createCtx,
    prfMsgInto,
    digestMessage,
    createLeanSphincs,
  }))();
