/**
 * leanSPHINCS: Stateless hash-based signature scheme designed for Ethereum with a
 * Lean 4 formal security proof (143-bit SUF-CMA in the random permutation model).
 *
 * Construction:
 * - Hash primitive: Keccak-256 and SHAKE256 over Keccak-f[1600], truncated to `n = 18` bytes
 * - FORS: `k = 16` trees of height `a = 10`
 * - Hypertree: 3 layers of heights `5, 5, 18` (bottom first; total `h = 28`)
 * - WOTS+C: `v = 36` chains of length `w = 16`, digit sum `T = 340`
 * - Sizes: 32 B seed, 36 B public key, 36 B message, 5,646 B signature
 *
 * Two pruning profiles are exported (verification is profile-independent):
 * - {@link lean_sphincs_standard}: keeps the first `2^10` top-tree leaves (37,090 B secret key,
 *   up to 340,000 signatures)
 * - {@link lean_sphincs_automated}: keeps all `2^18` top-tree leaves (9,437,266 B secret key,
 *   up to 32,610,000 signatures)
 *
 * > **WARNING:** leanSPHINCS is currently under audit and may change for security reasons.
 * > Do not use in production.
 *
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  initLCState,
  keccakAbsorbBI,
  keccakP1600BI,
  keccakSqueezeBytesBI,
  shuffle32,
  writeBILane,
  writeBIState,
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

const N = 18; // bytes of a hash value
const LAYER0 = 5;
const LAYER1 = 5;
const LAYER2 = 18;
const LAYERS: readonly [number, number, number] = /* @__PURE__ */ Object.freeze([
  LAYER0,
  LAYER1,
  LAYER2,
] as const);
const K = 16; // FORS trees
const A = 10; // FORS tree height
const FORS_LEAVES = 1 << A; // 1024
const V = 36; // WOTS+C chains
const W = 16; // Winternitz base (steps 0..14)
const T = 340; // WOTS+C target digit sum
const MSG_LEN = 36;
const SEED_LEN = 32;
const PRF_LEN = 32;
const PK_LEN = 2 * N; // 36
const FORS_OPENING_LEN = (A + 1) * N; // 198
const FORS_SIG_LEN = K * FORS_OPENING_LEN; // 3168
const WOTS_SIG_LEN = 4 + V * N; // 652
const LAYER0_SIG_LEN = WOTS_SIG_LEN + LAYER0 * N; // 742
const LAYER1_SIG_LEN = WOTS_SIG_LEN + LAYER1 * N; // 742
const LAYER2_SIG_LEN = WOTS_SIG_LEN + LAYER2 * N; // 976
const SIG_LEN = N + FORS_SIG_LEN + LAYER0_SIG_LEN + LAYER1_SIG_LEN + LAYER2_SIG_LEN; // 5646
const ATTEMPTS = 0x100000000; // 2^32 max attempts per signer search
const ADDR_LEN = 22;
const PAYLOAD_OFF = N + ADDR_LEN; // 40

// SecretKey byte layout: S (32) || prf (32) || P (18) || root (18) || kept || surrogates
const OFF_S = 0;
const OFF_PRF = SEED_LEN; // 32
const OFF_P = OFF_PRF + PRF_LEN; // 64
const OFF_ROOT = OFF_P + N; // 82
const SK_HEADER_LEN = OFF_ROOT + N; // 100

const TAG: Uint8Array = /* @__PURE__ */ (() => utf8ToBytes('leanSPHINCS'))();
const CONTEXT: Uint8Array = /* @__PURE__ */ (() =>
  utf8ToBytes('leanSPHINCS:n18:h5.5.18:k16a10w16v36T340'))();
const FRAME: Uint8Array = /* @__PURE__ */ (() => {
  const out = new Uint8Array(2 + CONTEXT.length);
  out[0] = 0x00;
  out[1] = CONTEXT.length; // 0x28 = 40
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
  /** Maximum number of signatures proved secure at 143 bits for this profile. */
  readonly maxSignatures: number;
  /**
   * Deterministically sign one 36-byte message.
   * @param msg - 36-byte message to sign.
   * @param secretKey - Secret key bytes produced by {@link LeanSphincsSigner.keygen}.
   * @returns 5,646-byte signature.
   */
  sign: (msg: Uint8Array, secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Verify one 5,646-byte signature against a 36-byte message and 36-byte public key.
   * Verification is independent of the signer's pruning profile.
   * @param sig - 5,646-byte signature.
   * @param msg - 36-byte signed message.
   * @param publicKey - 36-byte public key (`P || root`).
   * @returns `true` if the signature is valid, `false` otherwise.
   */
  verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean;
};

// ---------------------------------------------------------------------------
// Low-level helpers & per-call hash context
// ---------------------------------------------------------------------------

function copyN(dst: Uint8Array, dstOff: number, src: Uint8Array, srcOff: number, n: number): void {
  for (let i = 0; i < n; i++) dst[dstOff + i] = src[srcOff + i];
}

function writeBE32(dst: Uint8Array, off: number, x: number): void {
  dst[off] = x >>> 24;
  dst[off + 1] = x >>> 16;
  dst[off + 2] = x >>> 8;
  dst[off + 3] = x;
}

function readBE32(src: Uint8Array, off: number): number {
  return ((src[off] << 24) | (src[off + 1] << 16) | (src[off + 2] << 8) | src[off + 3]) >>> 0;
}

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
  dst[off + 5] = tree >>> 24;
  dst[off + 6] = tree >>> 16;
  dst[off + 7] = tree >>> 8;
  dst[off + 8] = tree;
  dst[off + 9] = typ;
  dst[off + 10] = keypair >>> 24;
  dst[off + 11] = keypair >>> 16;
  dst[off + 12] = keypair >>> 8;
  dst[off + 13] = keypair;
  dst[off + 14] = word2 >>> 24;
  dst[off + 15] = word2 >>> 16;
  dst[off + 16] = word2 >>> 8;
  dst[off + 17] = word2;
  dst[off + 18] = word3 >>> 24;
  dst[off + 19] = word3 >>> 16;
  dst[off + 20] = word3 >>> 8;
  dst[off + 21] = word3;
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
}

function position(index: number, layer: number): [tree: number, leaf: number] {
  if (layer === 0) return [index >>> 5, index & 0x1f];
  if (layer === 1) return [index >>> 10, (index >>> 5) & 0x1f];
  return [0, index >>> 10];
}

/** Write the first `N = 18` bytes of a permuted BI+LC Keccak state `s` to `dst[dstOff..]`. */
function write18(dst: Uint8Array, dstOff: number, s: Int32Array): void {
  writeBILane(dst, dstOff, s[0], s[1]);
  writeBILane(dst, dstOff + 8, ~s[2], ~s[3]);
  const lo2 = shuffle32((s[4] & 0xffff) | (s[5] << 16));
  dst[dstOff + 16] = lo2;
  dst[dstOff + 17] = lo2 >>> 8;
}

/**
 * Per-call hash context backed by BI+LC Keccak-p[1600] from `_hashes.ts`.
 * Pre-fills `P` (and `S` when signing/generating keys) into fixed-length padded input buffers
 * and a precomputed BI+LC base state so hot loops only XOR changed lanes and write `N = 18`
 * digest bytes directly with zero per-hash allocations.
 */
function createCtx(P: Uint8Array, S?: Uint8Array) {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const baseP = new Int32Array(50);
  const block136 = new Uint8Array(136);
  const tmp18 = new Uint8Array(N);

  // Single-block Keccak-256 buffers (padded to 8-byte lane boundaries with ds = 0x01).
  const buf58 = new Uint8Array(64); // P || adrs || val (58 B) + 0x01 at [58]
  const buf62 = new Uint8Array(64); // P || adrs || M || counter (62 B) + 0x01 at [62]
  const buf72 = new Uint8Array(PAYLOAD_OFF + SEED_LEN); // P || adrs || S (72 B, SHAKE256)
  const buf76 = new Uint8Array(80); // P || adrs || left || right (76 B) + 0x01 at [76]
  const buf328 = new Uint8Array(PAYLOAD_OFF + K * N); // P || adrs || forsRoots (328 B)
  const buf688 = new Uint8Array(PAYLOAD_OFF + V * N); // P || adrs || wotsEnds (688 B)

  buf58.set(P, 0);
  buf58[58] = 0x01;
  buf62.set(P, 0);
  buf62[62] = 0x01;
  buf72.set(P, 0);
  buf76.set(P, 0);
  buf76[76] = 0x01;
  buf328.set(P, 0);
  buf688.set(P, 0);
  if (S !== undefined) buf72.set(S, PAYLOAD_OFF);

  // Precompute BI+LC state with P[0..15] (lanes 0..1) and Keccak-256 closing pad bit 0x80 at byte 135.
  initLCState(baseP);
  xorBytesBI(baseP, 0, P, 0, 2);
  baseP[33] ^= 0x80000000 | 0;

  const keccak58Into = (out: Uint8Array, outOff: number): void => {
    s.set(baseP);
    xorBytesBI(s, 4, buf58, 16, 6);
    keccakP1600BI(s, t);
    write18(out, outOff, s);
  };

  const keccak62ToTmp18 = (): void => {
    s.set(baseP);
    xorBytesBI(s, 4, buf62, 16, 6);
    keccakP1600BI(s, t);
    write18(tmp18, 0, s);
  };

  const keccak76Into = (out: Uint8Array, outOff: number): void => {
    s.set(baseP);
    xorBytesBI(s, 4, buf76, 16, 8);
    keccakP1600BI(s, t);
    write18(out, outOff, s);
  };

  const keccakMultiInto = (out: Uint8Array, outOff: number, inp: Uint8Array): void => {
    keccakAbsorbBI(s, t, block136, 136, 0x01, inp);
    write18(out, outOff, s);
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
    writeAdrsAt(buf72, N, layer, tree, typ, keypair, word2, word3);
    keccakAbsorbBI(s, t, block136, 136, 0x1f, buf72);
    keccakSqueezeBytesBI(s, t, 17, out);
  };

  /** Compute a single WOTS+C chain from `start` to `stop`, using `buf58` with `CHAIN` adrs preset. */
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
    copyN(buf58, PAYLOAD_OFF, inp, inpOff, N);
    for (let j = start; j < stop; j++) {
      buf58[39] = j;
      keccak58Into(buf58, PAYLOAD_OFF);
    }
    copyN(out, outOff, buf58, PAYLOAD_OFF, N);
  };

  /** Compute WOTS+C public key at `(layer, tree, leaf)` from `S` into `out[outOff..]`. */
  const wotsPkInto = (
    out: Uint8Array,
    outOff: number,
    layer: number,
    tree: number,
    leaf: number
  ): void => {
    const ends = buf688.subarray(PAYLOAD_OFF);
    secretsInto(ends, layer, tree, AddressType.WOTS_PRF, leaf, 0, 0);
    writeAdrsAt(buf58, N, layer, tree, AddressType.CHAIN, leaf, 0, 0);
    for (let i = 0; i < V; i++) {
      buf58[35] = i;
      runChainInto(buf688, PAYLOAD_OFF + i * N, buf688, PAYLOAD_OFF + i * N, 0, W - 1);
    }
    writeAdrsAt(buf688, N, layer, tree, AddressType.WOTS_PK, leaf, 0, 0);
    keccakMultiInto(out, outOff, buf688);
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
    writeAdrsAt(buf58, N, layer, tree, AddressType.CHAIN, leaf, 0, 0);
    for (let i = 0; i < V; i++) {
      buf58[35] = i;
      runChainInto(buf688, PAYLOAD_OFF + i * N, sig, sigOff + 4 + i * N, digits[i], W - 1);
    }
    writeAdrsAt(buf688, N, layer, tree, AddressType.WOTS_PK, leaf, 0, 0);
    keccakMultiInto(out, outOff, buf688);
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
    writeAdrsAt(buf62, N, layer, tree, AddressType.ENCODING, leaf, 0, 0);
    copyN(buf62, PAYLOAD_OFF, M, 0, N);
    writeBE32(buf62, PAYLOAD_OFF + N, counter);
    keccak62ToTmp18();
    let sum = 0;
    for (let i = 0; i < N; i++) {
      const b = tmp18[i];
      sum += (b >>> 4) + (b & 0x0f);
    }
    if (sum === T && digitsOut !== null) {
      for (let i = 0; i < N; i++) {
        const b = tmp18[i];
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
    writeAdrsAt(buf62, N, layer, tree, AddressType.ENCODING, leaf, 0, 0);
    copyN(buf62, PAYLOAD_OFF, M, 0, N);
    let found = -1;
    for (let c = 0; c < ATTEMPTS; c++) {
      buf62[58] = c >>> 24;
      buf62[59] = c >>> 16;
      buf62[60] = c >>> 8;
      buf62[61] = c;
      keccak62ToTmp18();
      let sum = 0;
      for (let i = 0; i < N; i++) {
        const b = tmp18[i];
        sum += (b >>> 4) + (b & 0x0f);
      }
      if (sum === T) {
        for (let i = 0; i < N; i++) {
          const b = tmp18[i];
          digitsOut[2 * i] = b >>> 4;
          digitsOut[2 * i + 1] = b & 0x0f;
        }
        found = c;
        break;
      }
    }
    if (found < 0) throw new Error('leanSPHINCS: WOTS+C counter search exhausted');
    writeBE32(sigOut, sigOff, found);
    const starts = buf688.subarray(PAYLOAD_OFF);
    secretsInto(starts, layer, tree, AddressType.WOTS_PRF, leaf, 0, 0);
    writeAdrsAt(buf58, N, layer, tree, AddressType.CHAIN, leaf, 0, 0);
    for (let i = 0; i < V; i++) {
      buf58[35] = i;
      runChainInto(sigOut, sigOff + 4 + i * N, buf688, PAYLOAD_OFF + i * N, 0, digitsOut[i]);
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
    const counter = readBE32(sig, sigOff);
    if (wotsDigitsSum(layer, tree, leaf, M, counter, digits) !== T) return false;
    wotsPkFinishInto(out, 0, layer, tree, leaf, sig, sigOff, digits);
    return true;
  };

  /** Hash two 18 B Merkle children using `buf76` with `layer/tree/typ/keypair` preset. */
  const hashNodeInBuf76 = (
    out: Uint8Array,
    outOff: number,
    left: Uint8Array,
    leftOff: number,
    right: Uint8Array,
    rightOff: number
  ): void => {
    copyN(buf76, PAYLOAD_OFF, left, leftOff, N);
    copyN(buf76, PAYLOAD_OFF + N, right, rightOff, N);
    keccak76Into(out, outOff);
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
    writeAdrsAt(buf76, N, layer, tree, AddressType.TREE, 0, z, idx);
    hashNodeInBuf76(out, outOff, left, leftOff, right, rightOff);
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
      writeAdrsAt(buf58, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      writeAdrsAt(buf76, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      for (let c = 0; c < K; c++) {
        const s = indices[c];
        const openOff = sigOff + c * FORS_OPENING_LEN;
        secretsInto(sk, 0, tree, AddressType.FORS_PRF, leaf, 0, c << A);
        copyN(sigOut, openOff, sk, s * N, N);

        const cBase = c << A;
        for (let j = 0; j < FORS_LEAVES; j++) {
          const leafWord3 = cBase + j;
          buf58[38] = leafWord3 >>> 8;
          buf58[39] = leafWord3;
          copyN(buf58, PAYLOAD_OFF, sk, j * N, N);
          keccak58Into(cur, 0);

          let idx = j;
          let z = 0;
          while (true) {
            if (z < A && idx === ((s >>> z) ^ 1)) {
              copyN(sigOut, openOff + (1 + z) * N, cur, 0, N);
            }
            if (z === A) {
              copyN(buf328, PAYLOAD_OFF + c * N, cur, 0, N);
              break;
            }
            if ((idx & 1) === 0) {
              copyN(stack, z * N, cur, 0, N);
              break;
            }
            idx >>>= 1;
            z++;
            const nodeWord3 = (c << (A - z)) + idx;
            buf76[35] = z;
            buf76[38] = nodeWord3 >>> 8;
            buf76[39] = nodeWord3;
            hashNodeInBuf76(cur, 0, stack, (z - 1) * N, cur, 0);
          }
        }
      }
      writeAdrsAt(buf328, N, 0, tree, AddressType.FORS_ROOTS, leaf, 0, 0);
      keccakMultiInto(pkOut, 0, buf328);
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
      writeAdrsAt(buf58, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      writeAdrsAt(buf76, N, 0, tree, AddressType.FORS_TREE, leaf, 0, 0);
      for (let c = 0; c < K; c++) {
        let idx = indices[c];
        const openOff = sigOff + c * FORS_OPENING_LEN;
        const leafWord3 = (c << A) + idx;
        buf58[38] = leafWord3 >>> 8;
        buf58[39] = leafWord3;
        copyN(buf58, PAYLOAD_OFF, sig, openOff, N);
        keccak58Into(cur, 0);

        for (let z = 1; z <= A; z++) {
          const sibOff = openOff + z * N;
          const isRight = (idx & 1) === 1;
          idx >>>= 1;
          const nodeWord3 = (c << (A - z)) + idx;
          buf76[35] = z;
          buf76[38] = nodeWord3 >>> 8;
          buf76[39] = nodeWord3;
          if (isRight) hashNodeInBuf76(cur, 0, sig, sibOff, cur, 0);
          else hashNodeInBuf76(cur, 0, cur, 0, sig, sibOff);
        }
        copyN(buf328, PAYLOAD_OFF + c * N, cur, 0, N);
      }
      writeAdrsAt(buf328, N, 0, tree, AddressType.FORS_ROOTS, leaf, 0, 0);
      keccakMultiInto(pkOut, 0, buf328);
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
      writeAdrsAt(buf76, N, layer, tree, AddressType.TREE, 0, 0, 0);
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
          buf76[35] = z;
          buf76[39] = idx;
          hashNodeInBuf76(cur, 0, stack, (z - 1) * N, cur, 0);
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
    writeAdrsAt(buf76, N, layer, tree, AddressType.TREE, 0, 0, 0);
    let idx = leaf;
    for (let z = 1; z <= height; z++) {
      const sibOff = pathOff + (z - 1) * N;
      const isRight = (idx & 1) === 1;
      idx >>>= 1;
      buf76[35] = z;
      writeBE32(buf76, 36, idx);
      if (isRight) hashNodeInBuf76(val, 0, path, sibOff, val, 0);
      else hashNodeInBuf76(val, 0, val, 0, path, sibOff);
    }
  };

  const clean = (): void => {
    s.fill(0);
    t.fill(0);
    baseP.fill(0);
    cleanBytes(block136, tmp18, buf58, buf62, buf72, buf76, buf328, buf688);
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

/** Single-block Keccak-256: `prf (32) || P (18) || FRAME (42) || msg (36)` = 128 B -> N bytes. */
function prfMsgInto(out: Uint8Array, prf: Uint8Array, P: Uint8Array, msg: Uint8Array): void {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const buf = new Uint8Array(136);
  try {
    buf.set(prf, 0);
    buf.set(P, PRF_LEN);
    buf.set(FRAME, PRF_LEN + N);
    buf.set(msg, PRF_LEN + N + FRAME.length);
    buf[128] = 0x01;
    initLCState(s);
    xorBytesBI(s, 0, buf, 0, 17);
    s[33] ^= 0x80000000 | 0;
    keccakP1600BI(s, t);
    write18(out, 0, s);
  } finally {
    s.fill(0);
    t.fill(0);
    cleanBytes(buf);
  }
}

/** Single-block Keccak-256: `R (18) || P (18) || root (18) || FRAME (42) || msg (36)` = 132 B. */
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
  const d = new Uint8Array(24);
  buf.set(R, 0);
  buf.set(P, N);
  buf.set(root, 2 * N);
  buf.set(FRAME, 3 * N);
  buf.set(msg, 3 * N + FRAME.length);
  buf[132] = 0x01;
  initLCState(s);
  xorBytesBI(s, 0, buf, 0, 17);
  s[33] ^= 0x80000000 | 0;
  keccakP1600BI(s, t);
  writeBIState(d, 0, s, 3);
  const tree0 = ((d[20] & 0x7f) << 16) | (d[21] << 8) | d[22];
  const leaf0 = d[23] & 0x1f;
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
  const d = new Uint8Array(24);
  try {
    buf.set(R, 0);
    buf.set(P, N);
    buf.set(root, 2 * N);
    buf.set(FRAME, 3 * N);
    buf.set(msg, 3 * N + FRAME.length);
    buf[132] = 0x01;
    // Lanes 3..16 (bytes 24..135) are invariant across grinding attempts; only lanes 0..2 vary.
    initLCState(base);
    xorBytesBI(base, 6, buf, 24, 14);
    base[33] ^= 0x80000000 | 0;
    for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
      s.set(base);
      xorBytesBI(s, 0, buf, 0, 3);
      keccakP1600BI(s, t);
      writeBIState(d, 0, s, 3);
      const tree0 = ((d[20] & 0x7f) << 16) | (d[21] << 8) | d[22];
      if (tree0 >>> 5 < keptLeaves) {
        copyN(R, 0, buf, 0, N);
        decodeForsIndices(d, indicesOut);
        return ((tree0 << 5) | (d[23] & 0x1f)) >>> 0;
      }
      // Big-endian increment mod 2^144 in place at buf[0..17]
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
      // TAG (11) || 0^6 (6) || b (1) || adrs(0, 0, KEYS) (22) || S (32) = 72 bytes
      keyBuf.set(TAG, 0);
      keyBuf[17] = b;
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

      // Compute surrogates above the kept subtree (if b < 18) and climb to the top root.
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

      // Layer 2 (height 18: b siblings from kept subtree + 18-b surrogates)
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
 * Sizes: `seed = 32`, `publicKey = 36`, `secretKey = 37090`, `message = 36`, `signature = 5646`.
 * Proved secure up to 340,000 signatures at 143 bits.
 * @example
 * Generate deterministic leanSPHINCS keys, sign a 36-byte message, and verify it.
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
  createLeanSphincs('standard', 10, 340_000))();

/**
 * leanSPHINCS automated-user profile (`b = 18`, keeps all `2^18` top-tree leaves).
 * Sizes: `seed = 32`, `publicKey = 36`, `secretKey = 9437266`, `message = 36`, `signature = 5646`.
 * Proved secure up to 32,610,000 signatures at 143 bits.
 * Note: key generation builds all `2^18` top-tree leaves (~144M Keccak-f permutations).
 */
export const lean_sphincs_automated: LeanSphincsSigner = /* @__PURE__ */ (() =>
  createLeanSphincs('automated', 18, 32_610_000))();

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
