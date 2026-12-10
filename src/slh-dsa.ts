/**
 * SLH-DSA: StateLess Hash-based Digital Signature Standard from
 * [FIPS-205](https://csrc.nist.gov/pubs/fips/205/ipd). A.k.a. Sphincs+ v3.1.
 *
 * There are many different kinds of SLH, but basically `sha2` / `shake` indicate internal hash,
 * `128` / `192` / `256` indicate security level, and `s` /`f` indicate trade-off (Small / Fast).
 *
 * Hashes function similarly to signatures. You hash a private key to get a public key,
 * which can be used to verify the private key. However, this only works once since
 * disclosing the pre-image invalidates the key.
 *
 * To address the "one-time" limitation, we can use a Merkle tree root hash:
 * h(h(h(0) || h(1)) || h(h(2) || h(3))))
 *
 * This allows us to have the same public key output from the hash, but disclosing one
 * path in the tree doesn't invalidate the others. By choosing a path related to the
 * message, we can "sign" it.
 *
 * Limitation: Only a fixed number of signatures can be made. For instance, a Merkle tree
 * with depth 8 allows 256 distinct messages. Using different trees for each node can
 * prevent forgeries, but the key will still degrade over time.
 *
 * WOTS: One-time signatures (can be forged if same key used twice).
 * FORS: Forest of Random Subsets
 *
 * Check out [official site](https://sphincs.org) & [repo](https://github.com/sphincs/sphincsplus).
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { hmac } from '@noble/hashes/hmac.js';
import { _SHA512, sha256, sha512 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { concatBytes, type CHash } from '@noble/hashes/utils.js';
import {
  initLCState,
  keccakP1600BI,
  sha256Compress,
  writeBILane,
  writeBIState,
  xorBytesBI,
} from './_hashes.ts';
import {
  abytes,
  checkHash,
  cleanBytes,
  copyBytes,
  equalBytes,
  getMask,
  getMessage,
  getMessagePrehash,
  randomBytes,
  validateSigOpts,
  validateVerOpts,
  type Signer,
  type SigOpts,
  type VerOpts,
} from './utils.ts';

// Keys the internal SLH-DSA surface accepts. `context` is deliberately absent: the public
// wrappers consume it when they format M' and must not forward it, because a key that is
// accepted and then never read is the same silent downgrade this validation exists to prevent.
// `extraEntropy` is signing-only, so verification (which takes no options of its own) has none.
const INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze(['extraEntropy'] as const);
const INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([] as const);

/**
 * * N: Security parameter (in bytes). W: Winternitz parameter
 * * H: Hypertree height. D: Hypertree layers
 * * K: FORS trees numbers. A: FORS trees height
 */
export type SphincsOpts = {
  /** Security parameter in bytes. */
  N: number;
  /** Winternitz parameter. */
  W: number;
  /** Total hypertree height. */
  H: number;
  /** Number of hypertree layers. */
  D: number;
  /** Number of FORS trees. */
  K: number;
  /** Height of each FORS tree. */
  A: number;
  /** Target security level in bits. */
  securityLevel: number;
};

/** Hash customization options for SLH-DSA context creation. */
export type SphincsHashOpts = {
  /** Whether to use the compressed-address variant from the standard. */
  isCompressed?: boolean;
  /** Factory that binds one parameter set to one per-key hash context generator. */
  getContext: GetContext;
};

type InternalSphincsHashOpts = SphincsHashOpts & { isCompressed: boolean };

/** Winternitz signature params. */
/**
 * Built-in SLH-DSA Table 2 subset keyed by strength/profile.
 * SHA2 and SHAKE pairs share the same numeric rows here, so the hash family is chosen separately.
 * `securityLevel` stores 128/192/256-bit strengths for `checkHash(...)`,
 * not Table 2's category labels 1/3/5.
 * Other Table 2 columns such as `m`, public-key bytes, and signature bytes
 * stay derived at the export layer.
 */
export const PARAMS: Record<string, SphincsOpts> = /* @__PURE__ */ (() =>
  Object.freeze({
    '128f': Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
    '128s': Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
    '192f': Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
    '192s': Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
    '256f': Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
    '256s': Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 }),
  } as const))();

// FIPS 205 `ADRS.setTypeAndClear(...)` selectors. Local names shorten the spec labels
// (`WOTS_HASH` -> `WOTS`, `TREE` -> `HASHTREE`, `FORS_ROOTS` -> `FORSPK`).
const AddressType = /* @__PURE__ */ Object.freeze({
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6,
} as const);

/** Address byte array of size `ADDR_BYTES`. */
export type ADRS = Uint8Array;

/** Hash and tweakable-hash callbacks bound to one SLH-DSA keypair context.
 * `PRFaddr` reuses its own output buffer. With SHAKE, `thash1` and `thashN` share a second
 * output buffer. With SHA-2, each has its own. Copy a result before another call overwrites
 * its buffer. `clean()` wipes these buffers along with the hash states.
 */
export type Context = {
  /**
   * Derive a PRF output for one address.
   * @param addr - Address bytes.
   * @returns PRF output bytes (scratch view; copy to retain).
   */
  PRFaddr: (addr: ADRS) => Uint8Array<ArrayBuffer>;
  /**
   * Derive the randomized message hash prefix.
   * @param skPRF - Secret PRF seed.
   * @param random - Per-signature randomness.
   * @param msg - Message bytes.
   * @returns PRF output bytes.
   */
  PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Hash one randomized message transcript.
   * @param R - Randomized message prefix.
   * @param pk - Public key bytes.
   * @param m - Message bytes.
   * @param outLen - Output length in bytes.
   * @returns Transcript hash bytes.
   */
  Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen: number) => Uint8Array<ArrayBuffer>;
  /**
   * Tweakable hash over one input block.
   * @param input - Input block.
   * @param addr - Address bytes.
   * @returns Hash output bytes.
   */
  thash1: (input: Uint8Array, addr: ADRS) => Uint8Array<ArrayBuffer>;
  /**
   * Tweakable hash over multiple input blocks.
   * @param blocks - Number of input blocks.
   * @param input - Concatenated input bytes.
   * @param addr - Address bytes.
   * @returns Hash output bytes.
   */
  thashN: (blocks: number, input: Uint8Array, addr: ADRS) => Uint8Array<ArrayBuffer>;
  /** Wipe any buffered hash state for the current context. */
  clean: () => void;
};

// Internal zero-copy fast paths implemented by built-in SHAKE and SHA-2 contexts.
type FastContext = Context & {
  prfInto?: (out: Uint8Array, outOff: number, addr: ADRS) => void;
  thash1Into?: (
    out: Uint8Array,
    outOff: number,
    inp: Uint8Array,
    inpOff: number,
    addr: ADRS
  ) => void;
  thash2Into?: (out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS) => void;
  forsLeafInto?: (
    out: Uint8Array,
    outOff: number,
    addr: ADRS,
    prfOut?: Uint8Array | null,
    prfOff?: number
  ) => void;
  wotsChainGen?: (
    pkOut: Uint8Array,
    pkOff: number,
    sigOut: Uint8Array | null,
    sigOff: number,
    addr: ADRS,
    sigStep: number
  ) => void;
  wotsChainSigOnly?: (sigOut: Uint8Array, sigOff: number, addr: ADRS, steps: number) => void;
  wotsChainVer?: (
    pkOut: Uint8Array,
    pkOff: number,
    sigIn: Uint8Array,
    sigOff: number,
    addr: ADRS,
    start: number
  ) => void;
};

/** Factory that creates a context generator for one SLH-DSA parameter set. */
export type GetContext = (
  opts: SphincsOpts
) => (pub_seed: Uint8Array, sk_seed?: Uint8Array) => Context;

/**
 * Prepared SLH-DSA signing context with cached public top XMSS tree (layer `D - 1`).
 * Only public Merkle tree nodes and a detached copy of `publicKey` are cached; no secret key
 * material (`SK.seed` / `SK.prf`) is retained. `sign()` validates that `secretKey` matches
 * `publicKey` and skips recomputing the `2^(H/D) - 1` sibling WOTS leaves of the top layer.
 */
export type SLHDSAPrepared = {
  /** Detached copy of the public key bound to this cached top tree. */
  publicKey: Uint8Array<ArrayBuffer>;
  /**
   * Sign one message using the cached top XMSS tree; throws if `secretKey` does not match
   * `publicKey` or if called after `clean()`.
   * @param msg - Message bytes.
   * @param secretKey - Secret key bytes matching `publicKey`.
   * @param opts - Optional signing options ({@link SigOpts}).
   * @returns Signature bytes identical to `Signer.sign`.
   */
  sign: (msg: Uint8Array, secretKey: Uint8Array, opts?: SigOpts) => Uint8Array<ArrayBuffer>;
  /** Wipe cached top-tree nodes and mark this prepared context unusable. */
  clean: () => void;
};

// Local FIPS 205 Algorithm 4 `base_2^b(...)` implementation. Bits are consumed in big-endian
// order within each input byte, and callers must provide at least `ceil(outLen * b / 8)` bytes;
// short inputs are not rejected and would zero-extend implicitly.
const base2b = (outLen: number, b: number) => {
  const mask = getMask(b);
  return (bytes: Uint8Array): Uint32Array<ArrayBuffer> => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = (total << 8) | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = (total >>> bits) & mask;
    }
    return baseB;
  };
};

const _1n = /* @__PURE__ */ BigInt(1);
const _8n = /* @__PURE__ */ BigInt(8);
const _0xffn = /* @__PURE__ */ BigInt(0xff);

function getMaskBig(bits: number) {
  return (_1n << BigInt(bits)) - _1n; // 4 -> 0b1111
}

function bytesToBigIntBE(bytes: Uint8Array, off: number, len: number): bigint {
  let n = BigInt(0);
  for (let i = 0; i < len; i++) n = (n << _8n) | BigInt(bytes[off + i]);
  return n;
}

function copyN(dst: Uint8Array, dstOff: number, src: Uint8Array, srcOff: number, n: number): void {
  for (let i = 0; i < n; i++) dst[dstOff + i] = src[srcOff + i];
}

/** Public SLH-DSA signer with prehash customization and top-tree preparation. */
export type SphincsSigner = Signer & {
  internal: Signer;
  securityLevel: number;
  prehash: (hash: CHash) => Signer;
  prepare: (secretKey: Uint8Array) => SLHDSAPrepared;
};

/** One parameter/hash instantiation of the public SLH-DSA API.
 * `keygen(seed)` is a deterministic 3N-byte library hook around the internal keygen flow,
 * and `getPublicKey(secretKey)` only extracts the embedded public key
 * instead of recomputing `PK.root`.
 */
function gen(opts: SphincsOpts, hashOpts_: InternalSphincsHashOpts): SphincsSigner {
  const hashOpts = hashOpts_ as InternalSphincsHashOpts;
  const { N, W, H, D, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16) throw new Error('Unsupported Winternitz parameter');
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = (8 * N) / WOTS_LOGW; // 2 * N
  const WOTS_LEN2 = 3; // For W = 16 and N in {16, 24, 32}
  const TREE_HEIGHT = Math.floor(H / D);
  const TOP_TREE_LEAVES = 1 << TREE_HEIGHT;
  const TOP_TREE_NODES = (TOP_TREE_LEAVES << 1) - 1;
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N;
  const AUTH_BYTES = TREE_HEIGHT * N;
  const FORS_TREE_BYTES = (A + 1) * N;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N + FORS_BYTES + D * HT_LAYER_BYTES;
  const PK_LEN = 2 * N;
  const SK_LEN = 4 * N;
  const SEED_LEN = 3 * N;

  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP_ADDR2 = isComp ? 12 : 22;
  const OFFSET_KP_ADDR1 = isComp ? 13 : 23;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const OFFSET_HASH_ADDR = isComp ? 21 : 31;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const WIDE_KP = TREE_HEIGHT > 8;

  const setTree = (addr: ADRS, tree: bigint): void => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n) addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr: ADRS, index: number): void => {
    addr[OFFSET_TREE_INDEX] = index >>> 24;
    addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
    addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
    addr[OFFSET_TREE_INDEX + 3] = index;
  };
  const setKeypair = (addr: ADRS, kp: number): void => {
    addr[OFFSET_KP_ADDR1] = kp;
    if (WIDE_KP) addr[OFFSET_KP_ADDR2] = kp >>> 8;
  };
  const copySubtree = (dst: ADRS, src: ADRS): void => {
    for (let i = 0; i < SUBTREE_LEN; i++) dst[i] = src[i];
  };
  const copyKeypairAddr = (dst: ADRS, src: ADRS): void => {
    copySubtree(dst, src);
    dst[OFFSET_KP_ADDR1] = src[OFFSET_KP_ADDR1];
    if (WIDE_KP) dst[OFFSET_KP_ADDR2] = src[OFFSET_KP_ADDR2];
  };

  // FIPS 205 WOTS+ base-16 chain lengths (W = 16, len2 = 3): directly unpack nibbles + checksum.
  const chainLengthsInto = (msg: Uint8Array, out: Uint32Array): void => {
    let csum = 0;
    for (let i = 0, p = 0; i < N; i++) {
      const b = msg[i];
      const hi = b >>> 4;
      const lo = b & 0xf;
      out[p++] = hi;
      out[p++] = lo;
      csum += 30 - hi - lo;
    }
    out[WOTS_LEN1] = (csum >>> 8) & 0xf;
    out[WOTS_LEN1 + 1] = (csum >>> 4) & 0xf;
    out[WOTS_LEN1 + 2] = csum & 0xf;
  };
  const messageToIndices = base2b(K, A);

  const TREE_BITS = TREE_HEIGHT * (D - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil((A * K) / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);

  // `pk` is the full public key byte string `PK.seed || PK.root`; after splitting `Hmsg`,
  // mask away any spare high bits so `idx_tree` / `idx_leaf` match the spec's final mod-2^k steps.
  const hashMessage = (R: Uint8Array, pk: Uint8Array, msg: Uint8Array, context: Context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };

  // Iterative `xmss_node` / `xmss_sign` core for FORS trees (height = A).
  const forsTreehash = (
    context: FastContext,
    leafIdx: number,
    idxOffset: number,
    treeAddr: ADRS,
    leafAddr: ADRS,
    stack: Uint8Array,
    current: Uint8Array,
    authOut: Uint8Array,
    authOff: number,
    rootOut: Uint8Array,
    rootOff: number,
    prfOut: Uint8Array,
    prfOff: number
  ): void => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N, leafAddr, idx === leafIdx ? prfOut : null, prfOff);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
        if (idx === leafIdx) copyN(prfOut, prfOff, prf, 0, N);
        leafAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        copyN(current, N, context.thash1(prf, leafAddr), 0, N);
      }
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N, N);
          return;
        }
        if ((i ^ l) === 1) copyN(authOut, authOff + h * N, current, N, N);
        if ((i & 1) === 0 && idx < maxIdx) break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N, N);
        if (thash2Into) thash2Into(current, N, current, treeAddr);
        else copyN(current, N, context.thashN(2, current, treeAddr), 0, N);
      }
      copyN(stack, h * N, current, N, N);
    }
  };

  // Fused `xmss_sign` / `xmss_node` core for hypertree layers (height = TREE_HEIGHT).
  const merkleSign = (
    context: FastContext,
    wotsAddr: ADRS,
    treeAddr: ADRS,
    leafIdx: number,
    wotsSteps: Uint32Array | null,
    wotsPk: Uint8Array,
    stack: Uint8Array,
    current: Uint8Array,
    leafAddr: ADRS,
    pkAddr: ADRS,
    sigWotsOut: Uint8Array | null,
    sigWotsOff: number,
    authOut: Uint8Array | null,
    authOff: number,
    rootOut: Uint8Array,
    rootOff: number,
    skipRoot = false,
    treeNodesOut: Uint8Array | null = null
  ): void => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;

    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const wotsChainSigOnly = context.wotsChainSigOnly;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (isTarget && skipRoot && wotsChainSigOnly) {
        // Top hypertree layer: PK.root is already known, so only the WOTS signature (avg 7.5 steps)
        // is needed for the target leaf; skip the remaining chain steps and WOTS PK compression.
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainSigOnly(sigWotsOut, sigWotsOff + i * N, leafAddr, wotsSteps[i]);
        }
      } else if (wotsChainGen) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(
            wotsPk,
            i * N,
            isTarget ? sigWotsOut : null,
            sigWotsOff + i * N,
            leafAddr,
            isTarget ? wotsSteps![i] : -1
          );
        }
        copyN(current, N, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N);
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          const wotsK = isTarget ? wotsSteps![i] : -1;
          const pkOff = i * N;
          const pk = wotsPk.subarray(pkOff, pkOff + N);
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          leafAddr[OFFSET_HASH_ADDR] = 0;
          leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
          pk.set(context.PRFaddr(leafAddr));
          leafAddr[OFFSET_TYPE] = AddressType.WOTS;
          for (let k = 0; ; k++) {
            if (k === wotsK) copyN(sigWotsOut!, sigWotsOff + pkOff, pk, 0, N);
            if (k === W - 1) break;
            leafAddr[OFFSET_HASH_ADDR] = k;
            pk.set(context.thash1(pk, leafAddr));
          }
        }
        copyN(current, N, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N);
      }
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (treeNodesOut !== null) {
          // Flat heap layout by height `h`: level `h` starts at `TOP_TREE_NODES - (2 << (TREE_HEIGHT - h)) + 1`.
          const levelOff = TOP_TREE_NODES - (2 << (TREE_HEIGHT - h)) + 1;
          copyN(treeNodesOut, (levelOff + i) * N, current, N, N);
        }
        if (h === TREE_HEIGHT) {
          if (!skipRoot) copyN(rootOut, rootOff, current, N, N);
          return;
        }
        if (authOut !== null && (i ^ l) === 1) copyN(authOut, authOff + h * N, current, N, N);
        if ((i & 1) === 0 && idx < maxIdx) break;
        if (skipRoot && i >> 1 === l >> 1) continue;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N, N);
        if (thash2Into) thash2Into(current, N, current, treeAddr);
        else copyN(current, N, context.thashN(2, current, treeAddr), 0, N);
      }
      copyN(stack, h * N, current, N, N);
    }
  };

  // Algorithm 11 / 17 root reconstruction directly from an auth path slice into `out[outOff..]`.
  const computeRootInto = (
    leaf: Uint8Array,
    leafOff: number,
    leafIdx: number,
    idxOffset: number,
    authSrc: Uint8Array,
    authOff: number,
    treeHeight: number,
    context: FastContext,
    addr: ADRS,
    buffer: Uint8Array,
    out: Uint8Array,
    outOff: number
  ): void => {
    const thash2Into = context.thash2Into;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N, leaf, leafOff, N);
      copyN(buffer, 0, authSrc, authOff, N);
    } else {
      copyN(buffer, 0, leaf, leafOff, N);
      copyN(buffer, N, authSrc, authOff, N);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N;
      if ((leafIdx & 1) !== 0) {
        if (thash2Into) thash2Into(buffer, N, buffer, addr);
        else copyN(buffer, N, context.thashN(2, buffer, addr), 0, N);
        copyN(buffer, 0, authSrc, aOff, N);
      } else {
        if (thash2Into) thash2Into(buffer, 0, buffer, addr);
        else copyN(buffer, 0, context.thashN(2, buffer, addr), 0, N);
        copyN(buffer, N, authSrc, aOff, N);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    if (thash2Into) thash2Into(out, outOff, buffer, addr);
    else copyN(out, outOff, context.thashN(2, buffer, addr), 0, N);
  };

  const signCore = (
    msg: Uint8Array,
    sk: Uint8Array,
    opts: SigOpts,
    cachedTopTree: Uint8Array | null
  ): Uint8Array<ArrayBuffer> => {
    opts = validateSigOpts(opts, INTERNAL_SIG_OPT_KEYS);
    abytes(sk, SK_LEN, 'secretKey');
    const skSeed = sk.subarray(0, N);
    const skPRF = sk.subarray(N, 2 * N);
    const pk = sk.subarray(2 * N, SK_LEN);
    const pkSeed = pk.subarray(0, N);
    const { extraEntropy } = opts;
    const ownRand = extraEntropy === undefined;
    const random: Uint8Array =
      extraEntropy === false ? pkSeed : ownRand ? randomBytes(N) : abytes(extraEntropy, N);
    const context = getContext(pkSeed, skSeed) as FastContext;
    const wotsAddr = new Uint8Array(ADDR_BYTES);
    const forsLeaf = new Uint8Array(ADDR_BYTES);
    const forsTreeAddr = new Uint8Array(ADDR_BYTES);
    const forsPkAddr = new Uint8Array(ADDR_BYTES);
    const treeAddr = new Uint8Array(ADDR_BYTES);
    const leafAddr = new Uint8Array(ADDR_BYTES);
    const pkAddr = new Uint8Array(ADDR_BYTES);
    const forsRoots = new Uint8Array(K * N);
    const forsStack = new Uint8Array(A * N);
    const htStack = new Uint8Array(AUTH_BYTES);
    const current = new Uint8Array(2 * N);
    const wotsPk = new Uint8Array(WOTS_BYTES);
    const wotsSteps = new Uint32Array(WOTS_LEN);
    const root = new Uint8Array(N);
    let indices: Uint32Array | undefined;
    let R: Uint8Array | undefined;
    try {
      const SIG = new Uint8Array(SIG_LEN);
      // Generate randomizer R ← PRFmsg(SK.prf, opt_rand, M)
      R = context.PRFmsg(skPRF, random, msg);
      SIG.set(R, 0);
      let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
      wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
      setTree(wotsAddr, tree);
      setKeypair(wotsAddr, leafIdx);
      copyKeypairAddr(forsLeaf, wotsAddr);
      copyKeypairAddr(forsTreeAddr, wotsAddr);
      indices = messageToIndices(md);
      // FORS signatures directly into SIG[N..]: capture the target leaf's FORSPRF secret value
      // during forsTreehash instead of hashing FORSPRF twice.
      let sigOff = N;
      forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
      for (let i = 0; i < K; i++) {
        const idxOffset = i << A;
        const prfOff = sigOff;
        sigOff += N;
        forsTreehash(
          context,
          indices[i],
          idxOffset,
          forsTreeAddr,
          forsLeaf,
          forsStack,
          current,
          SIG,
          sigOff,
          forsRoots,
          i * N,
          SIG,
          prfOff
        );
        sigOff += A * N;
      }
      copyKeypairAddr(forsPkAddr, wotsAddr);
      forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
      root.set(context.thashN(K, forsRoots, forsPkAddr));
      // Hypertree WOTS+ signatures directly into SIG
      treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
      for (let i = 0; i < D; i++, tree >>= TREE_HEIGHT_BIG) {
        treeAddr[OFFSET_LAYER] = i;
        setTree(treeAddr, tree);
        copySubtree(wotsAddr, treeAddr);
        setKeypair(wotsAddr, leafIdx);
        chainLengthsInto(root, wotsSteps);
        if (i === D - 1 && cachedTopTree !== null) {
          // Top layer with cached public Merkle tree: compute only the single target WOTS signature
          // and copy its authentication path directly from `cachedTopTree`.
          leafAddr.fill(0);
          copySubtree(leafAddr, wotsAddr);
          setKeypair(leafAddr, leafIdx);
          const wotsChainSigOnly = context.wotsChainSigOnly;
          if (wotsChainSigOnly) {
            for (let j = 0; j < WOTS_LEN; j++) {
              leafAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainSigOnly(SIG, sigOff + j * N, leafAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              const steps = wotsSteps[j];
              const pkOff = j * N;
              const pkBuf = wotsPk.subarray(pkOff, pkOff + N);
              leafAddr[OFFSET_CHAIN_ADDR] = j;
              leafAddr[OFFSET_HASH_ADDR] = 0;
              leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
              pkBuf.set(context.PRFaddr(leafAddr));
              leafAddr[OFFSET_TYPE] = AddressType.WOTS;
              for (let k = 0; k < steps; k++) {
                leafAddr[OFFSET_HASH_ADDR] = k;
                pkBuf.set(context.thash1(pkBuf, leafAddr));
              }
              copyN(SIG, sigOff + pkOff, pkBuf, 0, N);
            }
          }
          const authOff = sigOff + WOTS_BYTES;
          for (let h = 0; h < TREE_HEIGHT; h++) {
            const levelOff = TOP_TREE_NODES - (2 << (TREE_HEIGHT - h)) + 1;
            const sibIdx = (leafIdx >>> h) ^ 1;
            copyN(SIG, authOff + h * N, cachedTopTree, (levelOff + sibIdx) * N, N);
          }
        } else {
          merkleSign(
            context,
            wotsAddr,
            treeAddr,
            leafIdx,
            wotsSteps,
            wotsPk,
            htStack,
            current,
            leafAddr,
            pkAddr,
            SIG,
            sigOff,
            SIG,
            sigOff + WOTS_BYTES,
            root,
            0,
            i === D - 1
          );
        }
        sigOff += HT_LAYER_BYTES;
        leafIdx = Number(tree & BigInt(LEAF_MASK));
      }
      return SIG;
    } finally {
      context.clean();
      if (R !== undefined) R.fill(0);
      if (ownRand) random.fill(0);
      if (indices !== undefined) indices.fill(0);
      wotsAddr.fill(0);
      forsLeaf.fill(0);
      forsTreeAddr.fill(0);
      forsPkAddr.fill(0);
      treeAddr.fill(0);
      leafAddr.fill(0);
      pkAddr.fill(0);
      forsRoots.fill(0);
      forsStack.fill(0);
      htStack.fill(0);
      current.fill(0);
      wotsPk.fill(0);
      wotsSteps.fill(0);
      root.fill(0);
    }
  };

  const internal: Signer = Object.freeze({
    info: Object.freeze({ type: 'internal-slh-dsa' }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N,
    }),
    keygen(seed?: Uint8Array) {
      const ownSeed = seed === undefined;
      if (!ownSeed) abytes(seed, SEED_LEN, 'seed');
      const s = ownSeed ? randomBytes(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N);
      const secretPRF = s.subarray(N, 2 * N);
      const publicSeed = s.subarray(2 * N, SEED_LEN);
      const context = getContext(publicSeed, secretSeed) as FastContext;
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N);
      try {
        topTreeAddr[OFFSET_LAYER] = D - 1;
        wotsAddr[OFFSET_LAYER] = D - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        // PK.root ← xmss_node(SK.seed, 0, h', PK.seed, ADRS)
        merkleSign(
          context,
          wotsAddr,
          topTreeAddr,
          ~0 >>> 0,
          null,
          wotsPk,
          stack,
          current,
          leafAddr,
          pkAddr,
          null,
          0,
          null,
          0,
          publicKey,
          N
        );
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N);
        secretKey.set(publicKey, 2 * N);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
        if (ownSeed) s.fill(0);
      }
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, SK_LEN, 'secretKey');
      return Uint8Array.from(secretKey.subarray(2 * N, SK_LEN));
    },
    sign: (msg: Uint8Array, sk: Uint8Array, opts: SigOpts = {}) => signCore(msg, sk, opts, null),
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
      // The internal verify reads no options; reject any so a stray key (e.g. a caller
      // mistaking this for the public verify and passing `context`) is reported rather than
      // silently swallowed by this function's arity.
      validateVerOpts(opts, INTERNAL_VER_OPT_KEYS);
      abytes(publicKey, PK_LEN, 'publicKey');
      // FIPS 205 Algorithm 20 step 1 rejects wrong-length signatures. Like ml-dsa, treat that as
      // API misuse and throw (TypeError for non-bytes, RangeError for a wrong length); only
      // correctly-sized signatures that fail verification return false.
      abytes(sig, SIG_LEN, 'signature');
      const pkSeed = publicKey.subarray(0, N);
      const pubRoot = publicKey.subarray(N, PK_LEN);
      const context = getContext(pkSeed) as FastContext;
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N);
      const leafBuf = new Uint8Array(N);
      const root = new Uint8Array(N);
      try {
        const random = sig.subarray(0, N);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        // FORS signature verification
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const thash1Into = context.thash1Into;
        let sigOff = N;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (thash1Into) thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          else
            copyN(leafBuf, 0, context.thash1(sig.subarray(sigOff, sigOff + N), forsTreeAddr), 0, N);
          sigOff += N;
          computeRootInto(
            leafBuf,
            0,
            indices[i],
            idxOffset,
            sig,
            sigOff,
            A,
            context,
            forsTreeAddr,
            buffer,
            forsRoots,
            i * N
          );
          sigOff += A * N;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        // Hypertree WOTS+ verification
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        for (let i = 0; i < D; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wotsChainVer) {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N, sig, sigOff + j * N, wotsAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              const start = wotsSteps[j];
              const pkOff = j * N;
              const out = wotsPk.subarray(pkOff, pkOff + N);
              copyN(wotsPk, pkOff, sig, sigOff + pkOff, N);
              for (let k = start; k < W - 1; k++) {
                wotsAddr[OFFSET_HASH_ADDR] = k;
                out.set(context.thash1(out, wotsAddr));
              }
            }
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(
            leafBuf,
            0,
            leafIdx,
            0,
            sig,
            sigOff,
            TREE_HEIGHT,
            context,
            treeAddr,
            buffer,
            root,
            0
          );
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    },
  });
  return Object.freeze({
    info: Object.freeze({ type: 'slh-dsa' }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg: Uint8Array, secretKey: Uint8Array, opts: SigOpts = {}) => {
      opts = validateSigOpts(opts);
      const M = getMessage(msg, opts.context);
      // `context` is consumed by getMessage() above; forwarding it would make the internal
      // surface accept a key it never reads.
      const res = internal.sign(M, secretKey, { extraEntropy: opts.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
      opts = validateVerOpts(opts);
      return internal.verify(sig, getMessage(msg, opts.context), publicKey);
    },
    prepare: (secretKey: Uint8Array): SLHDSAPrepared => {
      abytes(secretKey, SK_LEN, 'secretKey');
      const skSnap = copyBytes(secretKey);
      const skSeed = skSnap.subarray(0, N);
      const pk = copyBytes(skSnap.subarray(2 * N, SK_LEN));
      const pkSeed = pk.subarray(0, N);
      const expectedRoot = pk.subarray(N, PK_LEN);
      const topTree = new Uint8Array(TOP_TREE_NODES * N);
      const computedRoot = new Uint8Array(N);
      const context = getContext(pkSeed, skSeed) as FastContext;
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N);
      try {
        topTreeAddr[OFFSET_LAYER] = D - 1;
        wotsAddr[OFFSET_LAYER] = D - 1;
        merkleSign(
          context,
          wotsAddr,
          topTreeAddr,
          ~0 >>> 0,
          null,
          wotsPk,
          stack,
          current,
          leafAddr,
          pkAddr,
          null,
          0,
          null,
          0,
          computedRoot,
          0,
          false,
          topTree
        );
        if (!equalBytes(computedRoot, expectedRoot)) {
          topTree.fill(0);
          throw new Error('SLH-DSA.prepare: secretKey root check failed');
        }
      } finally {
        context.clean();
        skSnap.fill(0);
        computedRoot.fill(0);
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
      }
      let cleaned = false;
      return Object.freeze({
        publicKey: pk,
        sign: (msg: Uint8Array, sk: Uint8Array, opts: SigOpts = {}) => {
          if (cleaned) throw new Error('SLH-DSA.sign: prepared key used after clean()');
          opts = validateSigOpts(opts);
          abytes(sk, SK_LEN, 'secretKey');
          const skSnap = copyBytes(sk);
          try {
            if (!equalBytes(skSnap.subarray(2 * N, SK_LEN), pk))
              throw new Error('SLH-DSA.sign: secretKey does not match prepared publicKey');
            const M = getMessage(msg, opts.context);
            try {
              return signCore(M, skSnap, { extraEntropy: opts.extraEntropy }, topTree);
            } finally {
              cleanBytes(M);
            }
          } finally {
            skSnap.fill(0);
          }
        },
        clean: () => {
          if (!cleaned) {
            topTree.fill(0);
            cleaned = true;
          }
        },
      });
    },
    prehash: (hash: CHash): Signer => {
      checkHash(hash as CHash, securityLevel);
      const rawHash = hash as CHash;
      return Object.freeze({
        info: Object.freeze({ type: 'hashslh-dsa' }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg: Uint8Array, secretKey: Uint8Array, opts: SigOpts = {}) => {
          opts = validateSigOpts(opts);
          const M = getMessagePrehash(rawHash, msg, opts.context);
          // As above: getMessagePrehash() consumes `context`, so it must not travel further.
          const res = internal.sign(M, secretKey, { extraEntropy: opts.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
          opts = validateVerOpts(opts);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts.context), publicKey);
        },
      });
    },
  });
}

// FIPS 205 §11.1 SHAKE instantiation keeping single-block states natively in BI+LC form.
// WOTS chains and FORS leaves stay in BI form across every step: zero toBI/fromBI inside chains.
const genShake =
  (): GetContext =>
  (opts: SphincsOpts) =>
  (pubSeed: Uint8Array, skSeed?: Uint8Array): FastContext => {
    const { N } = opts;
    const nLanes = N >>> 3; // 2, 3, or 4
    const nWords = N >>> 2; // 4, 6, or 8
    const inpWord = nWords + 8; // 12, 14, or 16
    const h0 = shake256.create({}).update(pubSeed);
    const h0tmp = h0.clone();
    const s = new Int32Array(50);
    const t = new Int32Array(50);
    const thashOut = new Uint8Array(N);
    const prfOut = new Uint8Array(N);

    // Precompute BI+LC sponge templates with PK.seed, domain separator 0x1f, and final 0x80 bit.
    // All single-block inputs align on exact 8-byte lane boundaries (N in {16, 24, 32}, ADRS = 32B):
    // - 1-block (PK.seed || ADRS || M_N): total 64 / 80 / 96 bytes -> 0x1f at lane (nLanes + 4 + nLanes)
    // - 2-block (PK.seed || ADRS || M_2N): total 80 / 104 / 128 bytes -> 0x1f at lane (nLanes + 4 + 2*nLanes)
    // - SHAKE256 rate = 136 bytes -> final 0x80 at byte 135 = bit 63 of lane 16 -> odd word 33 bit 31.
    // 0x1f in lane byte 0 = bits 0..4 -> even bits {0, 2, 4} = 0x7, odd bits {1, 3} = 0x3.
    const tpl1 = new Int32Array(50);
    initLCState(tpl1);
    xorBytesBI(tpl1, 0, pubSeed, 0, nLanes);
    const pad1Word = inpWord + nWords; // 16, 20, or 24
    tpl1[pad1Word] ^= 0x7;
    tpl1[pad1Word + 1] ^= 0x3;
    tpl1[33] ^= 0x80000000 | 0;

    const tplPrf = tpl1.slice();
    if (skSeed) xorBytesBI(tplPrf, inpWord, skSeed, 0, nLanes);

    const tpl2 = new Int32Array(50);
    initLCState(tpl2);
    xorBytesBI(tpl2, 0, pubSeed, 0, nLanes);
    const pad2Word = inpWord + (nWords << 1); // 20, 26, or 32
    tpl2[pad2Word] ^= 0x7;
    tpl2[pad2Word + 1] ^= 0x3;
    tpl2[33] ^= 0x80000000 | 0;

    const chainTpl = new Int32Array(50);

    const thash = (blocks: number, input: Uint8Array, addr: ADRS): Uint8Array<ArrayBuffer> => {
      const len = blocks * N;
      if (blocks === 1) {
        s.set(tpl1);
        xorBytesBI(s, nWords, addr, 0, 4);
        xorBytesBI(s, inpWord, input, 0, nLanes);
        keccakP1600BI(s, t);
        writeBIState(thashOut, 0, s, nLanes);
        return thashOut;
      }
      if (blocks === 2) {
        s.set(tpl2);
        xorBytesBI(s, nWords, addr, 0, 4);
        xorBytesBI(s, inpWord, input, 0, nLanes << 1);
        keccakP1600BI(s, t);
        writeBIState(thashOut, 0, s, nLanes);
        return thashOut;
      }
      h0._cloneInto(h0tmp)
        .update(addr)
        .update(input.length === len ? input : input.subarray(0, len))
        .xofInto(thashOut);
      return thashOut;
    };

    const runWotsChainBI = (
      pkOut: Uint8Array | null,
      pkOff: number,
      sigOut: Uint8Array | null,
      sigOff: number,
      addr: ADRS,
      steps: number,
      sigStep: number
    ): void => {
      if (!skSeed) throw new Error('no sk seed');
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      s.set(tplPrf);
      xorBytesBI(s, nWords, addr, 0, 4);
      keccakP1600BI(s, t);
      // Output lanes 0..nLanes-1 in un-complemented BI form (only lane 1 is complemented).
      let c0 = s[0];
      let c1 = s[1];
      let c2 = ~s[2];
      let c3 = ~s[3];
      let c4 = nLanes >= 3 ? s[4] : 0;
      let c5 = nLanes >= 3 ? s[5] : 0;
      let c6 = nLanes === 4 ? s[6] : 0;
      let c7 = nLanes === 4 ? s[7] : 0;
      if (sigStep === 0 && sigOut !== null) {
        writeBILane(sigOut, sigOff, c0, c1);
        writeBILane(sigOut, sigOff + 8, c2, c3);
        if (nLanes >= 3) writeBILane(sigOut, sigOff + 16, c4, c5);
        if (nLanes === 4) writeBILane(sigOut, sigOff + 24, c6, c7);
      }
      if (steps > 0) {
        addr[19] = AddressType.WOTS;
        chainTpl.set(tpl1);
        xorBytesBI(chainTpl, nWords, addr, 0, 4);
        // `addr[31]` is byte 7 (bits 56..63) of the 4th ADRS lane at word `nWords + 6`.
        // 4-bit counter `k` (0..14) maps to BI bits: even {56, 58} -> bits {28, 29}, odd {57, 59} -> bits {28, 29}.
        const kWord = nWords + 6;
        for (let k = 0; k < steps; k++) {
          s.set(chainTpl);
          s[kWord] ^= ((k & 1) << 28) | ((k & 4) << 27);
          s[kWord + 1] ^= ((k & 2) << 27) | ((k & 8) << 26);
          s[inpWord] ^= c0;
          s[inpWord + 1] ^= c1;
          s[inpWord + 2] ^= c2;
          s[inpWord + 3] ^= c3;
          if (nLanes >= 3) {
            s[inpWord + 4] ^= c4;
            s[inpWord + 5] ^= c5;
          }
          if (nLanes === 4) {
            s[inpWord + 6] ^= c6;
            s[inpWord + 7] ^= c7;
          }
          keccakP1600BI(s, t);
          c0 = s[0];
          c1 = s[1];
          c2 = ~s[2];
          c3 = ~s[3];
          if (nLanes >= 3) {
            c4 = s[4];
            c5 = s[5];
          }
          if (nLanes === 4) {
            c6 = s[6];
            c7 = s[7];
          }
          if (k + 1 === sigStep && sigOut !== null) {
            writeBILane(sigOut, sigOff, c0, c1);
            writeBILane(sigOut, sigOff + 8, c2, c3);
            if (nLanes >= 3) writeBILane(sigOut, sigOff + 16, c4, c5);
            if (nLanes === 4) writeBILane(sigOut, sigOff + 24, c6, c7);
          }
        }
      }
      if (pkOut !== null) {
        writeBILane(pkOut, pkOff, c0, c1);
        writeBILane(pkOut, pkOff + 8, c2, c3);
        if (nLanes >= 3) writeBILane(pkOut, pkOff + 16, c4, c5);
        if (nLanes === 4) writeBILane(pkOut, pkOff + 24, c6, c7);
      }
    };

    return {
      PRFaddr: (addr: ADRS): Uint8Array<ArrayBuffer> => {
        if (!skSeed) throw new Error('no sk seed');
        s.set(tplPrf);
        xorBytesBI(s, nWords, addr, 0, 4);
        keccakP1600BI(s, t);
        writeBIState(prfOut, 0, s, nLanes);
        return prfOut;
      },
      prfInto: (out: Uint8Array, outOff: number, addr: ADRS): void => {
        if (!skSeed) throw new Error('no sk seed');
        s.set(tplPrf);
        xorBytesBI(s, nWords, addr, 0, 4);
        keccakP1600BI(s, t);
        writeBIState(out, outOff, s, nLanes);
      },
      PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array): Uint8Array<ArrayBuffer> => {
        return shake256
          .create({})
          .update(skPRF)
          .update(random)
          .update(msg)
          .digest()
          .subarray(0, N) as Uint8Array<ArrayBuffer>;
      },
      Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen): Uint8Array<ArrayBuffer> => {
        return shake256.create({}).update(R.subarray(0, N)).update(pk).update(m).xof(outLen);
      },
      thash1: thash.bind(null, 1),
      thashN: thash,
      thash1Into: (
        out: Uint8Array,
        outOff: number,
        inp: Uint8Array,
        inpOff: number,
        addr: ADRS
      ): void => {
        s.set(tpl1);
        xorBytesBI(s, nWords, addr, 0, 4);
        xorBytesBI(s, inpWord, inp, inpOff, nLanes);
        keccakP1600BI(s, t);
        writeBIState(out, outOff, s, nLanes);
      },
      thash2Into: (out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS): void => {
        s.set(tpl2);
        xorBytesBI(s, nWords, addr, 0, 4);
        xorBytesBI(s, inpWord, inp, 0, nLanes << 1);
        keccakP1600BI(s, t);
        writeBIState(out, outOff, s, nLanes);
      },
      forsLeafInto: (
        out: Uint8Array,
        outOff: number,
        addr: ADRS,
        prfOutTarget: Uint8Array | null = null,
        prfOff = 0
      ): void => {
        if (!skSeed) throw new Error('no sk seed');
        addr[19] = AddressType.FORSPRF;
        s.set(tplPrf);
        xorBytesBI(s, nWords, addr, 0, 4);
        keccakP1600BI(s, t);
        const c0 = s[0];
        const c1 = s[1];
        const c2 = ~s[2];
        const c3 = ~s[3];
        const c4 = nLanes >= 3 ? s[4] : 0;
        const c5 = nLanes >= 3 ? s[5] : 0;
        const c6 = nLanes === 4 ? s[6] : 0;
        const c7 = nLanes === 4 ? s[7] : 0;
        if (prfOutTarget !== null) {
          writeBILane(prfOutTarget, prfOff, c0, c1);
          writeBILane(prfOutTarget, prfOff + 8, c2, c3);
          if (nLanes >= 3) writeBILane(prfOutTarget, prfOff + 16, c4, c5);
          if (nLanes === 4) writeBILane(prfOutTarget, prfOff + 24, c6, c7);
        }
        addr[19] = AddressType.FORSTREE;
        s.set(tpl1);
        xorBytesBI(s, nWords, addr, 0, 4);
        s[inpWord] ^= c0;
        s[inpWord + 1] ^= c1;
        s[inpWord + 2] ^= c2;
        s[inpWord + 3] ^= c3;
        if (nLanes >= 3) {
          s[inpWord + 4] ^= c4;
          s[inpWord + 5] ^= c5;
        }
        if (nLanes === 4) {
          s[inpWord + 6] ^= c6;
          s[inpWord + 7] ^= c7;
        }
        keccakP1600BI(s, t);
        writeBIState(out, outOff, s, nLanes);
      },
      wotsChainGen: (
        pkOut: Uint8Array,
        pkOff: number,
        sigOut: Uint8Array | null,
        sigOff: number,
        addr: ADRS,
        sigStep: number
      ): void => runWotsChainBI(pkOut, pkOff, sigOut, sigOff, addr, 15, sigStep),
      wotsChainSigOnly: (sigOut: Uint8Array, sigOff: number, addr: ADRS, steps: number): void =>
        runWotsChainBI(sigOut, sigOff, null, 0, addr, steps, -1),
      wotsChainVer: (
        pkOut: Uint8Array,
        pkOff: number,
        sigIn: Uint8Array,
        sigOff: number,
        addr: ADRS,
        start: number
      ): void => {
        if (start >= 15) {
          copyN(pkOut, pkOff, sigIn, sigOff, N);
          return;
        }
        addr[31] = 0;
        chainTpl.set(tpl1);
        xorBytesBI(chainTpl, nWords, addr, 0, 4);
        // Convert starting signature block into BI once, then stay in BI through step 14.
        s.fill(0);
        xorBytesBI(s, 0, sigIn, sigOff, nLanes);
        let c0 = s[0];
        let c1 = s[1];
        let c2 = s[2];
        let c3 = s[3];
        let c4 = nLanes >= 3 ? s[4] : 0;
        let c5 = nLanes >= 3 ? s[5] : 0;
        let c6 = nLanes === 4 ? s[6] : 0;
        let c7 = nLanes === 4 ? s[7] : 0;
        const kWord = nWords + 6;
        for (let k = start; k < 15; k++) {
          s.set(chainTpl);
          s[kWord] ^= ((k & 1) << 28) | ((k & 4) << 27);
          s[kWord + 1] ^= ((k & 2) << 27) | ((k & 8) << 26);
          s[inpWord] ^= c0;
          s[inpWord + 1] ^= c1;
          s[inpWord + 2] ^= c2;
          s[inpWord + 3] ^= c3;
          if (nLanes >= 3) {
            s[inpWord + 4] ^= c4;
            s[inpWord + 5] ^= c5;
          }
          if (nLanes === 4) {
            s[inpWord + 6] ^= c6;
            s[inpWord + 7] ^= c7;
          }
          keccakP1600BI(s, t);
          c0 = s[0];
          c1 = s[1];
          c2 = ~s[2];
          c3 = ~s[3];
          if (nLanes >= 3) {
            c4 = s[4];
            c5 = s[5];
          }
          if (nLanes === 4) {
            c6 = s[6];
            c7 = s[7];
          }
        }
        writeBILane(pkOut, pkOff, c0, c1);
        writeBILane(pkOut, pkOff + 8, c2, c3);
        if (nLanes >= 3) writeBILane(pkOut, pkOff + 16, c4, c5);
        if (nLanes === 4) writeBILane(pkOut, pkOff + 24, c6, c7);
      },
      clean: () => {
        h0.destroy();
        h0tmp.destroy();
        s.fill(0);
        t.fill(0);
        tpl1.fill(0);
        tplPrf.fill(0);
        tpl2.fill(0);
        chainTpl.fill(0);
        thashOut.fill(0);
        prfOut.fill(0);
      },
    };
  };

const SHAKE_SIMPLE = /* @__PURE__ */ (() =>
  Object.freeze({ isCompressed: false, getContext: genShake() }))();

/**
 * SLH-DSA-SHAKE-128f: Table 2 row `n=16, h=66, d=22, h'=3, a=6, k=33, lg w=4, m=34`;
 * lengths `publicKey=32`, `secretKey=64`, `signature=17088`, `seed=48`, `signRand=16`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_shake_128f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['128f'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-128s: Table 2 row `n=16, h=63, d=7, h'=9, a=12, k=14, lg w=4, m=30`;
 * lengths `publicKey=32`, `secretKey=64`, `signature=7856`, `seed=48`, `signRand=16`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_shake_128s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['128s'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-192f: Table 2 row `n=24, h=66, d=22, h'=3, a=8, k=33, lg w=4, m=42`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=35664`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_shake_192f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192f'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-192s: Table 2 row `n=24, h=63, d=7, h'=9, a=14, k=17, lg w=4, m=39`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=16224`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_shake_192s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192s'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-256f: Table 2 row `n=32, h=68, d=17, h'=4, a=9, k=35, lg w=4, m=49`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=49856`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_shake_256f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256f'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-256s: Table 2 row `n=32, h=64, d=8, h'=8, a=14, k=22, lg w=4, m=47`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=29792`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_shake_256s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256s'], SHAKE_SIMPLE))();

// Write first `words` big-endian int32 words from `S` into `dst[dstOff..]`.
function writeWordsBE(dst: Uint8Array, dstOff: number, S: Int32Array, words: number): void {
  for (let i = 0, p = dstOff; i < words; i++, p += 4) {
    const w = S[i];
    dst[p] = w >>> 24;
    dst[p + 1] = w >>> 16;
    dst[p + 2] = w >>> 8;
    dst[p + 3] = w;
  }
}

function readWordBE(src: Uint8Array, off: number): number {
  return (src[off] << 24) | (src[off + 1] << 16) | (src[off + 2] << 8) | src[off + 3];
}

function writeWordBE(dst: Uint8Array, off: number, w: number): void {
  dst[off] = w >>> 24;
  dst[off + 1] = w >>> 16;
  dst[off + 2] = w >>> 8;
  dst[off + 3] = w;
}

// Self-contained 1-block SHA-256 engine using `sha256Compress` directly over Int32Array(16).
// Zero DataView, zero byte unpack/repack between WOTS chain steps, zero module-global secret state.
class FastSHA256 {
  private S: Int32Array;
  private initS: Int32Array;
  private W: Int32Array;
  private prfW: Int32Array;
  private sk5Lo: number;
  private words: number;
  private bits1: number;
  private hasSk: boolean;

  constructor(pubSeed: Uint8Array, N: number, skSeed?: Uint8Array) {
    this.words = N >>> 2; // 4, 6, or 8
    this.bits1 = (86 + N) * 8; // (64 + 22 + N) * 8
    this.S = Int32Array.of(
      0x6a09e667 | 0,
      0xbb67ae85 | 0,
      0x3c6ef372 | 0,
      0xa54ff53a | 0,
      0x510e527f | 0,
      0x9b05688c | 0,
      0x1f83d9ab | 0,
      0x5be0cd19 | 0
    );
    this.W = new Int32Array(16);
    for (let i = 0; i < this.words; i++) this.W[i] = readWordBE(pubSeed, i << 2);
    sha256Compress(this.S, this.W);
    this.initS = this.S.slice();
    this.W.fill(0);

    this.prfW = new Int32Array(16);
    this.sk5Lo = 0;
    this.hasSk = skSeed !== undefined;
    if (skSeed !== undefined) {
      // Pre-pack skSeed into prfW[5..13] with 0x80 terminator and bit length; sha256Compress
      // never mutates prfW, so only prfW[0..4] and the high 16 bits of prfW[5] change per call.
      const s0 = readWordBE(skSeed, 0);
      const s1 = readWordBE(skSeed, 4);
      const s2 = readWordBE(skSeed, 8);
      const s3 = readWordBE(skSeed, 12);
      this.sk5Lo = s0 >>> 16;
      this.prfW[6] = (s0 << 16) | (s1 >>> 16);
      this.prfW[7] = (s1 << 16) | (s2 >>> 16);
      this.prfW[8] = (s2 << 16) | (s3 >>> 16);
      if (this.words === 4) {
        this.prfW[9] = (s3 << 16) | 0x8000;
      } else {
        const s4 = readWordBE(skSeed, 16);
        const s5 = readWordBE(skSeed, 20);
        this.prfW[9] = (s3 << 16) | (s4 >>> 16);
        this.prfW[10] = (s4 << 16) | (s5 >>> 16);
        if (this.words === 6) {
          this.prfW[11] = (s5 << 16) | 0x8000;
        } else {
          const s6 = readWordBE(skSeed, 24);
          const s7 = readWordBE(skSeed, 28);
          this.prfW[11] = (s5 << 16) | (s6 >>> 16);
          this.prfW[12] = (s6 << 16) | (s7 >>> 16);
          this.prfW[13] = (s7 << 16) | 0x8000;
        }
      }
      this.prfW[15] = this.bits1;
    }
  }

  private loadInit(): Int32Array {
    const { S, initS } = this;
    S[0] = initS[0];
    S[1] = initS[1];
    S[2] = initS[2];
    S[3] = initS[3];
    S[4] = initS[4];
    S[5] = initS[5];
    S[6] = initS[6];
    S[7] = initS[7];
    return S;
  }

  private compressPrf(addr: ADRS): Int32Array {
    if (!this.hasSk) throw new Error('No sk seed');
    const { prfW } = this;
    prfW[0] = readWordBE(addr, 0);
    prfW[1] = readWordBE(addr, 4);
    prfW[2] = readWordBE(addr, 8);
    prfW[3] = readWordBE(addr, 12);
    prfW[4] = readWordBE(addr, 16);
    prfW[5] = (addr[20] << 24) | (addr[21] << 16) | this.sk5Lo;
    const S = this.loadInit();
    sha256Compress(S, prfW);
    return S;
  }

  prfInto(out: Uint8Array, outOff: number, addr: ADRS): void {
    writeWordsBE(out, outOff, this.compressPrf(addr), this.words);
  }

  thash1Into(out: Uint8Array, outOff: number, inp: Uint8Array, inpOff: number, addr: ADRS): void {
    const { W, words } = this;
    W[0] = readWordBE(addr, 0);
    W[1] = readWordBE(addr, 4);
    W[2] = readWordBE(addr, 8);
    W[3] = readWordBE(addr, 12);
    W[4] = readWordBE(addr, 16);
    const s0 = readWordBE(inp, inpOff);
    const s1 = readWordBE(inp, inpOff + 4);
    const s2 = readWordBE(inp, inpOff + 8);
    const s3 = readWordBE(inp, inpOff + 12);
    W[5] = (addr[20] << 24) | (addr[21] << 16) | (s0 >>> 16);
    W[6] = (s0 << 16) | (s1 >>> 16);
    W[7] = (s1 << 16) | (s2 >>> 16);
    W[8] = (s2 << 16) | (s3 >>> 16);
    if (words === 4) {
      W[9] = (s3 << 16) | 0x8000;
      W[10] = 0;
      W[11] = 0;
      W[12] = 0;
      W[13] = 0;
    } else {
      const s4 = readWordBE(inp, inpOff + 16);
      const s5 = readWordBE(inp, inpOff + 20);
      W[9] = (s3 << 16) | (s4 >>> 16);
      W[10] = (s4 << 16) | (s5 >>> 16);
      if (words === 6) {
        W[11] = (s5 << 16) | 0x8000;
        W[12] = 0;
        W[13] = 0;
      } else {
        const s6 = readWordBE(inp, inpOff + 24);
        const s7 = readWordBE(inp, inpOff + 28);
        W[11] = (s5 << 16) | (s6 >>> 16);
        W[12] = (s6 << 16) | (s7 >>> 16);
        W[13] = (s7 << 16) | 0x8000;
      }
    }
    W[14] = 0;
    W[15] = this.bits1;
    const S = this.loadInit();
    sha256Compress(S, W);
    writeWordsBE(out, outOff, S, words);
  }

  // Only used for N = 16 (`sha2_128f/s`), where 22 + 32 = 54 <= 55 fits in 1 SHA-256 block.
  thash2Into16(out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS): void {
    const { W } = this;
    W[0] = readWordBE(addr, 0);
    W[1] = readWordBE(addr, 4);
    W[2] = readWordBE(addr, 8);
    W[3] = readWordBE(addr, 12);
    W[4] = readWordBE(addr, 16);
    const s0 = readWordBE(inp, 0);
    const s1 = readWordBE(inp, 4);
    const s2 = readWordBE(inp, 8);
    const s3 = readWordBE(inp, 12);
    const s4 = readWordBE(inp, 16);
    const s5 = readWordBE(inp, 20);
    const s6 = readWordBE(inp, 24);
    const s7 = readWordBE(inp, 28);
    W[5] = (addr[20] << 24) | (addr[21] << 16) | (s0 >>> 16);
    W[6] = (s0 << 16) | (s1 >>> 16);
    W[7] = (s1 << 16) | (s2 >>> 16);
    W[8] = (s2 << 16) | (s3 >>> 16);
    W[9] = (s3 << 16) | (s4 >>> 16);
    W[10] = (s4 << 16) | (s5 >>> 16);
    W[11] = (s5 << 16) | (s6 >>> 16);
    W[12] = (s6 << 16) | (s7 >>> 16);
    W[13] = (s7 << 16) | 0x8000;
    W[14] = 0;
    W[15] = 944; // (64 + 54) * 8
    const S = this.loadInit();
    sha256Compress(S, W);
    writeWordsBE(out, outOff, S, 4);
  }

  forsLeafInto(
    out: Uint8Array,
    outOff: number,
    addr: ADRS,
    prfOut: Uint8Array | null = null,
    prfOff = 0
  ): void {
    const { W, words } = this;
    addr[9] = AddressType.FORSPRF;
    const S0 = this.compressPrf(addr);
    const s0 = S0[0];
    const s1 = S0[1];
    const s2 = S0[2];
    const s3 = S0[3];
    const s4 = words >= 6 ? S0[4] : 0;
    const s5 = words >= 6 ? S0[5] : 0;
    const s6 = words === 8 ? S0[6] : 0;
    const s7 = words === 8 ? S0[7] : 0;
    if (prfOut !== null) writeWordsBE(prfOut, prfOff, S0, words);
    addr[9] = AddressType.FORSTREE;
    W[0] = readWordBE(addr, 0);
    W[1] = readWordBE(addr, 4);
    W[2] = readWordBE(addr, 8);
    W[3] = readWordBE(addr, 12);
    W[4] = readWordBE(addr, 16);
    W[5] = (addr[20] << 24) | (addr[21] << 16) | (s0 >>> 16);
    W[6] = (s0 << 16) | (s1 >>> 16);
    W[7] = (s1 << 16) | (s2 >>> 16);
    W[8] = (s2 << 16) | (s3 >>> 16);
    if (words === 4) {
      W[9] = (s3 << 16) | 0x8000;
      W[10] = 0;
      W[11] = 0;
      W[12] = 0;
      W[13] = 0;
    } else if (words === 6) {
      W[9] = (s3 << 16) | (s4 >>> 16);
      W[10] = (s4 << 16) | (s5 >>> 16);
      W[11] = (s5 << 16) | 0x8000;
      W[12] = 0;
      W[13] = 0;
    } else {
      W[9] = (s3 << 16) | (s4 >>> 16);
      W[10] = (s4 << 16) | (s5 >>> 16);
      W[11] = (s5 << 16) | (s6 >>> 16);
      W[12] = (s6 << 16) | (s7 >>> 16);
      W[13] = (s7 << 16) | 0x8000;
    }
    W[14] = 0;
    W[15] = this.bits1;
    const S = this.loadInit();
    sha256Compress(S, W);
    writeWordsBE(out, outOff, S, words);
  }

  private runWotsLoop(
    pkOut: Uint8Array | null,
    pkOff: number,
    sigOut: Uint8Array | null,
    sigOff: number,
    addr: ADRS,
    start: number,
    end: number,
    sigStep: number,
    s0: number,
    s1: number,
    s2: number,
    s3: number,
    s4: number,
    s5: number,
    s6: number,
    s7: number
  ): void {
    const { W, words } = this;
    W[0] = readWordBE(addr, 0);
    W[1] = readWordBE(addr, 4);
    W[2] = readWordBE(addr, 8);
    W[3] = readWordBE(addr, 12);
    W[4] = readWordBE(addr, 16);
    const a5Base = addr[20] << 24;
    W[10] = 0;
    W[11] = 0;
    W[12] = 0;
    W[13] = 0;
    W[14] = 0;
    W[15] = this.bits1;
    if (sigStep === 0 && sigOut !== null) {
      writeWordBE(sigOut, sigOff, s0);
      writeWordBE(sigOut, sigOff + 4, s1);
      writeWordBE(sigOut, sigOff + 8, s2);
      writeWordBE(sigOut, sigOff + 12, s3);
      if (words >= 6) {
        writeWordBE(sigOut, sigOff + 16, s4);
        writeWordBE(sigOut, sigOff + 20, s5);
      }
      if (words === 8) {
        writeWordBE(sigOut, sigOff + 24, s6);
        writeWordBE(sigOut, sigOff + 28, s7);
      }
    }
    for (let k = start; k < end; k++) {
      W[5] = a5Base | (k << 16) | (s0 >>> 16);
      W[6] = (s0 << 16) | (s1 >>> 16);
      W[7] = (s1 << 16) | (s2 >>> 16);
      W[8] = (s2 << 16) | (s3 >>> 16);
      if (words === 4) {
        W[9] = (s3 << 16) | 0x8000;
      } else if (words === 6) {
        W[9] = (s3 << 16) | (s4 >>> 16);
        W[10] = (s4 << 16) | (s5 >>> 16);
        W[11] = (s5 << 16) | 0x8000;
      } else {
        W[9] = (s3 << 16) | (s4 >>> 16);
        W[10] = (s4 << 16) | (s5 >>> 16);
        W[11] = (s5 << 16) | (s6 >>> 16);
        W[12] = (s6 << 16) | (s7 >>> 16);
        W[13] = (s7 << 16) | 0x8000;
      }
      const S = this.loadInit();
      sha256Compress(S, W);
      s0 = S[0];
      s1 = S[1];
      s2 = S[2];
      s3 = S[3];
      if (words >= 6) {
        s4 = S[4];
        s5 = S[5];
      }
      if (words === 8) {
        s6 = S[6];
        s7 = S[7];
      }
      if (k + 1 === sigStep && sigOut !== null) writeWordsBE(sigOut, sigOff, S, words);
    }
    if (pkOut !== null) {
      writeWordBE(pkOut, pkOff, s0);
      writeWordBE(pkOut, pkOff + 4, s1);
      writeWordBE(pkOut, pkOff + 8, s2);
      writeWordBE(pkOut, pkOff + 12, s3);
      if (words >= 6) {
        writeWordBE(pkOut, pkOff + 16, s4);
        writeWordBE(pkOut, pkOff + 20, s5);
      }
      if (words === 8) {
        writeWordBE(pkOut, pkOff + 24, s6);
        writeWordBE(pkOut, pkOff + 28, s7);
      }
    }
  }

  wotsChainGen(
    pkOut: Uint8Array,
    pkOff: number,
    sigOut: Uint8Array | null,
    sigOff: number,
    addr: ADRS,
    sigStep: number
  ): void {
    addr[21] = 0;
    addr[9] = AddressType.WOTSPRF;
    const S0 = this.compressPrf(addr);
    addr[9] = AddressType.WOTS;
    this.runWotsLoop(
      pkOut,
      pkOff,
      sigOut,
      sigOff,
      addr,
      0,
      15,
      sigStep,
      S0[0],
      S0[1],
      S0[2],
      S0[3],
      S0[4],
      S0[5],
      S0[6],
      S0[7]
    );
  }

  wotsChainSigOnly(sigOut: Uint8Array, sigOff: number, addr: ADRS, steps: number): void {
    addr[21] = 0;
    addr[9] = AddressType.WOTSPRF;
    const S0 = this.compressPrf(addr);
    if (steps === 0) {
      writeWordsBE(sigOut, sigOff, S0, this.words);
      return;
    }
    addr[9] = AddressType.WOTS;
    this.runWotsLoop(
      sigOut,
      sigOff,
      null,
      0,
      addr,
      0,
      steps,
      -1,
      S0[0],
      S0[1],
      S0[2],
      S0[3],
      S0[4],
      S0[5],
      S0[6],
      S0[7]
    );
  }

  wotsChainVer(
    pkOut: Uint8Array,
    pkOff: number,
    sigIn: Uint8Array,
    sigOff: number,
    addr: ADRS,
    start: number
  ): void {
    const words = this.words;
    if (start >= 15) {
      copyN(pkOut, pkOff, sigIn, sigOff, words << 2);
      return;
    }
    const s0 = readWordBE(sigIn, sigOff);
    const s1 = readWordBE(sigIn, sigOff + 4);
    const s2 = readWordBE(sigIn, sigOff + 8);
    const s3 = readWordBE(sigIn, sigOff + 12);
    const s4 = words >= 6 ? readWordBE(sigIn, sigOff + 16) : 0;
    const s5 = words >= 6 ? readWordBE(sigIn, sigOff + 20) : 0;
    const s6 = words === 8 ? readWordBE(sigIn, sigOff + 24) : 0;
    const s7 = words === 8 ? readWordBE(sigIn, sigOff + 28) : 0;
    this.runWotsLoop(pkOut, pkOff, null, 0, addr, start, 15, -1, s0, s1, s2, s3, s4, s5, s6, s7);
  }

  clean(): void {
    this.S.fill(0);
    this.initS.fill(0);
    this.W.fill(0);
    this.prfW.fill(0);
    this.sk5Lo = 0;
  }
}

// Reuses `@noble/hashes`'s `_SHA512` compression engine on 1-block `thashN(2)` inputs
// for `192f/s` and `256f/s` (`22 + 2*N = 70 or 86 <= 111` bytes).
class FastSHA512 extends _SHA512 {
  private initS: Int32Array;
  private blk: Uint8Array;
  private blkView: DataView;
  private N: number;
  private words: number;
  private len2: number;
  private bits2Hi: number;
  private bits2Lo: number;

  constructor(pubSeed: Uint8Array, N: number) {
    super();
    this.N = N;
    this.words = N >>> 2;
    this.len2 = 22 + 2 * N;
    const bits2 = (128 + this.len2) * 8;
    this.bits2Hi = bits2 >>> 8;
    this.bits2Lo = bits2 & 0xff;
    this.initS = new Int32Array(16);
    this.blk = new Uint8Array(128);
    this.blkView = new DataView(this.blk.buffer);
    this.blk.set(pubSeed, 0);
    this.process(this.blkView, 0);
    this.initS.set(this.S);
    this.roundClean();
    this.blk.fill(0);
  }

  thash2Into(out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS): void {
    const { S, initS, blk, blkView, len2, N } = this;
    for (let i = 0; i < 16; i++) S[i] = initS[i];
    for (let i = 0; i < 22; i++) blk[i] = addr[i];
    const n2 = N << 1;
    for (let i = 0; i < n2; i++) blk[22 + i] = inp[i];
    blk[len2] = 0x80;
    for (let i = len2 + 1; i < 126; i++) blk[i] = 0;
    blk[126] = this.bits2Hi;
    blk[127] = this.bits2Lo;
    this.process(blkView, 0);
    writeWordsBE(out, outOff, S, this.words);
  }

  clean(): void {
    this.initS.fill(0);
    this.blk.fill(0);
    this.roundClean();
    this.destroy();
  }
}

type ShaType = typeof sha256 | typeof sha512;
// FIPS 205 §11.2 SHA2 instantiation. Category-1 keeps everything on SHA-256, while category-3/5
// keep `PRFaddr` / `thash1` on SHA-256 and switch `PRFmsg`, `Hmsg`, and `thashN` to SHA-512.
const genSha =
  (h1: ShaType, mkFast512?: (pubSeed: Uint8Array, N: number) => FastSHA512): GetContext =>
  (opts) =>
  (pub_seed: Uint8Array, sk_seed?: Uint8Array): FastContext => {
    const { N } = opts;
    const fast256 = new FastSHA256(pub_seed, N, sk_seed);
    const fast512 = mkFast512 ? mkFast512(pub_seed, N) : null;

    // Multi-block `thashN` (WOTS_LEN and K blocks) uses `HashMD` with pre-hashed `PK.seed || 0...`.
    const h1ps = h1
      .create()
      .update(pub_seed)
      .update(new Uint8Array(h1.blockLen - N));
    const h1tmp = h1ps.clone();
    const h0out = new Uint8Array(N);
    const h1out = new Uint8Array(h1.outputLen);
    const prfOut = new Uint8Array(N);
    const h1outN = h1out.subarray(0, N);
    const counterB = new Uint8Array(4);

    // https://www.rfc-editor.org/rfc/rfc8017.html#appendix-B.2.1
    // This local helper is intentionally stricter than generic MGF1 reuse: current SLH-DSA callers
    // only request tiny `m`-byte outputs, but the guard below rejects `length > 2^32` instead of
    // RFC 8017's broader `maskLen > 2^32 * hLen` bound.
    function mgf1(seed: Uint8Array, length: number, hash: ShaType): Uint8Array<ArrayBuffer> {
      const out = new Uint8Array(Math.ceil(length / hash.outputLen) * hash.outputLen);
      // NOT 2^32-1
      if (length > 2 ** 32) throw new Error('mask too long');
      for (let counter = 0, o = out; o.length; counter++) {
        counterB[0] = counter >>> 24;
        counterB[1] = counter >>> 16;
        counterB[2] = counter >>> 8;
        counterB[3] = counter;
        hash.create().update(seed).update(counterB).digestInto(o);
        o = o.subarray(hash.outputLen);
      }
      cleanBytes(out.subarray(length));
      return out.subarray(0, length);
    }

    return {
      PRFaddr: (addr: ADRS): Uint8Array<ArrayBuffer> => {
        fast256.prfInto(prfOut, 0, addr);
        return prfOut;
      },
      prfInto: fast256.prfInto.bind(fast256),
      PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array): Uint8Array<ArrayBuffer> => {
        return hmac
          .create(h1, skPRF)
          .update(random)
          .update(msg)
          .digest()
          .subarray(0, N) as Uint8Array<ArrayBuffer>;
      },
      Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen): Uint8Array<ArrayBuffer> => {
        const seed = concatBytes(
          R.subarray(0, N),
          pk.subarray(0, N),
          h1.create().update(R.subarray(0, N)).update(pk).update(m).digest()
        );
        return mgf1(seed, outLen, h1);
      },
      thash1: (input: Uint8Array, addr: ADRS): Uint8Array<ArrayBuffer> => {
        fast256.thash1Into(h0out, 0, input, 0, addr);
        return h0out;
      },
      thash1Into: fast256.thash1Into.bind(fast256),
      thash2Into:
        fast512 === null ? fast256.thash2Into16.bind(fast256) : fast512.thash2Into.bind(fast512),
      forsLeafInto: fast256.forsLeafInto.bind(fast256),
      wotsChainGen: fast256.wotsChainGen.bind(fast256),
      wotsChainSigOnly: fast256.wotsChainSigOnly.bind(fast256),
      wotsChainVer: fast256.wotsChainVer.bind(fast256),
      thashN: (blocks: number, input: Uint8Array, addr: ADRS): Uint8Array<ArrayBuffer> => {
        const len = blocks * N;
        h1ps
          ._cloneInto(h1tmp as any)
          .update(addr)
          .update(input.length === len ? input : input.subarray(0, len))
          .digestInto(h1out);
        return h1outN as Uint8Array<ArrayBuffer>;
      },
      clean: () => {
        fast256.clean();
        if (fast512 !== null) fast512.clean();
        h1ps.destroy();
        h1tmp.destroy();
        h0out.fill(0);
        h1out.fill(0);
        prfOut.fill(0);
      },
    };
  };

const SHA256_SIMPLE = /* @__PURE__ */ (() =>
  Object.freeze({
    isCompressed: true,
    getContext: genSha(sha256),
  }))();
const SHA512_SIMPLE = /* @__PURE__ */ (() =>
  Object.freeze({
    isCompressed: true,
    getContext: genSha(sha512, (pubSeed, N) => new FastSHA512(pubSeed, N)),
  }))();

/**
 * SLH-DSA-SHA2-128f: Table 2 row `n=16, h=66, d=22, h'=3, a=6, k=33, lg w=4, m=34`;
 * lengths `publicKey=32`, `secretKey=64`, `signature=17088`, `seed=48`, `signRand=16`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 * @example
 * Generate deterministic SLH-DSA keys, sign one message, and verify the signature.
 * ```ts
 * import { sha256 } from '@noble/hashes/sha2.js';
 * import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
 * const seed = new Uint8Array(slh_dsa_sha2_128f.lengths.seed!);
 * const { secretKey, publicKey } = slh_dsa_sha2_128f.keygen(seed);
 * const msg = new TextEncoder().encode('hello noble');
 * const sig = slh_dsa_sha2_128f.sign(msg, secretKey);
 * const isValid = slh_dsa_sha2_128f.verify(sig, msg, publicKey);
 * const recovered = slh_dsa_sha2_128f.getPublicKey(secretKey);
 * const context = new Uint8Array([1, 2, 3]);
 * const prehash = slh_dsa_sha2_128f.prehash(sha256);
 * const preSig = prehash.sign(msg, secretKey, { context });
 * const preValid = prehash.verify(preSig, msg, publicKey, { context });
 * const internalSig = slh_dsa_sha2_128f.internal.sign(msg, secretKey);
 * ```
 */
export const slh_dsa_sha2_128f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['128f'], SHA256_SIMPLE))();
/**
 * SLH-DSA-SHA2-128s: Table 2 row `n=16, h=63, d=7, h'=9, a=12, k=14, lg w=4, m=30`;
 * lengths `publicKey=32`, `secretKey=64`, `signature=7856`, `seed=48`, `signRand=16`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_sha2_128s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['128s'], SHA256_SIMPLE))();
/**
 * SLH-DSA-SHA2-192f: Table 2 row `n=24, h=66, d=22, h'=3, a=8, k=33, lg w=4, m=42`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=35664`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_sha2_192f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192f'], SHA512_SIMPLE))();
/**
 * SLH-DSA-SHA2-192s: Table 2 row `n=24, h=63, d=7, h'=9, a=14, k=17, lg w=4, m=39`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=16224`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_sha2_192s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192s'], SHA512_SIMPLE))();
/**
 * SLH-DSA-SHA2-256f: Table 2 row `n=32, h=68, d=17, h'=4, a=9, k=35, lg w=4, m=49`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=49856`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_sha2_256f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256f'], SHA512_SIMPLE))();
/**
 * SLH-DSA-SHA2-256s: Table 2 row `n=32, h=64, d=8, h'=8, a=14, k=22, lg w=4, m=47`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=29792`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)` and `.prepare(...)`.
 */
export const slh_dsa_sha2_256s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256s'], SHA512_SIMPLE))();

// NOTE: for tests only, don't use. Exposes the internal fast-path hash contexts and helpers so
// test/slh-dsa.test.ts can compare them directly against plain @noble/hashes on boundary inputs.
export const __tests: any = /* @__PURE__ */ (() =>
  Object.freeze({
    AddressType,
    SHAKE_SIMPLE,
    SHA256_SIMPLE,
    SHA512_SIMPLE,
    FastSHA256,
    FastSHA512,
    bytesToBigIntBE,
    gen,
  }))();
