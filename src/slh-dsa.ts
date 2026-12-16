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
import { type HashInstance, sha256, sha512, shake256 } from '@awasm/noble';
import { hmac } from '@awasm/noble/hmac.js';
import { createView } from '@awasm/noble/utils.js';
import { isLE } from '@noble/hashes/utils.js';
import slhSha2Wasm from './targets/wasm/slh-sha2.ts';
import slhShakeWasm from './targets/wasm/slh-shake.ts';
import {
  abytes,
  type CHash,
  checkHash,
  cleanBytes,
  EMPTY,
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

// Tracks active WASM singletons across contexts to prevent reentrant corruption of shared linear memory.
const _busySlhWasm = new WeakSet<object>();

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

type AddrPatch = (msg: Uint8Array, pos: number, i: number, view: DataView) => void;
type WotsPatch = (hash: number) => AddrPatch;
type ParallelOut = Uint8Array[];

/** Parameters for one batched WOTS tree walk using operation-owned scratch buffers. */
type WotsJob = {
  baseAddr: Uint8Array;
  count: number;
  idxOffset: number;
  leafIdx: number;
  steps: Uint32Array | null;
  sigOut: Uint8Array | null;
  sigOff: number;
  out: Uint8Array[];
  prfPatch: AddrPatch;
  hashPatch: WotsPatch;
  pkPatch: AddrPatch;
};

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

// Internal zero-copy scalar & parallel batch fast paths implemented by built-in SHAKE and SHA-2 contexts.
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
  forsLeafInto?: (out: Uint8Array, outOff: number, addr: ADRS) => void;
  wotsChainGen?: (
    pkOut: Uint8Array,
    pkOff: number,
    sigOut: Uint8Array | null,
    sigOff: number,
    addr: ADRS,
    sigStep: number
  ) => void;
  wotsChainVer?: (
    pkOut: Uint8Array,
    pkOff: number,
    sigIn: Uint8Array,
    sigOff: number,
    addr: ADRS,
    start: number
  ) => void;
  thashNFill?: (
    blocks: number,
    input: Uint8Array,
    baseAddr: Uint8Array,
    count: number,
    patch: AddrPatch,
    out?: ParallelOut
  ) => Uint8Array[];
  forsLeavesFill?: (
    baseAddr: Uint8Array,
    count: number,
    prfPatch: AddrPatch,
    leafPatch: AddrPatch,
    out: ParallelOut
  ) => { prfs: Uint8Array[]; leaves: Uint8Array[] };
  wotsFill?: (job: WotsJob) => void;
  wasmMerkleSign?: (
    wotsAddr: ADRS,
    leafIdx: number,
    wotsSteps: Uint32Array | null,
    sigWotsOut: Uint8Array | null,
    sigWotsOff: number,
    authOut: Uint8Array | null,
    authOff: number,
    rootOut: Uint8Array,
    rootOff: number
  ) => void;
  wasmForsSign?: (
    forsLeafAddr: ADRS,
    indices: Uint32Array,
    sigOut: Uint8Array,
    sigOff: number,
    forsRootsOut: Uint8Array
  ) => void;
  wasmForsVerify?: (
    forsTreeAddr: ADRS,
    indices: Uint32Array,
    sig: Uint8Array,
    sigOff: number,
    forsRootsOut: Uint8Array
  ) => void;
  wasmVerifyWotsLayer?: (
    wotsAddr: ADRS,
    wotsSteps: Uint32Array,
    sig: Uint8Array,
    sigOff: number,
    leafIdx: number,
    rootOut: Uint8Array
  ) => void;
};

/** Factory that creates a context generator for one SLH-DSA parameter set. */
export type GetContext = (
  opts: SphincsOpts
) => (pub_seed: Uint8Array, sk_seed?: Uint8Array, sign?: boolean) => Context;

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

function splitViews(buf: Uint8Array, count: number, len: number): Uint8Array[] {
  const out = new Array<Uint8Array>(count);
  for (let i = 0; i < count; i++) out[i] = buf.subarray(i * len, (i + 1) * len);
  return out;
}

/** Public SLH-DSA signer with prehash customization. */
export type SphincsSigner = Signer & {
  internal: Signer;
  securityLevel: number;
  prehash: (hash: CHash) => Signer;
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

  const writeKeypair = (addr: Uint8Array, pos: number, keypair: number): void => {
    addr[pos + OFFSET_KP_ADDR1] = keypair;
    if (WIDE_KP) addr[pos + OFFSET_KP_ADDR2] = keypair >>> 8;
  };
  const writeIndexSlot = (
    dst: Uint8Array,
    pos: number,
    type: (typeof AddressType)[keyof typeof AddressType],
    index: number,
    height: number | undefined,
    view: DataView
  ): void => {
    dst[pos + OFFSET_TYPE] = type;
    if (height !== undefined) dst[pos + OFFSET_CHAIN_ADDR] = height;
    view.setUint32(pos + OFFSET_TREE_INDEX, index, false);
  };
  const writeWotsSlot = (
    dst: Uint8Array,
    pos: number,
    keypair: number,
    type: (typeof AddressType)[keyof typeof AddressType],
    chain: number,
    hash: number
  ): void => {
    writeKeypair(dst, pos, keypair);
    dst[pos + OFFSET_TYPE] = type;
    dst[pos + OFFSET_CHAIN_ADDR] = chain;
    dst[pos + OFFSET_HASH_ADDR] = hash;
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

  // Reused across hypertree layers; rebuilding these views dominates smaller awasm hash batches.
  const createWotsBatch = (reducePairs = (1 << TREE_HEIGHT) >>> 1) => {
    const leafCount = 1 << TREE_HEIGHT;
    const pairBuf = new Uint8Array(reducePairs * 2 * N);
    const leafViews = splitViews(pairBuf, leafCount, N);
    return {
      leafViews,
      pairBuf,
      clean: () => {
        cleanBytes(pairBuf);
        leafViews.fill(EMPTY);
      },
    };
  };
  const createSignBatch = () => {
    const forsLeafCount = 1 << A;
    const total = K * forsLeafCount;
    const reducePairs = Math.max((1 << TREE_HEIGHT) >>> 1, total >>> 1);
    const wots = createWotsBatch(reducePairs);
    const forsLeafViews = splitViews(wots.pairBuf, total, N);
    const idxs = new Uint32Array(K);
    const clean = wots.clean;
    return {
      ...wots,
      forsLeafViews,
      idxs,
      clean: () => {
        clean();
        cleanBytes(idxs);
        forsLeafViews.fill(EMPTY);
      },
    };
  };

  const wotsPrfPatch: AddrPatch = (msg, pos, i) => {
    const leaf = (i / WOTS_LEN) | 0;
    writeWotsSlot(msg, pos, leaf, AddressType.WOTSPRF, i - leaf * WOTS_LEN, 0);
  };
  const wotsHashPatches: AddrPatch[] = Array.from({ length: W - 1 }, (_, k) => (msg, pos, i) => {
    const leaf = (i / WOTS_LEN) | 0;
    writeWotsSlot(msg, pos, leaf, AddressType.WOTS, i - leaf * WOTS_LEN, k);
  });
  const wotsHashPatch: WotsPatch = (k) => wotsHashPatches[k];
  const wotsPkPatch: AddrPatch = (msg, pos, i) => {
    msg[pos + OFFSET_TYPE] = AddressType.WOTSPK;
    writeKeypair(msg, pos, i);
  };

  // Batched XMSS tree walk via `wotsFill` + level-by-level `thashNFill`.
  const merkleSignBatched = (
    context: FastContext,
    wotsAddr: ADRS,
    treeAddr: ADRS,
    leafIdx: number,
    wotsSteps: Uint32Array | null,
    leafAddr: ADRS,
    batch: ReturnType<typeof createWotsBatch>,
    sigWotsOut: Uint8Array | null,
    sigWotsOff: number,
    authOut: Uint8Array | null,
    authOff: number,
    rootOut: Uint8Array,
    rootOff: number
  ): void => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    const leafCount = 1 << TREE_HEIGHT;
    const { leafViews } = batch;
    context.wotsFill!({
      baseAddr: leafAddr,
      count: leafCount * WOTS_LEN,
      idxOffset: 0,
      leafIdx,
      steps: wotsSteps,
      sigOut: sigWotsOut,
      sigOff: sigWotsOff,
      out: leafViews,
      prfPatch: wotsPrfPatch,
      hashPatch: wotsHashPatch,
      pkPatch: wotsPkPatch,
    });
    let nodes = leafViews;
    const needAuth = authOut !== null && leafIdx < leafCount;
    for (let h = 0, idx = needAuth ? leafIdx : 0; h < TREE_HEIGHT; h++, idx >>>= 1) {
      if (needAuth) copyN(authOut!, authOff + h * N, nodes[idx ^ 1], 0, N);
      const pairs = nodes.length >>> 1;
      const packed = batch.pairBuf.subarray(0, pairs * 2 * N);
      if (h !== 0) {
        for (let i = 0; i < nodes.length; i += 2) {
          const pos = (i >>> 1) * 2 * N;
          copyN(packed, pos, nodes[i], 0, N);
          copyN(packed, pos + N, nodes[i + 1], 0, N);
        }
      }
      nodes = context.thashNFill!(2, packed, treeAddr, pairs, (msg, pos, i, view) =>
        writeIndexSlot(msg, pos, AddressType.HASHTREE, i, h + 1, view)
      );
    }
    copyN(rootOut, rootOff, nodes[0], 0, N);
  };

  // Iterative `xmss_node` / `xmss_sign` core for FORS trees (height = A), used by generic contexts.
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
    rootOff: number
  ): void => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N, leafAddr);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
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

  // Generic scalar `xmss_sign` / `xmss_node` fallback when custom contexts lack `wotsFill`.
  const merkleSignScalar = (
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
    rootOff: number
  ): void => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;

    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (wotsChainGen) {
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
      }
      copyN(current, N, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N);
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          copyN(rootOut, rootOff, current, N, N);
          return;
        }
        if (authOut !== null && (i ^ l) === 1) copyN(authOut, authOff + h * N, current, N, N);
        if ((i & 1) === 0 && idx < maxIdx) break;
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
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      let context: FastContext | undefined;
      let batch: ReturnType<typeof createWotsBatch> | undefined;
      let pkAddr: Uint8Array | undefined;
      let wotsPk: Uint8Array | undefined;
      let stack: Uint8Array | undefined;
      let current: Uint8Array | undefined;
      try {
        const secretSeed = s.subarray(0, N);
        const secretPRF = s.subarray(N, 2 * N);
        const publicSeed = s.subarray(2 * N, SEED_LEN);
        context = getContext(publicSeed, secretSeed, false) as FastContext;
        const useWasm = Boolean(context.wasmMerkleSign);
        const useBatched = !useWasm && Boolean(context.wotsFill && context.thashNFill);
        batch = useBatched ? createWotsBatch() : undefined;
        pkAddr = useWasm || useBatched ? undefined : new Uint8Array(ADDR_BYTES);
        wotsPk = useWasm || useBatched ? undefined : new Uint8Array(WOTS_BYTES);
        stack = useWasm || useBatched ? undefined : new Uint8Array(AUTH_BYTES);
        current = useWasm || useBatched ? undefined : new Uint8Array(2 * N);
        topTreeAddr[OFFSET_LAYER] = D - 1;
        wotsAddr[OFFSET_LAYER] = D - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        // PK.root ← xmss_node(SK.seed, 0, h', PK.seed, ADRS)
        if (useWasm) {
          context.wasmMerkleSign!(wotsAddr, ~0 >>> 0, null, null, 0, null, 0, publicKey, N);
        } else if (useBatched) {
          merkleSignBatched(
            context,
            wotsAddr,
            topTreeAddr,
            ~0 >>> 0,
            null,
            leafAddr,
            batch!,
            null,
            0,
            null,
            0,
            publicKey,
            N
          );
        } else {
          merkleSignScalar(
            context,
            wotsAddr,
            topTreeAddr,
            ~0 >>> 0,
            null,
            wotsPk!,
            stack!,
            current!,
            leafAddr,
            pkAddr!,
            null,
            0,
            null,
            0,
            publicKey,
            N
          );
        }
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N);
        secretKey.set(publicKey, 2 * N);
        return { publicKey, secretKey };
      } finally {
        if (batch) batch.clean();
        if (context) context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        if (pkAddr) pkAddr.fill(0);
        if (wotsPk) wotsPk.fill(0);
        if (stack) stack.fill(0);
        if (current) current.fill(0);
        if (ownSeed) s.fill(0);
      }
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, SK_LEN, 'secretKey');
      return Uint8Array.from(secretKey.subarray(2 * N, SK_LEN));
    },
    sign: (msg: Uint8Array, sk: Uint8Array, opts: SigOpts = {}) => {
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
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N);
      let context: FastContext | undefined;
      let batch: ReturnType<typeof createSignBatch> | undefined;
      let pkAddr: Uint8Array | undefined;
      let forsRoots: Uint8Array | undefined;
      let forsStack: Uint8Array | undefined;
      let htStack: Uint8Array | undefined;
      let current: Uint8Array | undefined;
      let wotsPk: Uint8Array | undefined;
      let indices: Uint32Array | undefined;
      let R: Uint8Array | undefined;
      try {
        abytes(msg, undefined, 'msg');
        context = getContext(pkSeed, skSeed, true) as FastContext;
        const useWasm = Boolean(context.wasmMerkleSign && context.wasmForsSign);
        const useBatched =
          !useWasm && Boolean(context.wotsFill && context.forsLeavesFill && context.thashNFill);
        batch = useBatched ? createSignBatch() : undefined;
        pkAddr = useWasm || useBatched ? undefined : new Uint8Array(ADDR_BYTES);
        forsRoots = useBatched ? undefined : new Uint8Array(K * N);
        forsStack = useWasm || useBatched ? undefined : new Uint8Array(A * N);
        htStack = useWasm || useBatched ? undefined : new Uint8Array(AUTH_BYTES);
        current = useWasm || useBatched ? undefined : new Uint8Array(2 * N);
        wotsPk = useWasm || useBatched ? undefined : new Uint8Array(WOTS_BYTES);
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
        // FORS signatures directly into SIG[N..]
        let sigOff = N;
        if (useWasm) {
          context.wasmForsSign!(forsLeaf, indices, SIG, sigOff, forsRoots!);
          sigOff += FORS_BYTES;
          copyKeypairAddr(forsPkAddr, wotsAddr);
          forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
          root.set(context.thashN(K, forsRoots!, forsPkAddr));
        } else if (useBatched) {
          const leafCount = 1 << A;
          const total = K * leafCount;
          const { prfs, leaves } = context.forsLeavesFill!(
            forsLeaf,
            total,
            (buf, pos, lane, view) => {
              const t = (lane / leafCount) | 0;
              const leaf = lane - t * leafCount;
              writeIndexSlot(buf, pos, AddressType.FORSPRF, leaf + (t << A), undefined, view);
            },
            (buf, pos, lane, view) => {
              const t = (lane / leafCount) | 0;
              const leaf = lane - t * leafCount;
              writeIndexSlot(buf, pos, AddressType.FORSTREE, leaf + (t << A), undefined, view);
            },
            batch!.forsLeafViews
          );
          let nodes = leaves;
          batch!.idxs.set(indices);
          for (let t = 0; t < K; t++) {
            copyN(SIG, sigOff + t * FORS_TREE_BYTES, prfs[t * leafCount + indices[t]], 0, N);
          }
          for (let h = 0, nodesPerTree = leafCount; h < A; h++, nodesPerTree >>>= 1) {
            const pairsPerTree = nodesPerTree >>> 1;
            const pairCount = K * pairsPerTree;
            for (let t = 0; t < K; t++) {
              const nodeBase = t * nodesPerTree;
              copyN(
                SIG,
                sigOff + t * FORS_TREE_BYTES + (h + 1) * N,
                nodes[nodeBase + (batch!.idxs[t] ^ 1)],
                0,
                N
              );
              batch!.idxs[t] >>>= 1;
              if (h !== 0) {
                for (let pair = 0; pair < pairsPerTree; pair++) {
                  const out = t * pairsPerTree + pair;
                  const pos = out * 2 * N;
                  copyN(batch!.pairBuf, pos, nodes[nodeBase + pair * 2], 0, N);
                  copyN(batch!.pairBuf, pos + N, nodes[nodeBase + pair * 2 + 1], 0, N);
                }
              }
            }
            nodes = context.thashNFill!(
              2,
              batch!.pairBuf.subarray(0, pairCount * 2 * N),
              forsLeaf,
              pairCount,
              (buf, pos, lane, view) => {
                const t = (lane / pairsPerTree) | 0;
                const pair = lane - t * pairsPerTree;
                writeIndexSlot(
                  buf,
                  pos,
                  AddressType.FORSTREE,
                  pair + ((t << A) >>> (h + 1)),
                  h + 1,
                  view
                );
              }
            );
          }
          sigOff += FORS_BYTES;
          copyKeypairAddr(forsPkAddr, wotsAddr);
          forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
          root.set(
            context.thashN(
              K,
              new Uint8Array(nodes[0].buffer, nodes[0].byteOffset, K * N),
              forsPkAddr
            )
          );
        } else {
          const prfInto = context.prfInto;
          for (let i = 0; i < K; i++) {
            const idxOffset = i << A;
            forsTreeAddr[OFFSET_TYPE] = AddressType.FORSPRF;
            forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
            setIndex(forsTreeAddr, indices[i] + idxOffset);
            if (prfInto) prfInto(SIG, sigOff, forsTreeAddr);
            else copyN(SIG, sigOff, context.PRFaddr(forsTreeAddr), 0, N);
            sigOff += N;
            forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
            forsTreehash(
              context,
              indices[i],
              idxOffset,
              forsTreeAddr,
              forsLeaf,
              forsStack!,
              current!,
              SIG,
              sigOff,
              forsRoots!,
              i * N
            );
            sigOff += A * N;
          }
          copyKeypairAddr(forsPkAddr, wotsAddr);
          forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
          root.set(context.thashN(K, forsRoots!, forsPkAddr));
        }
        // Hypertree WOTS+ signatures directly into SIG
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          if (useWasm) {
            context.wasmMerkleSign!(
              wotsAddr,
              leafIdx,
              wotsSteps,
              SIG,
              sigOff,
              SIG,
              sigOff + WOTS_BYTES,
              root,
              0
            );
          } else if (useBatched) {
            merkleSignBatched(
              context,
              wotsAddr,
              treeAddr,
              leafIdx,
              wotsSteps,
              leafAddr,
              batch!,
              SIG,
              sigOff,
              SIG,
              sigOff + WOTS_BYTES,
              root,
              0
            );
          } else {
            merkleSignScalar(
              context,
              wotsAddr,
              treeAddr,
              leafIdx,
              wotsSteps,
              wotsPk!,
              htStack!,
              current!,
              leafAddr,
              pkAddr!,
              SIG,
              sigOff,
              SIG,
              sigOff + WOTS_BYTES,
              root,
              0
            );
          }
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        if (batch) batch.clean();
        if (context) context.clean();
        if (R !== undefined) R.fill(0);
        if (ownRand) random.fill(0);
        if (indices !== undefined) indices.fill(0);
        wotsAddr.fill(0);
        forsLeaf.fill(0);
        forsTreeAddr.fill(0);
        forsPkAddr.fill(0);
        treeAddr.fill(0);
        leafAddr.fill(0);
        if (pkAddr) pkAddr.fill(0);
        if (forsRoots) forsRoots.fill(0);
        if (forsStack) forsStack.fill(0);
        if (htStack) htStack.fill(0);
        if (current) current.fill(0);
        if (wotsPk) wotsPk.fill(0);
        wotsSteps.fill(0);
        root.fill(0);
      }
    },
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
      abytes(msg, undefined, 'msg');
      const pkSeed = publicKey.subarray(0, N);
      const pubRoot = publicKey.subarray(N, PK_LEN);
      let context: FastContext | undefined;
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
        context = getContext(pkSeed) as FastContext;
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
        if (context.wasmForsVerify) {
          context.wasmForsVerify(forsTreeAddr, indices, sig, sigOff, forsRoots);
          sigOff += FORS_BYTES;
        } else {
          for (let i = 0; i < K; i++) {
            const idxOffset = i << A;
            forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
            setIndex(forsTreeAddr, indices[i] + idxOffset);
            if (thash1Into) thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
            else
              copyN(
                leafBuf,
                0,
                context.thash1(sig.subarray(sigOff, sigOff + N), forsTreeAddr),
                0,
                N
              );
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
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        // Hypertree WOTS+ verification
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        const wasmVerifyWotsLayer = context.wasmVerifyWotsLayer;
        for (let i = 0; i < D; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wasmVerifyWotsLayer) {
            wasmVerifyWotsLayer(wotsAddr, wotsSteps, sig, sigOff, leafIdx, root);
            sigOff += HT_LAYER_BYTES;
          } else {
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
          }
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        if (context) context.clean();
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
      try {
        return internal.sign(M, secretKey, { extraEntropy: opts.extraEntropy });
      } finally {
        cleanBytes(M);
      }
    },
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
      opts = validateVerOpts(opts);
      return internal.verify(sig, getMessage(msg, opts.context), publicKey);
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
          try {
            return internal.sign(M, secretKey, { extraEntropy: opts.extraEntropy });
          } finally {
            cleanBytes(M);
          }
        },
        verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
          opts = validateVerOpts(opts);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts.context), publicKey);
        },
      });
    },
  });
}

type ChunkEntry = {
  count: number;
  prefixLen: number;
  addrLen: number;
  inputLen: number;
  msgLen: number;
  msg: Uint8Array;
  first: Uint8Array;
  view: DataView;
  chunks: Uint8Array[];
  inputs: Uint8Array[];
  partLen?: number;
  parts: Uint8Array[];
};
type OutEntry = { count: number; buf: Uint8Array; out: Uint8Array[] };
type ScratchOpts = SphincsOpts & {
  WOTS_LEN: number;
  TREE_HEIGHT: number;
  addrLen: number;
  prefixLen: number;
  outLen: number;
  chains?: boolean;
  trees?: boolean;
  fors?: boolean;
};

/** Operation-scoped packed hash buffers and cached lane views for SLH parallel calls. */
type ParallelScratch = {
  inputs: (count: number, inputLen: number) => Uint8Array[];
  parts: (count: number, inputLen: number, partLen: number) => Uint8Array[];
  output: (count: number) => OutEntry;
  direct: (
    count: number,
    prefix: Uint8Array,
    baseAddr: Uint8Array,
    patch: AddrPatch,
    input: Uint8Array,
    inputLen: number,
    inputStride: number,
    out?: ParallelOut
  ) => Uint8Array[];
  header: (
    count: number,
    prefix: Uint8Array,
    baseAddr: Uint8Array,
    patch: AddrPatch,
    inputLen: number,
    out?: ParallelOut
  ) => Uint8Array[];
  patch: (count: number, inputLen: number, patch: AddrPatch, out?: ParallelOut) => Uint8Array[];
  clean: () => void;
};

// Allocate separate ArrayBuffers per group and output so `@awasm/noble` `parallel()` sees
// disjoint input/output buffers and skips overlap-deferral allocations on non-aliased stages.
const createParallelScratch = (
  hash: HashInstance<undefined>,
  opts: ScratchOpts
): ParallelScratch => {
  const { N, WOTS_LEN, TREE_HEIGHT, K, A, addrLen, prefixLen, outLen } = opts;
  const leafCount = 1 << TREE_HEIGHT;
  const forsLeafCount = 1 << A;
  const eachShape = (
    add: (count: number, inputLen: number, partLen?: number, group?: number) => void
  ) => {
    if (opts.chains) {
      add(leafCount * WOTS_LEN, N); // WOTS PRF/thash1 chains
      if (opts.fors) add(K * forsLeafCount, N); // FORS PRF/thash1 leaves
    }
    if (opts.trees) {
      add(leafCount, WOTS_LEN * N, N, 1); // WOTS public-key-to-leaf thash
      for (let pairs = leafCount >>> 1; pairs > 0; pairs >>>= 1) add(pairs, 2 * N);
      if (opts.fors)
        for (let pairs = forsLeafCount >>> 1; pairs > 0; pairs >>>= 1) add(K * pairs, 2 * N);
    }
  };
  const groupBytes: number[] = [];
  let outCount = 0;
  eachShape((count, inputLen, _partLen, group = 0) => {
    groupBytes[group] = Math.max(groupBytes[group] || 0, count * (prefixLen + addrLen + inputLen));
    outCount = Math.max(outCount, count);
  });
  const groupBufs = groupBytes.map((len) => new Uint8Array(len || 0));
  const outBuf = new Uint8Array(outCount * outLen);
  const chunks: ChunkEntry[] = [];
  const outs: OutEntry[] = [];
  const outCounts = new Set<number>();
  const seen = new Set<string>();
  eachShape((count, inputLen, partLen, group = 0) => {
    const key = `${count}:${prefixLen}:${addrLen}:${inputLen}`;
    if (seen.has(key)) return;
    seen.add(key);
    const msgLen = prefixLen + addrLen + inputLen;
    const inputPos = prefixLen + addrLen;
    const msg = groupBufs[group].subarray(0, count * msgLen);
    const view = createView(msg);
    const cs = new Array<Uint8Array>(count);
    const inputs = new Array<Uint8Array>(count);
    for (let i = 0; i < count; i++) cs[i] = msg.subarray(i * msgLen, (i + 1) * msgLen);
    for (let i = 0; i < count; i++) {
      const pos = i * msgLen + inputPos;
      inputs[i] = msg.subarray(pos, pos + inputLen);
    }
    const parts: Uint8Array[] = [];
    if (partLen) {
      const partsPerLane = inputLen / partLen;
      for (let lane = 0; lane < count; lane++) {
        const base = lane * msgLen + inputPos;
        for (let part = 0; part < partsPerLane; part++) {
          const pos = base + part * partLen;
          parts.push(msg.subarray(pos, pos + partLen));
        }
      }
    }
    chunks.push({
      count,
      prefixLen,
      addrLen,
      inputLen,
      msgLen,
      msg,
      first: cs[0],
      view,
      chunks: cs,
      inputs,
      partLen,
      parts,
    });
    outCounts.add(count);
  });
  for (const count of outCounts) {
    const buf = outBuf.subarray(0, count * outLen);
    const os = new Array<Uint8Array>(count);
    for (let i = 0; i < count; i++) os[i] = buf.subarray(i * outLen, (i + 1) * outLen);
    outs.push({ count, buf, out: os });
  }
  const getChunks = (count: number, pLen: number, aLen: number, inputLen: number) => {
    for (const c of chunks)
      if (
        c.count === count &&
        c.prefixLen === pLen &&
        c.addrLen === aLen &&
        c.inputLen === inputLen
      )
        return c;
    throw new Error(
      `missing SLH parallel input shape count=${count} prefix=${pLen} addr=${aLen} input=${inputLen}`
    );
  };
  const getOut = (count: number, dst?: ParallelOut) => {
    if (Array.isArray(dst)) return dst;
    for (const o of outs) if (o.count === count) return o.out;
    throw new Error(`missing SLH parallel output shape count=${count}`);
  };
  const run = (entry: ChunkEntry, out?: ParallelOut) =>
    hash.parallel(entry.chunks, {
      dkLen: outLen,
      out: getOut(entry.count, out),
    });
  return {
    inputs(count: number, inputLen: number) {
      return getChunks(count, prefixLen, addrLen, inputLen).inputs;
    },
    parts(count: number, inputLen: number, partLen: number) {
      const entry = getChunks(count, prefixLen, addrLen, inputLen);
      if (entry.partLen !== partLen)
        throw new Error(`missing SLH parallel input parts count=${count} part=${partLen}`);
      return entry.parts;
    },
    output(count: number) {
      for (const o of outs) if (o.count === count) return o;
      throw new Error(`missing SLH parallel output shape count=${count}`);
    },
    direct(
      count: number,
      prefix: Uint8Array,
      baseAddr: Uint8Array,
      patch: AddrPatch,
      input: Uint8Array,
      inputLen: number,
      inputStride: number,
      out?: ParallelOut
    ) {
      const entry = getChunks(count, prefix.length, baseAddr.length, inputLen);
      const { msg, msgLen, first, view } = entry;
      // Fill packed hash.parallel input. Lane i is `prefix || patched baseAddr || input`.
      // Lane 0 is copied across first because most bytes are shared between lanes.
      let pos = 0;
      first.set(prefix, pos);
      pos += prefix.length;
      copyN(first, pos, baseAddr, 0, addrLen);
      patch(first, pos, 0, view);
      pos += addrLen;
      if (inputLen <= 64) copyN(first, pos, input, 0, inputLen);
      else first.set(input.subarray(0, inputLen), pos);
      for (let done = 1; done < count;) {
        const take = Math.min(done, count - done);
        msg.copyWithin(done * msgLen, 0, take * msgLen);
        done += take;
      }
      for (let i = 1; i < count; i++) {
        const base = i * msgLen + prefix.length;
        patch(msg, base, i, view);
        if (inputStride) {
          if (inputLen <= 64) copyN(msg, base + addrLen, input, i * inputStride, inputLen);
          else msg.set(input.subarray(i * inputStride, i * inputStride + inputLen), base + addrLen);
        }
      }
      return run(entry, out);
    },
    header(
      count: number,
      prefix: Uint8Array,
      baseAddr: Uint8Array,
      patch: AddrPatch,
      inputLen: number,
      out?: ParallelOut
    ) {
      const entry = getChunks(count, prefix.length, baseAddr.length, inputLen);
      const { msg, msgLen, view } = entry;
      for (let i = 0; i < count; i++) {
        const base = i * msgLen;
        if (prefixLen) msg.set(prefix, base);
        copyN(msg, base + prefixLen, baseAddr, 0, addrLen);
        patch(msg, base + prefixLen, i, view);
      }
      return run(entry, out);
    },
    patch(count: number, inputLen: number, patch: AddrPatch, out?: ParallelOut) {
      const entry = getChunks(count, prefixLen, addrLen, inputLen);
      const { msg, msgLen, view } = entry;
      for (let i = 0; i < count; i++) patch(msg, i * msgLen + prefixLen, i, view);
      return run(entry, out);
    },
    clean() {
      for (const b of groupBufs) cleanBytes(b);
      cleanBytes(outBuf);
    },
  };
};

const createWotsScratch = (
  opts: ScratchOpts,
  chain: ParallelScratch,
  pk: ParallelScratch = chain
) => {
  const { N, W, WOTS_LEN } = opts;
  return {
    chains(prefix: Uint8Array, pkPrefix: Uint8Array, skSeed: Uint8Array, job: WotsJob) {
      const {
        baseAddr,
        count,
        idxOffset,
        leafIdx,
        steps,
        sigOut,
        sigOff,
        out,
        prfPatch,
        hashPatch,
        pkPatch,
      } = job;
      const leafCount = count / WOTS_LEN;
      const state = chain.inputs(count, N);
      const pkInput = pk.parts(leafCount, WOTS_LEN * N, N);
      const target = leafIdx - idxOffset;
      const hasTarget = sigOut !== null && steps !== null && target >= 0 && target < leafCount;
      const targetBase = target * WOTS_LEN;
      chain.direct(count, prefix, baseAddr, prfPatch, skSeed, skSeed.length, 0, state);
      for (let k = 0; k < W - 1; k++) {
        if (hasTarget) {
          for (let chainIdx = 0; chainIdx < WOTS_LEN; chainIdx++)
            if (k === steps![chainIdx])
              copyN(sigOut!, sigOff + chainIdx * N, state[targetBase + chainIdx], 0, N);
        }
        chain.patch(count, N, hashPatch(k), k === W - 2 ? pkInput : state);
      }
      if (hasTarget) {
        for (let chainIdx = 0; chainIdx < WOTS_LEN; chainIdx++)
          if (W - 1 === steps![chainIdx])
            copyN(sigOut!, sigOff + chainIdx * N, pkInput[targetBase + chainIdx], 0, N);
      }
      pk.header(leafCount, pkPrefix, baseAddr, pkPatch, WOTS_LEN * N, out);
    },
    flat(prefix: Uint8Array, skSeed: Uint8Array, job: WotsJob) {
      const {
        baseAddr,
        count,
        idxOffset,
        leafIdx,
        steps,
        sigOut,
        sigOff,
        out,
        prfPatch,
        hashPatch,
        pkPatch,
      } = job;
      const leafCount = count / WOTS_LEN;
      const state = chain.inputs(count, N);
      const flat = chain.output(count);
      const target = leafIdx - idxOffset;
      const hasTarget = sigOut !== null && steps !== null && target >= 0 && target < leafCount;
      const targetBase = target * WOTS_LEN;
      chain.direct(count, prefix, baseAddr, prfPatch, skSeed, skSeed.length, 0, state);
      if (hasTarget) {
        for (let chainIdx = 0; chainIdx < WOTS_LEN; chainIdx++)
          if (steps![chainIdx] === 0)
            copyN(sigOut!, sigOff + chainIdx * N, state[targetBase + chainIdx], 0, N);
      }
      for (let k = 0; k < W - 1; k++) {
        chain.patch(count, N, hashPatch(k), state);
        if (hasTarget) {
          const step = k + 1;
          for (let chainIdx = 0; chainIdx < WOTS_LEN; chainIdx++)
            if (step === steps![chainIdx])
              copyN(sigOut!, sigOff + chainIdx * N, state[targetBase + chainIdx], 0, N);
        }
      }
      for (let i = 0; i < count; i++) copyN(flat.buf, i * N, state[i], 0, N);
      chain.direct(leafCount, prefix, baseAddr, pkPatch, flat.buf, WOTS_LEN * N, WOTS_LEN * N, out);
    },
  };
};

// FIPS 205 §11.1 SHAKE instantiation: WASM128 SIMD (or wasm_threads) batched kernels + scalar fallback hooks.
type SlhShakeFactory = () => ReturnType<typeof slhShakeWasm>;
type SlhSha2Factory = () => ReturnType<typeof slhSha2Wasm>;

const genShake =
  (getWasm: SlhShakeFactory = () => slhShakeWasm()): GetContext =>
  (opts: SphincsOpts) => {
    const { N, H, D, K, A } = opts;
    const WOTS_LEN = 2 * N + 3;
    const WOTS_BYTES = WOTS_LEN * N;
    const TREE_HEIGHT = Math.floor(H / D);
    const LEAF_COUNT = 1 << TREE_HEIGHT;
    const FORS_LEAF_COUNT = 1 << A;
    const FORS_TREE_BYTES = (A + 1) * N;
    const MAX_BATCH_NODES = 20480; // 640 KiB / 32 B
    const FORS_TREES_PER_BATCH = Math.max(
      1,
      Math.min(K, Math.floor(MAX_BATCH_NODES / FORS_LEAF_COUNT))
    );
    const scratchOpts = {
      ...opts,
      WOTS_LEN,
      TREE_HEIGHT,
      addrLen: 32,
      prefixLen: N,
      outLen: N,
      chains: true,
      trees: true,
    };
    return (pubSeed: Uint8Array, skSeed?: Uint8Array, sign = false): FastContext => {
      let scratch: ParallelScratch | undefined;
      let wotsScratch: ReturnType<typeof createWotsScratch> | undefined;
      const ensureScratch = () => {
        if (!scratch) {
          if (!skSeed) throw new Error('no scratch');
          scratch = createParallelScratch(shake256, { ...scratchOpts, fors: sign });
          wotsScratch = createWotsScratch(scratchOpts, scratch);
        }
        return scratch;
      };
      type ShakeWasm = ReturnType<SlhShakeFactory>;
      let wInst: ShakeWasm | undefined;
      let segInst: ShakeWasm['segments'] | undefined;
      let wotsStepsU32: Uint32Array | undefined;
      let wotsStepsView: DataView | undefined;
      let forsIdxsU32: Uint32Array | undefined;
      let forsIdxsView: DataView | undefined;
      const ensureWasm = () => {
        if (wInst === undefined) {
          const w = getWasm();
          if (_busySlhWasm.has(w)) throw new Error('reentrant WASM call');
          _busySlhWasm.add(w);
          try {
            const seg = w.segments;
            if (isLE) {
              wotsStepsU32 = new Uint32Array(seg.wotsSteps.buffer, seg.wotsSteps.byteOffset, 68);
              forsIdxsU32 = new Uint32Array(seg.forsIdxs.buffer, seg.forsIdxs.byteOffset, 36);
            } else {
              wotsStepsView = new DataView(seg.wotsSteps.buffer, seg.wotsSteps.byteOffset, 68 * 4);
              forsIdxsView = new DataView(seg.forsIdxs.buffer, seg.forsIdxs.byteOffset, 36 * 4);
            }
            seg.pubSeed.set(pubSeed, 0);
            if (skSeed) seg.skSeed.set(skSeed, 0);
            else seg.skSeed.fill(0);
            w.initKey();
            wInst = w;
            segInst = seg;
          } catch (e) {
            w.wipe();
            _busySlhWasm.delete(w);
            throw e;
          }
        }
        return { w: wInst, seg: segInst! };
      };
      const setWotsSteps = (src: Uint32Array) => {
        if (wotsStepsU32) wotsStepsU32.set(src, 0);
        else for (let i = 0; i < src.length; i++) wotsStepsView!.setUint32(i * 4, src[i], true);
      };
      const setForsIdxs = (src: Uint32Array) => {
        if (forsIdxsU32) forsIdxsU32.set(src, 0);
        else for (let i = 0; i < src.length; i++) forsIdxsView!.setUint32(i * 4, src[i], true);
      };

      const off1 = N + 32;
      const blk1 = new Uint8Array(off1 + N);
      const blk2 = new Uint8Array(off1 + 2 * N);
      const prfBlk = new Uint8Array(off1 + N);
      blk1.set(pubSeed, 0);
      blk2.set(pubSeed, 0);
      prfBlk.set(pubSeed, 0);
      if (skSeed) prfBlk.set(skSeed, off1);
      const thashOut = new Uint8Array(N);
      const prfOut = new Uint8Array(N);

      const prfInto = (out: Uint8Array, outOff: number, addr: ADRS): void => {
        if (!skSeed) throw new Error('no sk seed');
        copyN(prfBlk, N, addr, 0, 32);
        shake256(prfBlk, { dkLen: N, out, outPos: outOff });
      };
      const thash1Into = (
        out: Uint8Array,
        outOff: number,
        inp: Uint8Array,
        inpOff: number,
        addr: ADRS
      ): void => {
        copyN(blk1, N, addr, 0, 32);
        copyN(blk1, off1, inp, inpOff, N);
        shake256(blk1, { dkLen: N, out, outPos: outOff });
      };
      const thash2Into = (out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS): void => {
        copyN(blk2, N, addr, 0, 32);
        copyN(blk2, off1, inp, 0, N << 1);
        shake256(blk2, { dkLen: N, out, outPos: outOff });
      };
      const thash = (blocks: number, input: Uint8Array, addr: ADRS): Uint8Array<ArrayBuffer> => {
        if (blocks === 1) {
          thash1Into(thashOut, 0, input, 0, addr);
          return thashOut;
        }
        if (blocks === 2) {
          thash2Into(thashOut, 0, input, addr);
          return thashOut;
        }
        const len = blocks * N;
        const msg = input.length === len ? input : input.subarray(0, len);
        shake256.chunks([pubSeed, addr, msg], { dkLen: N, out: thashOut });
        return thashOut;
      };
      return {
        PRFaddr: (addr: ADRS): Uint8Array<ArrayBuffer> => {
          prfInto(prfOut, 0, addr);
          return prfOut;
        },
        prfInto,
        PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array): Uint8Array<ArrayBuffer> =>
          shake256.chunks([skPRF, random, msg], { dkLen: N }) as Uint8Array<ArrayBuffer>,
        Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen): Uint8Array<ArrayBuffer> =>
          shake256.chunks([R.subarray(0, N), pk, m], { dkLen: outLen }) as Uint8Array<ArrayBuffer>,
        thash1: thash.bind(null, 1),
        thashN: thash,
        thash1Into,
        thash2Into,
        forsLeafInto: (out: Uint8Array, outOff: number, addr: ADRS): void => {
          if (!skSeed) throw new Error('no sk seed');
          addr[19] = AddressType.FORSPRF;
          copyN(prfBlk, N, addr, 0, 32);
          shake256(prfBlk, { dkLen: N, out: blk1, outPos: off1 });
          addr[19] = AddressType.FORSTREE;
          copyN(blk1, N, addr, 0, 32);
          shake256(blk1, { dkLen: N, out, outPos: outOff });
        },
        wotsChainGen: (
          pkOut: Uint8Array,
          pkOff: number,
          sigOut: Uint8Array | null,
          sigOff: number,
          addr: ADRS,
          sigStep: number
        ): void => {
          if (!skSeed) throw new Error('no sk seed');
          addr[31] = 0;
          addr[19] = AddressType.WOTSPRF;
          copyN(prfBlk, N, addr, 0, 32);
          shake256(prfBlk, { dkLen: N, out: blk1, outPos: off1 });
          addr[19] = AddressType.WOTS;
          copyN(blk1, N, addr, 0, 32);
          if (sigStep === 0) copyN(sigOut!, sigOff, blk1, off1, N);
          for (let k = 0; k < 15; k++) {
            addr[31] = k;
            blk1[N + 31] = k;
            shake256(blk1, { dkLen: N, out: blk1, outPos: off1 });
            if (k + 1 === sigStep) copyN(sigOut!, sigOff, blk1, off1, N);
          }
          copyN(pkOut, pkOff, blk1, off1, N);
        },
        wotsChainVer: (
          pkOut: Uint8Array,
          pkOff: number,
          sigIn: Uint8Array,
          sigOff: number,
          addr: ADRS,
          start: number
        ): void => {
          copyN(blk1, N, addr, 0, 32);
          copyN(blk1, off1, sigIn, sigOff, N);
          for (let k = start; k < 15; k++) {
            addr[31] = k;
            blk1[N + 31] = k;
            shake256(blk1, { dkLen: N, out: blk1, outPos: off1 });
          }
          copyN(pkOut, pkOff, blk1, off1, N);
        },
        forsLeavesFill: (baseAddr, count, prfPatch, leafPatch, out) => {
          if (!skSeed) throw new Error('no sk seed');
          const sc = ensureScratch();
          const prfs = sc.inputs(count, N);
          sc.direct(count, pubSeed, baseAddr, prfPatch, skSeed, skSeed.length, 0, prfs);
          const leaves = sc.patch(count, N, leafPatch, out);
          return { prfs, leaves };
        },
        thashNFill: (blocks, input, baseAddr, count, patch, out) => {
          const sc = ensureScratch();
          const inputLen = blocks * N;
          return sc.direct(count, pubSeed, baseAddr, patch, input, inputLen, inputLen, out);
        },
        wotsFill: (job) => {
          if (!skSeed) throw new Error('no sk seed');
          ensureScratch();
          wotsScratch!.flat(pubSeed, skSeed, job);
        },
        wasmMerkleSign: (
          wotsAddr,
          leafIdx,
          wotsSteps,
          sigWotsOut,
          sigWotsOff,
          authOut,
          authOff,
          rootOut,
          rootOff
        ) => {
          const { w, seg } = ensureWasm();
          seg.baseAddr.set(wotsAddr, 0);
          if (wotsSteps) setWotsSteps(wotsSteps);
          w.wotsChains(0, LEAF_COUNT * WOTS_LEN, 16, WOTS_LEN, N, leafIdx);
          if (sigWotsOut && leafIdx < LEAF_COUNT) {
            sigWotsOut.set(seg.wotsSig.subarray(0, WOTS_BYTES), sigWotsOff);
          }
          w.wotsPk(0, LEAF_COUNT, 8, WOTS_LEN, N, 0);
          const needAuth = authOut !== null && leafIdx < LEAF_COUNT;
          let idx = needAuth ? leafIdx : 0;
          let srcSel = 0;
          for (let h = 0; h < TREE_HEIGHT; h++, idx >>>= 1, srcSel ^= 1) {
            const srcBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
            if (needAuth) copyN(authOut!, authOff + h * N, srcBuf, (idx ^ 1) * N, N);
            const pairs = LEAF_COUNT >>> (h + 1);
            w.thash2(0, pairs, 16, N, AddressType.HASHTREE, h + 1, 0, srcSel);
          }
          const finalBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
          copyN(rootOut, rootOff, finalBuf, 0, N);
        },
        wasmForsSign: (forsLeafAddr, indices, sigOut, sigOff, forsRootsOut) => {
          const { w, seg } = ensureWasm();
          seg.baseAddr.set(forsLeafAddr, 0);
          setForsIdxs(indices);
          for (let treeBase = 0; treeBase < K; treeBase += FORS_TREES_PER_BATCH) {
            const treeCount = Math.min(FORS_TREES_PER_BATCH, K - treeBase);
            w.forsLeaves(0, treeCount * FORS_LEAF_COUNT, 16, FORS_LEAF_COUNT, treeBase, N);
            for (let t = 0; t < treeCount; t++) {
              const gt = treeBase + t;
              copyN(sigOut, sigOff + gt * FORS_TREE_BYTES, seg.forsSig, gt * N, N);
            }
            let srcSel = 0;
            for (
              let h = 0, nodesPerTree = FORS_LEAF_COUNT;
              h < A;
              h++, nodesPerTree >>>= 1, srcSel ^= 1
            ) {
              const srcBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
              for (let t = 0; t < treeCount; t++) {
                const gt = treeBase + t;
                const sibIdx = (indices[gt] >>> h) ^ 1;
                copyN(
                  sigOut,
                  sigOff + gt * FORS_TREE_BYTES + (h + 1) * N,
                  srcBuf,
                  (t * nodesPerTree + sibIdx) * N,
                  N
                );
              }
              const pairsPerTree = nodesPerTree >>> 1;
              const idxOff = (treeBase * FORS_LEAF_COUNT) >>> (h + 1);
              w.thash2(
                0,
                treeCount * pairsPerTree,
                16,
                N,
                AddressType.FORSTREE,
                h + 1,
                idxOff,
                srcSel
              );
            }
            const finalBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
            forsRootsOut.set(finalBuf.subarray(0, treeCount * N), treeBase * N);
          }
        },
        wasmForsVerify: (forsTreeAddr, indices, sig, sigOff, forsRootsOut) => {
          const { w, seg } = ensureWasm();
          let off = sigOff;
          for (let i = 0; i < K; i++) {
            const idxOffset = i << A;
            forsTreeAddr[27] = 0;
            const idx = indices[i] + idxOffset;
            forsTreeAddr[28] = idx >>> 24;
            forsTreeAddr[29] = idx >>> 16;
            forsTreeAddr[30] = idx >>> 8;
            forsTreeAddr[31] = idx;
            seg.baseAddr.set(forsTreeAddr, 0);
            seg.scalarIn.set(sig.subarray(off, off + N), 0);
            w.scalarHash1(N, 0);
            off += N;
            seg.scalarIn.set(seg.scalarOut.subarray(0, N), 0);
            seg.authPath.set(sig.subarray(off, off + A * N), 0);
            w.computeRoot(N, AddressType.FORSTREE, indices[i], idxOffset, A);
            forsRootsOut.set(seg.scalarOut.subarray(0, N), i * N);
            off += A * N;
          }
        },
        wasmVerifyWotsLayer: (wotsAddr, wotsSteps, sig, sigOff, leafIdx, rootOut) => {
          const { w, seg } = ensureWasm();
          seg.baseAddr.set(wotsAddr, 0);
          setWotsSteps(wotsSteps);
          seg.wotsSig.set(sig.subarray(sigOff, sigOff + WOTS_BYTES), 0);
          w.verifyWotsChains(0, WOTS_LEN, 64, N);
          w.wotsPk(0, 1, 1, WOTS_LEN, N, leafIdx);
          seg.scalarIn.set(seg.nodes.subarray(0, N), 0);
          seg.authPath.set(
            sig.subarray(sigOff + WOTS_BYTES, sigOff + WOTS_BYTES + TREE_HEIGHT * N),
            0
          );
          w.computeRoot(N, AddressType.HASHTREE, leafIdx, 0, TREE_HEIGHT);
          rootOut.set(seg.scalarOut.subarray(0, N), 0);
        },
        clean: () => {
          if (wInst !== undefined) {
            const w = wInst;
            wInst = undefined;
            segInst = undefined;
            try {
              w.wipe();
            } finally {
              _busySlhWasm.delete(w);
            }
          }
          if (scratch) scratch.clean();
          cleanBytes(blk1, blk2, prfBlk, thashOut, prfOut);
        },
      };
    };
  };

const SHAKE_SIMPLE = /* @__PURE__ */ (() =>
  Object.freeze({ isCompressed: false, getContext: genShake() }))();

/**
 * SLH-DSA-SHAKE-128f: Table 2 row `n=16, h=66, d=22, h'=3, a=6, k=33, lg w=4, m=34`;
 * lengths `publicKey=32`, `secretKey=64`, `signature=17088`, `seed=48`, `signRand=16`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_shake_128f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['128f'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-128s: Table 2 row `n=16, h=63, d=7, h'=9, a=12, k=14, lg w=4, m=30`;
 * lengths `publicKey=32`, `secretKey=64`, `signature=7856`, `seed=48`, `signRand=16`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_shake_128s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['128s'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-192f: Table 2 row `n=24, h=66, d=22, h'=3, a=8, k=33, lg w=4, m=42`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=35664`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_shake_192f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192f'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-192s: Table 2 row `n=24, h=63, d=7, h'=9, a=14, k=17, lg w=4, m=39`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=16224`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_shake_192s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192s'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-256f: Table 2 row `n=32, h=68, d=17, h'=4, a=9, k=35, lg w=4, m=49`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=49856`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_shake_256f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256f'], SHAKE_SIMPLE))();
/**
 * SLH-DSA-SHAKE-256s: Table 2 row `n=32, h=64, d=8, h'=8, a=14, k=22, lg w=4, m=47`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=29792`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_shake_256s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256s'], SHAKE_SIMPLE))();

type ShaType = HashInstance<undefined>;

// FIPS 205 §11.2 SHA2 instantiation: WASM128 SIMD (or wasm_threads) with pre-hashed PK.seed midstates.
const genSha =
  (h0: ShaType, h1: ShaType, getWasm: SlhSha2Factory = () => slhSha2Wasm()): GetContext =>
  (opts) => {
    const { N, H, D, K, A } = opts;
    const WOTS_LEN = 2 * N + 3;
    const WOTS_BYTES = WOTS_LEN * N;
    const TREE_HEIGHT = Math.floor(H / D);
    const LEAF_COUNT = 1 << TREE_HEIGHT;
    const FORS_LEAF_COUNT = 1 << A;
    const FORS_TREE_BYTES = (A + 1) * N;
    const MAX_BATCH_NODES = 20480;
    const FORS_TREES_PER_BATCH = Math.max(
      1,
      Math.min(K, Math.floor(MAX_BATCH_NODES / FORS_LEAF_COUNT))
    );
    const useSha512 = h1 !== h0 ? 1 : 0;
    const h0ScratchBase = {
      ...opts,
      WOTS_LEN,
      TREE_HEIGHT,
      addrLen: 22,
      prefixLen: h0.blockLen,
      outLen: N,
    };
    const h1ScratchBase = {
      ...opts,
      WOTS_LEN,
      TREE_HEIGHT,
      addrLen: 22,
      prefixLen: h1.blockLen,
      outLen: N,
    };
    return (pub_seed: Uint8Array, sk_seed?: Uint8Array, sign = false): FastContext => {
      let h0Scratch: ParallelScratch | undefined;
      let h1Scratch: ParallelScratch | undefined;
      let wotsScratch: ReturnType<typeof createWotsScratch> | undefined;
      const ensureScratch = () => {
        if (!h0Scratch) {
          if (!sk_seed) throw new Error('no scratch');
          h0Scratch = createParallelScratch(h0, {
            ...h0ScratchBase,
            chains: true,
            trees: h0 === h1,
            fors: sign,
          });
          h1Scratch =
            h0 === h1
              ? h0Scratch
              : createParallelScratch(h1, {
                  ...h1ScratchBase,
                  trees: true,
                  fors: sign,
                });
          wotsScratch = createWotsScratch(h0ScratchBase, h0Scratch, h1Scratch);
        }
      };

      type Sha2Wasm = ReturnType<SlhSha2Factory>;
      let wInst: Sha2Wasm | undefined;
      let segInst: Sha2Wasm['segments'] | undefined;
      let wotsStepsU32: Uint32Array | undefined;
      let wotsStepsView: DataView | undefined;
      let forsIdxsU32: Uint32Array | undefined;
      let forsIdxsView: DataView | undefined;
      const ensureWasm = () => {
        if (wInst === undefined) {
          const w = getWasm();
          if (_busySlhWasm.has(w)) throw new Error('reentrant WASM call');
          _busySlhWasm.add(w);
          try {
            const seg = w.segments;
            if (isLE) {
              wotsStepsU32 = new Uint32Array(seg.wotsSteps.buffer, seg.wotsSteps.byteOffset, 68);
              forsIdxsU32 = new Uint32Array(seg.forsIdxs.buffer, seg.forsIdxs.byteOffset, 36);
            } else {
              wotsStepsView = new DataView(seg.wotsSteps.buffer, seg.wotsSteps.byteOffset, 68 * 4);
              forsIdxsView = new DataView(seg.forsIdxs.buffer, seg.forsIdxs.byteOffset, 36 * 4);
            }
            seg.pubSeed.set(pub_seed, 0);
            if (sk_seed) seg.skSeed.set(sk_seed, 0);
            else seg.skSeed.fill(0);
            w.initKey(N, useSha512);
            wInst = w;
            segInst = seg;
          } catch (e) {
            w.wipe();
            _busySlhWasm.delete(w);
            throw e;
          }
        }
        return { w: wInst, seg: segInst! };
      };
      const setWotsSteps = (src: Uint32Array) => {
        if (wotsStepsU32) wotsStepsU32.set(src, 0);
        else for (let i = 0; i < src.length; i++) wotsStepsView!.setUint32(i * 4, src[i], true);
      };
      const setForsIdxs = (src: Uint32Array) => {
        if (forsIdxsU32) forsIdxsU32.set(src, 0);
        else for (let i = 0; i < src.length; i++) forsIdxsView!.setUint32(i * 4, src[i], true);
      };

      // §11.2 prefixes SHA2 PRF/F/H/T_l with `PK.seed || toByte(0, blockLen-N)`.
      const h0Prefix = new Uint8Array(h0.blockLen);
      h0Prefix.set(pub_seed);
      const h1Prefix = h0 === h1 ? h0Prefix : new Uint8Array(h1.blockLen);
      if (h1Prefix !== h0Prefix) h1Prefix.set(pub_seed);

      const h0Off = h0.blockLen;
      const h0Inp = h0Off + 22;
      const h1Off = h1.blockLen;
      const h1Inp = h1Off + 22;
      const blk1 = new Uint8Array(h0Inp + N);
      const prfBlk = new Uint8Array(h0Inp + N);
      const blk2 = new Uint8Array(h1Inp + 2 * N);
      blk1.set(h0Prefix, 0);
      prfBlk.set(h0Prefix, 0);
      if (sk_seed) prfBlk.set(sk_seed, h0Inp);
      blk2.set(h1Prefix, 0);

      const h0out = new Uint8Array(N);
      const h1out = new Uint8Array(N);
      const prfOut = new Uint8Array(N);
      const counterB = new Uint8Array(4);
      const counterV = createView(counterB);

      function mgf1(seed: Uint8Array, length: number, hash: ShaType): Uint8Array<ArrayBuffer> {
        const out = new Uint8Array(Math.ceil(length / hash.outputLen) * hash.outputLen);
        if (length > 2 ** 32) throw new Error('mask too long');
        for (let counter = 0, pos = 0; pos < out.length; counter++, pos += hash.outputLen) {
          counterV.setUint32(0, counter, false);
          hash.chunks([seed, counterB], { out, outPos: pos });
        }
        cleanBytes(out.subarray(length));
        return out.subarray(0, length);
      }

      const prfInto = (out: Uint8Array, outOff: number, addr: ADRS): void => {
        if (!sk_seed) throw new Error('No sk seed');
        copyN(prfBlk, h0Off, addr, 0, 22);
        h0(prfBlk, { dkLen: N, out, outPos: outOff });
      };
      const thash1Into = (
        out: Uint8Array,
        outOff: number,
        inp: Uint8Array,
        inpOff: number,
        addr: ADRS
      ): void => {
        copyN(blk1, h0Off, addr, 0, 22);
        copyN(blk1, h0Inp, inp, inpOff, N);
        h0(blk1, { dkLen: N, out, outPos: outOff });
      };
      const thash2Into = (out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS): void => {
        copyN(blk2, h1Off, addr, 0, 22);
        copyN(blk2, h1Inp, inp, 0, N << 1);
        h1(blk2, { dkLen: N, out, outPos: outOff });
      };

      return {
        PRFaddr: (addr: ADRS): Uint8Array<ArrayBuffer> => {
          prfInto(prfOut, 0, addr);
          return prfOut;
        },
        prfInto,
        PRFmsg: (
          skPRF: Uint8Array,
          random: Uint8Array,
          msg: Uint8Array
        ): Uint8Array<ArrayBuffer> => {
          const h = hmac.create(h1, skPRF);
          try {
            const full = h.update(random).update(msg).digest();
            const out = full.slice(0, N);
            cleanBytes(full);
            return out;
          } finally {
            h.destroy();
          }
        },
        Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen): Uint8Array<ArrayBuffer> => {
          const r = R.subarray(0, N);
          const digest = h1.chunks([r, pk, m]);
          const seed = new Uint8Array(2 * N + digest.length);
          seed.set(r);
          copyN(seed, N, pk, 0, N);
          seed.set(digest, 2 * N);
          const out = mgf1(seed, outLen, h1);
          cleanBytes(seed, digest);
          return out;
        },
        thash1: (input: Uint8Array, addr: ADRS): Uint8Array<ArrayBuffer> => {
          thash1Into(h0out, 0, input, 0, addr);
          return h0out;
        },
        thash1Into,
        thash2Into,
        forsLeafInto: (out: Uint8Array, outOff: number, addr: ADRS): void => {
          if (!sk_seed) throw new Error('No sk seed');
          addr[9] = AddressType.FORSPRF;
          copyN(prfBlk, h0Off, addr, 0, 22);
          h0(prfBlk, { dkLen: N, out: blk1, outPos: h0Inp });
          addr[9] = AddressType.FORSTREE;
          copyN(blk1, h0Off, addr, 0, 22);
          h0(blk1, { dkLen: N, out, outPos: outOff });
        },
        wotsChainGen: (
          pkOut: Uint8Array,
          pkOff: number,
          sigOut: Uint8Array | null,
          sigOff: number,
          addr: ADRS,
          sigStep: number
        ): void => {
          if (!sk_seed) throw new Error('No sk seed');
          addr[21] = 0;
          addr[9] = AddressType.WOTSPRF;
          copyN(prfBlk, h0Off, addr, 0, 22);
          h0(prfBlk, { dkLen: N, out: blk1, outPos: h0Inp });
          addr[9] = AddressType.WOTS;
          copyN(blk1, h0Off, addr, 0, 22);
          if (sigStep === 0) copyN(sigOut!, sigOff, blk1, h0Inp, N);
          for (let k = 0; k < 15; k++) {
            addr[21] = k;
            blk1[h0Off + 21] = k;
            h0(blk1, { dkLen: N, out: blk1, outPos: h0Inp });
            if (k + 1 === sigStep) copyN(sigOut!, sigOff, blk1, h0Inp, N);
          }
          copyN(pkOut, pkOff, blk1, h0Inp, N);
        },
        wotsChainVer: (
          pkOut: Uint8Array,
          pkOff: number,
          sigIn: Uint8Array,
          sigOff: number,
          addr: ADRS,
          start: number
        ): void => {
          copyN(blk1, h0Off, addr, 0, 22);
          copyN(blk1, h0Inp, sigIn, sigOff, N);
          for (let k = start; k < 15; k++) {
            addr[21] = k;
            blk1[h0Off + 21] = k;
            h0(blk1, { dkLen: N, out: blk1, outPos: h0Inp });
          }
          copyN(pkOut, pkOff, blk1, h0Inp, N);
        },
        thashN: (blocks: number, input: Uint8Array, addr: ADRS): Uint8Array<ArrayBuffer> => {
          if (blocks === 2) {
            thash2Into(h1out, 0, input, addr);
            return h1out;
          }
          const len = blocks * N;
          const msg = input.length === len ? input : input.subarray(0, len);
          h1.chunks([h1Prefix, addr, msg], { dkLen: N, out: h1out });
          return h1out;
        },
        forsLeavesFill: (baseAddr, count, prfPatch, leafPatch, out) => {
          if (!sk_seed) throw new Error('No sk seed');
          ensureScratch();
          const prfs = h0Scratch!.inputs(count, N);
          h0Scratch!.direct(count, h0Prefix, baseAddr, prfPatch, sk_seed, sk_seed.length, 0, prfs);
          const leaves = h0Scratch!.patch(count, N, leafPatch, out);
          return { prfs, leaves };
        },
        thashNFill: (blocks, input, baseAddr, count, patch, out) => {
          ensureScratch();
          const inputLen = blocks * N;
          return h1Scratch!.direct(
            count,
            h1Prefix,
            baseAddr,
            patch,
            input,
            inputLen,
            inputLen,
            out
          );
        },
        wotsFill: (job) => {
          if (!sk_seed) throw new Error('No sk seed');
          ensureScratch();
          wotsScratch!.chains(h0Prefix, h1Prefix, sk_seed, job);
        },
        wasmMerkleSign: (
          wotsAddr,
          leafIdx,
          wotsSteps,
          sigWotsOut,
          sigWotsOff,
          authOut,
          authOff,
          rootOut,
          rootOff
        ) => {
          const { w, seg } = ensureWasm();
          seg.baseAddr.set(wotsAddr, 0);
          if (wotsSteps) setWotsSteps(wotsSteps);
          w.wotsChains(0, LEAF_COUNT * WOTS_LEN, 16, WOTS_LEN, N, leafIdx);
          if (sigWotsOut && leafIdx < LEAF_COUNT) {
            sigWotsOut.set(seg.wotsSig.subarray(0, WOTS_BYTES), sigWotsOff);
          }
          if (useSha512) w.wotsPk512(0, LEAF_COUNT, 8, WOTS_LEN, N, 0);
          else w.wotsPk256(0, LEAF_COUNT, 8, WOTS_LEN, 0);
          const needAuth = authOut !== null && leafIdx < LEAF_COUNT;
          let idx = needAuth ? leafIdx : 0;
          let srcSel = 0;
          for (let h = 0; h < TREE_HEIGHT; h++, idx >>>= 1, srcSel ^= 1) {
            const srcBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
            if (needAuth) copyN(authOut!, authOff + h * N, srcBuf, (idx ^ 1) * N, N);
            const pairs = LEAF_COUNT >>> (h + 1);
            if (useSha512) w.thash2_512(0, pairs, 16, N, AddressType.HASHTREE, h + 1, 0, srcSel);
            else w.thash2_256(0, pairs, 32, AddressType.HASHTREE, h + 1, 0, srcSel);
          }
          const finalBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
          copyN(rootOut, rootOff, finalBuf, 0, N);
        },
        wasmForsSign: (forsLeafAddr, indices, sigOut, sigOff, forsRootsOut) => {
          const { w, seg } = ensureWasm();
          seg.baseAddr.set(forsLeafAddr, 0);
          setForsIdxs(indices);
          for (let treeBase = 0; treeBase < K; treeBase += FORS_TREES_PER_BATCH) {
            const treeCount = Math.min(FORS_TREES_PER_BATCH, K - treeBase);
            w.forsLeaves(0, treeCount * FORS_LEAF_COUNT, 16, FORS_LEAF_COUNT, treeBase, N);
            for (let t = 0; t < treeCount; t++) {
              const gt = treeBase + t;
              copyN(sigOut, sigOff + gt * FORS_TREE_BYTES, seg.forsSig, gt * N, N);
            }
            let srcSel = 0;
            for (
              let h = 0, nodesPerTree = FORS_LEAF_COUNT;
              h < A;
              h++, nodesPerTree >>>= 1, srcSel ^= 1
            ) {
              const srcBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
              for (let t = 0; t < treeCount; t++) {
                const gt = treeBase + t;
                const sibIdx = (indices[gt] >>> h) ^ 1;
                copyN(
                  sigOut,
                  sigOff + gt * FORS_TREE_BYTES + (h + 1) * N,
                  srcBuf,
                  (t * nodesPerTree + sibIdx) * N,
                  N
                );
              }
              const pairsPerTree = nodesPerTree >>> 1;
              const idxOff = (treeBase * FORS_LEAF_COUNT) >>> (h + 1);
              if (useSha512)
                w.thash2_512(
                  0,
                  treeCount * pairsPerTree,
                  16,
                  N,
                  AddressType.FORSTREE,
                  h + 1,
                  idxOff,
                  srcSel
                );
              else
                w.thash2_256(
                  0,
                  treeCount * pairsPerTree,
                  32,
                  AddressType.FORSTREE,
                  h + 1,
                  idxOff,
                  srcSel
                );
            }
            const finalBuf = srcSel === 0 ? seg.nodes : seg.nodesOut;
            forsRootsOut.set(finalBuf.subarray(0, treeCount * N), treeBase * N);
          }
        },
        wasmForsVerify: (forsTreeAddr, indices, sig, sigOff, forsRootsOut) => {
          const { w, seg } = ensureWasm();
          let off = sigOff;
          for (let i = 0; i < K; i++) {
            const idxOffset = i << A;
            forsTreeAddr[17] = 0;
            const idx = indices[i] + idxOffset;
            forsTreeAddr[18] = idx >>> 24;
            forsTreeAddr[19] = idx >>> 16;
            forsTreeAddr[20] = idx >>> 8;
            forsTreeAddr[21] = idx;
            seg.baseAddr.set(forsTreeAddr, 0);
            seg.scalarIn.set(sig.subarray(off, off + N), 0);
            w.scalarHash1(N, 0);
            off += N;
            seg.scalarIn.set(seg.scalarOut.subarray(0, N), 0);
            seg.authPath.set(sig.subarray(off, off + A * N), 0);
            w.computeRoot(N, useSha512, AddressType.FORSTREE, indices[i], idxOffset, A);
            forsRootsOut.set(seg.scalarOut.subarray(0, N), i * N);
            off += A * N;
          }
        },
        wasmVerifyWotsLayer: (wotsAddr, wotsSteps, sig, sigOff, leafIdx, rootOut) => {
          const { w, seg } = ensureWasm();
          seg.baseAddr.set(wotsAddr, 0);
          setWotsSteps(wotsSteps);
          seg.wotsSig.set(sig.subarray(sigOff, sigOff + WOTS_BYTES), 0);
          w.verifyWotsChains(0, WOTS_LEN, 64, N);
          if (useSha512) w.wotsPk512(0, 1, 1, WOTS_LEN, N, leafIdx);
          else w.wotsPk256(0, 1, 1, WOTS_LEN, leafIdx);
          seg.scalarIn.set(seg.nodes.subarray(0, N), 0);
          seg.authPath.set(
            sig.subarray(sigOff + WOTS_BYTES, sigOff + WOTS_BYTES + TREE_HEIGHT * N),
            0
          );
          w.computeRoot(N, useSha512, AddressType.HASHTREE, leafIdx, 0, TREE_HEIGHT);
          rootOut.set(seg.scalarOut.subarray(0, N), 0);
        },
        clean: () => {
          if (wInst !== undefined) {
            const w = wInst;
            wInst = undefined;
            segInst = undefined;
            try {
              w.wipe();
            } finally {
              _busySlhWasm.delete(w);
            }
          }
          if (h0Scratch) h0Scratch.clean();
          if (h1Scratch && h1Scratch !== h0Scratch) h1Scratch.clean();
          cleanBytes(h0Prefix, h1Prefix, blk1, blk2, prfBlk, h0out, h1out, prfOut);
        },
      };
    };
  };

const SHA256_SIMPLE = /* @__PURE__ */ (() =>
  Object.freeze({
    isCompressed: true,
    getContext: genSha(sha256, sha256),
  }))();
const SHA512_SIMPLE = /* @__PURE__ */ (() =>
  Object.freeze({
    isCompressed: true,
    getContext: genSha(sha256, sha512),
  }))();

/**
 * SLH-DSA-SHA2-128f: Table 2 row `n=16, h=66, d=22, h'=3, a=6, k=33, lg w=4, m=34`;
 * lengths `publicKey=32`, `secretKey=64`, `signature=17088`, `seed=48`, `signRand=16`.
 * Also exposes `.prehash(...)`.
 * @example
 * Generate deterministic SLH-DSA keys, sign one message, and verify the signature.
 * ```ts
 * import { sha256 } from '@awasm/noble';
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
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_sha2_128s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['128s'], SHA256_SIMPLE))();
/**
 * SLH-DSA-SHA2-192f: Table 2 row `n=24, h=66, d=22, h'=3, a=8, k=33, lg w=4, m=42`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=35664`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_sha2_192f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192f'], SHA512_SIMPLE))();
/**
 * SLH-DSA-SHA2-192s: Table 2 row `n=24, h=63, d=7, h'=9, a=14, k=17, lg w=4, m=39`;
 * lengths `publicKey=48`, `secretKey=96`, `signature=16224`, `seed=72`, `signRand=24`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_sha2_192s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['192s'], SHA512_SIMPLE))();
/**
 * SLH-DSA-SHA2-256f: Table 2 row `n=32, h=68, d=17, h'=4, a=9, k=35, lg w=4, m=49`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=49856`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_sha2_256f: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256f'], SHA512_SIMPLE))();
/**
 * SLH-DSA-SHA2-256s: Table 2 row `n=32, h=64, d=8, h'=8, a=14, k=22, lg w=4, m=47`;
 * lengths `publicKey=64`, `secretKey=128`, `signature=29792`, `seed=96`, `signRand=32`.
 * Also exposes `.prehash(...)`.
 */
export const slh_dsa_sha2_256s: SphincsSigner = /* @__PURE__ */ (() =>
  gen(PARAMS['256s'], SHA512_SIMPLE))();

/**
 * Builds the 12 SLH-DSA signers from custom SHA2 and SHAKE WASM module factories.
 * Used internally by `slh-dsa-threads.js` to bind the multi-threaded WASM targets.
 * @param sha2Factory - Compiled SHA2 SLH-DSA WASM factory.
 * @param shakeFactory - Compiled SHAKE SLH-DSA WASM factory.
 * @returns Object containing all 12 SLH-DSA signer instances.
 */
export function _createSlhSigners(
  sha2Factory: SlhSha2Factory,
  shakeFactory: SlhShakeFactory
): {
  slh_dsa_shake_128f: SphincsSigner;
  slh_dsa_shake_128s: SphincsSigner;
  slh_dsa_shake_192f: SphincsSigner;
  slh_dsa_shake_192s: SphincsSigner;
  slh_dsa_shake_256f: SphincsSigner;
  slh_dsa_shake_256s: SphincsSigner;
  slh_dsa_sha2_128f: SphincsSigner;
  slh_dsa_sha2_128s: SphincsSigner;
  slh_dsa_sha2_192f: SphincsSigner;
  slh_dsa_sha2_192s: SphincsSigner;
  slh_dsa_sha2_256f: SphincsSigner;
  slh_dsa_sha2_256s: SphincsSigner;
} {
  const shakeSimple = Object.freeze({ isCompressed: false, getContext: genShake(shakeFactory) });
  const sha256Simple = Object.freeze({
    isCompressed: true,
    getContext: genSha(sha256, sha256, sha2Factory),
  });
  const sha512Simple = Object.freeze({
    isCompressed: true,
    getContext: genSha(sha256, sha512, sha2Factory),
  });
  return {
    slh_dsa_shake_128f: gen(PARAMS['128f'], shakeSimple),
    slh_dsa_shake_128s: gen(PARAMS['128s'], shakeSimple),
    slh_dsa_shake_192f: gen(PARAMS['192f'], shakeSimple),
    slh_dsa_shake_192s: gen(PARAMS['192s'], shakeSimple),
    slh_dsa_shake_256f: gen(PARAMS['256f'], shakeSimple),
    slh_dsa_shake_256s: gen(PARAMS['256s'], shakeSimple),
    slh_dsa_sha2_128f: gen(PARAMS['128f'], sha256Simple),
    slh_dsa_sha2_128s: gen(PARAMS['128s'], sha256Simple),
    slh_dsa_sha2_192f: gen(PARAMS['192f'], sha512Simple),
    slh_dsa_sha2_192s: gen(PARAMS['192s'], sha512Simple),
    slh_dsa_sha2_256f: gen(PARAMS['256f'], sha512Simple),
    slh_dsa_sha2_256s: gen(PARAMS['256s'], sha512Simple),
  };
}

// NOTE: for tests only, don't use. Exposes the internal fast-path hash contexts and helpers so
// test/slh-dsa.test.ts can compare them directly against plain @noble/hashes on boundary inputs.
export const __tests: any = /* @__PURE__ */ (() =>
  Object.freeze({
    AddressType,
    SHAKE_SIMPLE,
    SHA256_SIMPLE,
    SHA512_SIMPLE,
    bytesToBigIntBE,
    gen,
  }))();
