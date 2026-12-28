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
import { abool, concatBytes, type CHash } from '@noble/hashes/utils.js';
import {
  copyN,
  copyState8,
  initLCState,
  keccakAbsorbBI,
  keccakP1600BI,
  keccakSqueezeBytesBI,
  packAdrs22Bytes,
  packAdrs22Words,
  readWordBE,
  sha256Compress,
  sha256Midstate,
  writeBIState,
  writeWordBE,
  writeWordsBE,
  xorBytesBI,
} from './_hashes.ts';
import {
  EMPTY,
  abytes,
  aobject,
  checkHash,
  checkOptKeys,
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
  PRFaddr: (addr: ADRS) => Uint8Array;
  /**
   * Derive the randomized message hash prefix.
   * @param skPRF - Secret PRF seed.
   * @param random - Per-signature randomness.
   * @param msg - Message bytes.
   * @returns PRF output bytes.
   */
  PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array) => Uint8Array;
  /**
   * Hash one randomized message transcript.
   * @param R - Randomized message prefix.
   * @param pk - Public key bytes.
   * @param m - Message bytes.
   * @param outLen - Output length in bytes.
   * @returns Transcript hash bytes.
   */
  Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen: number) => Uint8Array;
  /**
   * Tweakable hash over one input block.
   * @param input - Input block.
   * @param addr - Address bytes.
   * @returns Hash output bytes.
   */
  thash1: (input: Uint8Array, addr: ADRS) => Uint8Array;
  /**
   * Tweakable hash over multiple input blocks.
   * @param blocks - Number of input blocks.
   * @param input - Concatenated input bytes.
   * @param addr - Address bytes.
   * @returns Hash output bytes.
   */
  thashN: (blocks: number, input: Uint8Array, addr: ADRS) => Uint8Array;
  /** Wipe any buffered hash state for the current context. */
  clean: () => void;
};

// Internal zero-copy fast paths implemented by built-in SHAKE and SHA-2 contexts.
type FastContext = Context & {
  prfInto: (out: Uint8Array, outOff: number, addr: ADRS) => void;
  thash1Into: (
    out: Uint8Array,
    outOff: number,
    inp: Uint8Array,
    inpOff: number,
    addr: ADRS
  ) => void;
  thash2Into: (out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS) => void;
  forsLeafInto: (
    out: Uint8Array,
    outOff: number,
    addr: ADRS,
    prfOut?: Uint8Array | null,
    prfOff?: number
  ) => void;
  wotsChainGen: (
    pkOut: Uint8Array,
    pkOff: number,
    sigOut: Uint8Array | null,
    sigOff: number,
    addr: ADRS,
    sigStep: number
  ) => void;
  wotsChainSigOnly: (sigOut: Uint8Array, sigOff: number, addr: ADRS, steps: number) => void;
  wotsChainVer: (
    pkOut: Uint8Array,
    pkOff: number,
    sigIn: Uint8Array,
    sigOff: number,
    addr: ADRS,
    start: number
  ) => void;
  HmsgParts?: (
    R: Uint8Array,
    pk: Uint8Array,
    prefix: Uint8Array,
    ctx: Uint8Array,
    m: Uint8Array,
    outLen: number
  ) => Uint8Array<ArrayBuffer>;
};

/** Factory that creates a context generator for one SLH-DSA parameter set. */
export type GetContext = (
  opts: SphincsOpts
) => (pub_seed: Uint8Array, sk_seed?: Uint8Array) => Context;

// Local FIPS 205 Algorithm 4 `base_2^b(...)` implementation. Bits are consumed in big-endian
// order within each input byte, and callers must provide at least `ceil(outLen * b / 8)` bytes;
// short inputs are not rejected and would zero-extend implicitly.
// `total` is 32 bits wide, so `bits` can reach `b + 7 <= 32`, bounding `b <= 25`.
const base2b = (outLen: number, b: number) => {
  if (b < 1 || b > 25) throw new Error(`base2b: expected 1 <= b <= 25, got ${b}`);
  const mask = getMask(b);
  return (bytes: Uint8Array, baseB = new Uint32Array(outLen)): Uint32Array<ArrayBuffer> => {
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
  if (W !== 16 && W !== 4 && W !== 8) throw new Error('Unsupported Winternitz parameter');
  const WOTS_LOGW = Math.log2(W);
  const WOTS_LEN1 = Math.ceil((8 * N) / WOTS_LOGW);
  // Number of base-W digits needed for the largest possible checksum.
  const WOTS_LEN2 = Math.ceil((32 - Math.clz32(WOTS_LEN1 * (W - 1))) / WOTS_LOGW);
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
  const OFFSET_KP = isComp ? 10 : 20;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const SUBTREE_LEN = OFFSET_TREE + 8;

  const setTree = (addr: ADRS, tree: bigint): void => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n) addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr: ADRS, index: number): void => writeWordBE(addr, OFFSET_TREE_INDEX, index);
  // SP 800-230 needs up to 22 bits of the 32-bit key pair address.
  const setKeypair = (addr: ADRS, kp: number): void => writeWordBE(addr, OFFSET_KP, kp);
  const copySubtree = (dst: ADRS, src: ADRS): void => {
    for (let i = 0; i < SUBTREE_LEN; i++) dst[i] = src[i];
  };
  const copyKeypairAddr = (dst: ADRS, src: ADRS): void => {
    copySubtree(dst, src);
    setKeypair(dst, readWordBE(src, OFFSET_KP));
  };

  const messageDigits = base2b(WOTS_LEN1, WOTS_LOGW);
  const chainLengthsInto = (msg: Uint8Array, out: Uint32Array<ArrayBuffer>): void => {
    messageDigits(msg, out);
    let csum = 0;
    for (let i = 0; i < WOTS_LEN1; i++) csum += W - 1 - out[i];
    // Write the checksum digits most significant first, without intermediate byte padding.
    for (let i = WOTS_LEN - 1; i >= WOTS_LEN1; i--, csum >>>= WOTS_LOGW) out[i] = csum & (W - 1);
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
  const hashMessage = (
    R: Uint8Array,
    pk: Uint8Array,
    msg: Uint8Array,
    context: FastContext,
    prefix: Uint8Array | null = null,
    ctx: Uint8Array | null = null
  ) => {
    const digest =
      prefix !== null
        ? context.HmsgParts
          ? context.HmsgParts(R, pk, prefix, ctx!, msg, HASH_MSG_LEN)
          : context.Hmsg(R, pk, concatBytes(prefix, ctx!, msg), HASH_MSG_LEN)
        : context.Hmsg(R, pk, msg, HASH_MSG_LEN);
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
    const { forsLeafInto, thash2Into } = context;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      forsLeafInto(current, N, leafAddr, idx === leafIdx ? prfOut : null, prfOff);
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
        thash2Into(current, N, current, treeAddr);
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
    skipRoot = false
  ): void => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;

    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const { wotsChainGen, wotsChainSigOnly, thash2Into } = context;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (isTarget && skipRoot) {
        // Top hypertree layer: PK.root is already known, so only the WOTS signature
        // is needed for the target leaf; skip the remaining chain steps and WOTS PK compression.
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainSigOnly(sigWotsOut, sigWotsOff + i * N, leafAddr, wotsSteps[i]);
        }
      } else {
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
      }
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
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
        thash2Into(current, N, current, treeAddr);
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
    const { thash2Into } = context;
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
        thash2Into(buffer, N, buffer, addr);
        copyN(buffer, 0, authSrc, aOff, N);
      } else {
        thash2Into(buffer, 0, buffer, addr);
        copyN(buffer, N, authSrc, aOff, N);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    thash2Into(out, outOff, buffer, addr);
  };

  const signCore = (msg: Uint8Array, sk: Uint8Array, opts: SigOpts): Uint8Array<ArrayBuffer> => {
    opts = validateSigOpts(opts, INTERNAL_SIG_OPT_KEYS);
    abytes(msg, undefined, 'msg');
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
        sigOff += HT_LAYER_BYTES;
        leafIdx = Number(tree & BigInt(LEAF_MASK));
      }
      return SIG;
    } finally {
      context.clean();
      if (ownRand) random.fill(0);
      cleanBytes(
        R,
        indices,
        wotsAddr,
        forsLeaf,
        forsTreeAddr,
        forsPkAddr,
        treeAddr,
        leafAddr,
        pkAddr,
        forsRoots,
        forsStack,
        htStack,
        current,
        wotsPk,
        wotsSteps,
        root
      );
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
        cleanBytes(topTreeAddr, wotsAddr, leafAddr, pkAddr, wotsPk, stack, current);
        if (ownSeed) s.fill(0);
      }
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array<ArrayBuffer> => {
      abytes(secretKey, SK_LEN, 'secretKey');
      return Uint8Array.from(secretKey.subarray(2 * N, SK_LEN));
    },
    sign: (msg: Uint8Array, sk: Uint8Array, opts: SigOpts = {}) => signCore(msg, sk, opts),
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts: VerOpts = {}) => {
      // The internal verify reads no options; reject any so a stray key (e.g. a caller
      // mistaking this for the public verify and passing `context`) is reported rather than
      // silently swallowed by this function's arity.
      validateVerOpts(opts, INTERNAL_VER_OPT_KEYS);
      abytes(msg, undefined, 'msg');
      return verifyCore(sig, msg, publicKey, null, null);
    },
  });

  function verifyCore(
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array,
    prefix: Uint8Array | null,
    ctx: Uint8Array | null
  ): boolean {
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
      let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context, prefix, ctx);
      wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
      setTree(wotsAddr, tree);
      setKeypair(wotsAddr, leafIdx);
      // FORS signature verification
      copyKeypairAddr(forsTreeAddr, wotsAddr);
      forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
      const indices = messageToIndices(md);
      const { thash1Into, wotsChainVer } = context;
      let sigOff = N;
      for (let i = 0; i < K; i++) {
        const idxOffset = i << A;
        forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
        setIndex(forsTreeAddr, indices[i] + idxOffset);
        thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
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
      for (let i = 0; i < D; i++, tree >>= TREE_HEIGHT_BIG) {
        treeAddr[OFFSET_LAYER] = i;
        setTree(treeAddr, tree);
        copySubtree(wotsAddr, treeAddr);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(wotsPkAddr, wotsAddr);
        chainLengthsInto(root, wotsSteps);
        for (let j = 0; j < WOTS_LEN; j++) {
          wotsAddr[OFFSET_CHAIN_ADDR] = j;
          wotsChainVer(wotsPk, j * N, sig, sigOff + j * N, wotsAddr, wotsSteps[j]);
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
  }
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
      abytes(msg, undefined, 'msg');
      const ctx = opts.context ?? EMPTY;
      abytes(ctx, undefined, 'ctx');
      if (ctx.length > 255) throw new RangeError('context should be 255 bytes or less');
      return verifyCore(sig, msg, publicKey, Uint8Array.of(0, ctx.length), ctx);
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

const HASH_OPT_KEYS = /* @__PURE__ */ Object.freeze(['isCompressed', 'getContext'] as const);

// Builds the hooks required by `gen` from the six `Context` functions of a custom instantiation,
// with the same calls and addresses as the fused built-in hooks.
// - Output lengths are checked: `copyN` would silently zero-pad short ones, including secrets.
// - A context may reuse its output buffers, so its outputs are copied before the next call and
//   are never passed back to it as inputs.
const genericHooks =
  (getContext: GetContext, isCompressed: boolean): GetContext =>
  (opts: SphincsOpts) => {
    const { N, W } = opts;
    const OFFSET_TYPE = isCompressed ? 9 : 19;
    const OFFSET_HASH_ADDR = isCompressed ? 21 : 31;
    const getKeyContext = getContext(opts);
    return (pubSeed: Uint8Array, skSeed?: Uint8Array): FastContext => {
      const ctx = getKeyContext(pubSeed, skSeed);
      const PRFaddr: Context['PRFaddr'] = (addr) => abytes(ctx.PRFaddr(addr), N, 'PRFaddr output');
      const thash1: Context['thash1'] = (input, addr) =>
        abytes(ctx.thash1(input, addr), N, 'thash1 output');
      const thashN: Context['thashN'] = (blocks, input, addr) =>
        abytes(ctx.thashN(blocks, input, addr), N, 'thashN output');
      const prfInto: FastContext['prfInto'] = (out, outOff, addr) =>
        copyN(out, outOff, PRFaddr(addr), 0, N);
      const thash1Into: FastContext['thash1Into'] = (out, outOff, inp, inpOff, addr) =>
        copyN(out, outOff, thash1(inp.subarray(inpOff, inpOff + N), addr), 0, N);
      // WOTS+ chain steps `start..end-1`, in place.
      const chain = (buf: Uint8Array, off: number, addr: ADRS, start: number, end: number) => {
        for (let k = start; k < end; k++) {
          addr[OFFSET_HASH_ADDR] = k;
          thash1Into(buf, off, buf, off, addr);
        }
      };
      // WOTS+ secret value, then the first `steps` chain steps.
      const wotsChainSigOnly: FastContext['wotsChainSigOnly'] = (out, off, addr, steps) => {
        addr[OFFSET_HASH_ADDR] = 0;
        addr[OFFSET_TYPE] = AddressType.WOTSPRF;
        prfInto(out, off, addr);
        addr[OFFSET_TYPE] = AddressType.WOTS;
        chain(out, off, addr, 0, steps);
      };
      return {
        PRFaddr,
        // `gen` keeps R across the `Hmsg` call. Not `slice()`: on a Node.js Buffer it is a view.
        PRFmsg: (skPRF, random, msg) =>
          copyBytes(abytes(ctx.PRFmsg(skPRF, random, msg), N, 'PRFmsg output')),
        Hmsg: (R, pk, m, outLen) => abytes(ctx.Hmsg(R, pk, m, outLen), outLen, 'Hmsg output'),
        thash1,
        thashN,
        clean: () => ctx.clean(),
        prfInto,
        thash1Into,
        thash2Into: (out, outOff, inp, addr) => copyN(out, outOff, thashN(2, inp, addr), 0, N),
        forsLeafInto: (out, outOff, addr, prfOut = null, prfOff = 0) => {
          addr[OFFSET_TYPE] = AddressType.FORSPRF;
          prfInto(out, outOff, addr);
          if (prfOut !== null) copyN(prfOut, prfOff, out, outOff, N);
          addr[OFFSET_TYPE] = AddressType.FORSTREE;
          thash1Into(out, outOff, out, outOff, addr);
        },
        wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
          const sigAt = sigOut === null ? 0 : sigStep;
          wotsChainSigOnly(pkOut, pkOff, addr, sigAt);
          if (sigOut !== null) copyN(sigOut, sigOff, pkOut, pkOff, N);
          chain(pkOut, pkOff, addr, sigAt, W - 1);
        },
        wotsChainSigOnly,
        wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
          copyN(pkOut, pkOff, sigIn, sigOff, N);
          chain(pkOut, pkOff, addr, start, W - 1);
        },
      };
    };
  };

/**
 * Builds SLH-DSA over a caller-supplied instantiation of the six FIPS 205 hash functions
 * (Section 4.1), e.g. a hash that a constrained verifier computes cheaply.
 * Only the built-in SHA2 and SHAKE sets follow FIPS 205. A custom instantiation is the caller's
 * responsibility, including its strength: `securityLevel` reports the parameter set, not the hash.
 * Use a seed with one instantiation only: FIPS 205 Section 3.1 requires fresh seeds.
 * Each function must not change its inputs, and must return exactly N bytes (`Hmsg`: `outLen`).
 * It may reuse its output buffer. noble does not wipe outputs: `PRFaddr` returns secrets, so
 * wiping them in `clean()` is up to the context. `getContext` is called without `this`.
 * {@link Context} may change between versions.
 * @param opts - One of the parameter sets in {@link PARAMS}. See {@link SphincsOpts}.
 * @param hashOpts - Hash instantiation. See {@link SphincsHashOpts}. `isCompressed` defaults to
 * `false`.
 * @returns SLH-DSA signer for this parameter set and hash instantiation.
 * @throws On wrong argument types. {@link TypeError}
 * @throws If `opts` is not one of the `PARAMS` sets. {@link Error}
 * @example
 * Rebuild SLH-DSA-SHAKE-128f (FIPS 205 Section 11.1) with plain `@noble/hashes`.
 * ```ts
 * import { shake256 } from '@noble/hashes/sha3.js';
 * import { createSlhDsa, PARAMS, type GetContext } from '@noble/post-quantum/slh-dsa.js';
 * const shake = (dkLen: number, ...parts: Uint8Array[]) => {
 *   const h = shake256.create({ dkLen });
 *   for (const part of parts) h.update(part);
 *   return h.digest();
 * };
 * const getContext: GetContext = ({ N }) => (pkSeed, skSeed) => ({
 *   PRFaddr: (adrs) => shake(N, pkSeed, adrs, skSeed!),
 *   PRFmsg: (skPRF, random, msg) => shake(N, skPRF, random, msg),
 *   Hmsg: (R, pk, msg, outLen) => shake(outLen, R, pk, msg),
 *   thash1: (input, adrs) => shake(N, pkSeed, adrs, input),
 *   thashN: (_blocks, input, adrs) => shake(N, pkSeed, adrs, input),
 *   clean: () => {},
 * });
 * const slh = createSlhDsa(PARAMS['128f'], { getContext }); // same keys as slh_dsa_shake_128f
 * const { secretKey, publicKey } = slh.keygen();
 * ```
 */
export function createSlhDsa(opts: SphincsOpts, hashOpts: SphincsHashOpts): SphincsSigner {
  // The custom hash API only accepts the standard FIPS 205 Table 2 profiles.
  if (!Object.values(PARAMS).includes(opts))
    throw new Error('"opts" expected one of the PARAMS sets');
  aobject(hashOpts, 'hashOpts');
  const { isCompressed = false, getContext } = checkOptKeys(hashOpts, HASH_OPT_KEYS);
  abool(isCompressed, 'hashOpts.isCompressed');
  if (typeof getContext !== 'function')
    throw new TypeError('"hashOpts.getContext" expected function, got type=' + typeof getContext);
  return gen(opts, { isCompressed, getContext: genericHooks(getContext, isCompressed) });
}

// FIPS 205 §11.1 SHAKE instantiation keeping single-block states natively in BI+LC form.
// WOTS chains and FORS leaves stay in BI form across every step: zero toBI/fromBI inside chains.
const genShake =
  (): GetContext =>
  (opts: SphincsOpts) =>
  (pubSeed: Uint8Array, skSeed?: Uint8Array): FastContext => {
    const { N } = opts;
    const chainEnd = opts.W - 1;
    const nLanes = N >>> 3; // 2, 3, or 4
    const nWords = N >>> 2; // 4, 6, or 8
    const inpWord = nWords + 8; // 12, 14, or 16
    const s = new Int32Array(50);
    const t = new Int32Array(50);
    const buf = new Uint8Array(136);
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

    const run1 = (
      tpl: Int32Array,
      addr: ADRS,
      inp?: Uint8Array,
      inpOff = 0,
      lanes = nLanes
    ): void => {
      s.set(tpl);
      xorBytesBI(s, nWords, addr, 0, 4);
      if (inp) xorBytesBI(s, inpWord, inp, inpOff, lanes);
      keccakP1600BI(s, t);
    };

    const thash = (blocks: number, input: Uint8Array, addr: ADRS): Uint8Array<ArrayBuffer> => {
      const len = blocks * N;
      if (blocks === 1) {
        run1(tpl1, addr, input, 0, nLanes);
        writeBIState(thashOut, 0, s, nLanes);
        return thashOut;
      }
      if (blocks === 2) {
        run1(tpl2, addr, input, 0, nLanes << 1);
        writeBIState(thashOut, 0, s, nLanes);
        return thashOut;
      }
      const slice = input.length === len ? input : input.subarray(0, len);
      keccakAbsorbBI(s, t, buf, 136, 0x1f, pubSeed, addr, slice);
      keccakSqueezeBytesBI(s, t, 17, thashOut);
      return thashOut;
    };

    const runWotsChainBI = (
      pkOut: Uint8Array | null,
      pkOff: number,
      sigOut: Uint8Array | null,
      sigOff: number,
      addr: ADRS,
      start: number,
      end: number,
      sigStep: number,
      sigIn: Uint8Array | null,
      sigInOff: number
    ): void => {
      let c0: number, c1: number, c2: number, c3: number;
      let c4 = 0,
        c5 = 0,
        c6 = 0,
        c7 = 0;
      if (sigIn !== null) {
        if (start >= end) {
          copyN(pkOut!, pkOff, sigIn, sigInOff, N);
          return;
        }
        addr[31] = 0;
        // Convert starting signature block into un-complemented BI words once.
        s.fill(0);
        xorBytesBI(s, 0, sigIn, sigInOff, nLanes);
        c0 = s[0];
        c1 = s[1];
        c2 = s[2];
        c3 = s[3];
        if (nLanes >= 3) {
          c4 = s[4];
          c5 = s[5];
        }
        if (nLanes === 4) {
          c6 = s[6];
          c7 = s[7];
        }
      } else {
        if (!skSeed) throw new Error('no sk seed');
        addr[31] = 0;
        addr[19] = AddressType.WOTSPRF;
        run1(tplPrf, addr);
        // Output lanes 0..nLanes-1 in un-complemented BI form (only lane 1 is complemented).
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
        if (sigStep === 0 && sigOut !== null) writeBIState(sigOut, sigOff, s, nLanes);
        addr[19] = AddressType.WOTS;
      }
      if (start < end) {
        chainTpl.set(tpl1);
        xorBytesBI(chainTpl, nWords, addr, 0, 4);
        // `addr[31]` is byte 7 (bits 56..63) of the 4th ADRS lane at word `nWords + 6`.
        // 4-bit counter `k` (0..14) maps to BI bits: even {56, 58} -> bits {28, 29}, odd {57, 59} -> bits {28, 29}.
        const kWord = nWords + 6;
        for (let k = start; k < end; k++) {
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
          if (k + 1 === sigStep && sigOut !== null) writeBIState(sigOut, sigOff, s, nLanes);
        }
      }
      if (pkOut !== null) writeBIState(pkOut, pkOff, s, nLanes);
    };

    return {
      PRFaddr: (addr: ADRS): Uint8Array<ArrayBuffer> => {
        if (!skSeed) throw new Error('no sk seed');
        run1(tplPrf, addr);
        writeBIState(prfOut, 0, s, nLanes);
        return prfOut;
      },
      prfInto: (out: Uint8Array, outOff: number, addr: ADRS): void => {
        if (!skSeed) throw new Error('no sk seed');
        run1(tplPrf, addr);
        writeBIState(out, outOff, s, nLanes);
      },
      PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array): Uint8Array<ArrayBuffer> => {
        const out = new Uint8Array(N);
        keccakAbsorbBI(s, t, buf, 136, 0x1f, skPRF, random, msg);
        keccakSqueezeBytesBI(s, t, 17, out);
        return out;
      },
      Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen): Uint8Array<ArrayBuffer> => {
        const out = new Uint8Array(outLen);
        keccakAbsorbBI(s, t, buf, 136, 0x1f, R.subarray(0, N), pk, m);
        keccakSqueezeBytesBI(s, t, 17, out);
        return out;
      },
      HmsgParts: (
        R: Uint8Array,
        pk: Uint8Array,
        prefix: Uint8Array,
        ctx: Uint8Array,
        m: Uint8Array,
        outLen: number
      ): Uint8Array<ArrayBuffer> => {
        const out = new Uint8Array(outLen);
        keccakAbsorbBI(s, t, buf, 136, 0x1f, R.subarray(0, N), pk, prefix, ctx, m);
        keccakSqueezeBytesBI(s, t, 17, out);
        return out;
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
        run1(tpl1, addr, inp, inpOff, nLanes);
        writeBIState(out, outOff, s, nLanes);
      },
      thash2Into: (out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS): void => {
        run1(tpl2, addr, inp, 0, nLanes << 1);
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
        run1(tplPrf, addr);
        const c0 = s[0];
        const c1 = s[1];
        const c2 = ~s[2];
        const c3 = ~s[3];
        const c4 = nLanes >= 3 ? s[4] : 0;
        const c5 = nLanes >= 3 ? s[5] : 0;
        const c6 = nLanes === 4 ? s[6] : 0;
        const c7 = nLanes === 4 ? s[7] : 0;
        if (prfOutTarget !== null) writeBIState(prfOutTarget, prfOff, s, nLanes);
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
      ): void => runWotsChainBI(pkOut, pkOff, sigOut, sigOff, addr, 0, chainEnd, sigStep, null, 0),
      wotsChainSigOnly: (sigOut: Uint8Array, sigOff: number, addr: ADRS, steps: number): void =>
        runWotsChainBI(sigOut, sigOff, null, 0, addr, 0, steps, -1, null, 0),
      wotsChainVer: (
        pkOut: Uint8Array,
        pkOff: number,
        sigIn: Uint8Array,
        sigOff: number,
        addr: ADRS,
        start: number
      ): void => runWotsChainBI(pkOut, pkOff, null, 0, addr, start, chainEnd, -1, sigIn, sigOff),
      clean: () => {
        cleanBytes(s, t, buf, tpl1, tplPrf, tpl2, chainTpl, thashOut, prfOut);
      },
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
  private readonly chainEnd: number;

  constructor(pubSeed: Uint8Array, N: number, W: number, skSeed?: Uint8Array) {
    this.chainEnd = W - 1;
    this.words = N >>> 2; // 4, 6, or 8
    this.bits1 = (86 + N) * 8; // (64 + 22 + N) * 8
    this.initS = sha256Midstate(pubSeed, this.words);
    this.S = new Int32Array(8);
    this.W = new Int32Array(16);

    this.prfW = new Int32Array(16);
    this.sk5Lo = 0;
    this.hasSk = skSeed !== undefined;
    if (skSeed !== undefined) {
      // Pre-pack skSeed into prfW[5..13] with 0x80 terminator and bit length; sha256Compress
      // never mutates prfW, so only prfW[0..4] and the high 16 bits of prfW[5] change per call.
      packAdrs22Bytes(this.prfW, null, skSeed, 0, this.words, this.bits1);
      this.sk5Lo = this.prfW[5] & 0xffff;
    }
  }

  private loadInit(): Int32Array {
    copyState8(this.S, this.initS);
    return this.S;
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
    packAdrs22Bytes(this.W, addr, inp, inpOff, this.words, this.bits1);
    const S = this.loadInit();
    sha256Compress(S, this.W);
    writeWordsBE(out, outOff, S, this.words);
  }

  // Only used for N = 16, where 22 + 32 = 54 <= 55 fits in 1 SHA-256 block.
  thash2Into16(out: Uint8Array, outOff: number, inp: Uint8Array, addr: ADRS): void {
    packAdrs22Bytes(this.W, addr, inp, 0, 8, 944); // (64 + 54) * 8
    const S = this.loadInit();
    sha256Compress(S, this.W);
    writeWordsBE(out, outOff, S, 4);
  }

  forsLeafInto(
    out: Uint8Array,
    outOff: number,
    addr: ADRS,
    prfOut: Uint8Array | null = null,
    prfOff = 0
  ): void {
    addr[9] = AddressType.FORSPRF;
    const S0 = this.compressPrf(addr);
    if (prfOut !== null) writeWordsBE(prfOut, prfOff, S0, this.words);
    addr[9] = AddressType.FORSTREE;
    packAdrs22Words(this.W, addr, S0, this.words, this.bits1);
    const S = this.loadInit();
    sha256Compress(S, this.W);
    writeWordsBE(out, outOff, S, this.words);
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
    S: Int32Array
  ): void {
    const { W, words } = this;
    packAdrs22Words(W, addr, S, words, this.bits1);
    const a5Base = addr[20] << 24;
    if (sigStep === 0 && sigOut !== null) writeWordsBE(sigOut, sigOff, S, words);
    for (let k = start; k < end; k++) {
      let prev = a5Base | (k << 16);
      for (let i = 0; i < words; i++) {
        const w = S[i];
        W[5 + i] = prev | (w >>> 16);
        prev = w << 16;
      }
      W[5 + words] = prev | 0x8000;
      this.loadInit();
      sha256Compress(S, W);
      if (k + 1 === sigStep && sigOut !== null) writeWordsBE(sigOut, sigOff, S, words);
    }
    if (pkOut !== null) writeWordsBE(pkOut, pkOff, S, words);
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
    const S = this.compressPrf(addr);
    addr[9] = AddressType.WOTS;
    this.runWotsLoop(pkOut, pkOff, sigOut, sigOff, addr, 0, this.chainEnd, sigStep, S);
  }

  wotsChainSigOnly(sigOut: Uint8Array, sigOff: number, addr: ADRS, steps: number): void {
    addr[21] = 0;
    addr[9] = AddressType.WOTSPRF;
    const S = this.compressPrf(addr);
    addr[9] = AddressType.WOTS;
    if (steps === 0) {
      writeWordsBE(sigOut, sigOff, S, this.words);
      return;
    }
    this.runWotsLoop(sigOut, sigOff, null, 0, addr, 0, steps, -1, S);
  }

  wotsChainVer(
    pkOut: Uint8Array,
    pkOff: number,
    sigIn: Uint8Array,
    sigOff: number,
    addr: ADRS,
    start: number
  ): void {
    const { S, words } = this;
    if (start >= this.chainEnd) {
      copyN(pkOut, pkOff, sigIn, sigOff, words << 2);
      return;
    }
    for (let i = 0; i < words; i++) S[i] = readWordBE(sigIn, sigOff + (i << 2));
    this.runWotsLoop(pkOut, pkOff, null, 0, addr, start, this.chainEnd, -1, S);
  }

  clean(): void {
    cleanBytes(this.S, this.initS, this.W, this.prfW);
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
    cleanBytes(this.initS, this.blk);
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
    const fast256 = new FastSHA256(pub_seed, N, opts.W, sk_seed);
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
        writeWordBE(counterB, 0, counter);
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
      HmsgParts: (
        R: Uint8Array,
        pk: Uint8Array,
        prefix: Uint8Array,
        ctx: Uint8Array,
        m: Uint8Array,
        outLen: number
      ): Uint8Array<ArrayBuffer> => {
        const seed = concatBytes(
          R.subarray(0, N),
          pk.subarray(0, N),
          h1
            .create()
            .update(R.subarray(0, N))
            .update(pk)
            .update(prefix)
            .update(ctx)
            .update(m)
            .digest()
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
        cleanBytes(h0out, h1out, prfOut);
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
 * Also exposes `.prehash(...)`.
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

/** Parameter set names exposed under {@link experimental}. */
export type DraftName = `slh_dsa_${'sha2' | 'shake'}_${128 | 192 | 256}_24`;
/** SLH-DSA signer carrying a caller-enforced lifetime signature limit. */
export type LimitedSigner = Signer & {
  /** Lifetime limit across all copies of the key. The caller must enforce it. */
  readonly maxSignatures: number;
};
/** Experimental SLH-DSA signer carrying a caller-enforced lifetime signature limit. */
export type DraftSigner = SphincsSigner & {
  readonly internal: LimitedSigner;
  readonly prehash: (hash: CHash) => LimitedSigner;
  /** Lifetime limit across all copies of the key. The caller must enforce it. */
  readonly maxSignatures: number;
};

/**
 * Experimental NIST SP 800-230 initial public draft (Table 1) parameter sets.
 * Callers must guarantee at most 2^24 signatures per key across all devices and signing modes.
 * Key generation and signing are synchronous and can each take minutes.
 */
export const experimental: Readonly<Record<DraftName, DraftSigner>> = /* @__PURE__ */ (() => {
  const p128 = { W: 4, N: 16, H: 22, D: 1, K: 6, A: 24, securityLevel: 128 };
  const p192 = { W: 8, N: 24, H: 21, D: 1, K: 9, A: 25, securityLevel: 192 };
  const p256 = { W: 4, N: 32, H: 21, D: 1, K: 12, A: 25, securityLevel: 256 };
  const maxSignatures = 2 ** 24;
  const limited = (opts: SphincsOpts, hash: InternalSphincsHashOpts): DraftSigner => {
    const base = gen(opts, hash);
    return Object.freeze({
      ...base,
      maxSignatures,
      internal: Object.freeze({ ...base.internal, maxSignatures }),
      prehash: (h: CHash): LimitedSigner => Object.freeze({ ...base.prehash(h), maxSignatures }),
    });
  };
  return Object.freeze({
    slh_dsa_sha2_128_24: limited(p128, SHA256_SIMPLE),
    slh_dsa_sha2_192_24: limited(p192, SHA512_SIMPLE),
    slh_dsa_sha2_256_24: limited(p256, SHA512_SIMPLE),
    slh_dsa_shake_128_24: limited(p128, SHAKE_SIMPLE),
    slh_dsa_shake_192_24: limited(p192, SHAKE_SIMPLE),
    slh_dsa_shake_256_24: limited(p256, SHAKE_SIMPLE),
  });
})();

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
    genericHooks,
  }))();
