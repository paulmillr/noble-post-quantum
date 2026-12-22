/**
 * SLH-DSA fast-path equivalence, boundary, and differential tests.
 *
 * The optimized code in src/slh-dsa.ts replaces per-call @noble/hashes cloning with:
 * - a direct single-block `keccakP` sponge for SHAKE `PRF`, `F`, `H`, FORS leaves, and WOTS chains;
 * - `_SHA256` / `_SHA512` subclasses (`FastSHA256`, `FastSHA512`) with pre-hashed `PK.seed`
 *   midstates and hand-written single-block SHA-2 padding;
 * - direct-into-buffer iterative `forsTreehash` / `merkleSign` / `computeRootInto` with in-place
 *   aliasing (`thash2Into(buf, off, buf, addr)`) and in-place `ADRS` mutations.
 *
 * These tests verify:
 * - every fast-path hook against textbook @noble/hashes across all `N in {16, 24, 32}`, both
 *   hash families, in-place buffer aliasing, non-zero offsets with poisoned neighbors, boundary
 *   WOTS steps for W = 4, 8, 16, and extreme address fields (22-bit keypair,
 *   64-bit tree index with bit 63 set);
 * - `createSlhDsa` with caller-written six-function contexts: the same bytes as the built-in sets
 *   for both address layouts, even when a context reuses its output buffer, and the checks of
 *   arguments and output lengths;
 * - byte-for-byte differential parity against the pre-optimization implementation kept in
 *   test/misc/reference-slhdsa.ts across keygen, getPublicKey, sign, and verify.
 */
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { bytesToHex, concatBytes } from '@noble/hashes/utils.js';
import { makeRng } from '@paulmillr/jsbt/random.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { Buffer } from 'node:buffer';
import {
  __tests,
  createSlhDsa,
  experimental,
  PARAMS,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
  type GetContext,
  type SphincsOpts,
} from '../src/slh-dsa.ts';
import { equalBytes, randomBytes } from '../src/utils.ts';
import * as reference from './misc/reference-slhdsa.ts';

const SLOW = ['1', 'true'].includes(process.env.SLOW_TESTS);

const {
  AddressType,
  SHAKE_SIMPLE,
  SHA256_SIMPLE,
  SHA512_SIMPLE,
  bytesToBigIntBE,
  gen,
  genericHooks,
} = __tests;

const rngBytes = (rnd: () => number, len: number): Uint8Array =>
  Uint8Array.from({ length: len }, () => Math.floor(rnd() * 256));

// Build a textbook FIPS 205 §11.1 (SHAKE) or §11.2 (SHA2) oracle for one keypair context.
function makeHashOracle(
  family: 'shake' | 'sha256' | 'sha512',
  N: number,
  W: number,
  pubSeed: Uint8Array,
  skSeed: Uint8Array
) {
  const isComp = family !== 'shake';
  const OFF_TYPE = isComp ? 9 : 19;
  const OFF_HASH = isComp ? 21 : 31;

  const h0 = (addr: Uint8Array, inp: Uint8Array): Uint8Array => {
    if (family === 'shake') {
      return shake256.create({ dkLen: N }).update(pubSeed).update(addr).update(inp).digest();
    }
    return sha256(concatBytes(pubSeed, new Uint8Array(64 - N), addr, inp)).subarray(0, N);
  };
  const hN = (addr: Uint8Array, inp: Uint8Array): Uint8Array => {
    if (family === 'shake') {
      return shake256.create({ dkLen: N }).update(pubSeed).update(addr).update(inp).digest();
    }
    const hash = family === 'sha256' ? sha256 : sha512;
    return hash(concatBytes(pubSeed, new Uint8Array(hash.blockLen - N), addr, inp)).subarray(0, N);
  };

  const prf = (addr: Uint8Array): Uint8Array => h0(addr, skSeed);
  const forsLeaf = (addr: Uint8Array): Uint8Array => {
    const a = addr.slice();
    a[OFF_TYPE] = AddressType.FORSPRF;
    const sk = prf(a);
    a[OFF_TYPE] = AddressType.FORSTREE;
    return h0(a, sk);
  };
  const wotsChainGen = (addr: Uint8Array, sigStep: number) => {
    const a = addr.slice();
    a[OFF_HASH] = 0;
    a[OFF_TYPE] = AddressType.WOTSPRF;
    let cur = prf(a);
    a[OFF_TYPE] = AddressType.WOTS;
    let sig: Uint8Array | null = sigStep === 0 ? cur.slice() : null;
    for (let k = 0; k < W - 1; k++) {
      a[OFF_HASH] = k;
      cur = h0(a, cur);
      if (k + 1 === sigStep) sig = cur.slice();
    }
    return { pk: cur, sig };
  };
  const wotsChainVer = (sigIn: Uint8Array, addr: Uint8Array, start: number): Uint8Array => {
    const a = addr.slice();
    let cur = sigIn.slice();
    for (let k = start; k < W - 1; k++) {
      a[OFF_HASH] = k;
      cur = h0(a, cur);
    }
    return cur;
  };

  return { h0, hN, prf, forsLeaf, wotsChainGen, wotsChainVer };
}

// Construct boundary addresses exercising layer, 64-bit tree (incl. bit 63 set), 32-bit key pair,
// chain, and 32-bit tree index fields in both uncompressed (32B) and compressed (22B) layouts.
function boundaryAddrs(isComp: boolean, rnd: () => number): Uint8Array[] {
  const len = isComp ? 22 : 32;
  const offLayer = isComp ? 0 : 3;
  const offTree = isComp ? 1 : 8;
  const offKp = isComp ? 10 : 20;
  const offChain = isComp ? 17 : 27;
  const offIdx = isComp ? 18 : 28;
  const mk = (layer: number, tree: bigint, kp: number, chain: number, idx: number): Uint8Array => {
    const a = new Uint8Array(len);
    a[offLayer] = layer;
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= 8n) a[offTree + i] = Number(t & 0xffn);
    a[offKp] = kp >>> 24;
    a[offKp + 1] = kp >>> 16;
    a[offKp + 2] = kp >>> 8;
    a[offKp + 3] = kp;
    a[offChain] = chain;
    a[offIdx] = idx >>> 24;
    a[offIdx + 1] = idx >>> 16;
    a[offIdx + 2] = idx >>> 8;
    a[offIdx + 3] = idx;
    return a;
  };
  return [
    mk(0, 0n, 0, 0, 0),
    mk(0, 0n, 0x3fffff, 132, 0),
    mk(0, 0n, 0x803fffff, 132, 0),
    mk(21, 0xffffffffffffffffn, 511, 66, 0xffffffff),
    mk(7, 0x8000000000000001n, 256, 35, 0x80000001),
    mk(16, 0x0123456789abcdefn, 300, 14, 0x0001ffff),
    rngBytes(rnd, len),
  ];
}

// SP 800-230 draft, Table 1. Exercise the signing hooks without building full trees.
const DRAFT: Record<number, SphincsOpts & { len: number }> = {
  16: { W: 4, N: 16, H: 22, D: 1, K: 6, A: 24, securityLevel: 128, len: 68 },
  24: { W: 8, N: 24, H: 21, D: 1, K: 9, A: 25, securityLevel: 192, len: 67 },
  32: { W: 4, N: 32, H: 21, D: 1, K: 12, A: 25, securityLevel: 256, len: 133 },
};

const CONTEXT_LANES = [
  { name: 'SHAKE-128 (N=16)', family: 'shake' as const, opts: PARAMS['128f'], hash: SHAKE_SIMPLE },
  { name: 'SHAKE-192 (N=24)', family: 'shake' as const, opts: PARAMS['192f'], hash: SHAKE_SIMPLE },
  { name: 'SHAKE-256 (N=32)', family: 'shake' as const, opts: PARAMS['256f'], hash: SHAKE_SIMPLE },
  { name: 'SHA2-128 (N=16)', family: 'sha256' as const, opts: PARAMS['128f'], hash: SHA256_SIMPLE },
  { name: 'SHA2-192 (N=24)', family: 'sha512' as const, opts: PARAMS['192f'], hash: SHA512_SIMPLE },
  { name: 'SHA2-256 (N=32)', family: 'sha512' as const, opts: PARAMS['256f'], hash: SHA512_SIMPLE },
].flatMap((lane) => {
  const { N } = lane.opts;
  const { len, ...opts } = DRAFT[N];
  return [
    { ...lane, len: 2 * N + 3 },
    { ...lane, name: lane.name + ' SP 800-230', opts, len },
  ];
});

const FAST_SETS = [
  { name: 'shake_128f', fast: slh_dsa_shake_128f, ref: reference.slh_dsa_shake_128f },
  { name: 'shake_192f', fast: slh_dsa_shake_192f, ref: reference.slh_dsa_shake_192f },
  { name: 'shake_256f', fast: slh_dsa_shake_256f, ref: reference.slh_dsa_shake_256f },
  { name: 'sha2_128f', fast: slh_dsa_sha2_128f, ref: reference.slh_dsa_sha2_128f },
  { name: 'sha2_192f', fast: slh_dsa_sha2_192f, ref: reference.slh_dsa_sha2_192f },
  { name: 'sha2_256f', fast: slh_dsa_sha2_256f, ref: reference.slh_dsa_sha2_256f },
];

const SLOW_SETS = [
  { name: 'shake_128s', fast: slh_dsa_shake_128s, ref: reference.slh_dsa_shake_128s },
  { name: 'shake_192s', fast: slh_dsa_shake_192s, ref: reference.slh_dsa_shake_192s },
  { name: 'shake_256s', fast: slh_dsa_shake_256s, ref: reference.slh_dsa_shake_256s },
  { name: 'sha2_128s', fast: slh_dsa_sha2_128s, ref: reference.slh_dsa_sha2_128s },
  { name: 'sha2_192s', fast: slh_dsa_sha2_192s, ref: reference.slh_dsa_sha2_192s },
  { name: 'sha2_256s', fast: slh_dsa_sha2_256s, ref: reference.slh_dsa_sha2_256s },
];

describe('SLH-DSA', () => {
  it('SP 800-230 draft lengths and lifetime limit', () => {
    for (const hash of ['sha2', 'shake'] as const) {
      for (const [bits, size] of [
        [128, 3856],
        [192, 7752],
        [256, 14944],
      ] as const) {
        const alg = experimental[`slh_dsa_${hash}_${bits}_24`];
        eql(alg.maxSignatures, 2 ** 24);
        eql(alg.internal.maxSignatures, 2 ** 24);
        eql(alg.prehash(sha512).maxSignatures, 2 ** 24);
        eql(alg.lengths.signature, size);
        eql(alg.lengths.publicKey, bits / 4);
      }
    }
  });
  it('D = 1 with W = 4 and W = 8: fast-path keygen/sign/verify match generic six-function hooks', () => {
    // Exercise full keygen, sign (including skipRoot=true on D=1, FORS, WOTS+ W=4/8), and verify
    // using reduced tree heights so every (hash, N, W) draft shape runs in milliseconds.
    const sixOnly =
      (getContext: GetContext): GetContext =>
      (opts) => {
        const getKeyContext = getContext(opts);
        return (pkSeed, skSeed) => {
          const { PRFaddr, PRFmsg, Hmsg, thash1, thashN, clean } = getKeyContext(pkSeed, skSeed);
          return { PRFaddr, PRFmsg, Hmsg, thash1, thashN, clean };
        };
      };
    const cases: { name: string; opts: SphincsOpts; hash: typeof SHAKE_SIMPLE }[] = [
      {
        name: 'sha2-128 W=4 D=1',
        opts: { W: 4, N: 16, H: 4, D: 1, K: 6, A: 4, securityLevel: 128 },
        hash: SHA256_SIMPLE,
      },
      {
        name: 'sha2-192 W=8 D=1',
        opts: { W: 8, N: 24, H: 4, D: 1, K: 9, A: 4, securityLevel: 192 },
        hash: SHA512_SIMPLE,
      },
      {
        name: 'sha2-256 W=4 D=1',
        opts: { W: 4, N: 32, H: 4, D: 1, K: 12, A: 4, securityLevel: 256 },
        hash: SHA512_SIMPLE,
      },
      {
        name: 'shake-128 W=4 D=1',
        opts: { W: 4, N: 16, H: 4, D: 1, K: 6, A: 4, securityLevel: 128 },
        hash: SHAKE_SIMPLE,
      },
      {
        name: 'shake-192 W=8 D=1',
        opts: { W: 8, N: 24, H: 4, D: 1, K: 9, A: 4, securityLevel: 192 },
        hash: SHAKE_SIMPLE,
      },
      {
        name: 'shake-256 W=4 D=1',
        opts: { W: 4, N: 32, H: 4, D: 1, K: 12, A: 4, securityLevel: 256 },
        hash: SHAKE_SIMPLE,
      },
    ];
    for (const { name, opts, hash } of cases) {
      const fast = gen(opts, hash);
      const ref = gen(opts, {
        isCompressed: hash.isCompressed,
        getContext: genericHooks(sixOnly(hash.getContext), hash.isCompressed),
      });
      const rnd = makeRng(`slh-dsa ${name}`);
      const seed = rngBytes(rnd, fast.lengths.seed!);
      const keysFast = fast.keygen(seed);
      const keysRef = ref.keygen(seed);
      eql(keysFast, keysRef, `${name} keygen`);
      eql(fast.getPublicKey(keysFast.secretKey), keysFast.publicKey, `${name} getPublicKey`);

      const msg = rngBytes(rnd, 37);
      const context = Uint8Array.of(1, 2, 3);
      for (const extraEntropy of [false as const, rngBytes(rnd, opts.N)]) {
        const signOpts = { context, extraEntropy };
        const sigFast = fast.sign(msg, keysFast.secretKey, signOpts);
        const sigRef = ref.sign(msg, keysRef.secretKey, signOpts);
        eql(sigFast, sigRef, `${name} sign`);
        eql(fast.verify(sigFast, msg, keysFast.publicKey, { context }), true, `${name} verify`);
        eql(ref.verify(sigFast, msg, keysRef.publicKey, { context }), true, `${name} ref verify`);
        for (const pos of [0, opts.N, sigFast.length >> 1, sigFast.length - 1]) {
          const bad = sigFast.slice();
          bad[pos] ^= 1;
          eql(
            fast.verify(bad, msg, keysFast.publicKey, { context }),
            false,
            `${name} damaged at ${pos}`
          );
        }
      }
      const preFast = fast.prehash(sha512);
      const preRef = ref.prehash(sha512);
      const preSig = preFast.sign(msg, keysFast.secretKey, { context, extraEntropy: false });
      eql(preSig, preRef.sign(msg, keysRef.secretKey, { context, extraEntropy: false }));
      eql(preFast.verify(preSig, msg, keysFast.publicKey, { context }), true);
    }
    // base2b uses a 32-bit accumulator (`bits <= b + 7`), so b > 25 must fail fast.
    throws(
      () => gen({ W: 4, N: 16, H: 4, D: 1, K: 6, A: 26, securityLevel: 128 }, SHA256_SIMPLE),
      /base2b/
    );
  });
  describe('fast-path hash hooks vs textbook @noble/hashes', () => {
    for (const { name, family, opts, hash, len: WOTS_LEN } of CONTEXT_LANES) {
      it(`${name}: prfInto, thash1Into, thash2Into (incl. aliasing), thashN, forsLeafInto, wotsChainGen/Ver`, () => {
        const rnd = makeRng(`slh-dsa ${name}`);
        const { N, K, W } = opts;
        const steps = new Set([0, 1, (W >>> 1) - 1, W - 2, W - 1]);
        const pubSeed = rngBytes(rnd, N);
        const skSeed = rngBytes(rnd, N);
        const ctx = hash.getContext(opts)(pubSeed, skSeed);
        const ctxPubOnly = hash.getContext(opts)(pubSeed);
        const oracle = makeHashOracle(family, N, W, pubSeed, skSeed);
        const addrs = boundaryAddrs(hash.isCompressed, rnd);

        try {
          // Verify skSeed-less context refuses PRF operations.
          throws(() => ctxPubOnly.PRFaddr(addrs[0].slice()));
          throws(() => ctxPubOnly.prfInto(new Uint8Array(N), 0, addrs[0].slice()));
          throws(() => ctxPubOnly.forsLeafInto(new Uint8Array(N), 0, addrs[0].slice()));
          throws(() =>
            ctxPubOnly.wotsChainGen(new Uint8Array(N), 0, null, 0, addrs[0].slice(), -1)
          );
          throws(() => ctxPubOnly.wotsChainSigOnly(new Uint8Array(N), 0, addrs[0].slice(), 0));

          const out = new Uint8Array(3 * N);
          for (const baseAddr of addrs) {
            // PRFaddr & prfInto at non-zero offset with poisoned neighbors.
            const wantPrf = oracle.prf(baseAddr);
            eql(ctx.PRFaddr(baseAddr), wantPrf, 'PRFaddr');
            out.fill(0xa5);
            ctx.prfInto(out, N, baseAddr);
            eql([out[N - 1], out[2 * N]], [0xa5, 0xa5], 'prfInto neighbours untouched');
            eql(out.subarray(N, 2 * N), wantPrf, 'prfInto');

            // thash1 & thash1Into at non-zero input & output offsets.
            const inp1 = rngBytes(rnd, N);
            const inp1Padded = new Uint8Array(3 * N).fill(0x5a);
            inp1Padded.set(inp1, N);
            const wantT1 = oracle.h0(baseAddr, inp1);
            eql(ctx.thash1(inp1, baseAddr), wantT1, 'thash1');
            out.fill(0xa5);
            ctx.thash1Into(out, N, inp1Padded, N, baseAddr);
            eql([out[N - 1], out[2 * N]], [0xa5, 0xa5], 'thash1Into neighbours untouched');
            eql(out.subarray(N, 2 * N), wantT1, 'thash1Into');

            // thash2Into: fresh destination AND in-place aliasing on both halves (0 and N).
            const inp2 = rngBytes(rnd, 2 * N);
            const wantT2 = oracle.hN(baseAddr, inp2);
            eql(ctx.thashN(2, inp2, baseAddr), wantT2, 'thashN(2)');
            out.fill(0xa5);
            ctx.thash2Into(out, N, inp2, baseAddr);
            eql([out[N - 1], out[2 * N]], [0xa5, 0xa5], 'thash2Into neighbours untouched');
            eql(out.subarray(N, 2 * N), wantT2, 'thash2Into');

            const alias0 = inp2.slice();
            ctx.thash2Into(alias0, 0, alias0, baseAddr);
            eql(alias0.subarray(0, N), wantT2, 'thash2Into alias off=0');
            eql(alias0.subarray(N), inp2.subarray(N), 'thash2Into alias off=0 tail untouched');

            const aliasN = inp2.slice();
            ctx.thash2Into(aliasN, N, aliasN, baseAddr);
            eql(aliasN.subarray(N), wantT2, 'thash2Into alias off=N');
            eql(
              aliasN.subarray(0, N),
              inp2.subarray(0, N),
              'thash2Into alias off=N head untouched'
            );

            // Multi-block thashN(K) and thashN(WOTS_LEN), plus oversized-buffer truncation.
            // Note: thashN(1) in SHA-2 Category 3/5 uses SHA-512 (h1), matching FIPS 205 T_l.
            for (const blocks of [1, 2, K, WOTS_LEN]) {
              const raw = rngBytes(rnd, blocks * N);
              const oversized = concatBytes(raw, rngBytes(rnd, 17));
              const wantStrict = oracle.hN(baseAddr, raw);
              eql(ctx.thashN(blocks, raw, baseAddr), wantStrict, `thashN(${blocks})`);
              eql(
                ctx.thashN(blocks, oversized, baseAddr),
                wantStrict,
                `thashN(${blocks}) oversized`
              );
            }

            // forsLeafInto: check against oracle (with and without prfOut capture).
            const forsAddr = baseAddr.slice();
            out.fill(0xa5);
            ctx.forsLeafInto(out, N, forsAddr);
            eql([out[N - 1], out[2 * N]], [0xa5, 0xa5], 'forsLeafInto neighbours untouched');
            eql(out.subarray(N, 2 * N), oracle.forsLeaf(baseAddr), 'forsLeafInto');

            const prfCapture = new Uint8Array(3 * N).fill(0x5a);
            out.fill(0xa5);
            ctx.forsLeafInto(out, N, forsAddr, prfCapture, N);
            eql(out.subarray(N, 2 * N), oracle.forsLeaf(baseAddr), 'forsLeafInto+prf leaf');
            const prfAddr = baseAddr.slice();
            prfAddr[hash.isCompressed ? 9 : 19] = AddressType.FORSPRF;
            eql(
              [prfCapture[N - 1], prfCapture[2 * N]],
              [0x5a, 0x5a],
              'forsLeafInto prf neighbours untouched'
            );
            eql(prfCapture.subarray(N, 2 * N), oracle.prf(prfAddr), 'forsLeafInto+prf capture');

            // wotsChainGen and wotsChainSigOnly across all boundary steps reusing addr.
            const wotsAddr = baseAddr.slice();
            const pkBuf = new Uint8Array(3 * N);
            const sigBuf = new Uint8Array(3 * N);
            for (const sigStep of [-1, ...steps]) {
              const want = oracle.wotsChainGen(wotsAddr, sigStep);
              pkBuf.fill(0xa5);
              sigBuf.fill(0x5a);
              ctx.wotsChainGen(pkBuf, N, sigStep < 0 ? null : sigBuf, N, wotsAddr, sigStep);
              eql([pkBuf[N - 1], pkBuf[2 * N]], [0xa5, 0xa5], `wotsChainGen pk ${sigStep}`);
              eql(pkBuf.subarray(N, 2 * N), want.pk, `wotsChainGen pk mismatch ${sigStep}`);
              if (sigStep >= 0) {
                eql([sigBuf[N - 1], sigBuf[2 * N]], [0x5a, 0x5a], `wotsChainGen sig ${sigStep}`);
                eql(sigBuf.subarray(N, 2 * N), want.sig!, `wotsChainGen sig mismatch ${sigStep}`);
                sigBuf.fill(0x5a);
                ctx.wotsChainSigOnly(sigBuf, N, wotsAddr, sigStep);
                eql(
                  wotsAddr[hash.isCompressed ? 9 : 19],
                  AddressType.WOTS,
                  `wotsChainSigOnly addr type ${sigStep}`
                );
                eql(
                  [sigBuf[N - 1], sigBuf[2 * N]],
                  [0x5a, 0x5a],
                  `wotsChainSigOnly neighbours ${sigStep}`
                );
                eql(sigBuf.subarray(N, 2 * N), want.sig!, `wotsChainSigOnly mismatch ${sigStep}`);
              }
            }

            // wotsChainVer across boundary start steps, including zero remaining steps.
            const verAddr = baseAddr.slice();
            const offType = hash.isCompressed ? 9 : 19;
            verAddr[offType] = AddressType.WOTS;
            const sigInput = rngBytes(rnd, N);
            const sigInputPadded = new Uint8Array(3 * N).fill(0x3c);
            sigInputPadded.set(sigInput, N);
            for (const start of steps) {
              pkBuf.fill(0xa5);
              ctx.wotsChainVer(pkBuf, N, sigInputPadded, N, verAddr, start);
              eql([pkBuf[N - 1], pkBuf[2 * N]], [0xa5, 0xa5], `wotsChainVer ${start}`);
              eql(
                pkBuf.subarray(N, 2 * N),
                oracle.wotsChainVer(sigInput, verAddr, start),
                `wotsChainVer mismatch start=${start}`
              );
            }
          }
        } finally {
          ctx.clean();
          ctxPubOnly.clean();
        }
      });
    }
  });

  describe('64-bit tree decoding', () => {
    it('bytesToBigIntBE preserves full 64-bit values (incl. bit 63 set) at non-zero offsets', () => {
      const buf = Uint8Array.of(
        0xaa,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0x80,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x01,
        0xbb
      );
      eql(bytesToBigIntBE(buf, 1, 8), 0xffffffffffffffffn);
      eql(bytesToBigIntBE(buf, 9, 8), 0x8000000000000001n);
    });
  });

  describe('createSlhDsa', () => {
    // FIPS 205 §11.1 (SHAKE) written with plain @noble/hashes: the six Context functions only.
    const shake = (dkLen: number, ...parts: Uint8Array[]) => {
      const h = shake256.create({ dkLen });
      for (const part of parts) h.update(part);
      return h.digest();
    };
    const shakeContext: GetContext =
      ({ N }) =>
      (pkSeed, skSeed) => ({
        PRFaddr: (adrs) => shake(N, pkSeed, adrs, skSeed!),
        PRFmsg: (skPRF, random, msg) => shake(N, skPRF, random, msg),
        Hmsg: (R, pk, msg, outLen) => shake(outLen, R, pk, msg),
        thash1: (input, adrs) => shake(N, pkSeed, adrs, input),
        thashN: (_blocks, input, adrs) => shake(N, pkSeed, adrs, input),
        clean: () => {},
      });

    it('rebuilds slh_dsa_shake_128f from a caller-written FIPS 205 §11.1 context', () => {
      const custom = createSlhDsa(PARAMS['128f'], { getContext: shakeContext });
      const seed = randomBytes(slh_dsa_shake_128f.lengths.seed!);
      const keys = slh_dsa_shake_128f.keygen(seed);
      eql(custom.keygen(seed), keys);
      const msg = randomBytes(37);
      const context = Uint8Array.of(1, 2, 3);
      const sig = slh_dsa_shake_128f.sign(msg, keys.secretKey, { context, extraEntropy: false });
      eql(custom.sign(msg, keys.secretKey, { context, extraEntropy: false }), sig);
      eql(custom.verify(sig, msg, keys.publicKey, { context }), true);
    });

    it('built-in contexts reduced to their six Context functions match the built-in sets', () => {
      // Drop the fast-path hooks: createSlhDsa must rebuild them from the six functions.
      const sixOnly =
        (getContext: GetContext): GetContext =>
        (opts) => {
          const getKeyContext = getContext(opts);
          return (pkSeed, skSeed) => {
            const { PRFaddr, PRFmsg, Hmsg, thash1, thashN, clean } = getKeyContext(pkSeed, skSeed);
            return { PRFaddr, PRFmsg, Hmsg, thash1, thashN, clean };
          };
        };
      // SHAKE uses 32-byte addresses (isCompressed: false), SHA2 uses 22-byte ones (true).
      const cases = [
        { name: 'shake_128f', opts: PARAMS['128f'], hash: SHAKE_SIMPLE, std: slh_dsa_shake_128f },
        { name: 'sha2_128f', opts: PARAMS['128f'], hash: SHA256_SIMPLE, std: slh_dsa_sha2_128f },
        { name: 'sha2_192f', opts: PARAMS['192f'], hash: SHA512_SIMPLE, std: slh_dsa_sha2_192f },
      ];
      for (const { name, opts, hash, std } of cases) {
        const custom = createSlhDsa(opts, {
          isCompressed: hash.isCompressed,
          getContext: sixOnly(hash.getContext),
        });
        const seed = randomBytes(std.lengths.seed!);
        const keys = std.keygen(seed);
        eql(custom.keygen(seed), keys, `${name} keygen`);
        const msg = randomBytes(37);
        const sig = std.sign(msg, keys.secretKey, { extraEntropy: false });
        eql(custom.sign(msg, keys.secretKey, { extraEntropy: false }), sig, `${name} sign`);
        eql(custom.verify(sig, msg, keys.publicKey), true, `${name} verify`);
        const bad = sig.slice();
        bad[bad.length - 1] ^= 1;
        eql(custom.verify(bad, msg, keys.publicKey), false, `${name} verify damaged`);
      }
    });

    it('rejects invalid arguments', () => {
      const getContext = shakeContext;
      throws(() => createSlhDsa(PARAMS['128f'], undefined as any), TypeError);
      throws(() => createSlhDsa(PARAMS['128f'], {} as any), TypeError);
      throws(
        () => createSlhDsa(PARAMS['128f'], { getContext, compressed: true } as any),
        TypeError
      );
      throws(() => createSlhDsa(PARAMS['128f'], { getContext, isCompressed: 1 } as any), TypeError);
      throws(() => createSlhDsa({ ...PARAMS['128f'] }, { getContext }), /PARAMS/);
    });

    it('rejects a Context output of the wrong length', () => {
      // Without this check, a short output would be padded with zeros, so secret values would
      // end with zero bytes.
      const shortPrf: GetContext = (opts) => (pkSeed, skSeed) => ({
        ...shakeContext(opts)(pkSeed, skSeed),
        PRFaddr: (adrs) => shake(opts.N - 1, pkSeed, adrs, skSeed!),
      });
      const longHmsg: GetContext = (opts) => (pkSeed, skSeed) => ({
        ...shakeContext(opts)(pkSeed, skSeed),
        Hmsg: (R, pk, msg, outLen) => shake(outLen + 1, R, pk, msg),
      });
      throws(() => createSlhDsa(PARAMS['128f'], { getContext: shortPrf }).keygen(), RangeError);
      const slh = createSlhDsa(PARAMS['128f'], { getContext: longHmsg });
      const { secretKey } = slh.keygen();
      throws(() => slh.sign(randomBytes(32), secretKey), RangeError);
    });

    it('accepts a context that returns its outputs in one reused buffer', () => {
      // All functions share one output buffer and overwrite it before reading their inputs, so
      // an output passed back as an input fails. With a Node.js Buffer, `slice()` is also a view.
      const oneBuffer =
        (alloc: (len: number) => Uint8Array): GetContext =>
        (opts) =>
        (pkSeed, skSeed) => {
          const ctx = shakeContext(opts)(pkSeed, skSeed);
          const buf = alloc(64);
          const reuse =
            <T extends unknown[]>(fn: (...args: T) => Uint8Array) =>
            (...args: T) => {
              buf.fill(0xaa);
              const out = fn(...args);
              buf.set(out);
              return buf.subarray(0, out.length);
            };
          return {
            PRFaddr: reuse(ctx.PRFaddr),
            PRFmsg: reuse(ctx.PRFmsg),
            Hmsg: reuse(ctx.Hmsg),
            thash1: reuse(ctx.thash1),
            thashN: reuse(ctx.thashN),
            clean: () => buf.fill(0),
          };
        };
      const seed = randomBytes(slh_dsa_shake_128f.lengths.seed!);
      const keys = slh_dsa_shake_128f.keygen(seed);
      const msg = randomBytes(37);
      const sig = slh_dsa_shake_128f.sign(msg, keys.secretKey, { extraEntropy: false });
      const allocs = {
        Uint8Array: (len: number) => new Uint8Array(len),
        Buffer: (len: number) => Buffer.alloc(len),
      };
      for (const [name, alloc] of Object.entries(allocs)) {
        const custom = createSlhDsa(PARAMS['128f'], { getContext: oneBuffer(alloc) });
        eql(custom.keygen(seed), keys, `${name} keygen`);
        eql(custom.sign(msg, keys.secretKey, { extraEntropy: false }), sig, `${name} sign`);
        eql(custom.verify(sig, msg, keys.publicKey), true, `${name} verify`);
      }
    });
  });

  describe('differential vs reference implementation', () => {
    const sets = SLOW ? [...FAST_SETS, ...SLOW_SETS] : [...FAST_SETS, SLOW_SETS[0], SLOW_SETS[3]];
    for (const { name, fast, ref } of sets) {
      it(`${name}: keygen, getPublicKey, sign, and verify`, () => {
        const isSlowSet = name.endsWith('s');
        const iters = SLOW ? (isSlowSet ? 3 : 20) : isSlowSet ? 1 : 2;
        for (let i = 0; i < iters; i++) {
          const seed = randomBytes(fast.lengths.seed!);
          const a = fast.keygen(seed);
          const b = ref.keygen(seed);
          const repro = `${name} seed ${bytesToHex(seed)}`;
          eql(a.publicKey, b.publicKey, `publicKey mismatch: ${repro}`);
          eql(a.secretKey, b.secretKey, `secretKey mismatch: ${repro}`);
          eql(fast.getPublicKey(b.secretKey), b.publicKey, `getPublicKey mismatch: ${repro}`);

          const msg = randomBytes(i === 0 ? 0 : 1 + (randomBytes(1)[0] % 128));
          const context = i === 0 ? new Uint8Array() : randomBytes(13);
          const extraEntropy = i % 2 === 0 ? (false as const) : randomBytes(fast.lengths.signRand!);
          const opts = { extraEntropy, context };

          const sigFast = fast.sign(msg, b.secretKey, opts);
          const sigRef = ref.sign(msg, b.secretKey, opts);
          if (!equalBytes(sigFast, sigRef)) {
            throw new Error(`signature differs: ${repro}`);
          }
          eql(fast.verify(sigFast, msg, b.publicKey, { context }), true, `fast verify: ${repro}`);
          eql(ref.verify(sigFast, msg, b.publicKey, { context }), true, `ref verify: ${repro}`);

          // Mutate R, FORS, and hypertree WOTS/auth regions and ensure identical rejection.
          for (const pos of [0, fast.lengths.signRand!, sigFast.length >> 1, sigFast.length - 1]) {
            const bad = sigFast.slice();
            bad[pos] ^= 1;
            eql(
              fast.verify(bad, msg, b.publicKey, { context }),
              ref.verify(bad, msg, b.publicKey, { context }),
              `damaged sig verify at ${pos}: ${repro}`
            );
          }
        }
      });
    }
  });
});

it.runWhen(import.meta.url);
