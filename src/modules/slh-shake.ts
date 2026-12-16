import { Module, array, type Scope, type Val } from '@awasm/compiler/module.js';
import { initKeccakRC, keccakF1, keccakF2 } from './keccak.ts';

const PAD_HI = BigInt('0x8000000000000000');
const PAD_1F = BigInt(0x1f);
const PAD_BOTH = BigInt('0x800000000000001f');
const ZERO64 = BigInt(0);

const packLanes64 = (f: Scope<any, any>, lanes: number, vals: Val<'u64'>[]): any =>
  lanes === 1 ? vals[0] : f.types.u64x2.fromN('u64', vals);

const splat64 = (f: Scope<any, any>, lanes: number, v: Val<'u64'>): any =>
  lanes === 1 ? v : f.types.u64x2.splat(v);

const getLane64 = (f: Scope<any, any>, lanes: number, v: any, l: number): Val<'u64'> =>
  lanes === 1 ? v : f.types.u64x2.extractLane(v, l);

const runKeccak = (f: Scope<any, any>, lanes: number, S: any[], rcMem: any): any[] =>
  lanes === 1 ? keccakF1(f, S, rcMem) : keccakF2(f, S, rcMem);

function loadWords64(
  f: Scope<any, any>,
  buf: any,
  baseWord: Val<'u32'>,
  N: Val<'u32'>
): Val<'u64'>[] {
  const { u32, u64 } = f.types;
  const w0 = buf[baseWord].get();
  const w1 = buf[u32.add(baseWord, u32.const(1))].get();
  const [w2] = f.ifElse(u32.ge(N, u32.const(24)), [u64.const(ZERO64)], () => [
    buf[u32.add(baseWord, u32.const(2))].get(),
  ]);
  const [w3] = f.ifElse(u32.eq(N, u32.const(32)), [u64.const(ZERO64)], () => [
    buf[u32.add(baseWord, u32.const(3))].get(),
  ]);
  return [w0, w1, w2, w3];
}

function storeWords64(
  f: Scope<any, any>,
  buf: any,
  baseWord: Val<'u32'>,
  words: Val<'u64'>[],
  N: Val<'u32'>
): void {
  const { u32 } = f.types;
  buf[baseWord].set(words[0]);
  buf[u32.add(baseWord, u32.const(1))].set(words[1]);
  f.ifElse(u32.ge(N, u32.const(24)), [], () => {
    buf[u32.add(baseWord, u32.const(2))].set(words[2]);
    f.ifElse(u32.eq(N, u32.const(32)), [], () => {
      buf[u32.add(baseWord, u32.const(3))].set(words[3]);
    });
  });
}

// Build SHAKE256 1-block state S[0..24] for: pubSeed(N) || adrs(32) || X(N)
function buildShakeState1(
  f: Scope<any, any>,
  lanes: number,
  ps: any[],
  a0: any,
  a1: any,
  a2: any,
  a3: any,
  X: any[],
  N: Val<'u32'>
): any[] {
  const { u32 } = f.types;
  const T: any = f.getType('u64', lanes);
  const is16 = u32.eq(N, u32.const(16));
  const is24 = u32.eq(N, u32.const(24));
  const Z = T.const(ZERO64);
  const P1F = T.const(PAD_1F);
  const PHI = T.const(PAD_HI);
  const sel = (c16: any, c24: any, c32: any) => T.select(is16, c16, T.select(is24, c24, c32));
  const S: any[] = [
    ps[0],
    ps[1],
    sel(a0, ps[2], ps[2]),
    sel(a1, a0, ps[3]),
    sel(a2, a1, a0),
    sel(a3, a2, a1),
    sel(X[0], a3, a2),
    sel(X[1], X[0], a3),
    sel(P1F, X[1], X[0]),
    sel(Z, X[2], X[1]),
    sel(Z, P1F, X[2]),
    sel(Z, Z, X[3]),
    sel(Z, Z, P1F),
    Z,
    Z,
    Z,
    PHI,
  ];
  for (let i = 17; i < 25; i++) S.push(Z);
  return S;
}

// Build SHAKE256 1-block state S[0..24] for: pubSeed(N) || adrs(32) || X0(N) || X1(N)
function buildShakeState2(
  f: Scope<any, any>,
  lanes: number,
  ps: any[],
  a0: any,
  a1: any,
  a2: any,
  a3: any,
  X0: any[],
  X1: any[],
  N: Val<'u32'>
): any[] {
  const { u32 } = f.types;
  const T: any = f.getType('u64', lanes);
  const is16 = u32.eq(N, u32.const(16));
  const is24 = u32.eq(N, u32.const(24));
  const Z = T.const(ZERO64);
  const P1F = T.const(PAD_1F);
  const PHI = T.const(PAD_HI);
  const PBOTH = T.const(PAD_BOTH);
  const sel = (c16: any, c24: any, c32: any) => T.select(is16, c16, T.select(is24, c24, c32));
  const S: any[] = [
    ps[0],
    ps[1],
    sel(a0, ps[2], ps[2]),
    sel(a1, a0, ps[3]),
    sel(a2, a1, a0),
    sel(a3, a2, a1),
    sel(X0[0], a3, a2),
    sel(X0[1], X0[0], a3),
    sel(X1[0], X0[1], X0[0]),
    sel(X1[1], X0[2], X0[1]),
    sel(P1F, X1[0], X0[2]),
    sel(Z, X1[1], X0[3]),
    sel(Z, X1[2], X1[0]),
    sel(Z, P1F, X1[1]),
    sel(Z, Z, X1[2]),
    sel(Z, Z, X1[3]),
    sel(PHI, PHI, PBOTH),
  ];
  for (let i = 17; i < 25; i++) S.push(Z);
  return S;
}

// Build a2 word (bytes 16..23): byte 19 = type, bytes 22..23 = kp (BE)
function makeAdrs2(f: Scope<any, any>, type: Val<'u32'>, kp: Val<'u32'>): Val<'u64'> {
  const { u32, u64 } = f.types;
  const lo = u32.shl(type, 24);
  const hi = u32.or(u32.shl(u32.and(kp, u32.const(0xff)), 24), u32.shl(u32.shr(kp, 8), 16));
  return u64.fromN('u32', [lo, hi]);
}

// Build a3 word (bytes 24..31): byte 27 = chain/height, bytes 28..31 = treeIdx/hash (BE)
function makeAdrs3(
  f: Scope<any, any>,
  chainOrHeight: Val<'u32'>,
  idxOrHash: Val<'u32'>
): Val<'u64'> {
  const { u32, u64 } = f.types;
  const lo = u32.shl(chainOrHeight, 24);
  const hi = u32.swapEndianness(idxOrHash);
  return u64.fromN('u32', [lo, hi]);
}

export function genSlhShake() {
  const BUF_U64 = 81920; // 640 KiB
  const mod = new Module('slh_shake')
    .mem('rc', array('u64', {}, 24))
    .mem('pubSeed', array('u64', {}, 4)) // 32 B
    .mem('skSeed', array('u64', {}, 4)) // 32 B
    .mem('baseAddr', array('u64', {}, 4)) // 32 B uncompressed ADRS
    .mem('wotsSteps', array('u32', {}, 68))
    .mem('forsIdxs', array('u32', {}, 36))
    .mem('wotsSig', array('u64', {}, 67 * 4))
    .mem('forsSig', array('u64', {}, 35 * 4))
    .mem('wotsPkBuf', array('u64', {}, BUF_U64))
    .mem('nodes', array('u64', {}, BUF_U64))
    .mem('nodesOut', array('u64', {}, BUF_U64))
    .mem('authPath', array('u64', {}, 16 * 4))
    .mem('scalarIn', array('u64', {}, 68 * 4))
    .mem('scalarOut', array('u64', {}, 4))

    .fn(
      'initKey',
      [],
      'void',
      (f) => {
        initKeccakRC(f, f.memory.rc);
      },
      { export: true }
    )

    // Batched WOTS+ chains (PRF + all 15 steps in registers, 2-lane SIMD + threads!)
    .batchFn(
      'wotsChains',
      { lanes: 2, perThread: 8 },
      ['u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, wotsLen, N, targetLeaf) => {
        const { u32 } = f.types;
        const n64 = u32.shr(N, 3);
        const a0 = splat64(f, lanes, f.memory.baseAddr[0].get());
        const a1 = splat64(f, lanes, f.memory.baseAddr[1].get());
        const ps = loadWords64(f, f.memory.pubSeed, u32.const(0), N).map((v) =>
          splat64(f, lanes, v)
        );
        const sk = loadWords64(f, f.memory.skSeed, u32.const(0), N).map((v) =>
          splat64(f, lanes, v)
        );

        const leafArr: Val<'u32'>[] = [];
        const chainArr: Val<'u32'>[] = [];
        const a2PrfArr: Val<'u64'>[] = [];
        const a2WotsArr: Val<'u64'>[] = [];
        const a3PrfArr: Val<'u64'>[] = [];
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const leaf = u32.div(idx, wotsLen);
          const chain = u32.sub(idx, u32.mul(leaf, wotsLen));
          leafArr.push(leaf);
          chainArr.push(chain);
          a2PrfArr.push(makeAdrs2(f, u32.const(5), leaf)); // WOTSPRF = 5
          a2WotsArr.push(makeAdrs2(f, u32.const(0), leaf)); // WOTS = 0
          a3PrfArr.push(makeAdrs3(f, chain, u32.const(0)));
        }
        const a2Prf = packLanes64(f, lanes, a2PrfArr);
        const a2Wots = packLanes64(f, lanes, a2WotsArr);
        const a3Prf = packLanes64(f, lanes, a3PrfArr);

        // Step 0: PRF(WOTSPRF, skSeed)
        const sPrf = buildShakeState1(f, lanes, ps, a0, a1, a2Prf, a3Prf, sk, N);
        const outPrf = runKeccak(f, lanes, sPrf, f.memory.rc);
        const initX = [outPrf[0], outPrf[1], outPrf[2], outPrf[3]];

        const captureTarget = (curX: any[], step: Val<'u32'>) => {
          for (let l = 0; l < lanes; l++) {
            const isTgt = u32.and(
              u32.eq(leafArr[l], targetLeaf),
              u32.eq(f.memory.wotsSteps[chainArr[l]].get(), step)
            );
            f.ifElse(isTgt, [], () => {
              const ws = curX.map((v) => getLane64(f, lanes, v, l));
              storeWords64(f, f.memory.wotsSig, u32.mul(chainArr[l], n64), ws, N);
            });
          }
        };
        captureTarget(initX, u32.const(0));

        // Steps k = 0..14 in registers!
        const [finalX] = f.doN([initX], u32.const(15), (k, curX) => {
          const a3Arr = chainArr.map((c) => makeAdrs3(f, c, k));
          const a3 = packLanes64(f, lanes, a3Arr);
          const S = buildShakeState1(f, lanes, ps, a0, a1, a2Wots, a3, curX, N);
          const out = runKeccak(f, lanes, S, f.memory.rc);
          const nextX = [out[0], out[1], out[2], out[3]];
          captureTarget(nextX, u32.add(k, u32.const(1)));
          return [nextX];
        });

        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const ws = finalX.map((v: any) => getLane64(f, lanes, v, l));
          storeWords64(f, f.memory.wotsPkBuf, u32.mul(idx, n64), ws, N);
        }
      }
    )

    // Batched FORS leaves (FORSPRF + FORSTREE in registers, 2-lane SIMD + threads!)
    .batchFn(
      'forsLeaves',
      { lanes: 2, perThread: 8 },
      ['u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, leafCount, treeBase, N) => {
        const { u32, u64 } = f.types;
        const n64 = u32.shr(N, 3);
        const a0 = splat64(f, lanes, f.memory.baseAddr[0].get());
        const a1 = splat64(f, lanes, f.memory.baseAddr[1].get());
        const a2Raw = f.memory.baseAddr[2].get();
        const kpHi = u64.and(a2Raw, u64.const(BigInt('0xffff000000000000')));
        const a2Prf = splat64(f, lanes, u64.or(kpHi, u64.const(BigInt(6) << BigInt(24)))); // FORSPRF = 6
        const a2Leaf = splat64(f, lanes, u64.or(kpHi, u64.const(BigInt(3) << BigInt(24)))); // FORSTREE = 3
        const ps = loadWords64(f, f.memory.pubSeed, u32.const(0), N).map((v) =>
          splat64(f, lanes, v)
        );
        const sk = loadWords64(f, f.memory.skSeed, u32.const(0), N).map((v) =>
          splat64(f, lanes, v)
        );

        const gTreeArr: Val<'u32'>[] = [];
        const leafArr: Val<'u32'>[] = [];
        const a3Arr: Val<'u64'>[] = [];
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const localTree = u32.div(idx, leafCount);
          const leaf = u32.sub(idx, u32.mul(localTree, leafCount));
          const gTree = u32.add(treeBase, localTree);
          const treeIdx = u32.add(u32.mul(gTree, leafCount), leaf);
          gTreeArr.push(gTree);
          leafArr.push(leaf);
          a3Arr.push(makeAdrs3(f, u32.const(0), treeIdx));
        }
        const a3 = packLanes64(f, lanes, a3Arr);

        const sPrf = buildShakeState1(f, lanes, ps, a0, a1, a2Prf, a3, sk, N);
        const outPrf = runKeccak(f, lanes, sPrf, f.memory.rc);
        const prf = [outPrf[0], outPrf[1], outPrf[2], outPrf[3]];

        for (let l = 0; l < lanes; l++) {
          const isTgt = u32.eq(leafArr[l], f.memory.forsIdxs[gTreeArr[l]].get());
          f.ifElse(isTgt, [], () => {
            const ws = prf.map((v) => getLane64(f, lanes, v, l));
            storeWords64(f, f.memory.forsSig, u32.mul(gTreeArr[l], n64), ws, N);
          });
        }

        const sLeaf = buildShakeState1(f, lanes, ps, a0, a1, a2Leaf, a3, prf, N);
        const outLeaf = runKeccak(f, lanes, sLeaf, f.memory.rc);
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const ws = [0, 1, 2, 3].map((w) => getLane64(f, lanes, outLeaf[w], l));
          storeWords64(f, f.memory.nodes, u32.mul(idx, n64), ws, N);
        }
      }
    )

    // Batched thash2 for SHAKE256 (2-lane SIMD + threads!)
    .batchFn(
      'thash2',
      { lanes: 2, perThread: 16 },
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, N, addrType, height, idxOffset, srcSel) => {
        const { u32, u64 } = f.types;
        const n64 = u32.shr(N, 3);
        const pair64 = u32.shl(n64, 1);
        const a0 = splat64(f, lanes, f.memory.baseAddr[0].get());
        const a1 = splat64(f, lanes, f.memory.baseAddr[1].get());
        const kpHi = u64.select(
          u32.eq(addrType, u32.const(3)),
          u64.and(f.memory.baseAddr[2].get(), u64.const(BigInt('0xffff000000000000'))),
          u64.const(ZERO64)
        );
        const a2 = splat64(f, lanes, u64.or(kpHi, u64.shl(u64.fromN('u32', addrType), 24)));
        const ps = loadWords64(f, f.memory.pubSeed, u32.const(0), N).map((v) =>
          splat64(f, lanes, v)
        );

        const a3Arr: Val<'u64'>[] = [];
        const x0Cols: Val<'u64'>[][] = [[], [], [], []];
        const x1Cols: Val<'u64'>[][] = [[], [], [], []];
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          a3Arr.push(makeAdrs3(f, height, u32.add(idx, idxOffset)));
          const inBase = u32.mul(idx, pair64);
          const inRight = u32.add(inBase, n64);
          const rdPair = (base: Val<'u32'>) => {
            const w0 = u64.select(
              srcSel,
              f.memory.nodesOut[base].get(),
              f.memory.nodes[base].get()
            );
            const w1 = u64.select(
              srcSel,
              f.memory.nodesOut[u32.add(base, u32.const(1))].get(),
              f.memory.nodes[u32.add(base, u32.const(1))].get()
            );
            const [w2] = f.ifElse(u32.ge(N, u32.const(24)), [u64.const(ZERO64)], () => [
              u64.select(
                srcSel,
                f.memory.nodesOut[u32.add(base, u32.const(2))].get(),
                f.memory.nodes[u32.add(base, u32.const(2))].get()
              ),
            ]);
            const [w3] = f.ifElse(u32.eq(N, u32.const(32)), [u64.const(ZERO64)], () => [
              u64.select(
                srcSel,
                f.memory.nodesOut[u32.add(base, u32.const(3))].get(),
                f.memory.nodes[u32.add(base, u32.const(3))].get()
              ),
            ]);
            return [w0, w1, w2, w3];
          };
          const lws = rdPair(inBase);
          const rws = rdPair(inRight);
          for (let w = 0; w < 4; w++) {
            x0Cols[w].push(lws[w]);
            x1Cols[w].push(rws[w]);
          }
        }
        const X0 = x0Cols.map((col) => packLanes64(f, lanes, col));
        const X1 = x1Cols.map((col) => packLanes64(f, lanes, col));
        const S = buildShakeState2(
          f,
          lanes,
          ps,
          a0,
          a1,
          a2,
          packLanes64(f, lanes, a3Arr),
          X0,
          X1,
          N
        );
        const out = runKeccak(f, lanes, S, f.memory.rc);
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const outBase = u32.mul(idx, n64);
          const ws = [0, 1, 2, 3].map((w) => getLane64(f, lanes, out[w], l));
          f.ifElse(
            srcSel,
            [],
            () => storeWords64(f, f.memory.nodes, outBase, ws, N),
            () => storeWords64(f, f.memory.nodesOut, outBase, ws, N)
          );
        }
      }
    )

    // Batched WOTSPK leaf compression for SHAKE256 (rate 136 = 17 u64 words)
    .batchFn(
      'wotsPk',
      { lanes: 2, perThread: 8 },
      ['u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, wotsLen, N, kpOffset) => {
        const { u32 } = f.types;
        const T: any = f.getType('u64', lanes);
        const n64 = u32.shr(N, 3); // 2, 3, or 4
        const inWords = u32.mul(wotsLen, n64); // 70, 153, or 268 u64 words!
        const a0 = splat64(f, lanes, f.memory.baseAddr[0].get());
        const a1 = splat64(f, lanes, f.memory.baseAddr[1].get());
        const a2Arr: Val<'u64'>[] = [];
        const baseArr: Val<'u32'>[] = [];
        for (let l = 0; l < lanes; l++) {
          const leaf = l === 0 ? pos : u32.add(pos, u32.const(l));
          a2Arr.push(makeAdrs2(f, u32.const(1), u32.add(leaf, kpOffset))); // WOTSPK = 1
          baseArr.push(u32.mul(leaf, inWords));
        }
        const a2 = packLanes64(f, lanes, a2Arr);
        const ps = loadWords64(f, f.memory.pubSeed, u32.const(0), N).map((v) =>
          splat64(f, lanes, v)
        );
        const rdVec = (wOff: Val<'u32'>) => {
          const cols: Val<'u64'>[] = [];
          for (let l = 0; l < lanes; l++)
            cols.push(f.memory.wotsPkBuf[u32.add(baseArr[l], wOff)].get());
          return packLanes64(f, lanes, cols);
        };
        const Z = T.const(ZERO64);
        // Header is n64 + 4 words (6, 7, or 8 words); remaining words in block 0 is 17 - (n64 + 4) = 11, 10, or 9!
        // Build block 0:
        const S0: any[] = new Array(25).fill(Z);
        const is16 = u32.eq(N, u32.const(16));
        const is24 = u32.eq(N, u32.const(24));
        const sel = (c16: any, c24: any, c32: any) => T.select(is16, c16, T.select(is24, c24, c32));
        S0[0] = ps[0];
        S0[1] = ps[1];
        S0[2] = sel(a0, ps[2], ps[2]);
        S0[3] = sel(a1, a0, ps[3]);
        S0[4] = sel(a2, a1, a0);
        S0[5] = sel(Z, a2, a1);
        S0[6] = sel(rdVec(u32.const(0)), Z, a2);
        S0[7] = sel(rdVec(u32.const(1)), rdVec(u32.const(0)), Z);
        for (let i = 8; i < 17; i++) {
          S0[i] = sel(rdVec(u32.const(i - 6)), rdVec(u32.const(i - 7)), rdVec(u32.const(i - 8)));
        }
        const stAfter0 = runKeccak(f, lanes, S0, f.memory.rc);
        const initOff = u32.sub(u32.const(13), n64); // 11, 10, or 9
        // Full 17-word blocks:
        const [wPos, stMid] = f.forLoop(
          [initOff, stAfter0],
          (wp) => u32.le(u32.add(wp, u32.const(17)), inWords),
          (wp, st) => [u32.add(wp, u32.const(17)), st],
          (wp, st) => {
            const ns = [...st];
            for (let i = 0; i < 17; i++) {
              ns[i] = T.xor(ns[i], rdVec(i === 0 ? wp : u32.add(wp, u32.const(i))));
            }
            return [wp, runKeccak(f, lanes, ns, f.memory.rc)];
          }
        );
        // Final partial block: rem = inWords - wPos (< 17):
        //   N=16: (70-11) = 59 = 3*17 + 8 -> rem = 8
        //   N=24: (153-10) = 143 = 8*17 + 7 -> rem = 7
        //   N=32: (268-9) = 259 = 15*17 + 4 -> rem = 4
        const rem = u32.sub(inWords, wPos);
        const stFinalIn = [...stMid];
        const P1F = T.const(PAD_1F);
        for (let i = 0; i < 16; i++) {
          const isData = u32.lt(u32.const(i), rem);
          const isPad = u32.eq(u32.const(i), rem);
          const [dv] = f.ifElse(isData, [Z], () => [rdVec(u32.add(wPos, u32.const(i)))]);
          stFinalIn[i] = T.xor(stFinalIn[i], T.select(isData, dv, T.select(isPad, P1F, Z)));
        }
        stFinalIn[16] = T.xor(stFinalIn[16], T.const(PAD_HI));
        const stOut = runKeccak(f, lanes, stFinalIn, f.memory.rc);
        for (let l = 0; l < lanes; l++) {
          const leaf = l === 0 ? pos : u32.add(pos, u32.const(l));
          const ws = [0, 1, 2, 3].map((w) => getLane64(f, lanes, stOut[w], l));
          storeWords64(f, f.memory.nodes, u32.mul(leaf, n64), ws, N);
        }
      }
    )

    // Batched WOTS+ verification (2-lane SIMD + threads!)
    .batchFn(
      'verifyWotsChains',
      { lanes: 2, perThread: 64 },
      ['u32'],
      (f, lanes, pos, _perBatch, N) => {
        const { u32, u64 } = f.types;
        const T: any = f.getType('u64', lanes);
        const n64 = u32.shr(N, 3);
        const a0 = splat64(f, lanes, f.memory.baseAddr[0].get());
        const a1 = splat64(f, lanes, f.memory.baseAddr[1].get());
        const kpHi = u64.and(f.memory.baseAddr[2].get(), u64.const(BigInt('0xffff000000000000')));
        const a2 = splat64(f, lanes, kpHi); // WOTS = 0
        const ps = loadWords64(f, f.memory.pubSeed, u32.const(0), N).map((v) =>
          splat64(f, lanes, v)
        );

        const chainArr: Val<'u32'>[] = [];
        const startArr: Val<'u64'>[] = [];
        const xCols: Val<'u64'>[][] = [[], [], [], []];
        let minStart = u32.const(15);
        for (let l = 0; l < lanes; l++) {
          const c = l === 0 ? pos : u32.add(pos, u32.const(l));
          chainArr.push(c);
          const st = f.memory.wotsSteps[c].get();
          startArr.push(u64.fromN('u32', st));
          minStart = u32.min(minStart, st);
          const ws = loadWords64(f, f.memory.wotsSig, u32.mul(c, n64), N);
          for (let w = 0; w < 4; w++) xCols[w].push(ws[w]);
        }
        const startVec = packLanes64(f, lanes, startArr);
        const initX = xCols.map((col) => packLanes64(f, lanes, col));

        const [, finalX] = f.forLoop(
          [minStart, initX],
          (k) => u32.lt(k, u32.const(15)),
          (k, curX) => [u32.add(k, u32.const(1)), curX],
          (k, curX) => {
            const kVec = splat64(f, lanes, u64.fromN('u32', k));
            const active = T.ge(kVec, startVec);
            const a3 = packLanes64(
              f,
              lanes,
              chainArr.map((c) => makeAdrs3(f, c, k))
            );
            const S = buildShakeState1(f, lanes, ps, a0, a1, a2, a3, curX, N);
            const out = runKeccak(f, lanes, S, f.memory.rc);
            const nextX = curX.map((v: any, idx: number) => T.select(active, out[idx], v));
            return [k, nextX];
          }
        );

        for (let l = 0; l < lanes; l++) {
          const c = l === 0 ? pos : u32.add(pos, u32.const(l));
          const ws = finalX.map((v: any) => getLane64(f, lanes, v, l));
          storeWords64(f, f.memory.wotsPkBuf, u32.mul(c, n64), ws, N);
        }
      }
    )

    // Scalar single-op thash1 / prf
    .fn(
      'scalarHash1',
      ['u32', 'u32'],
      'void',
      (f, N, useSk) => {
        const { u32, u64 } = f.types;
        const ps = loadWords64(f, f.memory.pubSeed, u32.const(0), N);
        const a0 = f.memory.baseAddr[0].get();
        const a1 = f.memory.baseAddr[1].get();
        const a2 = f.memory.baseAddr[2].get();
        const a3 = f.memory.baseAddr[3].get();
        const xIn = loadWords64(f, f.memory.scalarIn, u32.const(0), N);
        const xSk = loadWords64(f, f.memory.skSeed, u32.const(0), N);
        const X = xIn.map((v, i) => u64.select(useSk, xSk[i], v));
        const S = buildShakeState1(f, 1, ps, a0, a1, a2, a3, X, N);
        const out = keccakF1(f, S, f.memory.rc);
        storeWords64(f, f.memory.scalarOut, u32.const(0), [out[0], out[1], out[2], out[3]], N);
      },
      { export: true }
    )

    // Scalar computeRoot
    .fn(
      'computeRoot',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, N, addrType, leafIdxInit, idxOffsetInit, treeHeight) => {
        const { u32, u64 } = f.types;
        const n64 = u32.shr(N, 3);
        const ps = loadWords64(f, f.memory.pubSeed, u32.const(0), N);
        const a0 = f.memory.baseAddr[0].get();
        const a1 = f.memory.baseAddr[1].get();
        const kpHi = u64.select(
          u32.eq(addrType, u32.const(3)),
          u64.and(f.memory.baseAddr[2].get(), u64.const(BigInt('0xffff000000000000'))),
          u64.const(ZERO64)
        );
        const a2 = u64.or(kpHi, u64.shl(u64.fromN('u32', addrType), 24));
        const initCur = loadWords64(f, f.memory.scalarIn, u32.const(0), N);

        const [rootWords] = f.doN(
          [initCur, leafIdxInit, idxOffsetInit],
          treeHeight,
          (h, cur, leafIdx, idxOff) => {
            const auth = loadWords64(f, f.memory.authPath, u32.mul(h, n64), N);
            const isOdd = u32.and(leafIdx, u32.const(1));
            const left = cur.map((v: Val<'u64'>, i: number) => u64.select(isOdd, auth[i], v));
            const right = cur.map((v: Val<'u64'>, i: number) => u64.select(isOdd, v, auth[i]));
            const nextLeaf = u32.shr(leafIdx, 1);
            const nextOff = u32.shr(idxOff, 1);
            const a3 = makeAdrs3(f, u32.add(h, u32.const(1)), u32.add(nextLeaf, nextOff));
            const S = buildShakeState2(f, 1, ps, a0, a1, a2, a3, left, right, N);
            const out = keccakF1(f, S, f.memory.rc);
            return [[out[0], out[1], out[2], out[3]], nextLeaf, nextOff];
          }
        );
        storeWords64(f, f.memory.scalarOut, u32.const(0), rootWords, N);
      },
      { export: true }
    )

    .fn(
      'wipe',
      [],
      'void',
      (f) => {
        f.memory.pubSeed.as8().zero();
        f.memory.skSeed.as8().zero();
        f.memory.baseAddr.as8().zero();
        f.memory.wotsSteps.as8().zero();
        f.memory.forsIdxs.as8().zero();
        f.memory.wotsSig.as8().zero();
        f.memory.forsSig.as8().zero();
        f.memory.wotsPkBuf.as8().zero();
        f.memory.nodes.as8().zero();
        f.memory.nodesOut.as8().zero();
        f.memory.authPath.as8().zero();
        f.memory.scalarIn.as8().zero();
        f.memory.scalarOut.as8().zero();
      },
      { export: true }
    );

  return mod;
}
