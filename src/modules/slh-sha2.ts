import { Module, array, type Scope, type Val } from '@awasm/compiler/module.js';

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA512_K = [
  '0x428a2f98d728ae22',
  '0x7137449123ef65cd',
  '0xb5c0fbcfec4d3b2f',
  '0xe9b5dba58189dbbc',
  '0x3956c25bf348b538',
  '0x59f111f1b605d019',
  '0x923f82a4af194f9b',
  '0xab1c5ed5da6d8118',
  '0xd807aa98a3030242',
  '0x12835b0145706fbe',
  '0x243185be4ee4b28c',
  '0x550c7dc3d5ffb4e2',
  '0x72be5d74f27b896f',
  '0x80deb1fe3b1696b1',
  '0x9bdc06a725c71235',
  '0xc19bf174cf692694',
  '0xe49b69c19ef14ad2',
  '0xefbe4786384f25e3',
  '0x0fc19dc68b8cd5b5',
  '0x240ca1cc77ac9c65',
  '0x2de92c6f592b0275',
  '0x4a7484aa6ea6e483',
  '0x5cb0a9dcbd41fbd4',
  '0x76f988da831153b5',
  '0x983e5152ee66dfab',
  '0xa831c66d2db43210',
  '0xb00327c898fb213f',
  '0xbf597fc7beef0ee4',
  '0xc6e00bf33da88fc2',
  '0xd5a79147930aa725',
  '0x06ca6351e003826f',
  '0x142929670a0e6e70',
  '0x27b70a8546d22ffc',
  '0x2e1b21385c26c926',
  '0x4d2c6dfc5ac42aed',
  '0x53380d139d95b3df',
  '0x650a73548baf63de',
  '0x766a0abb3c77b2a8',
  '0x81c2c92e47edaee6',
  '0x92722c851482353b',
  '0xa2bfe8a14cf10364',
  '0xa81a664bbc423001',
  '0xc24b8b70d0f89791',
  '0xc76c51a30654be30',
  '0xd192e819d6ef5218',
  '0xd69906245565a910',
  '0xf40e35855771202a',
  '0x106aa07032bbd1b8',
  '0x19a4c116b8d2d0c8',
  '0x1e376c085141ab53',
  '0x2748774cdf8eeb99',
  '0x34b0bcb5e19b48a8',
  '0x391c0cb3c5c95a63',
  '0x4ed8aa4ae3418acb',
  '0x5b9cca4f7763e373',
  '0x682e6ff3d6b2b8a3',
  '0x748f82ee5defb2fc',
  '0x78a5636f43172f60',
  '0x84c87814a1f0ab72',
  '0x8cc702081a6439ec',
  '0x90befffa23631e28',
  '0xa4506cebde82bde9',
  '0xbef9a3f7b2c67915',
  '0xc67178f2e372532b',
  '0xca273eceea26619c',
  '0xd186b8c721c0c207',
  '0xeada7dd6cde0eb1e',
  '0xf57d4f7fee6ed178',
  '0x06f067aa72176fba',
  '0x0a637dc5a2c898a6',
  '0x113f9804bef90dae',
  '0x1b710b35131c471b',
  '0x28db77f523047d84',
  '0x32caab7b40c72493',
  '0x3c9ebe0a15c9bebc',
  '0x431d67c49c100d4c',
  '0x4cc5d4becb3e42b6',
  '0x597f299cfc657e2a',
  '0x5fcb6fab3ad6faec',
  '0x6c44198c4a475817',
].map((n) => BigInt(n));

const SHA512_IV = [
  '0x6a09e667f3bcc908',
  '0xbb67ae8584caa73b',
  '0x3c6ef372fe94f82b',
  '0xa54ff53a5f1d36f1',
  '0x510e527fade682d1',
  '0x9b05688c2b3e6c1f',
  '0x1f83d9abfb41bd6b',
  '0x5be0cd19137e2179',
].map((n) => BigInt(n));

const SH256 = [7, 18, 3, 17, 19, 10, 6, 11, 25, 2, 13, 22];
const SH512 = [1, 8, 7, 19, 61, 6, 14, 18, 41, 28, 34, 39];

const Chi = (T: any, x: any, y: any, z: any) => T.xor(z, T.and(x, T.xor(y, z)));
const Maj = (T: any, x: any, y: any, z: any) => T.or(T.and(x, y), T.and(z, T.xor(x, y)));

function sha2Compress(
  f: Scope<any, any>,
  baseType: 'u32' | 'u64',
  lanes: number,
  rounds: number,
  SH: number[],
  S: any[],
  W: any[],
  kMem: any
): any[] {
  const { u32 } = f.types;
  const T: any = f.getType(baseType, lanes);
  const prev = [...S];
  const fourRounds = (curS: any[], curW: any[], iter: Val<'u32'>): [any[], any[]] => {
    const w = f.ifElse(u32.ge(iter, u32.const(4)), curW, (...wIn) => {
      const nw = [...wIn];
      for (let j = 0; j < 4; j++) {
        const W15 = nw[(j + 1) & 15];
        const W2 = nw[(j + 14) & 15];
        const s0 = T.xor(T.rotr(W15, SH[0]), T.rotr(W15, SH[1]), T.shr(W15, SH[2]));
        const s1 = T.xor(T.rotr(W2, SH[3]), T.rotr(W2, SH[4]), T.shr(W2, SH[5]));
        nw[j] = T.add(T.add(nw[j], nw[(j + 9) & 15]), T.add(s0, s1));
      }
      return nw;
    });
    let [A, B, C, D, E, F, G, H] = curS;
    const baseIdx = u32.shl(iter, 2);
    for (let j = 0; j < 4; j++) {
      const kIdx = j === 0 ? baseIdx : u32.add(baseIdx, u32.const(j));
      const kScalar = kMem[kIdx].get();
      const kVal = lanes > 1 ? T.splat(kScalar) : kScalar;
      const t1Base = T.add(T.add(H, kVal), w[j]);
      const sigma1 = T.xor(T.rotr(E, SH[6]), T.rotr(E, SH[7]), T.rotr(E, SH[8]));
      const T1 = T.add(t1Base, T.add(sigma1, Chi(T, E, F, G)));
      const sigma0 = T.xor(T.rotr(A, SH[9]), T.rotr(A, SH[10]), T.rotr(A, SH[11]));
      const T2 = T.add(sigma0, Maj(T, A, B, C));
      H = G;
      G = F;
      F = E;
      E = T.add(D, T1);
      D = C;
      C = B;
      B = A;
      A = T.add(T1, T2);
    }
    return [
      [A, B, C, D, E, F, G, H],
      [...w.slice(4), ...w.slice(0, 4)],
    ];
  };
  const [curS] = f.doN([S, W], rounds / 4, (iter, curS, curW) => fourRounds(curS, curW, iter));
  return curS.map((v: any, idx: number) => T.add(v, prev[idx]));
}

const packLanes = (T: any, lanes: number, vals: any[]) =>
  lanes === 1 ? vals[0] : T.fromN(T.name.startsWith('u64') ? 'u64' : 'u32', vals);

const splatLane = (T: any, lanes: number, v: any) => (lanes === 1 ? v : T.splat(v));

const getLane = (T: any, lanes: number, v: any, l: number) =>
  lanes === 1 ? v : T.extractLane(v, l);

// Build SHA-256 block 1 words W[0..15] for: mid256 + adrsC(22B) + X(N B, N in {16, 24, 32})
function buildBlock256(
  f: Scope<any, any>,
  lanes: number,
  w0: any,
  w1: any,
  w2: any,
  w3: any,
  w4: any,
  w5Hi: any,
  X: any[],
  N: Val<'u32'>
): any[] {
  const { u32 } = f.types;
  const T: any = f.getType('u32', lanes);
  const is16 = u32.eq(N, u32.const(16));
  const is24 = u32.eq(N, u32.const(24));
  const is16or24 = u32.or(is16, is24);
  const Z = T.const(0);
  const PAD = T.const(0x8000);
  const bitLen = splatLane(T, lanes, u32.shl(u32.add(u32.const(86), N), 3));
  const w5 = T.or(w5Hi, T.shr(X[0], 16));
  const w6 = T.or(T.shl(X[0], 16), T.shr(X[1], 16));
  const w7 = T.or(T.shl(X[1], 16), T.shr(X[2], 16));
  const w8 = T.or(T.shl(X[2], 16), T.shr(X[3], 16));
  const w9 = T.select(is16, T.or(T.shl(X[3], 16), PAD), T.or(T.shl(X[3], 16), T.shr(X[4], 16)));
  const w10 = T.select(is16, Z, T.or(T.shl(X[4], 16), T.shr(X[5], 16)));
  const w11 = T.select(
    is16,
    Z,
    T.select(is24, T.or(T.shl(X[5], 16), PAD), T.or(T.shl(X[5], 16), T.shr(X[6], 16)))
  );
  const w12 = T.select(is16or24, Z, T.or(T.shl(X[6], 16), T.shr(X[7], 16)));
  const w13 = T.select(is16or24, Z, T.or(T.shl(X[7], 16), PAD));
  return [w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, Z, bitLen];
}

// Store N/4 big-endian u32 words (4, 6, or 8) into `buf[baseWord + 0..]`
function storeWordsBe(
  f: Scope<any, any>,
  buf: any,
  baseWord: Val<'u32'>,
  words: Val<'u32'>[],
  N: Val<'u32'>
): void {
  const { u32 } = f.types;
  for (let w = 0; w < 4; w++)
    buf[w === 0 ? baseWord : u32.add(baseWord, u32.const(w))].set(words[w]);
  f.ifElse(u32.ge(N, u32.const(24)), [], () => {
    buf[u32.add(baseWord, u32.const(4))].set(words[4]);
    buf[u32.add(baseWord, u32.const(5))].set(words[5]);
    f.ifElse(u32.eq(N, u32.const(32)), [], () => {
      buf[u32.add(baseWord, u32.const(6))].set(words[6]);
      buf[u32.add(baseWord, u32.const(7))].set(words[7]);
    });
  });
}

function loadWordsBe(
  f: Scope<any, any>,
  buf: any,
  baseWord: Val<'u32'>,
  N: Val<'u32'>
): Val<'u32'>[] {
  const { u32 } = f.types;
  const out: Val<'u32'>[] = [];
  for (let w = 0; w < 4; w++)
    out.push(buf[w === 0 ? baseWord : u32.add(baseWord, u32.const(w))].get());
  const ge24 = u32.ge(N, u32.const(24));
  const is32 = u32.eq(N, u32.const(32));
  const [w4, w5] = f.ifElse(ge24, [u32.const(0), u32.const(0)], () => [
    buf[u32.add(baseWord, u32.const(4))].get(),
    buf[u32.add(baseWord, u32.const(5))].get(),
  ]);
  const [w6, w7] = f.ifElse(is32, [u32.const(0), u32.const(0)], () => [
    buf[u32.add(baseWord, u32.const(6))].get(),
    buf[u32.add(baseWord, u32.const(7))].get(),
  ]);
  out.push(w4, w5, w6, w7);
  return out;
}

export function genSlhSha2() {
  // Max buffer sizes:
  //   wotsPkBuf: 512 leaves * 51 * 24 = 626,688 B (<= 655,360 B = 163,840 u32s)
  //   nodes / nodesOut: 20,480 * 32 = 655,360 B (163,840 u32s each)
  const BUF_WORDS = 163840; // 640 KiB
  const mod = new Module('slh_sha2')
    .mem('kInit', array('u32', {}, 1))
    .mem('k256', array('u32', {}, 64))
    .mem('k512', array('u64', {}, 80))
    .mem('mid256', array('u32', {}, 8))
    .mem('mid512', array('u64', {}, 8))
    .mem('pubSeed', array('u32', { swapEndianness: true }, 8)) // 32 B
    .mem('skSeed', array('u32', { swapEndianness: true }, 8)) // 32 B
    .mem('baseAddr', array('u8', {}, 24)) // 22 B compressed ADRS (padded to 24)
    .mem('wotsSteps', array('u32', {}, 68)) // up to 67 steps
    .mem('forsIdxs', array('u32', {}, 36)) // up to 35 FORS trees
    .mem('wotsSig', array('u32', { swapEndianness: true }, 67 * 8)) // 2,144 B
    .mem('forsSig', array('u32', { swapEndianness: true }, 35 * 8)) // 1,120 B
    .mem('wotsPkBuf', array('u32', { swapEndianness: true }, BUF_WORDS)) // 640 KiB
    .mem('nodes', array('u32', { swapEndianness: true }, BUF_WORDS)) // 640 KiB
    .mem('nodesOut', array('u32', { swapEndianness: true }, BUF_WORDS)) // 640 KiB
    .mem('authPath', array('u32', { swapEndianness: true }, 16 * 8)) // 512 B (max height 14)
    .mem('scalarIn', array('u32', { swapEndianness: true }, 68 * 8)) // 2,176 B
    .mem('scalarOut', array('u32', { swapEndianness: true }, 8)) // 32 B

    // Thread-safe 3-state atomic lazy initialization of SHA-256 & SHA-512 round constants
    .fn(
      '_initK',
      [],
      'void',
      (f) => {
        const { u32, u64 } = f.types;
        if (f.flags.threads) {
          const st = (f.memory.kInit[0] as any).atomics.load();
          f.ifElse(u32.ne(st, u32.const(2)), [], () => {
            const prev = (f.memory.kInit[0] as any).atomics.compareExchange(
              u32.const(0),
              u32.const(1)
            );
            f.ifElse(
              u32.eqz(prev),
              [],
              () => {
                for (let i = 0; i < 64; i++) f.memory.k256[i].set(u32.const(SHA256_K[i]));
                for (let i = 0; i < 80; i++) f.memory.k512[i].set(u64.const(SHA512_K[i]));
                (f.memory.kInit[0] as any).atomics.store(u32.const(2));
              },
              () => {
                f.forLoop(
                  [],
                  () => u32.ne((f.memory.kInit[0] as any).atomics.load(), u32.const(2)),
                  () => [],
                  () => []
                );
              }
            );
          });
        } else {
          f.ifElse(u32.eqz(f.memory.kInit[0].get()), [], () => {
            for (let i = 0; i < 64; i++) f.memory.k256[i].set(u32.const(SHA256_K[i]));
            for (let i = 0; i < 80; i++) f.memory.k512[i].set(u64.const(SHA512_K[i]));
            f.memory.kInit[0].set(u32.const(2));
          });
        }
      },
      { export: false }
    )

    // Precompute mid256 = SHA256_compress(IV, pubSeed || 0^(64-N))
    // and (if useSha512) mid512 = SHA512_compress(IV, pubSeed || 0^(128-N))
    .fn(
      'initKey',
      ['u32', 'u32'],
      'void',
      (f, N, useSha512) => {
        const { u32, u64 } = f.types;
        f.functions._initK.call();
        const ps = loadWordsBe(f, f.memory.pubSeed, u32.const(0), N);
        const Z32 = u32.const(0);
        const w256 = [...ps, Z32, Z32, Z32, Z32, Z32, Z32, Z32, Z32];
        const iv256 = SHA256_IV.map((v) => u32.const(v));
        const m256 = sha2Compress(f, 'u32', 1, 64, SH256, iv256, w256, f.memory.k256);
        for (let i = 0; i < 8; i++) f.memory.mid256[i].set(m256[i]);

        f.ifElse(useSha512, [], () => {
          const Z64 = u64.const(BigInt(0));
          const pack64 = (hi: Val<'u32'>, lo: Val<'u32'>) =>
            u64.or(u64.shl(u64.fromN('u32', hi), 32), u64.fromN('u32', lo));
          const w512: Val<'u64'>[] = [
            pack64(ps[0], ps[1]),
            pack64(ps[2], ps[3]),
            pack64(ps[4], ps[5]),
            pack64(ps[6], ps[7]),
          ];
          for (let i = 4; i < 16; i++) w512.push(Z64);
          const iv512 = SHA512_IV.map((v) => u64.const(v));
          const m512 = sha2Compress(f, 'u64', 1, 80, SH512, iv512, w512, f.memory.k512);
          for (let i = 0; i < 8; i++) f.memory.mid512[i].set(m512[i]);
        });
      },
      { export: true }
    )

    // Batched WOTS+ chains: computes PRF + all 15 hash steps in registers for `batchLen = leafCount * wotsLen` chains.
    // Captures target leaf signature into `wotsSig` and writes final public keys into `wotsPkBuf`.
    .batchFn(
      'wotsChains',
      { lanes: 4, perThread: 16 },
      ['u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, wotsLen, N, targetLeaf) => {
        const { u32 } = f.types;
        const T: any = f.getType('u32', lanes);
        const nWords = u32.shr(N, 2);
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const a0 = splatLane(T, lanes, rdAddrBe32(0));
        const a1 = splatLane(T, lanes, rdAddrBe32(4));
        const a8Shift = u32.shl(addr8[8].get(), 24);
        const a2Prf = splatLane(T, lanes, u32.or(a8Shift, u32.const(5 << 16))); // AddressType.WOTSPRF = 5
        const a2Wots = splatLane(T, lanes, a8Shift); // AddressType.WOTS = 0

        const mid = Array.from({ length: 8 }, (_, i) =>
          splatLane(T, lanes, f.memory.mid256[i].get())
        );
        const sk = loadWordsBe(f, f.memory.skSeed, u32.const(0), N).map((v) =>
          splatLane(T, lanes, v)
        );

        const leafArr: Val<'u32'>[] = [];
        const chainArr: Val<'u32'>[] = [];
        const w3Arr: Val<'u32'>[] = [];
        const w4Arr: Val<'u32'>[] = [];
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const leaf = u32.div(idx, wotsLen);
          const chain = u32.sub(idx, u32.mul(leaf, wotsLen));
          leafArr.push(leaf);
          chainArr.push(chain);
          w3Arr.push(u32.shl(leaf, 16));
          w4Arr.push(u32.shl(chain, 16));
        }
        const w3 = packLanes(T, lanes, w3Arr);
        const w4 = packLanes(T, lanes, w4Arr);

        // Step 0: PRF(WOTSPRF, skSeed)
        const wPrf = buildBlock256(f, lanes, a0, a1, a2Prf, w3, w4, T.const(0), sk, N);
        const initX = sha2Compress(f, 'u32', lanes, 64, SH256, mid, wPrf, f.memory.k256);

        // Capture step 0 if targetLeaf matches any lane
        const captureTarget = (curX: any[], step: Val<'u32'>) => {
          for (let l = 0; l < lanes; l++) {
            const isTgt = u32.and(
              u32.eq(leafArr[l], targetLeaf),
              u32.eq(f.memory.wotsSteps[chainArr[l]].get(), step)
            );
            f.ifElse(isTgt, [], () => {
              const words = curX.map((v) => getLane(T, lanes, v, l));
              storeWordsBe(f, f.memory.wotsSig, u32.mul(chainArr[l], nWords), words, N);
            });
          }
        };
        captureTarget(initX, u32.const(0));

        // Steps k = 0..14 in registers!
        const [finalX] = f.doN([initX], u32.const(15), (k, curX) => {
          const w5Hi = splatLane(T, lanes, u32.shl(k, 16));
          const W = buildBlock256(f, lanes, a0, a1, a2Wots, w3, w4, w5Hi, curX, N);
          const nextX = sha2Compress(f, 'u32', lanes, 64, SH256, mid, W, f.memory.k256);
          captureTarget(nextX, u32.add(k, u32.const(1)));
          return [nextX];
        });

        // Write final public key chains into wotsPkBuf[(pos + l) * nWords]
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const words = finalX.map((v: any) => getLane(T, lanes, v, l));
          storeWordsBe(f, f.memory.wotsPkBuf, u32.mul(idx, nWords), words, N);
        }
      }
    )

    // Batched FORS leaves: computes PRF(FORSPRF) + F(FORSTREE, prf) in registers!
    // Captures target FORS secret values directly into `forsSig`, writes leaves into `nodes`.
    .batchFn(
      'forsLeaves',
      { lanes: 4, perThread: 16 },
      ['u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, leafCount, treeBase, N) => {
        const { u32 } = f.types;
        const T: any = f.getType('u32', lanes);
        const nWords = u32.shr(N, 2);
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const a0 = splatLane(T, lanes, rdAddrBe32(0));
        const a1 = splatLane(T, lanes, rdAddrBe32(4));
        const a8Shift = u32.shl(addr8[8].get(), 24);
        const a2Prf = splatLane(T, lanes, u32.or(a8Shift, u32.const(6 << 16))); // FORSPRF = 6
        const a2Leaf = splatLane(T, lanes, u32.or(a8Shift, u32.const(3 << 16))); // FORSTREE = 3
        const a3 = splatLane(T, lanes, u32.and(rdAddrBe32(12), u32.const(0xffff0000))); // keypair in bytes 12..13

        const mid = Array.from({ length: 8 }, (_, i) =>
          splatLane(T, lanes, f.memory.mid256[i].get())
        );
        const sk = loadWordsBe(f, f.memory.skSeed, u32.const(0), N).map((v) =>
          splatLane(T, lanes, v)
        );

        const gTreeArr: Val<'u32'>[] = [];
        const leafArr: Val<'u32'>[] = [];
        const w4Arr: Val<'u32'>[] = [];
        const w5HiArr: Val<'u32'>[] = [];
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const localTree = u32.div(idx, leafCount);
          const leaf = u32.sub(idx, u32.mul(localTree, leafCount));
          const gTree = u32.add(treeBase, localTree);
          const treeIdx = u32.add(u32.mul(gTree, leafCount), leaf);
          gTreeArr.push(gTree);
          leafArr.push(leaf);
          w4Arr.push(u32.shr(treeIdx, 16));
          w5HiArr.push(u32.shl(treeIdx, 16));
        }
        const w4 = packLanes(T, lanes, w4Arr);
        const w5Hi = packLanes(T, lanes, w5HiArr);

        // 1. PRF(FORSPRF, skSeed)
        const wPrf = buildBlock256(f, lanes, a0, a1, a2Prf, a3, w4, w5Hi, sk, N);
        const prf = sha2Compress(f, 'u32', lanes, 64, SH256, mid, wPrf, f.memory.k256);

        // Save target FORS secret value if leaf == forsIdxs[gTree]
        for (let l = 0; l < lanes; l++) {
          const isTgt = u32.eq(leafArr[l], f.memory.forsIdxs[gTreeArr[l]].get());
          f.ifElse(isTgt, [], () => {
            const words = prf.map((v: any) => getLane(T, lanes, v, l));
            storeWordsBe(f, f.memory.forsSig, u32.mul(gTreeArr[l], nWords), words, N);
          });
        }

        // 2. Leaf = F(FORSTREE, prf)
        const wLeaf = buildBlock256(f, lanes, a0, a1, a2Leaf, a3, w4, w5Hi, prf, N);
        const leafOut = sha2Compress(f, 'u32', lanes, 64, SH256, mid, wLeaf, f.memory.k256);

        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const words = leafOut.map((v: any) => getLane(T, lanes, v, l));
          storeWordsBe(f, f.memory.nodes, u32.mul(idx, nWords), words, N);
        }
      }
    )

    // Batched thash2 for SHA-256 (N = 16 -> 2*N = 32 B -> 1 SHA-256 block from mid256!).
    // Reads pairs from `srcSel === 0 ? nodes : nodesOut`, writes into the opposite buffer!
    .batchFn(
      'thash2_256',
      { lanes: 4, perThread: 32 },
      ['u32', 'u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, addrType, height, idxOffset, srcSel) => {
        const { u32 } = f.types;
        const T: any = f.getType('u32', lanes);
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const a0 = splatLane(T, lanes, rdAddrBe32(0));
        const a1 = splatLane(T, lanes, rdAddrBe32(4));
        const a2 = splatLane(T, lanes, u32.or(u32.shl(addr8[8].get(), 24), u32.shl(addrType, 16)));
        // HASHTREE (type=2) clears keypair; FORSTREE (type=3) keeps keypair
        const kpWord = u32.select(
          u32.eq(addrType, u32.const(3)),
          u32.and(rdAddrBe32(12), u32.const(0xffff0000)),
          u32.const(0)
        );
        const a3 = splatLane(T, lanes, kpWord);
        const hShift = u32.shl(height, 16);
        const mid = Array.from({ length: 8 }, (_, i) =>
          splatLane(T, lanes, f.memory.mid256[i].get())
        );

        const w4Arr: Val<'u32'>[] = [];
        const w5HiArr: Val<'u32'>[] = [];
        const xCols: Val<'u32'>[][] = Array.from({ length: 8 }, () => []);
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const treeIdx = u32.add(idx, idxOffset);
          w4Arr.push(u32.or(hShift, u32.shr(treeIdx, 16)));
          w5HiArr.push(u32.shl(treeIdx, 16));
          const inBase = u32.shl(idx, 3); // 2 * 4 = 8 u32 words per pair
          const xs = f.ifElse(
            srcSel,
            Array.from({ length: 8 }, () => u32.const(0)),
            () =>
              Array.from({ length: 8 }, (_, w) =>
                f.memory.nodesOut[w === 0 ? inBase : u32.add(inBase, u32.const(w))].get()
              ),
            () =>
              Array.from({ length: 8 }, (_, w) =>
                f.memory.nodes[w === 0 ? inBase : u32.add(inBase, u32.const(w))].get()
              )
          );
          for (let w = 0; w < 8; w++) xCols[w].push(xs[w]);
        }
        const X = xCols.map((col) => packLanes(T, lanes, col));
        const W = buildBlock256(
          f,
          lanes,
          a0,
          a1,
          a2,
          a3,
          packLanes(T, lanes, w4Arr),
          packLanes(T, lanes, w5HiArr),
          X,
          u32.const(32)
        );
        const out = sha2Compress(f, 'u32', lanes, 64, SH256, mid, W, f.memory.k256);
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const outBase = u32.shl(idx, 2); // 4 u32 words = 16 B
          const words = [0, 1, 2, 3].map((w) => getLane(T, lanes, out[w], l));
          f.ifElse(
            srcSel,
            [],
            () => {
              for (let w = 0; w < 4; w++)
                f.memory.nodes[w === 0 ? outBase : u32.add(outBase, u32.const(w))].set(words[w]);
            },
            () => {
              for (let w = 0; w < 4; w++)
                f.memory.nodesOut[w === 0 ? outBase : u32.add(outBase, u32.const(w))].set(words[w]);
            }
          );
        }
      }
    )

    // Batched thash2 for SHA-512 (N = 24 or 32 -> 2*N = 48 or 64 B -> 1 SHA-512 block from mid512!).
    .batchFn(
      'thash2_512',
      { lanes: 2, perThread: 16 },
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, N, addrType, height, idxOffset, srcSel) => {
        const { u32, u64 } = f.types;
        const T: any = f.getType('u64', lanes);
        const nWords = u32.shr(N, 2); // 6 or 8
        const pairWords = u32.shl(nWords, 1); // 12 or 16
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const pack64 = (hi: Val<'u32'>, lo: Val<'u32'>) =>
          u64.or(u64.shl(u64.fromN('u32', hi), 32), u64.fromN('u32', lo));

        const w0 = splatLane(T, lanes, pack64(rdAddrBe32(0), rdAddrBe32(4)));
        const kpWord = u32.select(
          u32.eq(addrType, u32.const(3)),
          u32.and(rdAddrBe32(12), u32.const(0xffff0000)),
          u32.const(0)
        );
        const a2w = u32.or(u32.shl(addr8[8].get(), 24), u32.shl(addrType, 16));
        const w1 = splatLane(T, lanes, pack64(a2w, kpWord));
        const hShift = u32.shl(height, 16);
        const mid = Array.from({ length: 8 }, (_, i) =>
          splatLane(T, lanes, f.memory.mid512[i].get())
        );
        const is32 = u32.eq(N, u32.const(32));

        // Load pair bytes (12 or 16 u32 words) for each lane and pack into 16 u64 words W[0..15]
        const wCols: Val<'u64'>[][] = Array.from({ length: 14 }, () => []);
        const bitLen64 = u64.fromN('u32', u32.shl(u32.add(u32.const(150), u32.shl(N, 1)), 3));
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const treeIdx = u32.add(idx, idxOffset);
          const w4_32 = u32.or(hShift, u32.shr(treeIdx, 16));
          const w5Hi_32 = u32.shl(treeIdx, 16);
          const inBase = u32.mul(idx, pairWords);
          const x: Val<'u32'>[] = f.ifElse(
            srcSel,
            Array.from({ length: 12 }, () => u32.const(0)),
            () =>
              Array.from({ length: 12 }, (_, i) =>
                f.memory.nodesOut[i === 0 ? inBase : u32.add(inBase, u32.const(i))].get()
              ),
            () =>
              Array.from({ length: 12 }, (_, i) =>
                f.memory.nodes[i === 0 ? inBase : u32.add(inBase, u32.const(i))].get()
              )
          );
          const [x12, x13, x14, x15] = f.ifElse(
            is32,
            [u32.const(0), u32.const(0), u32.const(0), u32.const(0)],
            () =>
              f.ifElse(
                srcSel,
                [u32.const(0), u32.const(0), u32.const(0), u32.const(0)],
                () => [
                  f.memory.nodesOut[u32.add(inBase, u32.const(12))].get(),
                  f.memory.nodesOut[u32.add(inBase, u32.const(13))].get(),
                  f.memory.nodesOut[u32.add(inBase, u32.const(14))].get(),
                  f.memory.nodesOut[u32.add(inBase, u32.const(15))].get(),
                ],
                () => [
                  f.memory.nodes[u32.add(inBase, u32.const(12))].get(),
                  f.memory.nodes[u32.add(inBase, u32.const(13))].get(),
                  f.memory.nodes[u32.add(inBase, u32.const(14))].get(),
                  f.memory.nodes[u32.add(inBase, u32.const(15))].get(),
                ]
              )
          );
          x.push(x12, x13, x14, x15);
          // Shift all 32-bit words right by 16 bits starting after w5Hi_32 (22 bytes of adrsC = 5.5 u32s)
          const u32s: Val<'u32'>[] = [w4_32, u32.or(w5Hi_32, u32.shr(x[0], 16))];
          for (let i = 0; i < 11; i++) u32s.push(u32.or(u32.shl(x[i], 16), u32.shr(x[i + 1], 16)));
          // Word 13 (index 13 in u32s, after x[11]): if N==24 (12 words), pad 0x8000 here; else x[11]<<16 | x[12]>>>16
          u32s.push(
            u32.select(
              is32,
              u32.or(u32.shl(x[11], 16), u32.shr(x[12], 16)),
              u32.or(u32.shl(x[11], 16), u32.const(0x8000))
            )
          );
          u32s.push(u32.select(is32, u32.or(u32.shl(x[12], 16), u32.shr(x[13], 16)), u32.const(0)));
          u32s.push(u32.select(is32, u32.or(u32.shl(x[13], 16), u32.shr(x[14], 16)), u32.const(0)));
          u32s.push(u32.select(is32, u32.or(u32.shl(x[14], 16), u32.shr(x[15], 16)), u32.const(0)));
          u32s.push(u32.select(is32, u32.or(u32.shl(x[15], 16), u32.const(0x8000)), u32.const(0)));
          // Now pack u32s[0..17] -> 9 u64 words W[2..10], W[11..14] = 0, W[15] = bitLen64
          for (let i = 0; i < 9; i++) wCols[i].push(pack64(u32s[2 * i], u32s[2 * i + 1]));
          for (let i = 9; i < 13; i++) wCols[i].push(u64.const(BigInt(0)));
          wCols[13].push(bitLen64);
        }
        const W = [w0, w1, ...wCols.map((col) => packLanes(T, lanes, col))];
        const out = sha2Compress(f, 'u64', lanes, 80, SH512, mid, W, f.memory.k512);
        for (let l = 0; l < lanes; l++) {
          const idx = l === 0 ? pos : u32.add(pos, u32.const(l));
          const outBase = u32.mul(idx, nWords);
          const words32: Val<'u32'>[] = [];
          for (let q = 0; q < 4; q++) {
            const v64 = getLane(T, lanes, out[q], l);
            const [lo, hi] = u64.to('u32', v64);
            words32.push(hi, lo);
          }
          f.ifElse(
            srcSel,
            [],
            () => storeWordsBe(f, f.memory.nodes, outBase, words32, N),
            () => storeWordsBe(f, f.memory.nodesOut, outBase, words32, N)
          );
        }
      }
    )

    // Batched WOTSPK leaf compression for SHA-256 (N = 16, wotsLen = 35 -> 560 B = 140 u32 words!)
    .batchFn(
      'wotsPk256',
      { lanes: 4, perThread: 8 },
      ['u32', 'u32'],
      (f, lanes, pos, _perBatch, wotsLen, kpOffset) => {
        const { u32 } = f.types;
        const T: any = f.getType('u32', lanes);
        const inWords = u32.shl(wotsLen, 2); // 35 * 4 = 140
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const a0 = splatLane(T, lanes, rdAddrBe32(0));
        const a1 = splatLane(T, lanes, rdAddrBe32(4));
        const a2 = splatLane(T, lanes, u32.or(u32.shl(addr8[8].get(), 24), u32.const(1 << 16))); // WOTSPK = 1
        const w3Arr: Val<'u32'>[] = [];
        const baseArr: Val<'u32'>[] = [];
        for (let l = 0; l < lanes; l++) {
          const leaf = l === 0 ? pos : u32.add(pos, u32.const(l));
          w3Arr.push(u32.shl(u32.add(leaf, kpOffset), 16));
          baseArr.push(u32.mul(leaf, inWords));
        }
        const a3 = packLanes(T, lanes, w3Arr);
        const Z = T.const(0);
        const rdVec = (wOff: Val<'u32'>) => {
          const cols: Val<'u32'>[] = [];
          for (let l = 0; l < lanes; l++)
            cols.push(f.memory.wotsPkBuf[u32.add(baseArr[l], wOff)].get());
          return packLanes(T, lanes, cols);
        };
        const mid = Array.from({ length: 8 }, (_, i) =>
          splatLane(T, lanes, f.memory.mid256[i].get())
        );
        // Block 0: adrsC (22 B) + first 10.5 words (in[0..10])
        const b0in: any[] = [];
        for (let j = 0; j < 11; j++) b0in.push(rdVec(u32.const(j)));
        const W0: any[] = [a0, a1, a2, a3, Z, T.shr(b0in[0], 16)];
        for (let j = 0; j < 10; j++) W0.push(T.or(T.shl(b0in[j], 16), T.shr(b0in[j + 1], 16)));
        const S0 = sha2Compress(f, 'u32', lanes, 64, SH256, mid, W0, f.memory.k256);

        // 8 full blocks (words 11..138 -> 128 words = 512 B)
        const [S1, lastCarry] = f.doN(
          [S0, T.shl(b0in[10], 16)],
          u32.const(8),
          (blk, curS, carry) => {
            const blkOff = u32.add(u32.const(11), u32.shl(blk, 4));
            const W: any[] = [];
            let c = carry;
            for (let j = 0; j < 16; j++) {
              const v = rdVec(j === 0 ? blkOff : u32.add(blkOff, u32.const(j)));
              W.push(T.or(c, T.shr(v, 16)));
              c = T.shl(v, 16);
            }
            const nextS = sha2Compress(f, 'u32', lanes, 64, SH256, curS, W, f.memory.k256);
            return [nextS, c];
          }
        );

        // Final block: remaining 1 word (in[139]) + 2 carry bytes = 6 bytes + 0x80 + bitLen = (64+22+560)*8 = 5168
        const vLast = rdVec(u32.const(139));
        const Wf: any[] = [
          T.or(lastCarry, T.shr(vLast, 16)),
          T.or(T.shl(vLast, 16), T.const(0x8000)),
        ];
        for (let j = 2; j < 15; j++) Wf.push(Z);
        Wf.push(T.const(5168));
        const Sf = sha2Compress(f, 'u32', lanes, 64, SH256, S1, Wf, f.memory.k256);
        for (let l = 0; l < lanes; l++) {
          const leaf = l === 0 ? pos : u32.add(pos, u32.const(l));
          const outBase = u32.shl(leaf, 2);
          for (let w = 0; w < 4; w++)
            f.memory.nodes[w === 0 ? outBase : u32.add(outBase, u32.const(w))].set(
              getLane(T, lanes, Sf[w], l)
            );
        }
      }
    )

    // Batched WOTSPK leaf compression for SHA-512 (N = 24 -> 306 u32s, or N = 32 -> 536 u32s)
    .batchFn(
      'wotsPk512',
      { lanes: 2, perThread: 8 },
      ['u32', 'u32', 'u32'],
      (f, lanes, pos, _perBatch, wotsLen, N, kpOffset) => {
        const { u32, u64 } = f.types;
        const T: any = f.getType('u64', lanes);
        const nWords = u32.shr(N, 2); // 6 or 8
        const inWords = u32.mul(wotsLen, nWords); // 306 or 536
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const pack64 = (hi: Val<'u32'>, lo: Val<'u32'>) =>
          u64.or(u64.shl(u64.fromN('u32', hi), 32), u64.fromN('u32', lo));

        const w0 = splatLane(T, lanes, pack64(rdAddrBe32(0), rdAddrBe32(4)));
        const a2w = u32.or(u32.shl(addr8[8].get(), 24), u32.const(1 << 16)); // WOTSPK = 1
        const w1Arr: Val<'u64'>[] = [];
        const baseArr: Val<'u32'>[] = [];
        for (let l = 0; l < lanes; l++) {
          const leaf = l === 0 ? pos : u32.add(pos, u32.const(l));
          w1Arr.push(pack64(a2w, u32.shl(u32.add(leaf, kpOffset), 16)));
          baseArr.push(u32.mul(leaf, inWords));
        }
        const w1 = packLanes(T, lanes, w1Arr);
        const mid = Array.from({ length: 8 }, (_, i) =>
          splatLane(T, lanes, f.memory.mid512[i].get())
        );
        const rdLane = (l: number, wOff: Val<'u32'>) =>
          f.memory.wotsPkBuf[u32.add(baseArr[l], wOff)].get();
        const rdTuple = (wOff: Val<'u32'>): Val<'u32'>[] =>
          Array.from({ length: lanes }, (_, l) => rdLane(l, wOff));
        const packTuple64 = (hiT: Val<'u32'>[], loT: Val<'u32'>[]) =>
          packLanes(
            T,
            lanes,
            Array.from({ length: lanes }, (_, l) => pack64(hiT[l], loT[l]))
          );
        const ZT = Array.from({ length: lanes }, () => u32.const(0));
        // Block 0: adrsC (22 B) + 26.5 u32 words (in[0..26])
        const b0in: Val<'u32'>[][] = [];
        for (let j = 0; j < 27; j++) b0in.push(rdTuple(u32.const(j)));
        const u0s: Val<'u32'>[][] = [ZT, b0in[0].map((v) => u32.shr(v, 16))];
        for (let j = 0; j < 26; j++)
          u0s.push(b0in[j].map((v, l) => u32.or(u32.shl(v, 16), u32.shr(b0in[j + 1][l], 16))));
        const W0: any[] = [w0, w1];
        for (let j = 0; j < 14; j++) W0.push(packTuple64(u0s[2 * j], u0s[2 * j + 1]));
        const S0 = sha2Compress(f, 'u64', lanes, 80, SH512, mid, W0, f.memory.k512);

        const fullBlocks = u32.shr(u32.sub(inWords, u32.const(27)), 5);
        const initCarry = b0in[26].map((v) => u32.shl(v, 16));
        const [S1, lastCarry] = f.doN([S0, initCarry], fullBlocks, (blk, curS, carry) => {
          const blkOff = u32.add(u32.const(27), u32.shl(blk, 5));
          const us: Val<'u32'>[][] = [];
          let c = carry as Val<'u32'>[];
          for (let j = 0; j < 32; j++) {
            const v = rdTuple(j === 0 ? blkOff : u32.add(blkOff, u32.const(j)));
            us.push(c.map((cv, l) => u32.or(cv, u32.shr(v[l], 16))));
            c = v.map((vv) => u32.shl(vv, 16));
          }
          const W: any[] = [];
          for (let j = 0; j < 16; j++) W.push(packTuple64(us[2 * j], us[2 * j + 1]));
          const nextS = sha2Compress(f, 'u64', lanes, 80, SH512, curS, W, f.memory.k512);
          return [nextS, c];
        });

        const [Sf] = f.ifElse(
          u32.eq(N, u32.const(24)),
          [S1],
          (curS) => {
            const us: Val<'u32'>[][] = [];
            let c = lastCarry as Val<'u32'>[];
            for (let j = 0; j < 23; j++) {
              const v = rdTuple(u32.const(283 + j));
              us.push(c.map((cv, l) => u32.or(cv, u32.shr(v[l], 16))));
              c = v.map((vv) => u32.shl(vv, 16));
            }
            us.push(c.map((cv) => u32.or(cv, u32.const(0x8000))));
            const W: any[] = [];
            for (let j = 0; j < 12; j++) W.push(packTuple64(us[2 * j], us[2 * j + 1]));
            for (let j = 12; j < 15; j++) W.push(T.const(BigInt(0)));
            W.push(T.const(BigInt(10992)));
            return [sha2Compress(f, 'u64', lanes, 80, SH512, curS, W, f.memory.k512)];
          },
          (curS) => {
            const us: Val<'u32'>[][] = [];
            let c = lastCarry as Val<'u32'>[];
            for (let j = 0; j < 29; j++) {
              const v = rdTuple(u32.const(507 + j));
              us.push(c.map((cv, l) => u32.or(cv, u32.shr(v[l], 16))));
              c = v.map((vv) => u32.shl(vv, 16));
            }
            us.push(c.map((cv) => u32.or(cv, u32.const(0x8000))));
            us.push(ZT, ZT);
            const W1: any[] = [];
            for (let j = 0; j < 16; j++) W1.push(packTuple64(us[2 * j], us[2 * j + 1]));
            const S2 = sha2Compress(f, 'u64', lanes, 80, SH512, curS, W1, f.memory.k512);
            const W2: any[] = [];
            for (let j = 0; j < 15; j++) W2.push(T.const(BigInt(0)));
            W2.push(T.const(BigInt(18352)));
            return [sha2Compress(f, 'u64', lanes, 80, SH512, S2, W2, f.memory.k512)];
          }
        );

        for (let l = 0; l < lanes; l++) {
          const leaf = l === 0 ? pos : u32.add(pos, u32.const(l));
          const outBase = u32.mul(leaf, nWords);
          const words32: Val<'u32'>[] = [];
          for (let q = 0; q < 4; q++) {
            const v64 = getLane(T, lanes, Sf[q], l);
            const [lo, hi] = u64.to('u32', v64);
            words32.push(hi, lo);
          }
          storeWordsBe(f, f.memory.nodes, outBase, words32, N);
        }
      }
    )

    // Batched WOTS+ verification: runs steps `wotsSteps[chain] .. 14` in 4-lane SIMD for `wotsLen` chains!
    // Reads initial values from `wotsSig`, writes verified public keys into `wotsPkBuf`.
    .batchFn(
      'verifyWotsChains',
      { lanes: 4, perThread: 64 },
      ['u32'],
      (f, lanes, pos, _perBatch, N) => {
        const { u32 } = f.types;
        const T: any = f.getType('u32', lanes);
        const nWords = u32.shr(N, 2);
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const a0 = splatLane(T, lanes, rdAddrBe32(0));
        const a1 = splatLane(T, lanes, rdAddrBe32(4));
        const a2 = splatLane(T, lanes, u32.shl(addr8[8].get(), 24)); // WOTS = 0
        const a3 = splatLane(T, lanes, u32.and(rdAddrBe32(12), u32.const(0xffff0000)));
        const mid = Array.from({ length: 8 }, (_, i) =>
          splatLane(T, lanes, f.memory.mid256[i].get())
        );

        const w4Arr: Val<'u32'>[] = [];
        const startArr: Val<'u32'>[] = [];
        const xCols: Val<'u32'>[][] = Array.from({ length: 8 }, () => []);
        let minStart = u32.const(15);
        for (let l = 0; l < lanes; l++) {
          const c = l === 0 ? pos : u32.add(pos, u32.const(l));
          w4Arr.push(u32.shl(c, 16));
          const st = f.memory.wotsSteps[c].get();
          startArr.push(st);
          minStart = u32.min(minStart, st);
          const ws = loadWordsBe(f, f.memory.wotsSig, u32.mul(c, nWords), N);
          for (let w = 0; w < 8; w++) xCols[w].push(ws[w]);
        }
        const w4 = packLanes(T, lanes, w4Arr);
        const startVec = packLanes(T, lanes, startArr);
        const initX = xCols.map((col) => packLanes(T, lanes, col));

        const [, finalX] = f.forLoop(
          [minStart, initX],
          (k) => u32.lt(k, u32.const(15)),
          (k, curX) => [u32.add(k, u32.const(1)), curX],
          (k, curX) => {
            const kVec = splatLane(T, lanes, k);
            const active = T.ge(kVec, startVec);
            const w5Hi = splatLane(T, lanes, u32.shl(k, 16));
            const W = buildBlock256(f, lanes, a0, a1, a2, a3, w4, w5Hi, curX, N);
            const hashed = sha2Compress(f, 'u32', lanes, 64, SH256, mid, W, f.memory.k256);
            const nextX = curX.map((v: any, idx: number) => T.select(active, hashed[idx], v));
            return [k, nextX];
          }
        );

        for (let l = 0; l < lanes; l++) {
          const c = l === 0 ? pos : u32.add(pos, u32.const(l));
          const words = finalX.map((v: any) => getLane(T, lanes, v, l));
          storeWordsBe(f, f.memory.wotsPkBuf, u32.mul(c, nWords), words, N);
        }
      }
    )

    // Fast scalar single-op `thash1` (or `prf` when useSk=1): reads baseAddr + scalarIn (or skSeed) -> scalarOut
    .fn(
      'scalarHash1',
      ['u32', 'u32'],
      'void',
      (f, N, useSk) => {
        const { u32 } = f.types;
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const a0 = rdAddrBe32(0);
        const a1 = rdAddrBe32(4);
        const a2 = rdAddrBe32(8);
        const a3 = rdAddrBe32(12);
        const a4 = rdAddrBe32(16);
        const w5Hi = u32.or(u32.shl(addr8[20].get(), 24), u32.shl(addr8[21].get(), 16));
        const mid = Array.from({ length: 8 }, (_, i) => f.memory.mid256[i].get());
        const xIn = loadWordsBe(f, f.memory.scalarIn, u32.const(0), N);
        const xSk = loadWordsBe(f, f.memory.skSeed, u32.const(0), N);
        const X = xIn.map((v, i) => u32.select(useSk, xSk[i], v));
        const W = buildBlock256(f, 1, a0, a1, a2, a3, a4, w5Hi, X, N);
        const out = sha2Compress(f, 'u32', 1, 64, SH256, mid, W, f.memory.k256);
        storeWordsBe(f, f.memory.scalarOut, u32.const(0), out, N);
      },
      { export: true }
    )

    // Fast scalar `computeRoot`: computes Merkle root from leaf in `scalarIn[0..N-1]` + `authPath[0..treeHeight*N-1]` -> `scalarOut`
    .fn(
      'computeRoot',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, N, useSha512, addrType, leafIdxInit, idxOffsetInit, treeHeight) => {
        const { u32, u64 } = f.types;
        const nWords = u32.shr(N, 2);
        const addr8 = f.memory.baseAddr.as8();
        const rdAddrBe32 = (off: number) =>
          u32.or(
            u32.shl(addr8[off].get(), 24),
            u32.shl(addr8[off + 1].get(), 16),
            u32.shl(addr8[off + 2].get(), 8),
            addr8[off + 3].get()
          );
        const a0 = rdAddrBe32(0);
        const a1 = rdAddrBe32(4);
        const a2 = u32.or(u32.shl(addr8[8].get(), 24), u32.shl(addrType, 16));
        const a3 = u32.select(
          u32.eq(addrType, u32.const(3)),
          u32.and(rdAddrBe32(12), u32.const(0xffff0000)),
          u32.const(0)
        );
        const mid256 = Array.from({ length: 8 }, (_, i) => f.memory.mid256[i].get());
        const mid512 = Array.from({ length: 8 }, (_, i) => f.memory.mid512[i].get());
        const initCur = loadWordsBe(f, f.memory.scalarIn, u32.const(0), N);
        const pack64 = (hi: Val<'u32'>, lo: Val<'u32'>) =>
          u64.or(u64.shl(u64.fromN('u32', hi), 32), u64.fromN('u32', lo));

        const [rootWords] = f.doN(
          [initCur, leafIdxInit, idxOffsetInit],
          treeHeight,
          (h, cur, leafIdx, idxOff) => {
            const auth = loadWordsBe(f, f.memory.authPath, u32.mul(h, nWords), N);
            const isOdd = u32.and(leafIdx, u32.const(1));
            const left = cur.map((v: Val<'u32'>, i: number) => u32.select(isOdd, auth[i], v));
            const right = cur.map((v: Val<'u32'>, i: number) => u32.select(isOdd, v, auth[i]));
            const nextLeaf = u32.shr(leafIdx, 1);
            const nextOff = u32.shr(idxOff, 1);
            const treeIdx = u32.add(nextLeaf, nextOff);
            const w4 = u32.or(u32.shl(u32.add(h, u32.const(1)), 16), u32.shr(treeIdx, 16));
            const w5Hi = u32.shl(treeIdx, 16);
            const [nextCur] = f.ifElse(
              useSha512,
              [cur],
              () => {
                // SHA-512 single-block (N = 24 or 32)
                const is32 = u32.eq(N, u32.const(32));
                const x: Val<'u32'>[] = [];
                // left has 6 (N=24) or 8 (N=32) words, followed immediately by right!
                for (let i = 0; i < 6; i++) x.push(left[i]);
                x.push(u32.select(is32, left[6], right[0]));
                x.push(u32.select(is32, left[7], right[1]));
                x.push(u32.select(is32, right[0], right[2]));
                x.push(u32.select(is32, right[1], right[3]));
                x.push(u32.select(is32, right[2], right[4]));
                x.push(u32.select(is32, right[3], right[5]));
                x.push(u32.select(is32, right[4], u32.const(0)));
                x.push(u32.select(is32, right[5], u32.const(0)));
                x.push(u32.select(is32, right[6], u32.const(0)));
                x.push(u32.select(is32, right[7], u32.const(0)));
                const u32s: Val<'u32'>[] = [w4, u32.or(w5Hi, u32.shr(x[0], 16))];
                for (let i = 0; i < 11; i++)
                  u32s.push(u32.or(u32.shl(x[i], 16), u32.shr(x[i + 1], 16)));
                u32s.push(
                  u32.select(
                    is32,
                    u32.or(u32.shl(x[11], 16), u32.shr(x[12], 16)),
                    u32.or(u32.shl(x[11], 16), u32.const(0x8000))
                  )
                );
                u32s.push(
                  u32.select(is32, u32.or(u32.shl(x[12], 16), u32.shr(x[13], 16)), u32.const(0))
                );
                u32s.push(
                  u32.select(is32, u32.or(u32.shl(x[13], 16), u32.shr(x[14], 16)), u32.const(0))
                );
                u32s.push(
                  u32.select(is32, u32.or(u32.shl(x[14], 16), u32.shr(x[15], 16)), u32.const(0))
                );
                u32s.push(
                  u32.select(is32, u32.or(u32.shl(x[15], 16), u32.const(0x8000)), u32.const(0))
                );
                const W: Val<'u64'>[] = [pack64(a0, a1), pack64(a2, a3)];
                for (let i = 0; i < 9; i++) W.push(pack64(u32s[2 * i], u32s[2 * i + 1]));
                for (let i = 11; i < 15; i++) W.push(u64.const(BigInt(0)));
                W.push(u64.fromN('u32', u32.shl(u32.add(u32.const(150), u32.shl(N, 1)), 3)));
                const out64 = sha2Compress(f, 'u64', 1, 80, SH512, mid512, W, f.memory.k512);
                const out32: Val<'u32'>[] = [];
                for (let q = 0; q < 4; q++) {
                  const [lo, hi] = u64.to('u32', out64[q]);
                  out32.push(hi, lo);
                }
                return [out32];
              },
              () => {
                // SHA-256 single-block (N = 16 -> 4 words left + 4 words right)
                const pair = [
                  left[0],
                  left[1],
                  left[2],
                  left[3],
                  right[0],
                  right[1],
                  right[2],
                  right[3],
                ];
                const W = buildBlock256(f, 1, a0, a1, a2, a3, w4, w5Hi, pair, u32.const(32));
                const out = sha2Compress(f, 'u32', 1, 64, SH256, mid256, W, f.memory.k256);
                return [out];
              }
            );
            return [nextCur, nextLeaf, nextOff];
          }
        );
        storeWordsBe(f, f.memory.scalarOut, u32.const(0), rootWords, N);
      },
      { export: true }
    )

    .fn(
      'wipe',
      [],
      'void',
      (f) => {
        f.memory.mid256.as8().zero();
        f.memory.mid512.as8().zero();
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
