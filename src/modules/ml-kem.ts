import { Module, array, type Scope, type Val } from '@awasm/compiler/module.js';
import { KECCAK_RC, keccakF1, keccakF2 } from './keccak.ts';

const N = 256;
const Q = 3329;
const Q_HALF = 1664;
const F = 3303;
const ROOT_OF_UNITY = 17;
const QINV = -3327;
const F_MONT = 512;

const int16 = (x: number) => (x << 16) >> 16;
const cmodQ = (x: number): number => {
  const r = ((x % Q) + Q) % Q;
  return r > Q_HALF ? r - Q : r;
};

// Precompute all NTT / Montgomery tables at compile time.
const TABLES = (() => {
  const pows = new Uint16Array(128);
  for (let i = 0, p = 1; i < 128; i++, p = (p * ROOT_OF_UNITY) % Q) pows[i] = p;
  const zetas = new Int16Array(128);
  let z1 = 0;
  for (let i = 0; i < 128; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 7; b++, x >>= 1) brv = (brv << 1) | (x & 1);
    const z = pows[brv];
    if (i === 1) z1 = z;
    zetas[i] = cmodQ(z * 65536);
  }
  const zetasQinv = new Int16Array(128);
  for (let i = 0; i < 128; i++) zetasQinv[i] = int16(zetas[i] * QINV);

  const zLen4 = new Int16Array(128);
  const zLen4Qinv = new Int16Array(128);
  for (let b = 0; b < 16; b++) {
    const za = zetas[32 + 2 * b];
    const zb = zetas[32 + 2 * b + 1];
    for (let k = 0; k < 4; k++) {
      zLen4[b * 8 + k] = za;
      zLen4Qinv[b * 8 + k] = int16(za * QINV);
      zLen4[b * 8 + 4 + k] = zb;
      zLen4Qinv[b * 8 + 4 + k] = int16(zb * QINV);
    }
  }

  const zLen2 = new Int16Array(128);
  const zLen2Qinv = new Int16Array(128);
  for (let b = 0; b < 16; b++) {
    for (let g = 0; g < 4; g++) {
      const z = zetas[64 + 4 * b + g];
      const zq = int16(z * QINV);
      zLen2[b * 8 + g * 2] = z;
      zLen2[b * 8 + g * 2 + 1] = z;
      zLen2Qinv[b * 8 + g * 2] = zq;
      zLen2Qinv[b * 8 + g * 2 + 1] = zq;
    }
  }

  const izLen2 = new Int16Array(128);
  const izLen2Qinv = new Int16Array(128);
  for (let b = 0; b < 16; b++) {
    for (let g = 0; g < 4; g++) {
      const z = zetas[127 - (4 * b + g)];
      const zq = int16(z * QINV);
      izLen2[b * 8 + g * 2] = z;
      izLen2[b * 8 + g * 2 + 1] = z;
      izLen2Qinv[b * 8 + g * 2] = zq;
      izLen2Qinv[b * 8 + g * 2 + 1] = zq;
    }
  }

  const izLen4 = new Int16Array(128);
  const izLen4Qinv = new Int16Array(128);
  for (let b = 0; b < 16; b++) {
    const za = zetas[63 - 2 * b];
    const zb = zetas[62 - 2 * b];
    for (let k = 0; k < 4; k++) {
      izLen4[b * 8 + k] = za;
      izLen4Qinv[b * 8 + k] = int16(za * QINV);
      izLen4[b * 8 + 4 + k] = zb;
      izLen4Qinv[b * 8 + 4 + k] = int16(zb * QINV);
    }
  }

  const gammas = new Int16Array(128);
  const gammasQinv = new Int16Array(128);
  for (let i = 0; i < 128; i++) {
    const zm = zetas[64 + (i >> 1)];
    const g = i & 1 ? -zm : zm;
    gammas[i] = g;
    gammasQinv[i] = int16(g * QINV);
  }

  const z1fMont = cmodQ(z1 * F * 65536);
  const rcBytes = new Uint8Array(KECCAK_RC.length * 8);
  const rcView = new DataView(rcBytes.buffer);
  for (let i = 0; i < KECCAK_RC.length; i++) rcView.setBigUint64(i * 8, KECCAK_RC[i], true);
  const toBytes = (a: Int16Array): Uint8Array => {
    const out = new Uint8Array(a.length * 2);
    const dv = new DataView(out.buffer);
    for (let i = 0; i < a.length; i++) dv.setInt16(i * 2, a[i], true);
    return out;
  };

  return {
    rcBytes,
    zetas: toBytes(zetas),
    zetasQinv: toBytes(zetasQinv),
    zLen4: toBytes(zLen4),
    zLen4Qinv: toBytes(zLen4Qinv),
    zLen2: toBytes(zLen2),
    zLen2Qinv: toBytes(zLen2Qinv),
    izLen2: toBytes(izLen2),
    izLen2Qinv: toBytes(izLen2Qinv),
    izLen4: toBytes(izLen4),
    izLen4Qinv: toBytes(izLen4Qinv),
    gammas: toBytes(gammas),
    gammasQinv: toBytes(gammasQinv),
    z1fMont,
    z1fMontQinv: int16(z1fMont * QINV),
    fMontQinv: int16(F_MONT * QINV),
  };
})();

const Q_MASK_64 = BigInt('0x8000000000000000');
const SHA3_PAD_64 = BigInt('0x8000000000000006');

function montMul8Scalar(
  f: Scope<any, any>,
  a: Val<'i16x8'>,
  z32: Val<'i32x4'>,
  zQinv16: Val<'i16x8'>
): Val<'i16x8'> {
  const { i16x8, i32x4 } = f.types;
  const Q32 = i32x4.const(Q);
  const m16 = i16x8.mul(a, zQinv16);
  const [aLo, aHi] = i16x8.to('i32x4', a);
  const [mLo, mHi] = i16x8.to('i32x4', m16);
  const dLo = i32x4.sub(i32x4.mul(aLo, z32), i32x4.mul(mLo, Q32));
  const dHi = i32x4.sub(i32x4.mul(aHi, z32), i32x4.mul(mHi, Q32));
  return i16x8.shuffleLanes(
    i16x8.fromN('i32x4', dLo),
    i16x8.fromN('i32x4', dHi),
    [1, 3, 5, 7, 9, 11, 13, 15]
  );
}

function montMul8Vec(
  f: Scope<any, any>,
  a: Val<'i16x8'>,
  z16: Val<'i16x8'>,
  zQinv16: Val<'i16x8'>
): Val<'i16x8'> {
  const { i16x8, i32x4 } = f.types;
  const Q32 = i32x4.const(Q);
  const m16 = i16x8.mul(a, zQinv16);
  const [aLo, aHi] = i16x8.to('i32x4', a);
  const [zLo, zHi] = i16x8.to('i32x4', z16);
  const [mLo, mHi] = i16x8.to('i32x4', m16);
  const dLo = i32x4.sub(i32x4.mul(aLo, zLo), i32x4.mul(mLo, Q32));
  const dHi = i32x4.sub(i32x4.mul(aHi, zHi), i32x4.mul(mHi, Q32));
  return i16x8.shuffleLanes(
    i16x8.fromN('i32x4', dLo),
    i16x8.fromN('i32x4', dHi),
    [1, 3, 5, 7, 9, 11, 13, 15]
  );
}

function barrett16(f: Scope<any, any>, v: Val<'i16x8'>): Val<'i16x8'> {
  const { i16x8, i32x4 } = f.types;
  const V = i32x4.const(20159);
  const HALF = i32x4.const(33554432);
  const Q32 = i32x4.const(Q);
  const [lo, hi] = i16x8.to('i32x4', v);
  const qLo = i32x4.shr(i32x4.add(i32x4.mul(lo, V), HALF), 26);
  const rLo = i32x4.sub(lo, i32x4.mul(qLo, Q32));
  const qHi = i32x4.shr(i32x4.add(i32x4.mul(hi, V), HALF), 26);
  const rHi = i32x4.sub(hi, i32x4.mul(qHi, Q32));
  return i16x8.shuffleLanes(
    i16x8.fromN('i32x4', rLo),
    i16x8.fromN('i32x4', rHi),
    [0, 2, 4, 6, 8, 10, 12, 14]
  );
}

function barrettCanon8(f: Scope<any, any>, v: Val<'i16x8'>): Val<'i16x8'> {
  const { i16x8 } = f.types;
  const r = barrett16(f, v);
  return i16x8.add(r, i16x8.and(i16x8.shr(r, 15), i16x8.const(Q)));
}

function barrettLarge4(f: Scope<any, any>, v: Val<'i32x4'>): Val<'i32x4'> {
  const { i32x4 } = f.types;
  const V = i32x4.const(20159);
  const Q32 = i32x4.const(Q);
  const q1 = i32x4.shr(i32x4.add(i32x4.mul(i32x4.shr(v, 14), V), i32x4.const(2048)), 12);
  const r1 = i32x4.sub(v, i32x4.mul(q1, Q32));
  const q2 = i32x4.shr(i32x4.add(i32x4.mul(r1, V), i32x4.const(33554432)), 26);
  return i32x4.sub(r1, i32x4.mul(q2, Q32));
}

export function genMlKem() {
  // Polys pool layout (32 i16x8 vectors per poly = 512 bytes):
  //   0..15 : A (up to 4x4)
  //  16..19 : tHat (up to 4)
  //  20..28 : vec (sAndE or rAndE, up to 9)
  //  29     : tmp
  //  30     : tmp2
  //  31     : tmp3
  const POLY_A = 0;
  const POLY_THAT = 16;
  const POLY_VEC = 20;
  const POLY_TMP = 29;
  const POLY_TMP2 = 30;
  const POLY_TMP3 = 31;

  const mod = new Module('ml_kem')
    // Read-only precomputed tables (never wiped)
    .mem('rc', array('u64', {}, 24), TABLES.rcBytes)
    .mem('zetas', array('i16', {}, 128), TABLES.zetas)
    .mem('zetasQinv', array('i16', {}, 128), TABLES.zetasQinv)
    .mem('zLen4', array('i16x8', {}, 16), TABLES.zLen4)
    .mem('zLen4Qinv', array('i16x8', {}, 16), TABLES.zLen4Qinv)
    .mem('zLen2', array('i16x8', {}, 16), TABLES.zLen2)
    .mem('zLen2Qinv', array('i16x8', {}, 16), TABLES.zLen2Qinv)
    .mem('izLen2', array('i16x8', {}, 16), TABLES.izLen2)
    .mem('izLen2Qinv', array('i16x8', {}, 16), TABLES.izLen2Qinv)
    .mem('izLen4', array('i16x8', {}, 16), TABLES.izLen4)
    .mem('izLen4Qinv', array('i16x8', {}, 16), TABLES.izLen4Qinv)
    .mem('gammas', array('i16x8', {}, 16), TABLES.gammas)
    .mem('gammasQinv', array('i16x8', {}, 16), TABLES.gammasQinv)
    // Working & I/O segments (all wiped by wipe())
    .mem('polys', array('i16x8', {}, 32, 32)) // 16 KiB
    .mem('vecG', array('i32x4', {}, 4, 32)) // 2 KiB (precomputed mont(b1 * gamma) as i32)
    .mem('kState1', array('u64', {}, 25))
    .mem('kState2', array('u64x2', {}, 25))
    .mem('kBuf0', array('u64', {}, 24)) // 192 B
    .mem('kBuf1', array('u64', {}, 24)) // 192 B
    .mem('seed', array('u64', {}, 8)) // 64 B
    .mem('msg', array('u64', {}, 4)) // 32 B
    .mem('kr', array('u64', {}, 8)) // 64 B
    .mem('pkHash', array('u64', {}, 4)) // 32 B
    .mem('ss', array('u64', {}, 4)) // 32 B
    .mem('ssBar', array('u64', {}, 4)) // 32 B
    .mem('pk', array('u8', {}, 1568))
    .mem('sk', array('u8', {}, 3168))
    .mem('ct', array('u8', {}, 1568))
    .mem('ct2', array('u8', {}, 1568))

    // ---- Internal Keccak wrappers ----
    .fn('_keccakF1', [], 'void', (f) => {
      const st = f.memory.kState1;
      st.set(keccakF1(f, st.get(), f.memory.rc));
    })
    .fn('_keccakF2', [], 'void', (f) => {
      const st = f.memory.kState2;
      st.set(keccakF2(f, st.get(), f.memory.rc));
    })

    // ---- SHA3-256(pk[0..pkLen]) -> pkHash[0..3] (rate 136 = 17 u64s, suffix 0x06) ----
    .fn('_hashPk', ['u32'], 'void', (f, pkLen) => {
      const { u32, u64 } = f.types;
      const st = f.memory.kState1;
      const st8 = st.as8();
      const pk8 = f.memory.pk.as8();
      st8.zero();
      const [pos] = f.doWhile(
        [u32.const(0)],
        (p) => u32.le(u32.add(p, u32.const(136)), pkLen),
        (p) => {
          f.doN([], u32.const(17), (w) => {
            const off = u32.add(p, u32.shl(w, 3));
            const lo = pk8[off].read('u32', 32);
            const hi = pk8[u32.add(off, u32.const(4))].read('u32', 32);
            st[w].mut.xor(u64.fromN('u32', [lo, hi]));
            return [];
          });
          f.functions._keccakF1.call();
          return [u32.add(p, u32.const(136))];
        }
      );
      const rem = u32.sub(pkLen, pos);
      f.doN([], rem, (i) => {
        st8[i].mut.xor(pk8[u32.add(pos, i)].get());
        return [];
      });
      st8[rem].mut.xor(u32.const(0x06));
      st8[135].mut.xor(u32.const(0x80));
      f.functions._keccakF1.call();
      for (let i = 0; i < 4; i++) f.memory.pkHash[i].set(st[i].get());
    })

    // ---- SHAKE256(sk[zOff..zOff+32] || ct[0..ctLen]) -> ssBar[0..3] ----
    .fn('_hashJ', ['u32', 'u32'], 'void', (f, zOff, ctLen) => {
      const { u32 } = f.types;
      const st = f.memory.kState1;
      const st8 = st.as8();
      const sk8 = f.memory.sk.as8();
      const ct8 = f.memory.ct.as8();
      st8.zero();
      // First 32 bytes from sk[zOff..zOff+32]
      f.doN([], u32.const(32), (i) => {
        st8[i].mut.xor(sk8[u32.add(zOff, i)].get());
        return [];
      });
      // Next 104 bytes from ct[0..104] to complete block 0 (136 bytes)
      f.doN([], u32.const(104), (i) => {
        st8[u32.add(u32.const(32), i)].mut.xor(ct8[i].get());
        return [];
      });
      f.functions._keccakF1.call();
      const [pos] = f.doWhile(
        [u32.const(104)],
        (p) => u32.le(u32.add(p, u32.const(136)), ctLen),
        (p) => {
          f.doN([], u32.const(136), (i) => {
            st8[i].mut.xor(ct8[u32.add(p, i)].get());
            return [];
          });
          f.functions._keccakF1.call();
          return [u32.add(p, u32.const(136))];
        }
      );
      const rem = u32.sub(ctLen, pos);
      f.doN([], rem, (i) => {
        st8[i].mut.xor(ct8[u32.add(pos, i)].get());
        return [];
      });
      st8[rem].mut.xor(u32.const(0x1f));
      st8[135].mut.xor(u32.const(0x80));
      f.functions._keccakF1.call();
      for (let i = 0; i < 4; i++) f.memory.ssBar[i].set(st[i].get());
    })

    // ---- G(seed[0..3] || k) = SHA3-512(33 B) -> kr[0..7] (rho || sigma) ----
    .fn('_hashG33', ['u32'], 'void', (f, k) => {
      const { u64 } = f.types;
      const st = f.memory.kState1;
      for (let i = 0; i < 4; i++) st[i].set(f.memory.seed[i].get());
      st[4].set(u64.or(u64.fromN('u32', k), u64.const(BigInt(0x0600))));
      for (let i = 5; i < 25; i++) st[i].set(u64.const(i === 8 ? Q_MASK_64 : BigInt(0)));
      f.functions._keccakF1.call();
      for (let i = 0; i < 8; i++) f.memory.kr[i].set(st[i].get());
    })

    // ---- G(msg[0..3] || pkHash[0..3]) = SHA3-512(64 B) -> kr[0..7] ----
    .fn('_hashG64', [], 'void', (f) => {
      const { u64 } = f.types;
      const st = f.memory.kState1;
      for (let i = 0; i < 4; i++) st[i].set(f.memory.msg[i].get());
      for (let i = 0; i < 4; i++) st[4 + i].set(f.memory.pkHash[i].get());
      st[8].set(u64.const(SHA3_PAD_64));
      for (let i = 9; i < 25; i++) st[i].set(u64.const(BigInt(0)));
      f.functions._keccakF1.call();
      for (let i = 0; i < 8; i++) f.memory.kr[i].set(st[i].get());
    })

    // ---- Parse 168-byte SHAKE128 block from kBuf (bufSel: 0 or 1) into polys[pIdx] ----
    .fn('_parseSampleNTT', ['u32', 'u32', 'u32'], 'u32', (f, bufSel, pIdx, jInit) => {
      const { u32 } = f.types;
      const out16 = f.memory.polys[pIdx].as16('u32');
      const b0Arr = f.memory.kBuf0.as8();
      const b1Arr = f.memory.kBuf1.as8();
      const [jOut] = f.forLoop(
        [jInit, u32.const(0)],
        (j, i) => u32.and(u32.lt(i, u32.const(168)), u32.lt(j, u32.const(N))),
        (j, i) => [j, u32.add(i, u32.const(3))],
        (j, i) => {
          const b0 = u32.select(bufSel, b1Arr[i].get(), b0Arr[i].get());
          const b1 = u32.select(
            bufSel,
            b1Arr[u32.add(i, u32.const(1))].get(),
            b0Arr[u32.add(i, u32.const(1))].get()
          );
          const b2 = u32.select(
            bufSel,
            b1Arr[u32.add(i, u32.const(2))].get(),
            b0Arr[u32.add(i, u32.const(2))].get()
          );
          const d1 = u32.or(b0, u32.shl(u32.and(b1, u32.const(0x0f)), 8));
          const d2 = u32.or(u32.shr(b1, 4), u32.shl(b2, 4));
          const [j1] = f.ifElse(u32.lt(d1, u32.const(Q)), [j], (jj) => {
            out16[jj].set(d1);
            return [u32.add(jj, u32.const(1))];
          });
          const [j2] = f.ifElse(
            u32.and(u32.lt(d2, u32.const(Q)), u32.lt(j1, u32.const(N))),
            [j1],
            (jj) => {
              out16[jj].set(d2);
              return [u32.add(jj, u32.const(1))];
            }
          );
          return [j2, i];
        }
      );
      return jOut;
    })

    // ---- 2-lane SIMD SampleNTT: samples polys[p0] (x0,y0) and polys[p1] (x1,y1) from kr[0..3] (rho) ----
    .fn(
      '_sampleNTTPair',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, p0, x0, y0, p1, x1, y1) => {
        const { u32, u64, u64x2 } = f.types;
        const st = f.memory.kState2;
        for (let i = 0; i < 4; i++) st[i].set(u64x2.splat(f.memory.kr[i].get()));
        const w4a = u64.fromN('u32', u32.or(x0, u32.shl(y0, 8), u32.const(0x1f0000)));
        const w4b = u64.fromN('u32', u32.or(x1, u32.shl(y1, 8), u32.const(0x1f0000)));
        st[4].set(u64x2.fromN('u64', [w4a, w4b]));
        const Z2 = u64x2.const(BigInt(0));
        for (let i = 5; i < 25; i++) st[i].set(i === 20 ? u64x2.const(Q_MASK_64) : Z2);
        f.doWhile(
          [u32.const(0), u32.const(0)],
          (j0, j1) => u32.or(u32.lt(j0, u32.const(N)), u32.lt(j1, u32.const(N))),
          (j0, j1) => {
            f.functions._keccakF2.call();
            for (let w = 0; w < 21; w++) {
              const v = st[w].get();
              f.memory.kBuf0[w].set(u64x2.extractLane(v, 0));
              f.memory.kBuf1[w].set(u64x2.extractLane(v, 1));
            }
            const [nj0] = f.ifElse(u32.lt(j0, u32.const(N)), [j0], (jj) =>
              f.functions._parseSampleNTT.call(u32.const(0), p0, jj)
            );
            const [nj1] = f.ifElse(u32.lt(j1, u32.const(N)), [j1], (jj) =>
              f.functions._parseSampleNTT.call(u32.const(1), p1, jj)
            );
            return [nj0, nj1];
          }
        );
      }
    )

    // ---- 1-lane SampleNTT: samples polys[p0] (x0,y0) from kr[0..3] (rho) ----
    .fn('_sampleNTT1', ['u32', 'u32', 'u32'], 'void', (f, p0, x0, y0) => {
      const { u32, u64 } = f.types;
      const st = f.memory.kState1;
      for (let i = 0; i < 4; i++) st[i].set(f.memory.kr[i].get());
      st[4].set(u64.fromN('u32', u32.or(x0, u32.shl(y0, 8), u32.const(0x1f0000))));
      for (let i = 5; i < 25; i++) st[i].set(u64.const(i === 20 ? Q_MASK_64 : BigInt(0)));
      f.doWhile(
        [u32.const(0)],
        (j0) => u32.lt(j0, u32.const(N)),
        (j0) => {
          f.functions._keccakF1.call();
          for (let w = 0; w < 21; w++) f.memory.kBuf0[w].set(st[w].get());
          return f.functions._parseSampleNTT.call(u32.const(0), p0, j0);
        }
      );
    })

    // ---- Expand matrix A[0..K*K-1] from kr[0..3] (rho). transpose=0: (j,i), transpose=1: (i,j) ----
    .fn('_expandA', ['u32', 'u32'], 'void', (f, K, transpose) => {
      const { u32 } = f.types;
      const kk = u32.mul(K, K);
      const pairs = u32.shr(kk, 1);
      f.doN([], pairs, (p) => {
        const idx0 = u32.shl(p, 1);
        const idx1 = u32.add(idx0, u32.const(1));
        const r0 = u32.div(idx0, K);
        const c0 = u32.rem(idx0, K);
        const r1 = u32.div(idx1, K);
        const c1 = u32.rem(idx1, K);
        const x0 = u32.select(transpose, r0, c0);
        const y0 = u32.select(transpose, c0, r0);
        const x1 = u32.select(transpose, r1, c1);
        const y1 = u32.select(transpose, c1, r1);
        f.functions._sampleNTTPair.call(idx0, x0, y0, idx1, x1, y1);
        return [];
      });
      f.ifElse(u32.and(kk, u32.const(1)), [], () => {
        const idx = u32.sub(kk, u32.const(1));
        const r = u32.div(idx, K);
        const c = u32.rem(idx, K);
        const x = u32.select(transpose, r, c);
        const y = u32.select(transpose, c, r);
        f.functions._sampleNTT1.call(idx, x, y);
      });
    })

    // ---- CBD2 from kBuf (bufSel: 0 or 1) -> polys[pIdx] (signed i16 in [-2, 2]) ----
    .fn('_cbd2', ['u32', 'u32'], 'void', (f, bufSel, pIdx) => {
      const { u32, i32 } = f.types;
      const out16 = f.memory.polys[pIdx].as16('i32');
      const b0 = f.memory.kBuf0.as32('u32');
      const b1 = f.memory.kBuf1.as32('u32');
      f.doN([], u32.const(32), (i) => {
        const t = u32.select(bufSel, b1[i].get(), b0[i].get());
        const d = u32.add(
          u32.and(t, u32.const(0x55555555)),
          u32.and(u32.shr(t, 1), u32.const(0x55555555))
        );
        const base = u32.shl(i, 3);
        for (let k = 0; k < 8; k++) {
          const sh = k * 4;
          const a = i32.fromN('u32', u32.and(sh === 0 ? d : u32.shr(d, sh), u32.const(3)));
          const b = i32.fromN('u32', u32.and(u32.shr(d, sh + 2), u32.const(3)));
          out16[k === 0 ? base : u32.add(base, u32.const(k))].set(i32.sub(a, b));
        }
        return [];
      });
    })

    // ---- CBD3 from kBuf (bufSel: 0 or 1) -> polys[pIdx] (signed i16 in [-3, 3]) ----
    .fn('_cbd3', ['u32', 'u32'], 'void', (f, bufSel, pIdx) => {
      const { u32, i32 } = f.types;
      const out16 = f.memory.polys[pIdx].as16('i32');
      const b0Arr = f.memory.kBuf0.as8();
      const b1Arr = f.memory.kBuf1.as8();
      f.doN([], u32.const(64), (i) => {
        const o = u32.mul(i, u32.const(3));
        const x0 = u32.select(bufSel, b1Arr[o].get(), b0Arr[o].get());
        const x1 = u32.select(
          bufSel,
          b1Arr[u32.add(o, u32.const(1))].get(),
          b0Arr[u32.add(o, u32.const(1))].get()
        );
        const x2 = u32.select(
          bufSel,
          b1Arr[u32.add(o, u32.const(2))].get(),
          b0Arr[u32.add(o, u32.const(2))].get()
        );
        const t = u32.or(x0, u32.shl(x1, 8), u32.shl(x2, 16));
        const d = u32.add(
          u32.and(t, u32.const(0x00249249)),
          u32.and(u32.shr(t, 1), u32.const(0x00249249)),
          u32.and(u32.shr(t, 2), u32.const(0x00249249))
        );
        const base = u32.shl(i, 2);
        for (let k = 0; k < 4; k++) {
          const sh = k * 6;
          const a = i32.fromN('u32', u32.and(sh === 0 ? d : u32.shr(d, sh), u32.const(7)));
          const b = i32.fromN('u32', u32.and(u32.shr(d, sh + 3), u32.const(7)));
          out16[k === 0 ? base : u32.add(base, u32.const(k))].set(i32.sub(a, b));
        }
        return [];
      });
    })

    // ---- 2-lane SIMD PRF_eta(kr[4..7], n0/n1) + CBD into polys[p0], polys[p1] ----
    .fn('_sampleCBDPair', ['u32', 'u32', 'u32', 'u32', 'u32'], 'void', (f, p0, n0, p1, n1, eta) => {
      const { u32, u64, u64x2 } = f.types;
      const st = f.memory.kState2;
      for (let i = 0; i < 4; i++) st[i].set(u64x2.splat(f.memory.kr[4 + i].get()));
      const w4a = u64.fromN('u32', u32.or(n0, u32.const(0x1f00)));
      const w4b = u64.fromN('u32', u32.or(n1, u32.const(0x1f00)));
      st[4].set(u64x2.fromN('u64', [w4a, w4b]));
      const Z2 = u64x2.const(BigInt(0));
      for (let i = 5; i < 25; i++) st[i].set(i === 16 ? u64x2.const(Q_MASK_64) : Z2);
      f.functions._keccakF2.call();
      for (let w = 0; w < 17; w++) {
        const v = st[w].get();
        f.memory.kBuf0[w].set(u64x2.extractLane(v, 0));
        f.memory.kBuf1[w].set(u64x2.extractLane(v, 1));
      }
      f.ifElse(
        u32.eq(eta, u32.const(2)),
        [],
        () => {
          f.functions._cbd2.call(u32.const(0), p0);
          f.functions._cbd2.call(u32.const(1), p1);
        },
        () => {
          f.functions._keccakF2.call();
          for (let w = 0; w < 7; w++) {
            const v = st[w].get();
            f.memory.kBuf0[17 + w].set(u64x2.extractLane(v, 0));
            f.memory.kBuf1[17 + w].set(u64x2.extractLane(v, 1));
          }
          f.functions._cbd3.call(u32.const(0), p0);
          f.functions._cbd3.call(u32.const(1), p1);
        }
      );
    })

    // ---- 1-lane PRF_eta(kr[4..7], n0) + CBD2 into polys[p0] ----
    .fn('_sampleCBD2Single', ['u32', 'u32'], 'void', (f, p0, n0) => {
      const { u32, u64 } = f.types;
      const st = f.memory.kState1;
      for (let i = 0; i < 4; i++) st[i].set(f.memory.kr[4 + i].get());
      st[4].set(u64.fromN('u32', u32.or(n0, u32.const(0x1f00))));
      for (let i = 5; i < 25; i++) st[i].set(u64.const(i === 16 ? Q_MASK_64 : BigInt(0)));
      f.functions._keccakF1.call();
      for (let w = 0; w < 16; w++) f.memory.kBuf0[w].set(st[w].get());
      f.functions._cbd2.call(u32.const(0), p0);
    })

    // ---- i16x8 SIMD Forward NTT on polys[pIdx] ----
    .fn('_nttForward', ['u32'], 'void', (f, pIdx) => {
      const { u32, i16x8, i32x4 } = f.types;
      const poly = f.memory.polys[pIdx];
      const zetas16 = f.memory.zetas.as16('i32');
      const zq = f.memory.zetasQinv;
      // Stages 1..5: lenVec = 16, 8, 4, 2, 1 (len = 128, 64, 32, 16, 8)
      f.forLoop(
        [u32.const(16), u32.const(1)],
        (lenVec) => u32.ge(lenVec, u32.const(1)),
        (lenVec, k) => [u32.shr(lenVec, 1), k],
        (lenVec, kInit) => {
          const step = u32.shl(lenVec, 1);
          const [, kNext] = f.forLoop(
            [u32.const(0), kInit],
            (start) => u32.lt(start, u32.const(32)),
            (start, k) => [u32.add(start, step), u32.add(k, u32.const(1))],
            (start, k) => {
              const z32 = i32x4.splat(zetas16[k].get());
              const zqV = i16x8.splat(zq[k].get());
              f.doN([], lenVec, (j) => {
                const i0 = u32.add(start, j);
                const i1 = u32.add(i0, lenVec);
                const x0 = poly[i0].get();
                const x1 = poly[i1].get();
                const t = montMul8Scalar(f, x1, z32, zqV);
                poly[i0].set(i16x8.add(x0, t));
                poly[i1].set(i16x8.sub(x0, t));
                return [];
              });
              return [start, k];
            }
          );
          return [lenVec, kNext];
        }
      );
      // Fused Stage 6 (len = 4) + Stage 7 (len = 2) on pairs of vectors
      f.doN([], u32.const(16), (b) => {
        const idx0 = u32.shl(b, 1);
        const idx1 = u32.add(idx0, u32.const(1));
        let v0 = poly[idx0].get();
        let v1 = poly[idx1].get();
        // Stage 6: len = 4
        {
          const lo = i16x8.shuffleLanes(v0, v1, [0, 1, 2, 3, 8, 9, 10, 11]);
          const hi = i16x8.shuffleLanes(v0, v1, [4, 5, 6, 7, 12, 13, 14, 15]);
          const t = montMul8Vec(f, hi, f.memory.zLen4[b].get(), f.memory.zLen4Qinv[b].get());
          const nLo = i16x8.add(lo, t);
          const nHi = i16x8.sub(lo, t);
          v0 = i16x8.shuffleLanes(nLo, nHi, [0, 1, 2, 3, 8, 9, 10, 11]);
          v1 = i16x8.shuffleLanes(nLo, nHi, [4, 5, 6, 7, 12, 13, 14, 15]);
        }
        // Stage 7: len = 2
        {
          const lo = i16x8.shuffleLanes(v0, v1, [0, 1, 4, 5, 8, 9, 12, 13]);
          const hi = i16x8.shuffleLanes(v0, v1, [2, 3, 6, 7, 10, 11, 14, 15]);
          const t = montMul8Vec(f, hi, f.memory.zLen2[b].get(), f.memory.zLen2Qinv[b].get());
          const nLo = i16x8.add(lo, t);
          const nHi = i16x8.sub(lo, t);
          v0 = i16x8.shuffleLanes(nLo, nHi, [0, 1, 8, 9, 2, 3, 10, 11]);
          v1 = i16x8.shuffleLanes(nLo, nHi, [4, 5, 12, 13, 6, 7, 14, 15]);
        }
        poly[idx0].set(v0);
        poly[idx1].set(v1);
        return [];
      });
    })

    // ---- i16x8 SIMD Inverse NTT on polys[pIdx] ----
    .fn('_nttInverse', ['u32'], 'void', (f, pIdx) => {
      const { u32, i16x8, i32x4 } = f.types;
      const poly = f.memory.polys[pIdx];
      const zetas16 = f.memory.zetas.as16('i32');
      const zq = f.memory.zetasQinv;
      // Fused Stage 1 (len = 2) + Stage 2 (len = 4) + Stage 3 (len = 8) + Barrett16!
      f.doN([], u32.const(16), (b) => {
        const idx0 = u32.shl(b, 1);
        const idx1 = u32.add(idx0, u32.const(1));
        let v0 = poly[idx0].get();
        let v1 = poly[idx1].get();
        // Stage 1: len = 2
        {
          const lo = i16x8.shuffleLanes(v0, v1, [0, 1, 4, 5, 8, 9, 12, 13]);
          const hi = i16x8.shuffleLanes(v0, v1, [2, 3, 6, 7, 10, 11, 14, 15]);
          const nLo = i16x8.add(lo, hi);
          const nHi = montMul8Vec(
            f,
            i16x8.sub(hi, lo),
            f.memory.izLen2[b].get(),
            f.memory.izLen2Qinv[b].get()
          );
          v0 = i16x8.shuffleLanes(nLo, nHi, [0, 1, 8, 9, 2, 3, 10, 11]);
          v1 = i16x8.shuffleLanes(nLo, nHi, [4, 5, 12, 13, 6, 7, 14, 15]);
        }
        // Stage 2: len = 4
        {
          const lo = i16x8.shuffleLanes(v0, v1, [0, 1, 2, 3, 8, 9, 10, 11]);
          const hi = i16x8.shuffleLanes(v0, v1, [4, 5, 6, 7, 12, 13, 14, 15]);
          const nLo = i16x8.add(lo, hi);
          const nHi = montMul8Vec(
            f,
            i16x8.sub(hi, lo),
            f.memory.izLen4[b].get(),
            f.memory.izLen4Qinv[b].get()
          );
          v0 = i16x8.shuffleLanes(nLo, nHi, [0, 1, 2, 3, 8, 9, 10, 11]);
          v1 = i16x8.shuffleLanes(nLo, nHi, [4, 5, 6, 7, 12, 13, 14, 15]);
        }
        // Stage 3: len = 8 (k = 31 - b)
        {
          const k = u32.sub(u32.const(31), b);
          const z32 = i32x4.splat(zetas16[k].get());
          const zqV = i16x8.splat(zq[k].get());
          const n0 = barrett16(f, i16x8.add(v0, v1));
          const n1 = montMul8Scalar(f, i16x8.sub(v1, v0), z32, zqV);
          poly[idx0].set(n0);
          poly[idx1].set(n1);
        }
        return [];
      });
      // Stages 4..6: lenVec = 2, 4, 8 (len = 16, 32, 64), k = 15..2
      f.forLoop(
        [u32.const(2), u32.const(15)],
        (lenVec) => u32.le(lenVec, u32.const(8)),
        (lenVec, k) => [u32.shl(lenVec, 1), k],
        (lenVec, kInit) => {
          const step = u32.shl(lenVec, 1);
          const [, kNext] = f.forLoop(
            [u32.const(0), kInit],
            (start) => u32.lt(start, u32.const(32)),
            (start, k) => [u32.add(start, step), u32.sub(k, u32.const(1))],
            (start, k) => {
              const z32 = i32x4.splat(zetas16[k].get());
              const zqV = i16x8.splat(zq[k].get());
              f.doN([], lenVec, (j) => {
                const i0 = u32.add(start, j);
                const i1 = u32.add(i0, lenVec);
                const x0 = poly[i0].get();
                const x1 = poly[i1].get();
                poly[i0].set(i16x8.add(x0, x1));
                poly[i1].set(montMul8Scalar(f, i16x8.sub(x1, x0), z32, zqV));
                return [];
              });
              return [start, k];
            }
          );
          return [lenVec, kNext];
        }
      );
      // Stage 7: len = 128 (lenVec = 16) with F_MONT and z1fMont folded in
      const f32 = i32x4.const(F_MONT);
      const fqV = i16x8.const(TABLES.fMontQinv);
      const z1f32 = i32x4.const(TABLES.z1fMont);
      const z1fqV = i16x8.const(TABLES.z1fMontQinv);
      f.doN([], u32.const(16), (j) => {
        const j1 = u32.add(j, u32.const(16));
        const x0 = poly[j].get();
        const x1 = poly[j1].get();
        poly[j].set(montMul8Scalar(f, i16x8.add(x0, x1), f32, fqV));
        poly[j1].set(montMul8Scalar(f, i16x8.sub(x1, x0), z1f32, z1fqV));
        return [];
      });
    })

    // ---- Precompute vecG[j] = mont(vec[j].b1 * gamma) for j = 0..K-1 ----
    .fn('_precomputeVecG', ['u32'], 'void', (f, K) => {
      const { u32, i16x8 } = f.types;
      f.doN([], K, (j) => {
        const poly = f.memory.polys[u32.add(u32.const(POLY_VEC), j)];
        const outG = f.memory.vecG[j];
        // Process 2 poly vectors (16 coeffs = 8 pairs = 8 b1 values) per iteration
        f.doN([], u32.const(16), (b) => {
          const v0 = poly[u32.shl(b, 1)].get();
          const v1 = poly[u32.add(u32.shl(b, 1), u32.const(1))].get();
          const b1s = i16x8.shuffleLanes(v0, v1, [1, 3, 5, 7, 9, 11, 13, 15]);
          const bg16 = montMul8Vec(f, b1s, f.memory.gammas[b].get(), f.memory.gammasQinv[b].get());
          const [gLo, gHi] = i16x8.to('i32x4', bg16);
          outG[u32.shl(b, 1)].set(gLo);
          outG[u32.add(u32.shl(b, 1), u32.const(1))].set(gHi);
          return [];
        });
        return [];
      });
    })

    // ---- Fused dot product: polys[outIdx] = reduce(sum_{j=0..K-1} polys[aBase+j] ◦ polys[POLY_VEC+j]) ----
    .fn('_baseMulDotG', ['u32', 'u32', 'u32'], 'void', (f, outIdx, aBase, K) => {
      const { u32, i16x8, i32x4 } = f.types;
      const outPoly = f.memory.polys[outIdx];
      f.doN([], u32.const(32), (vIdx) => {
        const [c0, c1] = f.doN([i32x4.const(0), i32x4.const(0)], K, (j, acc0, acc1) => {
          const aV = f.memory.polys[u32.add(aBase, j)][vIdx].get();
          const bV = f.memory.polys[u32.add(u32.const(POLY_VEC), j)][vIdx].get();
          const bG = f.memory.vecG[j][vIdx].get();
          const aEO = i16x8.shuffleLanes(aV, aV, [0, 2, 4, 6, 1, 3, 5, 7]);
          const bEO = i16x8.shuffleLanes(bV, bV, [0, 2, 4, 6, 1, 3, 5, 7]);
          const [a0, a1] = i16x8.to('i32x4', aEO);
          const [b0, b1] = i16x8.to('i32x4', bEO);
          const n0 = i32x4.add(acc0, i32x4.add(i32x4.mul(a0, b0), i32x4.mul(a1, bG)));
          const n1 = i32x4.add(acc1, i32x4.add(i32x4.mul(a0, b1), i32x4.mul(a1, b0)));
          return [n0, n1];
        });
        const r0 = barrettLarge4(f, c0);
        const r1 = barrettLarge4(f, c1);
        outPoly[vIdx].set(
          i16x8.shuffleLanes(
            i16x8.fromN('i32x4', r0),
            i16x8.fromN('i32x4', r1),
            [0, 8, 2, 10, 4, 12, 6, 14]
          )
        );
        return [];
      });
    })

    // ---- Pack12: polys[pIdx] (canonical [0, Q-1]) -> dst (0=pk, 1=sk) at dstOff ----
    .fn('_pack12', ['u32', 'u32', 'u32'], 'void', (f, dstSel, dstOff, pIdx) => {
      const { u32 } = f.types;
      const p16 = f.memory.polys[pIdx].as16('u32');
      const pk8 = f.memory.pk.as8();
      const sk8 = f.memory.sk.as8();
      f.doN([], u32.const(128), (i) => {
        const j = u32.shl(i, 1);
        const o = u32.add(dstOff, u32.mul(i, u32.const(3)));
        const t0 = p16[j].get();
        const t1 = p16[u32.add(j, u32.const(1))].get();
        const b0 = u32.and(t0, u32.const(0xff));
        const b1 = u32.and(u32.or(u32.shr(t0, 8), u32.shl(t1, 4)), u32.const(0xff));
        const b2 = u32.and(u32.shr(t1, 4), u32.const(0xff));
        f.ifElse(
          dstSel,
          [],
          () => {
            sk8[o].set(b0);
            sk8[u32.add(o, u32.const(1))].set(b1);
            sk8[u32.add(o, u32.const(2))].set(b2);
          },
          () => {
            pk8[o].set(b0);
            pk8[u32.add(o, u32.const(1))].set(b1);
            pk8[u32.add(o, u32.const(2))].set(b2);
          }
        );
        return [];
      });
    })

    // ---- Unpack12Checked from pk[srcOff] -> polys[pIdx]; returns 1 if any coeff >= Q ----
    .fn('_unpack12PkChecked', ['u32', 'u32'], 'u32', (f, pIdx, srcOff) => {
      const { u32 } = f.types;
      const p16 = f.memory.polys[pIdx].as16('u32');
      const pk8 = f.memory.pk.as8();
      const [bad] = f.doN([u32.const(0)], u32.const(128), (i, err) => {
        const j = u32.shl(i, 1);
        const o = u32.add(srcOff, u32.mul(i, u32.const(3)));
        const b0 = pk8[o].get();
        const b1 = pk8[u32.add(o, u32.const(1))].get();
        const b2 = pk8[u32.add(o, u32.const(2))].get();
        const t0 = u32.or(b0, u32.shl(u32.and(b1, u32.const(0x0f)), 8));
        const t1 = u32.or(u32.shr(b1, 4), u32.shl(b2, 4));
        p16[j].set(t0);
        p16[u32.add(j, u32.const(1))].set(t1);
        return [u32.or(err, u32.ge(t0, u32.const(Q)), u32.ge(t1, u32.const(Q)))];
      });
      return bad;
    })

    // ---- Unpack12 (unchecked, reduces mod Q) from sk[srcOff] -> polys[pIdx] ----
    .fn('_unpack12Sk', ['u32', 'u32'], 'void', (f, pIdx, srcOff) => {
      const { u32 } = f.types;
      const p16 = f.memory.polys[pIdx].as16('u32');
      const sk8 = f.memory.sk.as8();
      f.doN([], u32.const(128), (i) => {
        const j = u32.shl(i, 1);
        const o = u32.add(srcOff, u32.mul(i, u32.const(3)));
        const b0 = sk8[o].get();
        const b1 = sk8[u32.add(o, u32.const(1))].get();
        const b2 = sk8[u32.add(o, u32.const(2))].get();
        const t0 = u32.or(b0, u32.shl(u32.and(b1, u32.const(0x0f)), 8));
        const t1 = u32.or(u32.shr(b1, 4), u32.shl(b2, 4));
        p16[j].set(u32.select(u32.ge(t0, u32.const(Q)), u32.sub(t0, u32.const(Q)), t0));
        p16[u32.add(j, u32.const(1))].set(
          u32.select(u32.ge(t1, u32.const(Q)), u32.sub(t1, u32.const(Q)), t1)
        );
        return [];
      });
    })

    // ---- Compress & Pack into ct (ctSel=0) or ct2 (ctSel=1) ----
    .fn('_compressPackU', ['u32', 'u32', 'u32', 'u32'], 'void', (f, ctSel, outOff, pIdx, du) => {
      const { u32, i32 } = f.types;
      const p16 = f.memory.polys[pIdx].as16('u32');
      const ct8 = f.memory.ct.as8();
      const ct28 = f.memory.ct2.as8();
      const writeByte = (idx: Val<'u32'>, val: Val<'u32'>) => {
        f.ifElse(
          ctSel,
          [],
          () => {
            ct28[idx].set(val);
          },
          () => {
            ct8[idx].set(val);
          }
        );
      };
      const comp10 = (x: Val<'u32'>) => {
        const u = u32.add(u32.shl(x, 10), u32.const(Q_HALF));
        const q = u32.shr(u32.mul(u32.shr(u, 7), u32.const(20158)), 19);
        const rem = i32.sub(
          i32.const(3328),
          i32.fromN('u32', u32.sub(u, u32.mul(q, u32.const(Q))))
        );
        return u32.and(u32.add(q, u32.shr(u32.fromN('i32', rem), 31)), u32.const(0x3ff));
      };
      const comp11 = (x: Val<'u32'>) => {
        const u = u32.add(u32.shl(x, 11), u32.const(Q_HALF));
        const q = u32.shr(u32.mul(u32.shr(u, 8), u32.const(20158)), 18);
        const rem = i32.sub(
          i32.const(3328),
          i32.fromN('u32', u32.sub(u, u32.mul(q, u32.const(Q))))
        );
        return u32.and(u32.add(q, u32.shr(u32.fromN('i32', rem), 31)), u32.const(0x7ff));
      };
      f.ifElse(
        u32.eq(du, u32.const(10)),
        [],
        () => {
          f.doN([], u32.const(64), (i) => {
            const j = u32.shl(i, 2);
            const o = u32.add(outOff, u32.mul(i, u32.const(5)));
            const t0 = comp10(p16[j].get());
            const t1 = comp10(p16[u32.add(j, u32.const(1))].get());
            const t2 = comp10(p16[u32.add(j, u32.const(2))].get());
            const t3 = comp10(p16[u32.add(j, u32.const(3))].get());
            writeByte(o, u32.and(t0, u32.const(0xff)));
            writeByte(
              u32.add(o, u32.const(1)),
              u32.and(u32.or(u32.shr(t0, 8), u32.shl(t1, 2)), u32.const(0xff))
            );
            writeByte(
              u32.add(o, u32.const(2)),
              u32.and(u32.or(u32.shr(t1, 6), u32.shl(t2, 4)), u32.const(0xff))
            );
            writeByte(
              u32.add(o, u32.const(3)),
              u32.and(u32.or(u32.shr(t2, 4), u32.shl(t3, 6)), u32.const(0xff))
            );
            writeByte(u32.add(o, u32.const(4)), u32.and(u32.shr(t3, 2), u32.const(0xff)));
            return [];
          });
        },
        () => {
          f.doN([], u32.const(32), (i) => {
            const j = u32.shl(i, 3);
            const o = u32.add(outOff, u32.mul(i, u32.const(11)));
            const ts: Val<'u32'>[] = [];
            for (let k = 0; k < 8; k++)
              ts.push(comp11(p16[k === 0 ? j : u32.add(j, u32.const(k))].get()));
            writeByte(o, u32.and(ts[0], u32.const(0xff)));
            writeByte(
              u32.add(o, u32.const(1)),
              u32.and(u32.or(u32.shr(ts[0], 8), u32.shl(ts[1], 3)), u32.const(0xff))
            );
            writeByte(
              u32.add(o, u32.const(2)),
              u32.and(u32.or(u32.shr(ts[1], 5), u32.shl(ts[2], 6)), u32.const(0xff))
            );
            writeByte(u32.add(o, u32.const(3)), u32.and(u32.shr(ts[2], 2), u32.const(0xff)));
            writeByte(
              u32.add(o, u32.const(4)),
              u32.and(u32.or(u32.shr(ts[2], 10), u32.shl(ts[3], 1)), u32.const(0xff))
            );
            writeByte(
              u32.add(o, u32.const(5)),
              u32.and(u32.or(u32.shr(ts[3], 7), u32.shl(ts[4], 4)), u32.const(0xff))
            );
            writeByte(
              u32.add(o, u32.const(6)),
              u32.and(u32.or(u32.shr(ts[4], 4), u32.shl(ts[5], 7)), u32.const(0xff))
            );
            writeByte(u32.add(o, u32.const(7)), u32.and(u32.shr(ts[5], 1), u32.const(0xff)));
            writeByte(
              u32.add(o, u32.const(8)),
              u32.and(u32.or(u32.shr(ts[5], 9), u32.shl(ts[6], 2)), u32.const(0xff))
            );
            writeByte(
              u32.add(o, u32.const(9)),
              u32.and(u32.or(u32.shr(ts[6], 6), u32.shl(ts[7], 5)), u32.const(0xff))
            );
            writeByte(u32.add(o, u32.const(10)), u32.and(u32.shr(ts[7], 3), u32.const(0xff)));
            return [];
          });
        }
      );
    })

    .fn('_compressPackV', ['u32', 'u32', 'u32', 'u32'], 'void', (f, ctSel, outOff, pIdx, dv) => {
      const { u32 } = f.types;
      const p16 = f.memory.polys[pIdx].as16('u32');
      const ct8 = f.memory.ct.as8();
      const ct28 = f.memory.ct2.as8();
      const writeByte = (idx: Val<'u32'>, val: Val<'u32'>) => {
        f.ifElse(
          ctSel,
          [],
          () => {
            ct28[idx].set(val);
          },
          () => {
            ct8[idx].set(val);
          }
        );
      };
      f.ifElse(
        u32.eq(dv, u32.const(4)),
        [],
        () => {
          f.doN([], u32.const(128), (i) => {
            const j = u32.shl(i, 1);
            const t0 = u32.and(
              u32.shr(u32.add(u32.mul(p16[j].get(), u32.const(1260)), u32.const(131068)), 18),
              u32.const(0x0f)
            );
            const t1 = u32.and(
              u32.shr(
                u32.add(
                  u32.mul(p16[u32.add(j, u32.const(1))].get(), u32.const(1260)),
                  u32.const(131068)
                ),
                18
              ),
              u32.const(0x0f)
            );
            writeByte(u32.add(outOff, i), u32.or(t0, u32.shl(t1, 4)));
            return [];
          });
        },
        () => {
          f.doN([], u32.const(32), (i) => {
            const j = u32.shl(i, 3);
            const o = u32.add(outOff, u32.mul(i, u32.const(5)));
            const ts: Val<'u32'>[] = [];
            for (let k = 0; k < 8; k++) {
              const x = p16[k === 0 ? j : u32.add(j, u32.const(k))].get();
              ts.push(
                u32.and(
                  u32.shr(u32.add(u32.mul(x, u32.const(2520)), u32.const(131068)), 18),
                  u32.const(0x1f)
                )
              );
            }
            writeByte(o, u32.and(u32.or(ts[0], u32.shl(ts[1], 5)), u32.const(0xff)));
            writeByte(
              u32.add(o, u32.const(1)),
              u32.and(
                u32.or(u32.shr(ts[1], 3), u32.shl(ts[2], 2), u32.shl(ts[3], 7)),
                u32.const(0xff)
              )
            );
            writeByte(
              u32.add(o, u32.const(2)),
              u32.and(u32.or(u32.shr(ts[3], 1), u32.shl(ts[4], 4)), u32.const(0xff))
            );
            writeByte(
              u32.add(o, u32.const(3)),
              u32.and(
                u32.or(u32.shr(ts[4], 4), u32.shl(ts[5], 1), u32.shl(ts[6], 6)),
                u32.const(0xff)
              )
            );
            writeByte(
              u32.add(o, u32.const(4)),
              u32.and(u32.or(u32.shr(ts[6], 2), u32.shl(ts[7], 3)), u32.const(0xff))
            );
            return [];
          });
        }
      );
    })

    // ---- Unpack & Decompress from ct[srcOff] -> polys[pIdx] ----
    .fn('_unpackDecompressU', ['u32', 'u32', 'u32'], 'void', (f, pIdx, srcOff, du) => {
      const { u32 } = f.types;
      const p16 = f.memory.polys[pIdx].as16('u32');
      const ct8 = f.memory.ct.as8();
      f.ifElse(
        u32.eq(du, u32.const(10)),
        [],
        () => {
          f.doN([], u32.const(64), (i) => {
            const j = u32.shl(i, 2);
            const o = u32.add(srcOff, u32.mul(i, u32.const(5)));
            const b0 = ct8[o].get();
            const b1 = ct8[u32.add(o, u32.const(1))].get();
            const b2 = ct8[u32.add(o, u32.const(2))].get();
            const b3 = ct8[u32.add(o, u32.const(3))].get();
            const b4 = ct8[u32.add(o, u32.const(4))].get();
            const c0 = u32.or(b0, u32.shl(u32.and(b1, u32.const(3)), 8));
            const c1 = u32.or(u32.shr(b1, 2), u32.shl(u32.and(b2, u32.const(0x0f)), 6));
            const c2 = u32.or(u32.shr(b2, 4), u32.shl(u32.and(b3, u32.const(0x3f)), 4));
            const c3 = u32.or(u32.shr(b3, 6), u32.shl(b4, 2));
            p16[j].set(u32.shr(u32.add(u32.mul(c0, u32.const(Q)), u32.const(512)), 10));
            p16[u32.add(j, u32.const(1))].set(
              u32.shr(u32.add(u32.mul(c1, u32.const(Q)), u32.const(512)), 10)
            );
            p16[u32.add(j, u32.const(2))].set(
              u32.shr(u32.add(u32.mul(c2, u32.const(Q)), u32.const(512)), 10)
            );
            p16[u32.add(j, u32.const(3))].set(
              u32.shr(u32.add(u32.mul(c3, u32.const(Q)), u32.const(512)), 10)
            );
            return [];
          });
        },
        () => {
          f.doN([], u32.const(32), (i) => {
            const j = u32.shl(i, 3);
            const o = u32.add(srcOff, u32.mul(i, u32.const(11)));
            const bs: Val<'u32'>[] = [];
            for (let k = 0; k < 11; k++) bs.push(ct8[k === 0 ? o : u32.add(o, u32.const(k))].get());
            const cs = [
              u32.or(bs[0], u32.shl(u32.and(bs[1], u32.const(7)), 8)),
              u32.or(u32.shr(bs[1], 3), u32.shl(u32.and(bs[2], u32.const(0x3f)), 5)),
              u32.or(
                u32.shr(bs[2], 6),
                u32.shl(bs[3], 2),
                u32.shl(u32.and(bs[4], u32.const(1)), 10)
              ),
              u32.or(u32.shr(bs[4], 1), u32.shl(u32.and(bs[5], u32.const(0x0f)), 7)),
              u32.or(u32.shr(bs[5], 4), u32.shl(u32.and(bs[6], u32.const(0x7f)), 4)),
              u32.or(
                u32.shr(bs[6], 7),
                u32.shl(bs[7], 1),
                u32.shl(u32.and(bs[8], u32.const(3)), 9)
              ),
              u32.or(u32.shr(bs[8], 2), u32.shl(u32.and(bs[9], u32.const(0x1f)), 6)),
              u32.or(u32.shr(bs[9], 5), u32.shl(bs[10], 3)),
            ];
            for (let k = 0; k < 8; k++) {
              p16[k === 0 ? j : u32.add(j, u32.const(k))].set(
                u32.shr(u32.add(u32.mul(cs[k], u32.const(Q)), u32.const(1024)), 11)
              );
            }
            return [];
          });
        }
      );
    })

    .fn('_unpackDecompressV', ['u32', 'u32', 'u32'], 'void', (f, pIdx, srcOff, dv) => {
      const { u32 } = f.types;
      const p16 = f.memory.polys[pIdx].as16('u32');
      const ct8 = f.memory.ct.as8();
      f.ifElse(
        u32.eq(dv, u32.const(4)),
        [],
        () => {
          f.doN([], u32.const(128), (i) => {
            const j = u32.shl(i, 1);
            const b0 = ct8[u32.add(srcOff, i)].get();
            p16[j].set(
              u32.shr(u32.add(u32.mul(u32.and(b0, u32.const(0x0f)), u32.const(Q)), u32.const(8)), 4)
            );
            p16[u32.add(j, u32.const(1))].set(
              u32.shr(u32.add(u32.mul(u32.shr(b0, 4), u32.const(Q)), u32.const(8)), 4)
            );
            return [];
          });
        },
        () => {
          f.doN([], u32.const(32), (i) => {
            const j = u32.shl(i, 3);
            const o = u32.add(srcOff, u32.mul(i, u32.const(5)));
            const bs: Val<'u32'>[] = [];
            for (let k = 0; k < 5; k++) bs.push(ct8[k === 0 ? o : u32.add(o, u32.const(k))].get());
            const cs = [
              u32.and(bs[0], u32.const(0x1f)),
              u32.or(u32.shr(bs[0], 5), u32.shl(u32.and(bs[1], u32.const(3)), 3)),
              u32.and(u32.shr(bs[1], 2), u32.const(0x1f)),
              u32.or(u32.shr(bs[1], 7), u32.shl(u32.and(bs[2], u32.const(0x0f)), 1)),
              u32.or(u32.shr(bs[2], 4), u32.shl(u32.and(bs[3], u32.const(1)), 4)),
              u32.and(u32.shr(bs[3], 1), u32.const(0x1f)),
              u32.or(u32.shr(bs[3], 6), u32.shl(u32.and(bs[4], u32.const(7)), 2)),
              u32.shr(bs[4], 3),
            ];
            for (let k = 0; k < 8; k++) {
              p16[k === 0 ? j : u32.add(j, u32.const(k))].set(
                u32.shr(u32.add(u32.mul(cs[k], u32.const(Q)), u32.const(16)), 5)
              );
            }
            return [];
          });
        }
      );
    })

    // ---- Encrypt core: expects tHat[0..K-1], A[0..K*K-1] (already expanded!), msg[0..3], kr[4..7] (seed) -> ct/ct2 ----
    .fn(
      '_encryptCore',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, K, eta1, du, dv, ctSel) => {
        const { u32, i16x8 } = f.types;
        const duBytes = u32.shl(du, 5);
        // Sample r[0..K-1] (eta1) and e1[0..K-1], e2 (eta2=2) into polys[POLY_VEC .. POLY_VEC + 2K]
        f.ifElse(
          u32.eq(eta1, u32.const(2)),
          [],
          () => {
            // 2K+1 polys all with eta=2 -> K pairs + 1 single
            f.doN([], K, (p) => {
              const n0 = u32.shl(p, 1);
              const n1 = u32.add(n0, u32.const(1));
              f.functions._sampleCBDPair.call(
                u32.add(u32.const(POLY_VEC), n0),
                n0,
                u32.add(u32.const(POLY_VEC), n1),
                n1,
                u32.const(2)
              );
              return [];
            });
            const last = u32.shl(K, 1);
            f.functions._sampleCBD2Single.call(u32.add(u32.const(POLY_VEC), last), last);
          },
          () => {
            // K=2, eta1=3: 1 pair of eta=3 (0,1), 1 pair of eta=2 (2,3), 1 single eta=2 (4)
            f.functions._sampleCBDPair.call(
              u32.const(POLY_VEC),
              u32.const(0),
              u32.const(POLY_VEC + 1),
              u32.const(1),
              u32.const(3)
            );
            f.functions._sampleCBDPair.call(
              u32.const(POLY_VEC + 2),
              u32.const(2),
              u32.const(POLY_VEC + 3),
              u32.const(3),
              u32.const(2)
            );
            f.functions._sampleCBD2Single.call(u32.const(POLY_VEC + 4), u32.const(4));
          }
        );
        // Forward NTT on r[0..K-1] and precompute vecG
        f.doN([], K, (i) => {
          f.functions._nttForward.call(u32.add(u32.const(POLY_VEC), i));
          return [];
        });
        f.functions._precomputeVecG.call(K);
        // u[i] = INTT(A[i] ◦ rHat) + e1[i]
        const tmpPoly = f.memory.polys[POLY_TMP];
        f.doN([], K, (i) => {
          f.functions._baseMulDotG.call(u32.const(POLY_TMP), u32.mul(i, K), K);
          f.functions._nttInverse.call(u32.const(POLY_TMP));
          const e1Poly = f.memory.polys[u32.add(u32.const(POLY_VEC), u32.add(K, i))];
          f.doN([], u32.const(32), (v) => {
            tmpPoly[v].set(barrettCanon8(f, i16x8.add(tmpPoly[v].get(), e1Poly[v].get())));
            return [];
          });
          f.functions._compressPackU.call(ctSel, u32.mul(i, duBytes), u32.const(POLY_TMP), du);
          return [];
        });
        // v = INTT(tHat ◦ rHat) + e2 + Decompress_1(msg)
        f.functions._baseMulDotG.call(u32.const(POLY_TMP), u32.const(POLY_THAT), K);
        f.functions._nttInverse.call(u32.const(POLY_TMP));
        // Unpack msg -> POLY_TMP2
        const msg8 = f.memory.msg.as8();
        const m16 = f.memory.polys[POLY_TMP2].as16('u32');
        f.doN([], u32.const(32), (i) => {
          const b = msg8[i].get();
          const j = u32.shl(i, 3);
          for (let k = 0; k < 8; k++) {
            const bit = u32.and(k === 0 ? b : u32.shr(b, k), u32.const(1));
            m16[k === 0 ? j : u32.add(j, u32.const(k))].set(
              u32.select(bit, u32.const(1665), u32.const(0))
            );
          }
          return [];
        });
        const e2Poly = f.memory.polys[u32.add(u32.const(POLY_VEC), u32.shl(K, 1))];
        const mPoly = f.memory.polys[POLY_TMP2];
        f.doN([], u32.const(32), (v) => {
          tmpPoly[v].set(
            barrettCanon8(
              f,
              i16x8.add(i16x8.add(tmpPoly[v].get(), e2Poly[v].get()), mPoly[v].get())
            )
          );
          return [];
        });
        f.functions._compressPackV.call(ctSel, u32.mul(K, duBytes), u32.const(POLY_TMP), dv);
      }
    )

    // ---- Decrypt core: ct + sk[0..384*K] -> msg[0..3] ----
    .fn('_decryptCore', ['u32', 'u32', 'u32'], 'void', (f, K, du, dv) => {
      const { u32, i32, i16x8 } = f.types;
      const duBytes = u32.shl(du, 5);
      // Load u[i] into POLY_VEC+i (after NTT) and s[i] into POLY_THAT+i?
      // Wait: keep POLY_THAT untouched (for prepared decapsulate)!
      // Use POLY_VEC+0..K-1 for uHat, and POLY_VEC+K..2K-1 for sHat!
      f.doN([], K, (i) => {
        const uIdx = u32.add(u32.const(POLY_VEC), i);
        const sIdx = u32.add(u32.const(POLY_VEC), u32.add(K, i));
        f.functions._unpackDecompressU.call(uIdx, u32.mul(i, duBytes), du);
        f.functions._nttForward.call(uIdx);
        f.functions._unpack12Sk.call(sIdx, u32.mul(i, u32.const(384)));
        return [];
      });
      f.functions._precomputeVecG.call(K);
      // POLY_TMP = sum sHat[i] ◦ uHat[i]
      f.functions._baseMulDotG.call(u32.const(POLY_TMP), u32.add(u32.const(POLY_VEC), K), K);
      f.functions._nttInverse.call(u32.const(POLY_TMP));
      f.functions._unpackDecompressV.call(u32.const(POLY_TMP2), u32.mul(K, duBytes), dv);
      const tmpPoly = f.memory.polys[POLY_TMP];
      const vPoly = f.memory.polys[POLY_TMP2];
      f.doN([], u32.const(32), (v) => {
        vPoly[v].set(barrettCanon8(f, i16x8.sub(vPoly[v].get(), tmpPoly[v].get())));
        return [];
      });
      // CompressPack1(POLY_TMP2) -> msg[0..31]
      const v16 = vPoly.as16('i32');
      const msg8 = f.memory.msg.as8();
      f.doN([], u32.const(32), (i) => {
        const j = u32.shl(i, 3);
        let byteVal = u32.const(0);
        for (let k = 0; k < 8; k++) {
          const x = v16[k === 0 ? j : u32.add(j, u32.const(k))].get();
          const bit = u32.shr(
            u32.fromN('i32', i32.xor(i32.sub(x, i32.const(833)), i32.sub(x, i32.const(2497)))),
            31
          );
          byteVal = k === 0 ? bit : u32.or(byteVal, u32.shl(bit, k));
        }
        msg8[i].set(byteVal);
        return [];
      });
    })

    // ---- Constant-time select ss = (ct == ct2) ? kr[0..3] : ssBar[0..3] ----
    .fn('_selectKey', ['u32'], 'void', (f, ctLen) => {
      const { u32, u64 } = f.types;
      const ct8 = f.memory.ct.as8();
      const ct28 = f.memory.ct2.as8();
      const [diff] = f.doN([u32.const(0)], ctLen, (i, d) => [
        u32.or(d, u32.xor(ct8[i].get(), ct28[i].get())),
      ]);
      // mask = 0xffffffff_ffffffff if diff === 0 else 0
      const isEq = u32.eqz(diff);
      const mask64 = u64.sub(u64.const(BigInt(0)), u64.fromN('u32', isEq));
      for (let i = 0; i < 4; i++) {
        const kHat = f.memory.kr[i].get();
        const kBar = f.memory.ssBar[i].get();
        f.memory.ss[i].set(u64.xor(kBar, u64.and(mask64, u64.xor(kHat, kBar))));
      }
    })

    // ======================== PUBLIC ENTRYPOINTS ========================

    // keygen(K, eta1): reads seed[0..63], writes pk[0..pkLen-1], sk[0..skLen-1]
    .fn(
      'keygen',
      ['u32', 'u32'],
      'void',
      (f, K, eta1) => {
        const { u32, i16x8 } = f.types;
        const dkPkeLen = u32.mul(u32.const(384), K);
        const pkLen = u32.add(dkPkeLen, u32.const(32));
        f.functions._hashG33.call(K);
        // Sample s[0..K-1] and e[0..K-1] (2K polys, always even!)
        f.doN([], K, (p) => {
          const n0 = u32.shl(p, 1);
          const n1 = u32.add(n0, u32.const(1));
          f.functions._sampleCBDPair.call(
            u32.add(u32.const(POLY_VEC), n0),
            n0,
            u32.add(u32.const(POLY_VEC), n1),
            n1,
            eta1
          );
          return [];
        });
        // Forward NTT + canonicalize s[0..K-1] and pack into sk[0..dkPkeLen]
        f.doN([], K, (i) => {
          const idx = u32.add(u32.const(POLY_VEC), i);
          f.functions._nttForward.call(idx);
          const sPoly = f.memory.polys[idx];
          f.doN([], u32.const(32), (v) => {
            sPoly[v].set(barrettCanon8(f, sPoly[v].get()));
            return [];
          });
          f.functions._pack12.call(u32.const(1), u32.mul(i, u32.const(384)), idx);
          return [];
        });
        f.functions._precomputeVecG.call(K);
        // Expand A (transpose=0: coords (j, i))
        f.functions._expandA.call(K, u32.const(0));
        // t[i] = A[i] ◦ sHat + NTT(e[i]), pack12 -> pk
        const tmpPoly = f.memory.polys[POLY_TMP];
        f.doN([], K, (i) => {
          const eIdx = u32.add(u32.const(POLY_VEC), u32.add(K, i));
          f.functions._nttForward.call(eIdx);
          f.functions._baseMulDotG.call(u32.const(POLY_TMP), u32.mul(i, K), K);
          const ePoly = f.memory.polys[eIdx];
          f.doN([], u32.const(32), (v) => {
            tmpPoly[v].set(barrettCanon8(f, i16x8.add(tmpPoly[v].get(), ePoly[v].get())));
            return [];
          });
          f.functions._pack12.call(u32.const(0), u32.mul(i, u32.const(384)), u32.const(POLY_TMP));
          return [];
        });
        // pk[dkPkeLen..pkLen] = rho (kr[0..3])
        const pk8 = f.memory.pk.as8();
        const kr8 = f.memory.kr.as8();
        f.doN([], u32.const(32), (i) => {
          pk8[u32.add(dkPkeLen, i)].set(kr8[i].get());
          return [];
        });
        // pkHash = SHA3-256(pk)
        f.functions._hashPk.call(pkLen);
        // sk = dkPKE || pk || pkHash || z (seed[32..63])
        const sk8 = f.memory.sk.as8();
        const pkHash8 = f.memory.pkHash.as8();
        const seed8 = f.memory.seed.as8();
        f.doN([], pkLen, (i) => {
          sk8[u32.add(dkPkeLen, i)].set(pk8[i].get());
          return [];
        });
        const hOff = u32.add(dkPkeLen, pkLen);
        const zOff = u32.add(hOff, u32.const(32));
        f.doN([], u32.const(32), (i) => {
          sk8[u32.add(hOff, i)].set(pkHash8[i].get());
          sk8[u32.add(zOff, i)].set(seed8[u32.add(u32.const(32), i)].get());
          return [];
        });
      },
      { export: true }
    )

    // encapsulate(K, eta1, du, dv): reads pk[0..pkLen-1], msg[0..31]; returns 1 if modulus invalid, else writes ct, ss
    .fn(
      'encapsulate',
      ['u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, K, eta1, du, dv) => {
        const { u32 } = f.types;
        const dkPkeLen = u32.mul(u32.const(384), K);
        const pkLen = u32.add(dkPkeLen, u32.const(32));
        const [bad] = f.doN([u32.const(0)], K, (i, err) => {
          const [e] = f.functions._unpack12PkChecked.call(
            u32.add(u32.const(POLY_THAT), i),
            u32.mul(i, u32.const(384))
          );
          return [u32.or(err, e)];
        });
        const [ret] = f.ifElse(
          bad,
          [u32.const(0)],
          () => [u32.const(1)],
          () => {
            f.functions._hashPk.call(pkLen);
            f.functions._hashG64.call();
            // Save sharedSecret = kr[0..3] before overwriting kr[0..3] with rho!
            for (let i = 0; i < 4; i++) f.memory.ss[i].set(f.memory.kr[i].get());
            // Copy rho = pk[dkPkeLen..pkLen] into kr[0..3]
            const pk8 = f.memory.pk.as8();
            const kr8 = f.memory.kr.as8();
            f.doN([], u32.const(32), (i) => {
              kr8[i].set(pk8[u32.add(dkPkeLen, i)].get());
              return [];
            });
            f.functions._expandA.call(K, u32.const(1));
            f.functions._encryptCore.call(K, eta1, du, dv, u32.const(0));
            return [u32.const(0)];
          }
        );
        return ret;
      },
      { export: true }
    )

    // decapsulate(K, eta1, du, dv): reads ct[0..ctLen-1], sk[0..skLen-1]; returns 1 if H(ek) != storedHash, else writes ss
    .fn(
      'decapsulate',
      ['u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, K, eta1, du, dv) => {
        const { u32 } = f.types;
        const dkPkeLen = u32.mul(u32.const(384), K);
        const pkLen = u32.add(dkPkeLen, u32.const(32));
        const hOff = u32.add(dkPkeLen, pkLen);
        const zOff = u32.add(hOff, u32.const(32));
        const ctLen = u32.add(u32.mul(K, u32.shl(du, 5)), u32.shl(dv, 5));
        // Copy ek from sk[dkPkeLen..hOff] into pk so _hashPk can hash it
        const pk8 = f.memory.pk.as8();
        const sk8 = f.memory.sk.as8();
        f.doN([], pkLen, (i) => {
          pk8[i].set(sk8[u32.add(dkPkeLen, i)].get());
          return [];
        });
        f.functions._hashPk.call(pkLen);
        // Check H(ek) == storedHash (sk[hOff..hOff+32])
        const pkHash8 = f.memory.pkHash.as8();
        const [diff] = f.doN([u32.const(0)], u32.const(32), (i, d) => [
          u32.or(d, u32.xor(pkHash8[i].get(), sk8[u32.add(hOff, i)].get())),
        ]);
        const [ret] = f.ifElse(
          diff,
          [u32.const(0)],
          () => [u32.const(1)],
          () => {
            f.functions._decryptCore.call(K, du, dv);
            f.functions._hashG64.call();
            // Save Khat = kr[0..3] in ss temporarily? Wait: _expandA overwrites kr[0..3]!
            // Save Khat into ss[0..3], then copy back to kr[0..3] before _selectKey!
            for (let i = 0; i < 4; i++) f.memory.ss[i].set(f.memory.kr[i].get());
            // Unpack ek -> tHat[0..K-1] (unchecked mod Q)
            f.doN([], K, (i) => {
              f.functions._unpack12Sk.call(
                u32.add(u32.const(POLY_THAT), i),
                u32.add(dkPkeLen, u32.mul(i, u32.const(384)))
              );
              return [];
            });
            // Copy rho = pk[dkPkeLen..pkLen] into kr[0..3]
            const kr8 = f.memory.kr.as8();
            f.doN([], u32.const(32), (i) => {
              kr8[i].set(pk8[u32.add(dkPkeLen, i)].get());
              return [];
            });
            f.functions._expandA.call(K, u32.const(1));
            f.functions._encryptCore.call(K, eta1, du, dv, u32.const(1));
            f.functions._hashJ.call(zOff, ctLen);
            for (let i = 0; i < 4; i++) f.memory.kr[i].set(f.memory.ss[i].get());
            f.functions._selectKey.call(ctLen);
            return [u32.const(0)];
          }
        );
        return ret;
      },
      { export: true }
    )

    // prepare(K): reads pk[0..pkLen-1]; validates modulus (returns 1 on error), computes pkHash, tHat[0..K-1], A[0..K*K-1]
    .fn(
      'prepare',
      ['u32'],
      'u32',
      (f, K) => {
        const { u32 } = f.types;
        const dkPkeLen = u32.mul(u32.const(384), K);
        const pkLen = u32.add(dkPkeLen, u32.const(32));
        const [bad] = f.doN([u32.const(0)], K, (i, err) => {
          const [e] = f.functions._unpack12PkChecked.call(
            u32.add(u32.const(POLY_THAT), i),
            u32.mul(i, u32.const(384))
          );
          return [u32.or(err, e)];
        });
        const [ret] = f.ifElse(
          bad,
          [u32.const(0)],
          () => [u32.const(1)],
          () => {
            f.functions._hashPk.call(pkLen);
            const pk8 = f.memory.pk.as8();
            const kr8 = f.memory.kr.as8();
            f.doN([], u32.const(32), (i) => {
              kr8[i].set(pk8[u32.add(dkPkeLen, i)].get());
              return [];
            });
            f.functions._expandA.call(K, u32.const(1));
            return [u32.const(0)];
          }
        );
        return ret;
      },
      { export: true }
    )

    // encapsulatePrepared(K, eta1, du, dv): expects A, tHat, pkHash, msg already populated; writes ct, ss
    .fn(
      'encapsulatePrepared',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, K, eta1, du, dv) => {
        const { u32 } = f.types;
        f.functions._hashG64.call();
        for (let i = 0; i < 4; i++) f.memory.ss[i].set(f.memory.kr[i].get());
        f.functions._encryptCore.call(K, eta1, du, dv, u32.const(0));
      },
      { export: true }
    )

    // decapsulatePrepared(K, eta1, du, dv): expects A, tHat, pkHash, ct, sk already populated; writes ss
    .fn(
      'decapsulatePrepared',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, K, eta1, du, dv) => {
        const { u32 } = f.types;
        const dkPkeLen = u32.mul(u32.const(384), K);
        const pkLen = u32.add(dkPkeLen, u32.const(32));
        const zOff = u32.add(u32.add(dkPkeLen, pkLen), u32.const(32));
        const ctLen = u32.add(u32.mul(K, u32.shl(du, 5)), u32.shl(dv, 5));
        f.functions._decryptCore.call(K, du, dv);
        f.functions._hashG64.call();
        f.functions._encryptCore.call(K, eta1, du, dv, u32.const(1));
        f.functions._hashJ.call(zOff, ctLen);
        f.functions._selectKey.call(ctLen);
      },
      { export: true }
    )

    // Wipe all mutable working & I/O memory segments
    .fn(
      'wipe',
      [],
      'void',
      (f) => {
        f.memory.polys.as8().zero();
        f.memory.vecG.as8().zero();
        f.memory.kState1.as8().zero();
        f.memory.kState2.as8().zero();
        f.memory.kBuf0.as8().zero();
        f.memory.kBuf1.as8().zero();
        f.memory.seed.as8().zero();
        f.memory.msg.as8().zero();
        f.memory.kr.as8().zero();
        f.memory.pkHash.as8().zero();
        f.memory.ss.as8().zero();
        f.memory.ssBar.as8().zero();
        f.memory.pk.as8().zero();
        f.memory.sk.as8().zero();
        f.memory.ct.as8().zero();
        f.memory.ct2.as8().zero();
      },
      { export: true }
    );

  return mod;
}
