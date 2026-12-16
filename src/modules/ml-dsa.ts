import { Module, array, type Scope, type Val } from '@awasm/compiler/module.js';
import { KECCAK_RC, keccakF1, keccakF2 } from './keccak.ts';

const N = 256;
const Q = 8380417;
const Q_HALF = 4190208;
const ROOT_OF_UNITY = 1753;
const F = 8347681; // 256^-1 mod Q
const QINV = 58728449; // Q * QINV ≡ 1 (mod 2^32)
const D = 13;
const T0_BIAS = 4096;
const GAMMA1_17 = 131072;
const GAMMA1_19 = 524288;
const GAMMA2_2 = 261888; // (Q - 1) / 32

const R_MOD_Q = Number((BigInt(1) << BigInt(32)) % BigInt(Q)); // 2^32 mod Q
const R2_MOD_Q = Number((BigInt(R_MOD_Q) * BigInt(R_MOD_Q)) % BigInt(Q)); // 2^64 mod Q

const cmodQ = (x: number): number => {
  const r = ((x % Q) + Q) % Q;
  return r > Q_HALF ? r - Q : r;
};
const i32mul = (a: number, b: number) => Math.imul(a, b) | 0;

// Precompute Montgomery NTT tables at compile time.
const TABLES = (() => {
  const pows = new Int32Array(N);
  pows[0] = 1;
  for (let i = 1; i < N; i++)
    pows[i] = Number((BigInt(pows[i - 1]) * BigInt(ROOT_OF_UNITY)) % BigInt(Q));

  const zetas = new Int32Array(N);
  const zetasQinv = new Int32Array(N);
  let z1Raw = 0;
  for (let i = 0; i < N; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1) brv = (brv << 1) | (x & 1);
    const z = pows[brv];
    if (i === 1) z1Raw = z;
    const zm = cmodQ(Number((BigInt(z) * BigInt(R_MOD_Q)) % BigInt(Q)));
    zetas[i] = zm;
    zetasQinv[i] = i32mul(zm, QINV);
  }

  // Forward len=2 (k=64..127): 32 pairs of vectors, each pair uses 2 zetas repeated x2
  const zLen2 = new Int32Array(128);
  const zLen2Qinv = new Int32Array(128);
  for (let b = 0; b < 32; b++) {
    const za = zetas[64 + 2 * b];
    const zb = zetas[64 + 2 * b + 1];
    zLen2[4 * b] = za;
    zLen2[4 * b + 1] = za;
    zLen2[4 * b + 2] = zb;
    zLen2[4 * b + 3] = zb;
    zLen2Qinv[4 * b] = zetasQinv[64 + 2 * b];
    zLen2Qinv[4 * b + 1] = zetasQinv[64 + 2 * b];
    zLen2Qinv[4 * b + 2] = zetasQinv[64 + 2 * b + 1];
    zLen2Qinv[4 * b + 3] = zetasQinv[64 + 2 * b + 1];
  }

  // Forward len=1 (k=128..255): 32 pairs of vectors, each pair uses 4 distinct zetas
  const zLen1 = new Int32Array(128);
  const zLen1Qinv = new Int32Array(128);
  for (let i = 0; i < 128; i++) {
    zLen1[i] = zetas[128 + i];
    zLen1Qinv[i] = zetasQinv[128 + i];
  }

  // Inverse len=1 (k=255..128)
  const izLen1 = new Int32Array(128);
  const izLen1Qinv = new Int32Array(128);
  for (let i = 0; i < 128; i++) {
    izLen1[i] = zetas[255 - i];
    izLen1Qinv[i] = zetasQinv[255 - i];
  }

  // Inverse len=2 (k=127..64)
  const izLen2 = new Int32Array(128);
  const izLen2Qinv = new Int32Array(128);
  for (let b = 0; b < 32; b++) {
    const za = zetas[127 - 2 * b];
    const zb = zetas[126 - 2 * b];
    izLen2[4 * b] = za;
    izLen2[4 * b + 1] = za;
    izLen2[4 * b + 2] = zb;
    izLen2[4 * b + 3] = zb;
    izLen2Qinv[4 * b] = zetasQinv[127 - 2 * b];
    izLen2Qinv[4 * b + 1] = zetasQinv[127 - 2 * b];
    izLen2Qinv[4 * b + 2] = zetasQinv[126 - 2 * b];
    izLen2Qinv[4 * b + 3] = zetasQinv[126 - 2 * b];
  }

  // Inverse NTT final stage folds F * R^2 mod± Q (so it cancels R^-1 from pointwise montMul!)
  const fMont2 = cmodQ(Number((BigInt(F) * BigInt(R2_MOD_Q)) % BigInt(Q)));
  const z1fMont2 = cmodQ(Number((BigInt(z1Raw) * BigInt(F) * BigInt(R2_MOD_Q)) % BigInt(Q)));

  const rcBytes = new Uint8Array(KECCAK_RC.length * 8);
  const rcView = new DataView(rcBytes.buffer);
  for (let i = 0; i < KECCAK_RC.length; i++) rcView.setBigUint64(i * 8, KECCAK_RC[i], true);
  const toBytes = (a: Int32Array): Uint8Array => {
    const out = new Uint8Array(a.length * 4);
    const dv = new DataView(out.buffer);
    for (let i = 0; i < a.length; i++) dv.setInt32(i * 4, a[i], true);
    return out;
  };

  return {
    rcBytes,
    zetas: toBytes(zetas),
    zetasQinv: toBytes(zetasQinv),
    zLen2: toBytes(zLen2),
    zLen2Qinv: toBytes(zLen2Qinv),
    zLen1: toBytes(zLen1),
    zLen1Qinv: toBytes(zLen1Qinv),
    izLen1: toBytes(izLen1),
    izLen1Qinv: toBytes(izLen1Qinv),
    izLen2: toBytes(izLen2),
    izLen2Qinv: toBytes(izLen2Qinv),
    fMont2,
    fMont2Qinv: i32mul(fMont2, QINV),
    z1fMont2,
    z1fMont2Qinv: i32mul(z1fMont2, QINV),
  };
})();

const PAD_HI_64 = BigInt('0x8000000000000000');

function montMul4Scalar(
  f: Scope<any, any>,
  a: Val<'i32x4'>,
  z64: Val<'i64x2'>,
  zQinv32: Val<'i32x4'>
): Val<'i32x4'> {
  const { i32x4, i64x2 } = f.types;
  const Q64 = i64x2.const(BigInt(Q));
  const m32 = i32x4.mul(a, zQinv32);
  const [aLo, aHi] = i32x4.to('i64x2', a);
  const [mLo, mHi] = i32x4.to('i64x2', m32);
  const dLo = i64x2.sub(i64x2.mul(aLo, z64), i64x2.mul(mLo, Q64));
  const dHi = i64x2.sub(i64x2.mul(aHi, z64), i64x2.mul(mHi, Q64));
  return i32x4.shuffleLanes(i32x4.fromN('i64x2', dLo), i32x4.fromN('i64x2', dHi), [1, 3, 5, 7]);
}

function montMul4Vec(
  f: Scope<any, any>,
  a: Val<'i32x4'>,
  z32: Val<'i32x4'>,
  zQinv32: Val<'i32x4'>
): Val<'i32x4'> {
  const { i32x4, i64x2 } = f.types;
  const Q64 = i64x2.const(BigInt(Q));
  const m32 = i32x4.mul(a, zQinv32);
  const [aLo, aHi] = i32x4.to('i64x2', a);
  const [zLo, zHi] = i32x4.to('i64x2', z32);
  const [mLo, mHi] = i32x4.to('i64x2', m32);
  const dLo = i64x2.sub(i64x2.mul(aLo, zLo), i64x2.mul(mLo, Q64));
  const dHi = i64x2.sub(i64x2.mul(aHi, zHi), i64x2.mul(mHi, Q64));
  return i32x4.shuffleLanes(i32x4.fromN('i64x2', dLo), i32x4.fromN('i64x2', dHi), [1, 3, 5, 7]);
}

function montReducePair64(f: Scope<any, any>, pLo: Val<'i64x2'>, pHi: Val<'i64x2'>): Val<'i32x4'> {
  const { i32x4, i64x2 } = f.types;
  const Q64 = i64x2.const(BigInt(Q));
  const QINV32 = i32x4.const(QINV);
  const pLow32 = i32x4.shuffleLanes(
    i32x4.fromN('i64x2', pLo),
    i32x4.fromN('i64x2', pHi),
    [0, 2, 4, 6]
  );
  const m32 = i32x4.mul(pLow32, QINV32);
  const [mLo, mHi] = i32x4.to('i64x2', m32);
  const dLo = i64x2.sub(pLo, i64x2.mul(mLo, Q64));
  const dHi = i64x2.sub(pHi, i64x2.mul(mHi, Q64));
  return i32x4.shuffleLanes(i32x4.fromN('i64x2', dLo), i32x4.fromN('i64x2', dHi), [1, 3, 5, 7]);
}

function montMul4Pair(f: Scope<any, any>, a: Val<'i32x4'>, b: Val<'i32x4'>): Val<'i32x4'> {
  const { i32x4, i64x2 } = f.types;
  const [aLo, aHi] = i32x4.to('i64x2', a);
  const [bLo, bHi] = i32x4.to('i64x2', b);
  return montReducePair64(f, i64x2.mul(aLo, bLo), i64x2.mul(aHi, bHi));
}

// Dilithium reduce32 on i32x4: maps any i32 in [-2^31+2^22, 2^31-2^22] to [-6283008, 6283008].
function reduce32Vec(f: Scope<any, any>, a: Val<'i32x4'>): Val<'i32x4'> {
  const { i32x4 } = f.types;
  const t = i32x4.shr(i32x4.add(a, i32x4.const(1 << 22)), 23);
  return i32x4.sub(a, i32x4.mul(t, i32x4.const(Q)));
}

// Map [-Q, Q] -> [0, Q - 1] in i32x4
function canonFromSignedQ(f: Scope<any, any>, v: Val<'i32x4'>): Val<'i32x4'> {
  const { i32x4 } = f.types;
  const QV = i32x4.const(Q);
  const v1 = i32x4.add(v, i32x4.and(i32x4.shr(v, 31), QV));
  return i32x4.sub(v1, i32x4.and(i32x4.shr(i32x4.sub(i32x4.const(Q - 1), v1), 31), QV));
}

// Map [-Q, Q] -> [-Q/2, Q/2] in i32x4
function centerFromSignedQ(f: Scope<any, any>, v: Val<'i32x4'>): Val<'i32x4'> {
  const { i32x4 } = f.types;
  const QV = i32x4.const(Q);
  const v1 = i32x4.add(v, i32x4.and(i32x4.shr(v, 31), QV));
  return i32x4.sub(v1, i32x4.and(i32x4.shr(i32x4.sub(i32x4.const(Q_HALF), v1), 31), QV));
}

export function genMlDsa() {
  // Polys pool layout (64 i32x4 vectors per poly = 1024 bytes):
  //    0 .. 55 : A (up to 8*7 = 56)
  //   56 .. 62 : s1Hat (L <= 7)
  //   63 .. 70 : s2Hat (K <= 8)
  //   71 .. 78 : t0Hat (K <= 8)
  //   79 .. 85 : y (L <= 7)
  //   86 .. 92 : zNtt / zOut (L <= 7)
  //   93 .. 100: w (K <= 8)
  //  101 .. 108: r0All (K <= 8)
  //  109       : cHat
  //  110       : tmp
  //  111       : tmp2
  const POLY_A = 0;
  const POLY_S1 = 56;
  const POLY_S2 = 63;
  const POLY_T0 = 71;
  const POLY_Y = 79;
  const POLY_Z = 86;
  const POLY_W = 93;
  const POLY_R0 = 101;
  const POLY_C = 109;
  const POLY_TMP = 110;
  const POLY_TMP2 = 111;

  const MAX_INLINE_MSG = 4096;

  const mod = new Module('ml_dsa')
    // Read-only constant tables (never wiped)
    .mem('rc', array('u64', {}, 24), TABLES.rcBytes)
    .mem('zetas', array('i32', {}, 256), TABLES.zetas)
    .mem('zetasQinv', array('i32', {}, 256), TABLES.zetasQinv)
    .mem('zLen2', array('i32x4', {}, 32), TABLES.zLen2)
    .mem('zLen2Qinv', array('i32x4', {}, 32), TABLES.zLen2Qinv)
    .mem('zLen1', array('i32x4', {}, 32), TABLES.zLen1)
    .mem('zLen1Qinv', array('i32x4', {}, 32), TABLES.zLen1Qinv)
    .mem('izLen1', array('i32x4', {}, 32), TABLES.izLen1)
    .mem('izLen1Qinv', array('i32x4', {}, 32), TABLES.izLen1Qinv)
    .mem('izLen2', array('i32x4', {}, 32), TABLES.izLen2)
    .mem('izLen2Qinv', array('i32x4', {}, 32), TABLES.izLen2Qinv)
    // Mutable working & I/O segments (all wiped by wipe())
    .mem('polys', array('i32x4', {}, 112, 64)) // 112 KiB
    .mem('kState1', array('u64', {}, 25))
    .mem('kState2', array('u64x2', {}, 25))
    .mem('kBuf0', array('u64', {}, 85)) // 680 B (5 SHAKE256 blocks)
    .mem('kBuf1', array('u64', {}, 85)) // 680 B
    .mem('seed', array('u64', {}, 16)) // 128 B (seedExpanded: rho || rhoPrime || K_)
    .mem('rho', array('u64', {}, 4)) // 32 B
    .mem('rhoPrime', array('u64', {}, 8)) // 64 B
    .mem('mu', array('u64', {}, 8)) // 64 B
    .mem('rnd', array('u64', {}, 4)) // 32 B
    .mem('tr', array('u64', {}, 8)) // 64 B
    .mem('cTilde', array('u8', {}, 64))
    .mem('cTilde2', array('u8', {}, 64))
    .mem('cTildeIn', array('u8', {}, 64 + 8 * 192)) // 1600 B
    .mem('w1', array('u8', {}, 8 * 256)) // 2048 B
    .mem('hRow', array('u8', {}, 256))
    .mem('hintBuf', array('u8', {}, 96)) // OMEGA + K <= 88
    .mem('pk', array('u8', {}, 2592))
    .mem('sk', array('u8', {}, 4896))
    .mem('sig', array('u8', {}, 4627))
    .mem('msg', array('u8', {}, MAX_INLINE_MSG))

    // ---- Keccak wrappers ----
    .fn('_keccakF1', [], 'void', (f) => {
      const st = f.memory.kState1;
      st.set(keccakF1(f, st.get(), f.memory.rc));
    })
    .fn('_keccakF2', [], 'void', (f) => {
      const st = f.memory.kState2;
      st.set(keccakF2(f, st.get(), f.memory.rc));
    })

    // ---- SHAKE256(pk[0..pkLen]) -> tr[0..7] (64 B) ----
    .fn('_hashTr', ['u32'], 'void', (f, pkLen) => {
      const { u32 } = f.types;
      const st = f.memory.kState1;
      const st8 = st.as8();
      const pk8 = f.memory.pk.as8();
      st8.zero();
      const [pos] = f.doWhile(
        [u32.const(0)],
        (p) => u32.le(u32.add(p, u32.const(136)), pkLen),
        (p) => {
          f.doN([], u32.const(136), (i) => {
            st8[i].mut.xor(pk8[u32.add(p, i)].get());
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
      st8[rem].mut.xor(u32.const(0x1f));
      st8[135].mut.xor(u32.const(0x80));
      f.functions._keccakF1.call();
      for (let i = 0; i < 8; i++) f.memory.tr[i].set(st[i].get());
    })

    // ---- SHAKE256(tr[0..63] || msg[0..msgLen]) -> mu[0..7] (64 B) ----
    .fn('_hashMu', ['u32'], 'void', (f, msgLen) => {
      const { u32 } = f.types;
      const st = f.memory.kState1;
      const st8 = st.as8();
      const msg8 = f.memory.msg.as8();
      st8.zero();
      for (let i = 0; i < 8; i++) st[i].set(f.memory.tr[i].get());
      // Remaining space in block 0 is 136 - 64 = 72 bytes
      f.ifElse(
        u32.lt(msgLen, u32.const(72)),
        [],
        () => {
          f.doN([], msgLen, (i) => {
            st8[u32.add(u32.const(64), i)].mut.xor(msg8[i].get());
            return [];
          });
          st8[u32.add(u32.const(64), msgLen)].mut.xor(u32.const(0x1f));
          st8[135].mut.xor(u32.const(0x80));
          f.functions._keccakF1.call();
        },
        () => {
          f.doN([], u32.const(72), (i) => {
            st8[u32.add(u32.const(64), i)].mut.xor(msg8[i].get());
            return [];
          });
          f.functions._keccakF1.call();
          const [pos] = f.forLoop(
            [u32.const(72)],
            (p) => u32.le(u32.add(p, u32.const(136)), msgLen),
            (p) => [u32.add(p, u32.const(136))],
            (p) => {
              f.doN([], u32.const(136), (i) => {
                st8[i].mut.xor(msg8[u32.add(p, i)].get());
                return [];
              });
              f.functions._keccakF1.call();
              return [p];
            }
          );
          const rem = u32.sub(msgLen, pos);
          f.doN([], rem, (i) => {
            st8[i].mut.xor(msg8[u32.add(pos, i)].get());
            return [];
          });
          st8[rem].mut.xor(u32.const(0x1f));
          st8[135].mut.xor(u32.const(0x80));
          f.functions._keccakF1.call();
        }
      );
      for (let i = 0; i < 8; i++) f.memory.mu[i].set(st[i].get());
    })

    // ---- SHAKE256(cTildeIn[0..inLen]) -> dst (0=cTilde, 1=cTilde2), outLen (32/48/64) ----
    .fn('_hashCTilde', ['u32', 'u32', 'u32'], 'void', (f, inLen, outLen, dstSel) => {
      const { u32 } = f.types;
      const st = f.memory.kState1;
      const st8 = st.as8();
      const in8 = f.memory.cTildeIn.as8();
      st8.zero();
      const [pos] = f.doWhile(
        [u32.const(0)],
        (p) => u32.le(u32.add(p, u32.const(136)), inLen),
        (p) => {
          f.doN([], u32.const(136), (i) => {
            st8[i].mut.xor(in8[u32.add(p, i)].get());
            return [];
          });
          f.functions._keccakF1.call();
          return [u32.add(p, u32.const(136))];
        }
      );
      const rem = u32.sub(inLen, pos);
      f.doN([], rem, (i) => {
        st8[i].mut.xor(in8[u32.add(pos, i)].get());
        return [];
      });
      st8[rem].mut.xor(u32.const(0x1f));
      st8[135].mut.xor(u32.const(0x80));
      f.functions._keccakF1.call();
      const c0 = f.memory.cTilde.as8();
      const c1 = f.memory.cTilde2.as8();
      f.ifElse(
        dstSel,
        [],
        () => {
          f.doN([], outLen, (i) => {
            c1[i].set(st8[i].get());
            return [];
          });
        },
        () => {
          f.doN([], outLen, (i) => {
            c0[i].set(st8[i].get());
            return [];
          });
        }
      );
    })

    // ---- Parse RejNTT (168 B) from kBuf (bufSel: 0 or 1) -> polys[pIdx] ----
    .fn('_parseRejNTT', ['u32', 'u32', 'u32'], 'u32', (f, bufSel, pIdx, cntInit) => {
      const { u32 } = f.types;
      const out32 = f.memory.polys[pIdx].as32('u32');
      const b0Arr = f.memory.kBuf0.as8();
      const b1Arr = f.memory.kBuf1.as8();
      const [cntOut] = f.forLoop(
        [cntInit, u32.const(0)],
        (cnt, p) => u32.and(u32.lt(p, u32.const(168)), u32.lt(cnt, u32.const(N))),
        (cnt, p) => [cnt, u32.add(p, u32.const(3))],
        (cnt, p) => {
          const b0 = u32.select(bufSel, b1Arr[p].get(), b0Arr[p].get());
          const b1 = u32.select(
            bufSel,
            b1Arr[u32.add(p, u32.const(1))].get(),
            b0Arr[u32.add(p, u32.const(1))].get()
          );
          const b2 = u32.select(
            bufSel,
            b1Arr[u32.add(p, u32.const(2))].get(),
            b0Arr[u32.add(p, u32.const(2))].get()
          );
          const t = u32.and(u32.or(b0, u32.shl(b1, 8), u32.shl(b2, 16)), u32.const(0x7fffff));
          const [cnt1] = f.ifElse(u32.lt(t, u32.const(Q)), [cnt], (c) => {
            out32[c].set(t);
            return [u32.add(c, u32.const(1))];
          });
          return [cnt1, p];
        }
      );
      return cntOut;
    })

    // ---- 2-lane SIMD ExpandA pair from rho[0..3] ----
    .fn(
      '_expandAPair',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, p0, x0, y0, p1, x1, y1) => {
        const { u32, u64, u64x2 } = f.types;
        const st = f.memory.kState2;
        for (let i = 0; i < 4; i++) st[i].set(u64x2.splat(f.memory.rho[i].get()));
        const w4a = u64.fromN('u32', u32.or(x0, u32.shl(y0, 8), u32.const(0x1f0000)));
        const w4b = u64.fromN('u32', u32.or(x1, u32.shl(y1, 8), u32.const(0x1f0000)));
        st[4].set(u64x2.fromN('u64', [w4a, w4b]));
        const Z2 = u64x2.const(BigInt(0));
        for (let i = 5; i < 25; i++) st[i].set(i === 20 ? u64x2.const(PAD_HI_64) : Z2);
        f.doWhile(
          [u32.const(0), u32.const(0)],
          (c0, c1) => u32.or(u32.lt(c0, u32.const(N)), u32.lt(c1, u32.const(N))),
          (c0, c1) => {
            f.functions._keccakF2.call();
            for (let w = 0; w < 21; w++) {
              const v = st[w].get();
              f.memory.kBuf0[w].set(u64x2.extractLane(v, 0));
              f.memory.kBuf1[w].set(u64x2.extractLane(v, 1));
            }
            const [nc0] = f.ifElse(u32.lt(c0, u32.const(N)), [c0], (c) =>
              f.functions._parseRejNTT.call(u32.const(0), p0, c)
            );
            const [nc1] = f.ifElse(u32.lt(c1, u32.const(N)), [c1], (c) =>
              f.functions._parseRejNTT.call(u32.const(1), p1, c)
            );
            return [nc0, nc1];
          }
        );
      }
    )

    // ---- Expand entire K*L matrix A (note: K*L is always even! 16, 30, 56) ----
    .fn('_expandA', ['u32', 'u32'], 'void', (f, K, L) => {
      const { u32 } = f.types;
      const pairs = u32.shr(u32.mul(K, L), 1);
      f.doN([], pairs, (p) => {
        const idx0 = u32.shl(p, 1);
        const idx1 = u32.add(idx0, u32.const(1));
        const r0 = u32.div(idx0, L);
        const c0 = u32.rem(idx0, L);
        const r1 = u32.div(idx1, L);
        const c1 = u32.rem(idx1, L);
        f.functions._expandAPair.call(idx0, c0, r0, idx1, c1, r1);
        return [];
      });
    })

    // ---- Parse RejBounded (136 B) from kBuf (bufSel: 0 or 1) -> polys[pIdx] ----
    .fn(
      '_parseRejBounded',
      ['u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, bufSel, pIdx, cntInit, eta) => {
        const { u32, i32 } = f.types;
        const out32 = f.memory.polys[pIdx].as32('i32');
        const b0Arr = f.memory.kBuf0.as8();
        const b1Arr = f.memory.kBuf1.as8();
        const [cntOut] = f.forLoop(
          [cntInit, u32.const(0)],
          (cnt, p) => u32.and(u32.lt(p, u32.const(136)), u32.lt(cnt, u32.const(N))),
          (cnt, p) => [cnt, u32.add(p, u32.const(1))],
          (cnt, p) => {
            const byte = u32.select(bufSel, b1Arr[p].get(), b0Arr[p].get());
            const t0 = u32.and(byte, u32.const(0x0f));
            const t1 = u32.shr(byte, 4);
            const [cnt2] = f.ifElse(
              u32.eq(eta, u32.const(2)),
              [cnt],
              (cIn) => {
                const [c1] = f.ifElse(u32.lt(t0, u32.const(15)), [cIn], (c) => {
                  const mod5 = u32.sub(
                    t0,
                    u32.mul(u32.shr(u32.mul(u32.const(205), t0), 10), u32.const(5))
                  );
                  out32[c].set(i32.sub(i32.const(2), i32.fromN('u32', mod5)));
                  return [u32.add(c, u32.const(1))];
                });
                const [c2] = f.ifElse(
                  u32.and(u32.lt(t1, u32.const(15)), u32.lt(c1, u32.const(N))),
                  [c1],
                  (c) => {
                    const mod5 = u32.sub(
                      t1,
                      u32.mul(u32.shr(u32.mul(u32.const(205), t1), 10), u32.const(5))
                    );
                    out32[c].set(i32.sub(i32.const(2), i32.fromN('u32', mod5)));
                    return [u32.add(c, u32.const(1))];
                  }
                );
                return [c2];
              },
              (cIn) => {
                const [c1] = f.ifElse(u32.lt(t0, u32.const(9)), [cIn], (c) => {
                  out32[c].set(i32.sub(i32.const(4), i32.fromN('u32', t0)));
                  return [u32.add(c, u32.const(1))];
                });
                const [c2] = f.ifElse(
                  u32.and(u32.lt(t1, u32.const(9)), u32.lt(c1, u32.const(N))),
                  [c1],
                  (c) => {
                    out32[c].set(i32.sub(i32.const(4), i32.fromN('u32', t1)));
                    return [u32.add(c, u32.const(1))];
                  }
                );
                return [c2];
              }
            );
            return [cnt2, p];
          }
        );
        return cntOut;
      }
    )

    // ---- 2-lane SIMD ExpandS pair from rhoPrime[0..7] with nonces n0, n1 ----
    .fn('_expandEtaPair', ['u32', 'u32', 'u32', 'u32', 'u32'], 'void', (f, p0, n0, p1, n1, eta) => {
      const { u32, u64, u64x2 } = f.types;
      const st = f.memory.kState2;
      for (let i = 0; i < 8; i++) st[i].set(u64x2.splat(f.memory.rhoPrime[i].get()));
      const w8a = u64.fromN('u32', u32.or(u32.and(n0, u32.const(0xffff)), u32.const(0x1f0000)));
      const w8b = u64.fromN('u32', u32.or(u32.and(n1, u32.const(0xffff)), u32.const(0x1f0000)));
      st[8].set(u64x2.fromN('u64', [w8a, w8b]));
      const Z2 = u64x2.const(BigInt(0));
      for (let i = 9; i < 25; i++) st[i].set(i === 16 ? u64x2.const(PAD_HI_64) : Z2);
      f.doWhile(
        [u32.const(0), u32.const(0)],
        (c0, c1) => u32.or(u32.lt(c0, u32.const(N)), u32.lt(c1, u32.const(N))),
        (c0, c1) => {
          f.functions._keccakF2.call();
          for (let w = 0; w < 17; w++) {
            const v = st[w].get();
            f.memory.kBuf0[w].set(u64x2.extractLane(v, 0));
            f.memory.kBuf1[w].set(u64x2.extractLane(v, 1));
          }
          const [nc0] = f.ifElse(u32.lt(c0, u32.const(N)), [c0], (c) =>
            f.functions._parseRejBounded.call(u32.const(0), p0, c, eta)
          );
          const [nc1] = f.ifElse(u32.lt(c1, u32.const(N)), [c1], (c) =>
            f.functions._parseRejBounded.call(u32.const(1), p1, c, eta)
          );
          return [nc0, nc1];
        }
      );
    })

    // ---- 1-lane ExpandS from rhoPrime[0..7] with nonce n0 ----
    .fn('_expandEta1', ['u32', 'u32', 'u32'], 'void', (f, p0, n0, eta) => {
      const { u32, u64 } = f.types;
      const st = f.memory.kState1;
      for (let i = 0; i < 8; i++) st[i].set(f.memory.rhoPrime[i].get());
      st[8].set(u64.fromN('u32', u32.or(u32.and(n0, u32.const(0xffff)), u32.const(0x1f0000))));
      for (let i = 9; i < 25; i++) st[i].set(u64.const(i === 16 ? PAD_HI_64 : BigInt(0)));
      f.doWhile(
        [u32.const(0)],
        (c0) => u32.lt(c0, u32.const(N)),
        (c0) => {
          f.functions._keccakF1.call();
          for (let w = 0; w < 17; w++) f.memory.kBuf0[w].set(st[w].get());
          return f.functions._parseRejBounded.call(u32.const(0), p0, c0, eta);
        }
      );
    })

    // ---- UnpackZ from kBuf (bufSel: 0 or 1, or 2 = sig[srcOff]) -> polys[pIdx] ----
    .fn(
      '_unpackZFromBuf',
      ['u32', 'u32', 'u32', 'u32'],
      'void',
      (f, srcSel, srcOff, pIdx, gamma1) => {
        const { u32, i32 } = f.types;
        const out32 = f.memory.polys[pIdx].as32('i32');
        const b0A = f.memory.kBuf0.as8();
        const b1A = f.memory.kBuf1.as8();
        const sigA = f.memory.sig.as8();
        const rd = (idx: Val<'u32'>) =>
          u32.select(
            u32.eq(srcSel, u32.const(2)),
            sigA[u32.add(srcOff, idx)].get(),
            u32.select(srcSel, b1A[idx].get(), b0A[idx].get())
          );
        f.ifElse(
          u32.eq(gamma1, u32.const(GAMMA1_17)),
          [],
          () => {
            // 18 bits: 4 coeffs per 9 bytes
            f.doN([], u32.const(64), (i) => {
              const j = u32.shl(i, 2);
              const o = u32.mul(i, u32.const(9));
              const bs: Val<'u32'>[] = [];
              for (let k = 0; k < 9; k++) bs.push(rd(k === 0 ? o : u32.add(o, u32.const(k))));
              const t0 = u32.or(
                bs[0],
                u32.shl(bs[1], 8),
                u32.shl(u32.and(bs[2], u32.const(3)), 16)
              );
              const t1 = u32.or(
                u32.shr(bs[2], 2),
                u32.shl(bs[3], 6),
                u32.shl(u32.and(bs[4], u32.const(0x0f)), 14)
              );
              const t2 = u32.or(
                u32.shr(bs[4], 4),
                u32.shl(bs[5], 4),
                u32.shl(u32.and(bs[6], u32.const(0x3f)), 12)
              );
              const t3 = u32.or(u32.shr(bs[6], 6), u32.shl(bs[7], 2), u32.shl(bs[8], 10));
              const G1 = i32.const(GAMMA1_17);
              out32[j].set(i32.sub(G1, i32.fromN('u32', t0)));
              out32[u32.add(j, u32.const(1))].set(i32.sub(G1, i32.fromN('u32', t1)));
              out32[u32.add(j, u32.const(2))].set(i32.sub(G1, i32.fromN('u32', t2)));
              out32[u32.add(j, u32.const(3))].set(i32.sub(G1, i32.fromN('u32', t3)));
              return [];
            });
          },
          () => {
            // 20 bits: 2 coeffs per 5 bytes
            f.doN([], u32.const(128), (i) => {
              const j = u32.shl(i, 1);
              const o = u32.mul(i, u32.const(5));
              const b0 = rd(o);
              const b1 = rd(u32.add(o, u32.const(1)));
              const b2 = rd(u32.add(o, u32.const(2)));
              const b3 = rd(u32.add(o, u32.const(3)));
              const b4 = rd(u32.add(o, u32.const(4)));
              const t0 = u32.or(b0, u32.shl(b1, 8), u32.shl(u32.and(b2, u32.const(0x0f)), 16));
              const t1 = u32.or(u32.shr(b2, 4), u32.shl(b3, 4), u32.shl(b4, 12));
              const G1 = i32.const(GAMMA1_19);
              out32[j].set(i32.sub(G1, i32.fromN('u32', t0)));
              out32[u32.add(j, u32.const(1))].set(i32.sub(G1, i32.fromN('u32', t1)));
              return [];
            });
          }
        );
      }
    )

    // ---- 2-lane SIMD ExpandMask pair (kappa0, kappa1) -> polys[p0], polys[p1] ----
    .fn(
      '_expandMaskPair',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, p0, k0, p1, k1, gamma1) => {
        const { u32, u64, u64x2 } = f.types;
        const st = f.memory.kState2;
        for (let i = 0; i < 8; i++) st[i].set(u64x2.splat(f.memory.rhoPrime[i].get()));
        const w8a = u64.fromN('u32', u32.or(u32.and(k0, u32.const(0xffff)), u32.const(0x1f0000)));
        const w8b = u64.fromN('u32', u32.or(u32.and(k1, u32.const(0xffff)), u32.const(0x1f0000)));
        st[8].set(u64x2.fromN('u64', [w8a, w8b]));
        const Z2 = u64x2.const(BigInt(0));
        for (let i = 9; i < 25; i++) st[i].set(i === 16 ? u64x2.const(PAD_HI_64) : Z2);
        // Squeeze 5 blocks (5 * 136 = 680 >= 640 bytes)
        f.doN([], u32.const(5), (blk) => {
          f.functions._keccakF2.call();
          const base = u32.mul(blk, u32.const(17));
          for (let w = 0; w < 17; w++) {
            const v = st[w].get();
            const idx = w === 0 ? base : u32.add(base, u32.const(w));
            f.memory.kBuf0[idx].set(u64x2.extractLane(v, 0));
            f.memory.kBuf1[idx].set(u64x2.extractLane(v, 1));
          }
          return [];
        });
        f.functions._unpackZFromBuf.call(u32.const(0), u32.const(0), p0, gamma1);
        f.functions._unpackZFromBuf.call(u32.const(1), u32.const(0), p1, gamma1);
      }
    )

    // ---- 1-lane ExpandMask (k0) -> polys[p0] ----
    .fn('_expandMask1', ['u32', 'u32', 'u32'], 'void', (f, p0, k0, gamma1) => {
      const { u32, u64 } = f.types;
      const st = f.memory.kState1;
      for (let i = 0; i < 8; i++) st[i].set(f.memory.rhoPrime[i].get());
      st[8].set(u64.fromN('u32', u32.or(u32.and(k0, u32.const(0xffff)), u32.const(0x1f0000))));
      for (let i = 9; i < 25; i++) st[i].set(u64.const(i === 16 ? PAD_HI_64 : BigInt(0)));
      f.doN([], u32.const(5), (blk) => {
        f.functions._keccakF1.call();
        const base = u32.mul(blk, u32.const(17));
        for (let w = 0; w < 17; w++) {
          f.memory.kBuf0[w === 0 ? base : u32.add(base, u32.const(w))].set(st[w].get());
        }
        return [];
      });
      f.functions._unpackZFromBuf.call(u32.const(0), u32.const(0), p0, gamma1);
    })

    // ---- SampleInBall(cTilde[0..cTildeLen], tau) -> polys[POLY_C] ----
    .fn('_sampleInBall', ['u32', 'u32'], 'void', (f, cTildeLen, tau) => {
      const { u32, i32, u64 } = f.types;
      const st = f.memory.kState1;
      const st8 = st.as8();
      const c8 = f.memory.cTilde.as8();
      st8.zero();
      f.doN([], cTildeLen, (i) => {
        st8[i].set(c8[i].get());
        return [];
      });
      st8[cTildeLen].mut.xor(u32.const(0x1f));
      st8[135].mut.xor(u32.const(0x80));
      f.functions._keccakF1.call();
      const signs0 = st[0].get();
      const polyC = f.memory.polys[POLY_C];
      polyC.as8().zero();
      const out32 = polyC.as32('i32');
      const start = u32.sub(u32.const(N), tau);
      f.forLoop(
        [start, u32.const(8), signs0],
        (i) => u32.lt(i, u32.const(N)),
        (i, pos, signs) => [u32.add(i, u32.const(1)), pos, u64.shr(signs, 1)],
        (i, posIn, signs) => {
          const [b, posOut] = f.doWhile(
            [u32.const(0), posIn],
            (bv) => u32.gt(bv, i),
            (_bv, p) => {
              const [p1] = f.ifElse(u32.ge(p, u32.const(136)), [p], () => {
                f.functions._keccakF1.call();
                return [u32.const(0)];
              });
              return [st8[p1].get(), u32.add(p1, u32.const(1))];
            }
          );
          out32[i].set(out32[b].get());
          const [signsLo] = u64.to('u32', signs);
          const bit = u32.and(signsLo, u32.const(1));
          out32[b].set(i32.sub(i32.const(1), i32.fromN('u32', u32.shl(bit, 1))));
          return [i, posOut, signs];
        }
      );
    })

    // ---- i32x4 SIMD Forward NTT on polys[pIdx] ----
    .fn('_nttForward', ['u32'], 'void', (f, pIdx) => {
      const { u32, i32x4, i64, i64x2 } = f.types;
      const poly = f.memory.polys[pIdx];
      const zetas = f.memory.zetas;
      const zq = f.memory.zetasQinv;
      // Stages 1..6: lenVec = 32, 16, 8, 4, 2, 1 (len = 128, 64, 32, 16, 8, 4)
      f.forLoop(
        [u32.const(32), u32.const(1)],
        (lenVec) => u32.ge(lenVec, u32.const(1)),
        (lenVec, k) => [u32.shr(lenVec, 1), k],
        (lenVec, kInit) => {
          const step = u32.shl(lenVec, 1);
          const [, kNext] = f.forLoop(
            [u32.const(0), kInit],
            (start) => u32.lt(start, u32.const(64)),
            (start, k) => [u32.add(start, step), u32.add(k, u32.const(1))],
            (start, k) => {
              const z64 = i64x2.splat(i64.fromN('i32', zetas[k].get()));
              const zqV = i32x4.splat(zq[k].get());
              f.doN([], lenVec, (j) => {
                const i0 = u32.add(start, j);
                const i1 = u32.add(i0, lenVec);
                const x0 = poly[i0].get();
                const x1 = poly[i1].get();
                const t = montMul4Scalar(f, x1, z64, zqV);
                poly[i0].set(i32x4.add(x0, t));
                poly[i1].set(i32x4.sub(x0, t));
                return [];
              });
              return [start, k];
            }
          );
          return [lenVec, kNext];
        }
      );
      // Fused Stage 7 (len = 2) + Stage 8 (len = 1) on vector pairs b = 0..31
      f.doN([], u32.const(32), (b) => {
        const idx0 = u32.shl(b, 1);
        const idx1 = u32.add(idx0, u32.const(1));
        let v0 = poly[idx0].get();
        let v1 = poly[idx1].get();
        // Stage 7: len = 2
        {
          const lo = i32x4.shuffleLanes(v0, v1, [0, 1, 4, 5]);
          const hi = i32x4.shuffleLanes(v0, v1, [2, 3, 6, 7]);
          const t = montMul4Vec(f, hi, f.memory.zLen2[b].get(), f.memory.zLen2Qinv[b].get());
          const nLo = i32x4.add(lo, t);
          const nHi = i32x4.sub(lo, t);
          v0 = i32x4.shuffleLanes(nLo, nHi, [0, 1, 4, 5]);
          v1 = i32x4.shuffleLanes(nLo, nHi, [2, 3, 6, 7]);
        }
        // Stage 8: len = 1
        {
          const lo = i32x4.shuffleLanes(v0, v1, [0, 2, 4, 6]);
          const hi = i32x4.shuffleLanes(v0, v1, [1, 3, 5, 7]);
          const t = montMul4Vec(f, hi, f.memory.zLen1[b].get(), f.memory.zLen1Qinv[b].get());
          const nLo = i32x4.add(lo, t);
          const nHi = i32x4.sub(lo, t);
          v0 = i32x4.shuffleLanes(nLo, nHi, [0, 4, 1, 5]);
          v1 = i32x4.shuffleLanes(nLo, nHi, [2, 6, 3, 7]);
        }
        poly[idx0].set(v0);
        poly[idx1].set(v1);
        return [];
      });
    })

    // ---- i32x4 SIMD Inverse NTT on polys[pIdx] (folds F * R^2 mod± Q!) ----
    .fn('_nttInverse', ['u32'], 'void', (f, pIdx) => {
      const { u32, i32x4, i64, i64x2 } = f.types;
      const poly = f.memory.polys[pIdx];
      const zetas = f.memory.zetas;
      const zq = f.memory.zetasQinv;
      // Fused Stage 1 (len = 1) + Stage 2 (len = 2) + Stage 3 (len = 4) + reduce32!
      f.doN([], u32.const(32), (b) => {
        const idx0 = u32.shl(b, 1);
        const idx1 = u32.add(idx0, u32.const(1));
        let v0 = poly[idx0].get();
        let v1 = poly[idx1].get();
        // Stage 1: len = 1
        {
          const lo = i32x4.shuffleLanes(v0, v1, [0, 2, 4, 6]);
          const hi = i32x4.shuffleLanes(v0, v1, [1, 3, 5, 7]);
          const nLo = i32x4.add(lo, hi);
          const nHi = montMul4Vec(
            f,
            i32x4.sub(hi, lo),
            f.memory.izLen1[b].get(),
            f.memory.izLen1Qinv[b].get()
          );
          v0 = i32x4.shuffleLanes(nLo, nHi, [0, 4, 1, 5]);
          v1 = i32x4.shuffleLanes(nLo, nHi, [2, 6, 3, 7]);
        }
        // Stage 2: len = 2
        {
          const lo = i32x4.shuffleLanes(v0, v1, [0, 1, 4, 5]);
          const hi = i32x4.shuffleLanes(v0, v1, [2, 3, 6, 7]);
          const nLo = i32x4.add(lo, hi);
          const nHi = montMul4Vec(
            f,
            i32x4.sub(hi, lo),
            f.memory.izLen2[b].get(),
            f.memory.izLen2Qinv[b].get()
          );
          v0 = i32x4.shuffleLanes(nLo, nHi, [0, 1, 4, 5]);
          v1 = i32x4.shuffleLanes(nLo, nHi, [2, 3, 6, 7]);
        }
        // Stage 3: len = 4 (k = 63 - b)
        {
          const k = u32.sub(u32.const(63), b);
          const z64 = i64x2.splat(i64.fromN('i32', zetas[k].get()));
          const zqV = i32x4.splat(zq[k].get());
          poly[idx0].set(reduce32Vec(f, i32x4.add(v0, v1)));
          poly[idx1].set(montMul4Scalar(f, i32x4.sub(v1, v0), z64, zqV));
        }
        return [];
      });
      // Stages 4..7: lenVec = 2, 4, 8, 16 (len = 8, 16, 32, 64), k = 31..2
      f.forLoop(
        [u32.const(2), u32.const(31)],
        (lenVec) => u32.le(lenVec, u32.const(16)),
        (lenVec, k) => [u32.shl(lenVec, 1), k],
        (lenVec, kInit) => {
          const step = u32.shl(lenVec, 1);
          const [, kNext] = f.forLoop(
            [u32.const(0), kInit],
            (start) => u32.lt(start, u32.const(64)),
            (start, k) => [u32.add(start, step), u32.sub(k, u32.const(1))],
            (start, k) => {
              const z64 = i64x2.splat(i64.fromN('i32', zetas[k].get()));
              const zqV = i32x4.splat(zq[k].get());
              f.doN([], lenVec, (j) => {
                const i0 = u32.add(start, j);
                const i1 = u32.add(i0, lenVec);
                const x0 = poly[i0].get();
                const x1 = poly[i1].get();
                poly[i0].set(i32x4.add(x0, x1));
                poly[i1].set(montMul4Scalar(f, i32x4.sub(x1, x0), z64, zqV));
                return [];
              });
              return [start, k];
            }
          );
          return [lenVec, kNext];
        }
      );
      // Stage 8: len = 128 (lenVec = 32), folds F_MONT2 and z1fMont2
      const f64 = i64x2.const(BigInt(TABLES.fMont2));
      const fq32 = i32x4.const(TABLES.fMont2Qinv);
      const z1f64 = i64x2.const(BigInt(TABLES.z1fMont2));
      const z1fq32 = i32x4.const(TABLES.z1fMont2Qinv);
      f.doN([], u32.const(32), (j) => {
        const j1 = u32.add(j, u32.const(32));
        const x0 = poly[j].get();
        const x1 = poly[j1].get();
        poly[j].set(montMul4Scalar(f, i32x4.add(x0, x1), f64, fq32));
        poly[j1].set(montMul4Scalar(f, i32x4.sub(x1, x0), z1f64, z1fq32));
        return [];
      });
    })

    // ---- Fused i64x2 matrix-row dot product: polys[dst] = montReduce(sum_{j=0..L-1} A[aRow+j] * polys[zBase+j]) ----
    .fn('_matRowMul', ['u32', 'u32', 'u32', 'u32'], 'void', (f, dst, aRow, zBase, L) => {
      const { u32, i32x4, i64x2 } = f.types;
      const outPoly = f.memory.polys[dst];
      f.doN([], u32.const(64), (v) => {
        const [accLo, accHi] = f.doN(
          [i64x2.const(BigInt(0)), i64x2.const(BigInt(0))],
          L,
          (j, lo, hi) => {
            const [aLo, aHi] = i32x4.to('i64x2', f.memory.polys[u32.add(aRow, j)][v].get());
            const [zLo, zHi] = i32x4.to('i64x2', f.memory.polys[u32.add(zBase, j)][v].get());
            return [i64x2.add(lo, i64x2.mul(aLo, zLo)), i64x2.add(hi, i64x2.mul(aHi, zHi))];
          }
        );
        outPoly[v].set(montReducePair64(f, accLo, accHi));
        return [];
      });
    })

    // ---- Pointwise Montgomery multiply: polys[dst] = montMul(polys[a], polys[b]) ----
    .fn('_polyMulMont', ['u32', 'u32', 'u32'], 'void', (f, dst, aIdx, bIdx) => {
      const { u32 } = f.types;
      const dstP = f.memory.polys[dst];
      const aP = f.memory.polys[aIdx];
      const bP = f.memory.polys[bIdx];
      f.doN([], u32.const(64), (v) => {
        dstP[v].set(montMul4Pair(f, aP[v].get(), bP[v].get()));
        return [];
      });
    })

    // ---- Power2Round((polys[tIdx] + polys[s2Idx]) mod Q) -> t1 in polys[POLY_TMP2], t0 in polys[tIdx] ----
    .fn('_power2Round', ['u32', 'u32'], 'void', (f, tIdx, s2Idx) => {
      const { u32, i32x4 } = f.types;
      const tP = f.memory.polys[tIdx];
      const s2P = f.memory.polys[s2Idx];
      const t1P = f.memory.polys[POLY_TMP2];
      const QV = i32x4.const(Q);
      const QM1 = i32x4.const(Q - 1);
      const BIAS = i32x4.const(4095);
      f.doN([], u32.const(64), (v) => {
        let x = i32x4.add(tP[v].get(), s2P[v].get());
        x = i32x4.add(x, i32x4.and(i32x4.shr(x, 31), QV));
        x = i32x4.add(x, i32x4.and(i32x4.shr(x, 31), QV));
        x = i32x4.sub(x, i32x4.and(i32x4.shr(i32x4.sub(QM1, x), 31), QV));
        const r1 = i32x4.shr(i32x4.add(x, BIAS), D);
        t1P[v].set(r1);
        tP[v].set(i32x4.sub(x, i32x4.shl(r1, D)));
        return [];
      });
    })

    // ---- Branchless norm check on centered polys[pIdx] against B: returns 1 if ||p||∞ >= B ----
    .fn('_polyChknorm', ['u32', 'u32'], 'u32', (f, pIdx, B) => {
      const { u32, i32, i32x4 } = f.types;
      const p = f.memory.polys[pIdx];
      const bm1 = i32x4.splat(i32.sub(i32.fromN('u32', B), i32.const(1)));
      const [badV] = f.doN([i32x4.const(0)], u32.const(64), (v, acc) => {
        const x = p[v].get();
        const m = i32x4.shr(x, 31);
        const abs = i32x4.sub(i32x4.xor(x, m), m);
        return [i32x4.or(acc, i32x4.shr(i32x4.sub(bm1, abs), 31))];
      });
      const b0 = u32.fromN('i32', i32x4.extractLane(badV, 0));
      const b1 = u32.fromN('i32', i32x4.extractLane(badV, 1));
      const b2 = u32.fromN('i32', i32x4.extractLane(badV, 2));
      const b3 = u32.fromN('i32', i32x4.extractLane(badV, 3));
      return u32.ne(u32.or(b0, b1, b2, b3), u32.const(0));
    })

    // ---- Pack/Unpack helpers ----
    .fn('_packT1', ['u32', 'u32'], 'void', (f, pkOff, pIdx) => {
      const { u32 } = f.types;
      const p32 = f.memory.polys[pIdx].as32('u32');
      const pk8 = f.memory.pk.as8();
      f.doN([], u32.const(64), (i) => {
        const j = u32.shl(i, 2);
        const o = u32.add(pkOff, u32.mul(i, u32.const(5)));
        const t0 = p32[j].get();
        const t1 = p32[u32.add(j, u32.const(1))].get();
        const t2 = p32[u32.add(j, u32.const(2))].get();
        const t3 = p32[u32.add(j, u32.const(3))].get();
        pk8[o].set(u32.and(t0, u32.const(0xff)));
        pk8[u32.add(o, u32.const(1))].set(
          u32.and(u32.or(u32.shr(t0, 8), u32.shl(t1, 2)), u32.const(0xff))
        );
        pk8[u32.add(o, u32.const(2))].set(
          u32.and(u32.or(u32.shr(t1, 6), u32.shl(t2, 4)), u32.const(0xff))
        );
        pk8[u32.add(o, u32.const(3))].set(
          u32.and(u32.or(u32.shr(t2, 4), u32.shl(t3, 6)), u32.const(0xff))
        );
        pk8[u32.add(o, u32.const(4))].set(u32.and(u32.shr(t3, 2), u32.const(0xff)));
        return [];
      });
    })

    .fn('_unpackT1ShlD', ['u32', 'u32'], 'void', (f, pIdx, pkOff) => {
      const { u32 } = f.types;
      const p32 = f.memory.polys[pIdx].as32('u32');
      const pk8 = f.memory.pk.as8();
      f.doN([], u32.const(64), (i) => {
        const j = u32.shl(i, 2);
        const o = u32.add(pkOff, u32.mul(i, u32.const(5)));
        const b0 = pk8[o].get();
        const b1 = pk8[u32.add(o, u32.const(1))].get();
        const b2 = pk8[u32.add(o, u32.const(2))].get();
        const b3 = pk8[u32.add(o, u32.const(3))].get();
        const b4 = pk8[u32.add(o, u32.const(4))].get();
        p32[j].set(u32.shl(u32.or(b0, u32.shl(u32.and(b1, u32.const(3)), 8)), D));
        p32[u32.add(j, u32.const(1))].set(
          u32.shl(u32.or(u32.shr(b1, 2), u32.shl(u32.and(b2, u32.const(0x0f)), 6)), D)
        );
        p32[u32.add(j, u32.const(2))].set(
          u32.shl(u32.or(u32.shr(b2, 4), u32.shl(u32.and(b3, u32.const(0x3f)), 4)), D)
        );
        p32[u32.add(j, u32.const(3))].set(u32.shl(u32.or(u32.shr(b3, 6), u32.shl(b4, 2)), D));
        return [];
      });
    })

    .fn('_packT0', ['u32', 'u32'], 'void', (f, skOff, pIdx) => {
      const { u32, i32 } = f.types;
      const p32 = f.memory.polys[pIdx].as32('i32');
      const sk8 = f.memory.sk.as8();
      f.doN([], u32.const(32), (i) => {
        const j = u32.shl(i, 3);
        const o = u32.add(skOff, u32.mul(i, u32.const(13)));
        const ts: Val<'u32'>[] = [];
        for (let k = 0; k < 8; k++) {
          ts.push(
            u32.fromN(
              'i32',
              i32.sub(i32.const(T0_BIAS), p32[k === 0 ? j : u32.add(j, u32.const(k))].get())
            )
          );
        }
        sk8[o].set(u32.and(ts[0], u32.const(0xff)));
        sk8[u32.add(o, u32.const(1))].set(
          u32.and(u32.or(u32.shr(ts[0], 8), u32.shl(ts[1], 5)), u32.const(0xff))
        );
        sk8[u32.add(o, u32.const(2))].set(u32.and(u32.shr(ts[1], 3), u32.const(0xff)));
        sk8[u32.add(o, u32.const(3))].set(
          u32.and(u32.or(u32.shr(ts[1], 11), u32.shl(ts[2], 2)), u32.const(0xff))
        );
        sk8[u32.add(o, u32.const(4))].set(
          u32.and(u32.or(u32.shr(ts[2], 6), u32.shl(ts[3], 7)), u32.const(0xff))
        );
        sk8[u32.add(o, u32.const(5))].set(u32.and(u32.shr(ts[3], 1), u32.const(0xff)));
        sk8[u32.add(o, u32.const(6))].set(
          u32.and(u32.or(u32.shr(ts[3], 9), u32.shl(ts[4], 4)), u32.const(0xff))
        );
        sk8[u32.add(o, u32.const(7))].set(u32.and(u32.shr(ts[4], 4), u32.const(0xff)));
        sk8[u32.add(o, u32.const(8))].set(
          u32.and(u32.or(u32.shr(ts[4], 12), u32.shl(ts[5], 1)), u32.const(0xff))
        );
        sk8[u32.add(o, u32.const(9))].set(
          u32.and(u32.or(u32.shr(ts[5], 7), u32.shl(ts[6], 6)), u32.const(0xff))
        );
        sk8[u32.add(o, u32.const(10))].set(u32.and(u32.shr(ts[6], 2), u32.const(0xff)));
        sk8[u32.add(o, u32.const(11))].set(
          u32.and(u32.or(u32.shr(ts[6], 10), u32.shl(ts[7], 3)), u32.const(0xff))
        );
        sk8[u32.add(o, u32.const(12))].set(u32.and(u32.shr(ts[7], 5), u32.const(0xff)));
        return [];
      });
    })

    .fn('_unpackT0', ['u32', 'u32'], 'void', (f, pIdx, skOff) => {
      const { u32, i32 } = f.types;
      const p32 = f.memory.polys[pIdx].as32('i32');
      const sk8 = f.memory.sk.as8();
      const B = i32.const(T0_BIAS);
      f.doN([], u32.const(32), (i) => {
        const j = u32.shl(i, 3);
        const o = u32.add(skOff, u32.mul(i, u32.const(13)));
        const b: Val<'u32'>[] = [];
        for (let k = 0; k < 13; k++) b.push(sk8[k === 0 ? o : u32.add(o, u32.const(k))].get());
        const ts = [
          u32.or(b[0], u32.shl(u32.and(b[1], u32.const(0x1f)), 8)),
          u32.or(u32.shr(b[1], 5), u32.shl(b[2], 3), u32.shl(u32.and(b[3], u32.const(3)), 11)),
          u32.or(u32.shr(b[3], 2), u32.shl(u32.and(b[4], u32.const(0x7f)), 6)),
          u32.or(u32.shr(b[4], 7), u32.shl(b[5], 1), u32.shl(u32.and(b[6], u32.const(0x0f)), 9)),
          u32.or(u32.shr(b[6], 4), u32.shl(b[7], 4), u32.shl(u32.and(b[8], u32.const(1)), 12)),
          u32.or(u32.shr(b[8], 1), u32.shl(u32.and(b[9], u32.const(0x3f)), 7)),
          u32.or(u32.shr(b[9], 6), u32.shl(b[10], 2), u32.shl(u32.and(b[11], u32.const(7)), 10)),
          u32.or(u32.shr(b[11], 3), u32.shl(b[12], 5)),
        ];
        for (let k = 0; k < 8; k++) {
          p32[k === 0 ? j : u32.add(j, u32.const(k))].set(i32.sub(B, i32.fromN('u32', ts[k])));
        }
        return [];
      });
    })

    .fn('_packEta', ['u32', 'u32', 'u32'], 'void', (f, skOff, pIdx, eta) => {
      const { u32, i32 } = f.types;
      const p32 = f.memory.polys[pIdx].as32('i32');
      const sk8 = f.memory.sk.as8();
      f.ifElse(
        u32.eq(eta, u32.const(2)),
        [],
        () => {
          f.doN([], u32.const(32), (i) => {
            const j = u32.shl(i, 3);
            const o = u32.add(skOff, u32.mul(i, u32.const(3)));
            const ts: Val<'u32'>[] = [];
            for (let k = 0; k < 8; k++) {
              ts.push(
                u32.fromN(
                  'i32',
                  i32.sub(i32.const(2), p32[k === 0 ? j : u32.add(j, u32.const(k))].get())
                )
              );
            }
            sk8[o].set(
              u32.and(u32.or(ts[0], u32.shl(ts[1], 3), u32.shl(ts[2], 6)), u32.const(0xff))
            );
            sk8[u32.add(o, u32.const(1))].set(
              u32.and(
                u32.or(u32.shr(ts[2], 2), u32.shl(ts[3], 1), u32.shl(ts[4], 4), u32.shl(ts[5], 7)),
                u32.const(0xff)
              )
            );
            sk8[u32.add(o, u32.const(2))].set(
              u32.and(
                u32.or(u32.shr(ts[5], 1), u32.shl(ts[6], 2), u32.shl(ts[7], 5)),
                u32.const(0xff)
              )
            );
            return [];
          });
        },
        () => {
          f.doN([], u32.const(128), (i) => {
            const j = u32.shl(i, 1);
            const t0 = u32.fromN('i32', i32.sub(i32.const(4), p32[j].get()));
            const t1 = u32.fromN('i32', i32.sub(i32.const(4), p32[u32.add(j, u32.const(1))].get()));
            sk8[u32.add(skOff, i)].set(u32.or(t0, u32.shl(t1, 4)));
            return [];
          });
        }
      );
    })

    // Returns 1 if any unpacked coefficient is outside [-eta, eta]
    .fn('_unpackEta', ['u32', 'u32', 'u32'], 'u32', (f, pIdx, skOff, eta) => {
      const { u32, i32 } = f.types;
      const p32 = f.memory.polys[pIdx].as32('i32');
      const sk8 = f.memory.sk.as8();
      const [bad] = f.ifElse(
        u32.eq(eta, u32.const(2)),
        [u32.const(0)],
        () => {
          const [err] = f.doN([u32.const(0)], u32.const(32), (i, e) => {
            const j = u32.shl(i, 3);
            const o = u32.add(skOff, u32.mul(i, u32.const(3)));
            const b0 = sk8[o].get();
            const b1 = sk8[u32.add(o, u32.const(1))].get();
            const b2 = sk8[u32.add(o, u32.const(2))].get();
            const ts = [
              u32.and(b0, u32.const(7)),
              u32.and(u32.shr(b0, 3), u32.const(7)),
              u32.or(u32.shr(b0, 6), u32.shl(u32.and(b1, u32.const(1)), 2)),
              u32.and(u32.shr(b1, 1), u32.const(7)),
              u32.and(u32.shr(b1, 4), u32.const(7)),
              u32.or(u32.shr(b1, 7), u32.shl(u32.and(b2, u32.const(3)), 1)),
              u32.and(u32.shr(b2, 2), u32.const(7)),
              u32.shr(b2, 5),
            ];
            let ne = e;
            for (let k = 0; k < 8; k++) {
              ne = u32.or(ne, u32.gt(ts[k], u32.const(4)));
              p32[k === 0 ? j : u32.add(j, u32.const(k))].set(
                i32.sub(i32.const(2), i32.fromN('u32', ts[k]))
              );
            }
            return [ne];
          });
          return [err];
        },
        () => {
          const [err] = f.doN([u32.const(0)], u32.const(128), (i, e) => {
            const j = u32.shl(i, 1);
            const b0 = sk8[u32.add(skOff, i)].get();
            const t0 = u32.and(b0, u32.const(0x0f));
            const t1 = u32.shr(b0, 4);
            p32[j].set(i32.sub(i32.const(4), i32.fromN('u32', t0)));
            p32[u32.add(j, u32.const(1))].set(i32.sub(i32.const(4), i32.fromN('u32', t1)));
            return [u32.or(e, u32.gt(t0, u32.const(8)), u32.gt(t1, u32.const(8)))];
          });
          return [err];
        }
      );
      return bad;
    })

    .fn('_packZ', ['u32', 'u32', 'u32'], 'void', (f, sigOff, pIdx, gamma1) => {
      const { u32, i32 } = f.types;
      const p32 = f.memory.polys[pIdx].as32('i32');
      const sig8 = f.memory.sig.as8();
      f.ifElse(
        u32.eq(gamma1, u32.const(GAMMA1_17)),
        [],
        () => {
          const G1 = i32.const(GAMMA1_17);
          f.doN([], u32.const(64), (i) => {
            const j = u32.shl(i, 2);
            const o = u32.add(sigOff, u32.mul(i, u32.const(9)));
            const t0 = u32.fromN('i32', i32.sub(G1, p32[j].get()));
            const t1 = u32.fromN('i32', i32.sub(G1, p32[u32.add(j, u32.const(1))].get()));
            const t2 = u32.fromN('i32', i32.sub(G1, p32[u32.add(j, u32.const(2))].get()));
            const t3 = u32.fromN('i32', i32.sub(G1, p32[u32.add(j, u32.const(3))].get()));
            sig8[o].set(u32.and(t0, u32.const(0xff)));
            sig8[u32.add(o, u32.const(1))].set(u32.and(u32.shr(t0, 8), u32.const(0xff)));
            sig8[u32.add(o, u32.const(2))].set(
              u32.and(u32.or(u32.shr(t0, 16), u32.shl(t1, 2)), u32.const(0xff))
            );
            sig8[u32.add(o, u32.const(3))].set(u32.and(u32.shr(t1, 6), u32.const(0xff)));
            sig8[u32.add(o, u32.const(4))].set(
              u32.and(u32.or(u32.shr(t1, 14), u32.shl(t2, 4)), u32.const(0xff))
            );
            sig8[u32.add(o, u32.const(5))].set(u32.and(u32.shr(t2, 4), u32.const(0xff)));
            sig8[u32.add(o, u32.const(6))].set(
              u32.and(u32.or(u32.shr(t2, 12), u32.shl(t3, 6)), u32.const(0xff))
            );
            sig8[u32.add(o, u32.const(7))].set(u32.and(u32.shr(t3, 2), u32.const(0xff)));
            sig8[u32.add(o, u32.const(8))].set(u32.and(u32.shr(t3, 10), u32.const(0xff)));
            return [];
          });
        },
        () => {
          const G1 = i32.const(GAMMA1_19);
          f.doN([], u32.const(128), (i) => {
            const j = u32.shl(i, 1);
            const o = u32.add(sigOff, u32.mul(i, u32.const(5)));
            const t0 = u32.fromN('i32', i32.sub(G1, p32[j].get()));
            const t1 = u32.fromN('i32', i32.sub(G1, p32[u32.add(j, u32.const(1))].get()));
            sig8[o].set(u32.and(t0, u32.const(0xff)));
            sig8[u32.add(o, u32.const(1))].set(u32.and(u32.shr(t0, 8), u32.const(0xff)));
            sig8[u32.add(o, u32.const(2))].set(
              u32.and(u32.or(u32.shr(t0, 16), u32.shl(t1, 4)), u32.const(0xff))
            );
            sig8[u32.add(o, u32.const(3))].set(u32.and(u32.shr(t1, 4), u32.const(0xff)));
            sig8[u32.add(o, u32.const(4))].set(u32.and(u32.shr(t1, 12), u32.const(0xff)));
            return [];
          });
        }
      );
    })

    // ---- HighBits(polys[POLY_W + row]) -> canonicalizes w in place, writes w1[row*256..], packs into cTildeIn[packOff..] ----
    .fn('_highBitsAndPackW1', ['u32', 'u32', 'u32'], 'void', (f, row, packOff, gamma2) => {
      const { u32, i32, i32x4 } = f.types;
      const wPoly = f.memory.polys[u32.add(u32.const(POLY_W), row)];
      const w32 = wPoly.as32('i32');
      const w1Arr = f.memory.w1.as8();
      const out8 = f.memory.cTildeIn.as8();
      const w1Base = u32.shl(row, 8);
      // Canonicalize w in SIMD first
      f.doN([], u32.const(64), (v) => {
        wPoly[v].set(canonFromSignedQ(f, wPoly[v].get()));
        return [];
      });
      f.ifElse(
        u32.eq(gamma2, u32.const(GAMMA2_2)),
        [],
        () => {
          f.doN([], u32.const(128), (i) => {
            const c = u32.shl(i, 1);
            const v0 = w32[c].get();
            const v1 = w32[u32.add(c, u32.const(1))].get();
            const h0 = u32.and(
              u32.fromN(
                'i32',
                i32.shr(
                  i32.add(
                    i32.mul(i32.shr(i32.add(v0, i32.const(127)), 7), i32.const(1025)),
                    i32.const(1 << 21)
                  ),
                  22
                )
              ),
              u32.const(15)
            );
            const h1 = u32.and(
              u32.fromN(
                'i32',
                i32.shr(
                  i32.add(
                    i32.mul(i32.shr(i32.add(v1, i32.const(127)), 7), i32.const(1025)),
                    i32.const(1 << 21)
                  ),
                  22
                )
              ),
              u32.const(15)
            );
            w1Arr[u32.add(w1Base, c)].set(h0);
            w1Arr[u32.add(w1Base, u32.add(c, u32.const(1)))].set(h1);
            out8[u32.add(packOff, i)].set(u32.or(h0, u32.shl(h1, 4)));
            return [];
          });
        },
        () => {
          const hb1 = (v: Val<'i32'>) => {
            const h = i32.shr(
              i32.add(
                i32.mul(i32.shr(i32.add(v, i32.const(127)), 7), i32.const(11275)),
                i32.const(1 << 23)
              ),
              24
            );
            return u32.fromN('i32', i32.xor(h, i32.and(i32.shr(i32.sub(i32.const(43), h), 31), h)));
          };
          f.doN([], u32.const(64), (i) => {
            const c = u32.shl(i, 2);
            const o = u32.add(packOff, u32.mul(i, u32.const(3)));
            const h0 = hb1(w32[c].get());
            const h1 = hb1(w32[u32.add(c, u32.const(1))].get());
            const h2 = hb1(w32[u32.add(c, u32.const(2))].get());
            const h3 = hb1(w32[u32.add(c, u32.const(3))].get());
            w1Arr[u32.add(w1Base, c)].set(h0);
            w1Arr[u32.add(w1Base, u32.add(c, u32.const(1)))].set(h1);
            w1Arr[u32.add(w1Base, u32.add(c, u32.const(2)))].set(h2);
            w1Arr[u32.add(w1Base, u32.add(c, u32.const(3)))].set(h3);
            out8[o].set(u32.and(u32.or(h0, u32.shl(h1, 6)), u32.const(0xff)));
            out8[u32.add(o, u32.const(1))].set(
              u32.and(u32.or(u32.shr(h1, 2), u32.shl(h2, 4)), u32.const(0xff))
            );
            out8[u32.add(o, u32.const(2))].set(
              u32.and(u32.or(u32.shr(h2, 4), u32.shl(h3, 2)), u32.const(0xff))
            );
            return [];
          });
        }
      );
    })

    // ---- LowBits(polys[POLY_W + row] - polys[POLY_TMP]) -> polys[POLY_R0 + row] (SIMD i32x4!) ----
    .fn('_lowBitsSub', ['u32', 'u32'], 'void', (f, row, gamma2) => {
      const { u32, i32, i32x4 } = f.types;
      const wP = f.memory.polys[u32.add(u32.const(POLY_W), row)];
      const cs2P = f.memory.polys[POLY_TMP];
      const r0P = f.memory.polys[u32.add(u32.const(POLY_R0), row)];
      const QV = i32x4.const(Q);
      const QHV = i32x4.const(Q_HALF);
      const ALPHA = i32x4.splat(i32.fromN('u32', u32.shl(gamma2, 1)));
      f.ifElse(
        u32.eq(gamma2, u32.const(GAMMA2_2)),
        [],
        () => {
          f.doN([], u32.const(64), (v) => {
            const t = centerFromSignedQ(f, cs2P[v].get());
            const x = canonFromSignedQ(f, i32x4.sub(wP[v].get(), t));
            const a1 = i32x4.and(
              i32x4.shr(
                i32x4.add(
                  i32x4.mul(i32x4.shr(i32x4.add(x, i32x4.const(127)), 7), i32x4.const(1025)),
                  i32x4.const(1 << 21)
                ),
                22
              ),
              i32x4.const(15)
            );
            const a0 = i32x4.sub(x, i32x4.mul(a1, ALPHA));
            r0P[v].set(i32x4.sub(a0, i32x4.and(i32x4.shr(i32x4.sub(QHV, a0), 31), QV)));
            return [];
          });
        },
        () => {
          f.doN([], u32.const(64), (v) => {
            const t = centerFromSignedQ(f, cs2P[v].get());
            const x = canonFromSignedQ(f, i32x4.sub(wP[v].get(), t));
            let a1 = i32x4.shr(
              i32x4.add(
                i32x4.mul(i32x4.shr(i32x4.add(x, i32x4.const(127)), 7), i32x4.const(11275)),
                i32x4.const(1 << 23)
              ),
              24
            );
            a1 = i32x4.xor(a1, i32x4.and(i32x4.shr(i32x4.sub(i32x4.const(43), a1), 31), a1));
            const a0 = i32x4.sub(x, i32x4.mul(a1, ALPHA));
            r0P[v].set(i32x4.sub(a0, i32x4.and(i32x4.shr(i32x4.sub(QHV, a0), 31), QV)));
            return [];
          });
        }
      );
    })

    // ---- UseHint(hRow, polys[POLY_TMP]) -> pack into cTildeIn[packOff..] ----
    .fn('_useHintAndPackW1', ['u32', 'u32'], 'void', (f, packOff, gamma2) => {
      const { u32, i32 } = f.types;
      const wP = f.memory.polys[POLY_TMP];
      const w32 = wP.as32('i32');
      const hArr = f.memory.hRow.as8();
      const out8 = f.memory.cTildeIn.as8();
      const alpha = i32.fromN('u32', u32.shl(gamma2, 1));
      f.doN([], u32.const(64), (v) => {
        wP[v].set(canonFromSignedQ(f, wP[v].get()));
        return [];
      });
      f.ifElse(
        u32.eq(gamma2, u32.const(GAMMA2_2)),
        [],
        () => {
          const useOne2 = (idx: Val<'u32'>) => {
            const v = w32[idx].get();
            const a10 = i32.and(
              i32.shr(
                i32.add(
                  i32.mul(i32.shr(i32.add(v, i32.const(127)), 7), i32.const(1025)),
                  i32.const(1 << 21)
                ),
                22
              ),
              i32.const(15)
            );
            const [res] = f.ifElse(hArr[idx].get(), [a10], (a1) => {
              let a0 = i32.sub(v, i32.mul(a1, alpha));
              a0 = i32.sub(a0, i32.and(i32.shr(i32.sub(i32.const(Q_HALF), a0), 31), i32.const(Q)));
              const up = i32.and(i32.add(a1, i32.const(1)), i32.const(15));
              const dn = i32.and(i32.sub(a1, i32.const(1)), i32.const(15));
              return [i32.select(i32.gt(a0, i32.const(0)), up, dn)];
            });
            return u32.fromN('i32', res);
          };
          f.doN([], u32.const(128), (i) => {
            const c = u32.shl(i, 1);
            const h0 = useOne2(c);
            const h1 = useOne2(u32.add(c, u32.const(1)));
            out8[u32.add(packOff, i)].set(u32.or(h0, u32.shl(h1, 4)));
            return [];
          });
        },
        () => {
          const useOne1 = (idx: Val<'u32'>) => {
            const v = w32[idx].get();
            const h0 = i32.shr(
              i32.add(
                i32.mul(i32.shr(i32.add(v, i32.const(127)), 7), i32.const(11275)),
                i32.const(1 << 23)
              ),
              24
            );
            const a10 = i32.xor(h0, i32.and(i32.shr(i32.sub(i32.const(43), h0), 31), h0));
            const [res] = f.ifElse(hArr[idx].get(), [a10], (a1) => {
              let a0 = i32.sub(v, i32.mul(a1, alpha));
              a0 = i32.sub(a0, i32.and(i32.shr(i32.sub(i32.const(Q_HALF), a0), 31), i32.const(Q)));
              const up = i32.select(
                i32.eq(a1, i32.const(43)),
                i32.const(0),
                i32.add(a1, i32.const(1))
              );
              const dn = i32.select(
                i32.eq(a1, i32.const(0)),
                i32.const(43),
                i32.sub(a1, i32.const(1))
              );
              return [i32.select(i32.gt(a0, i32.const(0)), up, dn)];
            });
            return u32.fromN('i32', res);
          };
          f.doN([], u32.const(64), (i) => {
            const c = u32.shl(i, 2);
            const o = u32.add(packOff, u32.mul(i, u32.const(3)));
            const a0 = useOne1(c);
            const a1 = useOne1(u32.add(c, u32.const(1)));
            const a2 = useOne1(u32.add(c, u32.const(2)));
            const a3 = useOne1(u32.add(c, u32.const(3)));
            out8[o].set(u32.and(u32.or(a0, u32.shl(a1, 6)), u32.const(0xff)));
            out8[u32.add(o, u32.const(1))].set(
              u32.and(u32.or(u32.shr(a1, 2), u32.shl(a2, 4)), u32.const(0xff))
            );
            out8[u32.add(o, u32.const(2))].set(
              u32.and(u32.or(u32.shr(a2, 4), u32.shl(a3, 2)), u32.const(0xff))
            );
            return [];
          });
        }
      );
    })

    // ======================== PUBLIC ENTRYPOINTS ========================

    // keygen(K, L, eta): reads seed[0..31], writes pk, sk
    .fn(
      'keygen',
      ['u32', 'u32', 'u32'],
      'void',
      (f, K, L, eta) => {
        const { u32, u64 } = f.types;
        const etaPolyBytes = u32.select(u32.eq(eta, u32.const(2)), u32.const(96), u32.const(128));
        const pkLen = u32.add(u32.const(32), u32.mul(K, u32.const(320)));
        // H(seed || K || L, 128) -> seed[0..15] = rho(4) || rhoPrime(8) || K_(4)
        const st = f.memory.kState1;
        for (let i = 0; i < 4; i++) st[i].set(f.memory.seed[i].get());
        st[4].set(u64.fromN('u32', u32.or(K, u32.shl(L, 8), u32.const(0x1f0000))));
        for (let i = 5; i < 25; i++) st[i].set(u64.const(i === 16 ? PAD_HI_64 : BigInt(0)));
        f.functions._keccakF1.call();
        for (let i = 0; i < 16; i++) f.memory.seed[i].set(st[i].get());
        for (let i = 0; i < 4; i++) f.memory.rho[i].set(f.memory.seed[i].get());
        for (let i = 0; i < 8; i++) f.memory.rhoPrime[i].set(f.memory.seed[4 + i].get());

        // Expand s1[0..L-1] into POLY_S1.. and s2[0..K-1] into POLY_S2.. (total L+K)
        const totalS = u32.add(L, K);
        const sPairs = u32.shr(totalS, 1);
        const polyIdxOf = (idx: Val<'u32'>) =>
          u32.select(
            u32.lt(idx, L),
            u32.add(u32.const(POLY_S1), idx),
            u32.add(u32.const(POLY_S2), u32.sub(idx, L))
          );
        f.doN([], sPairs, (p) => {
          const n0 = u32.shl(p, 1);
          const n1 = u32.add(n0, u32.const(1));
          f.functions._expandEtaPair.call(polyIdxOf(n0), n0, polyIdxOf(n1), n1, eta);
          return [];
        });
        f.ifElse(u32.and(totalS, u32.const(1)), [], () => {
          const last = u32.sub(totalS, u32.const(1));
          f.functions._expandEta1.call(polyIdxOf(last), last, eta);
        });

        // Pack s1 and s2 into sk[128..], then forward NTT s1 in place
        const sk8 = f.memory.sk.as8();
        const pk8 = f.memory.pk.as8();
        const seed8 = f.memory.seed.as8();
        f.doN([], u32.const(32), (i) => {
          const rByte = seed8[i].get();
          pk8[i].set(rByte);
          sk8[i].set(rByte);
          sk8[u32.add(u32.const(32), i)].set(seed8[u32.add(u32.const(96), i)].get());
          return [];
        });
        f.doN([], L, (i) => {
          const pIdx = u32.add(u32.const(POLY_S1), i);
          f.functions._packEta.call(u32.add(u32.const(128), u32.mul(i, etaPolyBytes)), pIdx, eta);
          f.functions._nttForward.call(pIdx);
          return [];
        });
        const s2SkBase = u32.add(u32.const(128), u32.mul(L, etaPolyBytes));
        f.doN([], K, (i) => {
          f.functions._packEta.call(
            u32.add(s2SkBase, u32.mul(i, etaPolyBytes)),
            u32.add(u32.const(POLY_S2), i),
            eta
          );
          return [];
        });

        f.functions._expandA.call(K, L);

        const t0SkBase = u32.add(s2SkBase, u32.mul(K, etaPolyBytes));
        f.doN([], K, (i) => {
          f.functions._matRowMul.call(u32.const(POLY_TMP), u32.mul(i, L), u32.const(POLY_S1), L);
          f.functions._nttInverse.call(u32.const(POLY_TMP));
          f.functions._power2Round.call(u32.const(POLY_TMP), u32.add(u32.const(POLY_S2), i));
          f.functions._packT1.call(
            u32.add(u32.const(32), u32.mul(i, u32.const(320))),
            u32.const(POLY_TMP2)
          );
          f.functions._packT0.call(
            u32.add(t0SkBase, u32.mul(i, u32.const(416))),
            u32.const(POLY_TMP)
          );
          return [];
        });

        // tr = SHAKE256(pk, 64) -> sk[64..128]
        f.functions._hashTr.call(pkLen);
        const tr8 = f.memory.tr.as8();
        f.doN([], u32.const(64), (i) => {
          sk8[u32.add(u32.const(64), i)].set(tr8[i].get());
          return [];
        });
      },
      { export: true }
    )

    // getPublicKey(K, L, eta): reads sk, returns 1 if malformed s1/s2, else writes pk
    .fn(
      'getPublicKey',
      ['u32', 'u32', 'u32'],
      'u32',
      (f, K, L, eta) => {
        const { u32 } = f.types;
        const etaPolyBytes = u32.select(u32.eq(eta, u32.const(2)), u32.const(96), u32.const(128));
        const [bad1] = f.doN([u32.const(0)], L, (i, e) => {
          const pIdx = u32.add(u32.const(POLY_S1), i);
          const [err] = f.functions._unpackEta.call(
            pIdx,
            u32.add(u32.const(128), u32.mul(i, etaPolyBytes)),
            eta
          );
          f.functions._nttForward.call(pIdx);
          return [u32.or(e, err)];
        });
        const s2Base = u32.add(u32.const(128), u32.mul(L, etaPolyBytes));
        const [bad2] = f.doN([bad1], K, (i, e) => {
          const [err] = f.functions._unpackEta.call(
            u32.add(u32.const(POLY_S2), i),
            u32.add(s2Base, u32.mul(i, etaPolyBytes)),
            eta
          );
          return [u32.or(e, err)];
        });
        const [ret] = f.ifElse(
          bad2,
          [u32.const(0)],
          () => [u32.const(1)],
          () => {
            const sk8 = f.memory.sk.as8();
            const pk8 = f.memory.pk.as8();
            const rho8 = f.memory.rho.as8();
            f.doN([], u32.const(32), (i) => {
              const b = sk8[i].get();
              pk8[i].set(b);
              rho8[i].set(b);
              return [];
            });
            f.functions._expandA.call(K, L);
            f.doN([], K, (i) => {
              f.functions._matRowMul.call(
                u32.const(POLY_TMP),
                u32.mul(i, L),
                u32.const(POLY_S1),
                L
              );
              f.functions._nttInverse.call(u32.const(POLY_TMP));
              f.functions._power2Round.call(u32.const(POLY_TMP), u32.add(u32.const(POLY_S2), i));
              f.functions._packT1.call(
                u32.add(u32.const(32), u32.mul(i, u32.const(320))),
                u32.const(POLY_TMP2)
              );
              return [];
            });
            return [u32.const(0)];
          }
        );
        return ret;
      },
      { export: true }
    )

    // sign(K, L, eta, gamma1, gamma2, tau, omega, cTildeLen, hasMu, msgLen):
    // reads sk, rnd, and either mu (hasMu=1) or msg[0..msgLen] (hasMu=0).
    // returns 1 if malformed sk, else writes sig[0..SIG_LEN-1] and returns 0.
    .fn(
      'sign',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, K, L, eta, gamma1, gamma2, tau, omega, cTildeLen, hasMu, msgLen) => {
        const { u32, i32, u64, i32x4 } = f.types;
        const etaPolyBytes = u32.select(u32.eq(eta, u32.const(2)), u32.const(96), u32.const(128));
        const zPolyBytes = u32.select(
          u32.eq(gamma1, u32.const(GAMMA1_17)),
          u32.const(576),
          u32.const(640)
        );
        const w1PolyBytes = u32.select(
          u32.eq(gamma2, u32.const(GAMMA2_2)),
          u32.const(128),
          u32.const(192)
        );
        const beta = u32.mul(tau, eta);
        const zBound = u32.sub(gamma1, beta);
        const r0Bound = u32.sub(gamma2, beta);
        const cTildeInLen = u32.add(u32.const(64), u32.mul(K, w1PolyBytes));

        // Unpack s1, s2 (checked), t0, and NTT all of them
        const [bad1] = f.doN([u32.const(0)], L, (i, e) => {
          const pIdx = u32.add(u32.const(POLY_S1), i);
          const [err] = f.functions._unpackEta.call(
            pIdx,
            u32.add(u32.const(128), u32.mul(i, etaPolyBytes)),
            eta
          );
          f.functions._nttForward.call(pIdx);
          return [u32.or(e, err)];
        });
        const s2Base = u32.add(u32.const(128), u32.mul(L, etaPolyBytes));
        const [bad2] = f.doN([bad1], K, (i, e) => {
          const pIdx = u32.add(u32.const(POLY_S2), i);
          const [err] = f.functions._unpackEta.call(
            pIdx,
            u32.add(s2Base, u32.mul(i, etaPolyBytes)),
            eta
          );
          f.functions._nttForward.call(pIdx);
          return [u32.or(e, err)];
        });
        const [ret] = f.ifElse(
          bad2,
          [u32.const(0)],
          () => [u32.const(1)],
          () => {
            const t0Base = u32.add(s2Base, u32.mul(K, etaPolyBytes));
            f.doN([], K, (i) => {
              const pIdx = u32.add(u32.const(POLY_T0), i);
              f.functions._unpackT0.call(pIdx, u32.add(t0Base, u32.mul(i, u32.const(416))));
              f.functions._nttForward.call(pIdx);
              return [];
            });
            const sk8 = f.memory.sk.as8();
            const rho8 = f.memory.rho.as8();
            const tr8 = f.memory.tr.as8();
            f.doN([], u32.const(32), (i) => {
              rho8[i].set(sk8[i].get());
              return [];
            });
            f.doN([], u32.const(64), (i) => {
              tr8[i].set(sk8[u32.add(u32.const(64), i)].get());
              return [];
            });
            // If !hasMu, compute mu = SHAKE256(tr || msg[0..msgLen], 64)
            f.ifElse(u32.eqz(hasMu), [], () => {
              f.functions._hashMu.call(msgLen);
            });
            // rhoPrime = SHAKE256(sk[32..64] || rnd[0..32] || mu[0..64], 64) -> 128 B = 16 u64s (< 136 B = 1 block!)
            const st = f.memory.kState1;
            const st8 = st.as8();
            st8.zero();
            f.doN([], u32.const(32), (i) => {
              st8[i].set(sk8[u32.add(u32.const(32), i)].get());
              return [];
            });
            for (let i = 0; i < 4; i++) st[4 + i].set(f.memory.rnd[i].get());
            for (let i = 0; i < 8; i++) st[8 + i].set(f.memory.mu[i].get());
            st[16].set(u64.const(BigInt('0x800000000000001f')));
            f.functions._keccakF1.call();
            for (let i = 0; i < 8; i++) f.memory.rhoPrime[i].set(st[i].get());

            // Copy mu into cTildeIn[0..64]
            const cIn8 = f.memory.cTildeIn.as8();
            const mu8 = f.memory.mu.as8();
            f.doN([], u32.const(64), (i) => {
              cIn8[i].set(mu8[i].get());
              return [];
            });

            // Expand A
            f.functions._expandA.call(K, L);

            // Rejection sampling loop
            const lPairs = u32.shr(L, 1);
            const lOdd = u32.and(L, u32.const(1));
            const gamma2I = i32.fromN('u32', gamma2);
            const negGamma2I = i32.neg(gamma2I);

            const [, doneFinal] = f.doWhile(
              [u32.const(0), u32.const(0)],
              (kappa, done) => u32.and(u32.eqz(done), u32.le(u32.add(kappa, L), u32.const(65536))),
              (kappa, _done) => {
                // ExpandMask(rhoPrime, kappa..kappa+L-1) -> POLY_Y[0..L-1]
                f.doN([], lPairs, (p) => {
                  const i0 = u32.shl(p, 1);
                  const i1 = u32.add(i0, u32.const(1));
                  f.functions._expandMaskPair.call(
                    u32.add(u32.const(POLY_Y), i0),
                    u32.add(kappa, i0),
                    u32.add(u32.const(POLY_Y), i1),
                    u32.add(kappa, i1),
                    gamma1
                  );
                  return [];
                });
                f.ifElse(lOdd, [], () => {
                  const last = u32.sub(L, u32.const(1));
                  f.functions._expandMask1.call(
                    u32.add(u32.const(POLY_Y), last),
                    u32.add(kappa, last),
                    gamma1
                  );
                });
                const nextKappa = u32.add(kappa, L);

                // Copy y -> zNtt and forward NTT
                f.doN([], L, (i) => {
                  const yP = f.memory.polys[u32.add(u32.const(POLY_Y), i)];
                  const zIdx = u32.add(u32.const(POLY_Z), i);
                  const zP = f.memory.polys[zIdx];
                  f.doN([], u32.const(64), (v) => {
                    zP[v].set(yP[v].get());
                    return [];
                  });
                  f.functions._nttForward.call(zIdx);
                  return [];
                });

                // w[i] = INTT(A[i] * yHat), HighBits + pack w1 -> cTildeIn[64..]
                f.doN([], K, (i) => {
                  const wIdx = u32.add(u32.const(POLY_W), i);
                  f.functions._matRowMul.call(wIdx, u32.mul(i, L), u32.const(POLY_Z), L);
                  f.functions._nttInverse.call(wIdx);
                  f.functions._highBitsAndPackW1.call(
                    i,
                    u32.add(u32.const(64), u32.mul(i, w1PolyBytes)),
                    gamma2
                  );
                  return [];
                });

                // cTilde = SHAKE256(mu || w1Encode, cTildeLen); cHat = NTT(SampleInBall(cTilde, tau))
                f.functions._hashCTilde.call(cTildeInLen, cTildeLen, u32.const(0));
                f.functions._sampleInBall.call(cTildeLen, tau);
                f.functions._nttForward.call(u32.const(POLY_C));

                // Check z = y + INTT(cHat * s1Hat)
                const [, rejZ] = f.forLoop(
                  [u32.const(0), u32.const(0)],
                  (i, rej) => u32.and(u32.lt(i, L), u32.eqz(rej)),
                  (i, rej) => [u32.add(i, u32.const(1)), rej],
                  (i, _rej) => {
                    f.functions._polyMulMont.call(
                      u32.const(POLY_TMP),
                      u32.add(u32.const(POLY_S1), i),
                      u32.const(POLY_C)
                    );
                    f.functions._nttInverse.call(u32.const(POLY_TMP));
                    const zIdx = u32.add(u32.const(POLY_Z), i);
                    const zP = f.memory.polys[zIdx];
                    const yP = f.memory.polys[u32.add(u32.const(POLY_Y), i)];
                    const tP = f.memory.polys[POLY_TMP];
                    f.doN([], u32.const(64), (v) => {
                      zP[v].set(i32x4.add(centerFromSignedQ(f, tP[v].get()), yP[v].get()));
                      return [];
                    });
                    const [bad] = f.functions._polyChknorm.call(zIdx, zBound);
                    return [i, bad];
                  }
                );

                // If z passed, check r0 = LowBits(w - cs2)
                const [rejR0] = f.ifElse(
                  rejZ,
                  [u32.const(1)],
                  () => [u32.const(1)],
                  () => {
                    const [, rej] = f.forLoop(
                      [u32.const(0), u32.const(0)],
                      (i, r) => u32.and(u32.lt(i, K), u32.eqz(r)),
                      (i, r) => [u32.add(i, u32.const(1)), r],
                      (i, _r) => {
                        f.functions._polyMulMont.call(
                          u32.const(POLY_TMP),
                          u32.add(u32.const(POLY_S2), i),
                          u32.const(POLY_C)
                        );
                        f.functions._nttInverse.call(u32.const(POLY_TMP));
                        f.functions._lowBitsSub.call(i, gamma2);
                        const [bad] = f.functions._polyChknorm.call(
                          u32.add(u32.const(POLY_R0), i),
                          r0Bound
                        );
                        return [i, bad];
                      }
                    );
                    return [rej];
                  }
                );

                // If r0 passed, compute ct0, check ||ct0||∞ < gamma2, build hints
                const [ok] = f.ifElse(
                  rejR0,
                  [u32.const(0)],
                  () => [u32.const(0)],
                  () => {
                    const hBuf = f.memory.hintBuf.as8();
                    hBuf.zero();
                    const w1Arr = f.memory.w1.as8();
                    const tP = f.memory.polys[POLY_TMP];
                    const t32 = tP.as32('i32');
                    const [, , rejH] = f.forLoop(
                      [u32.const(0), u32.const(0), u32.const(0)],
                      (i, _cnt, r) => u32.and(u32.lt(i, K), u32.eqz(r)),
                      (i, cnt, r) => [u32.add(i, u32.const(1)), cnt, r],
                      (i, cntIn, _r) => {
                        f.functions._polyMulMont.call(
                          u32.const(POLY_TMP),
                          u32.add(u32.const(POLY_T0), i),
                          u32.const(POLY_C)
                        );
                        f.functions._nttInverse.call(u32.const(POLY_TMP));
                        f.doN([], u32.const(64), (v) => {
                          tP[v].set(centerFromSignedQ(f, tP[v].get()));
                          return [];
                        });
                        const [badCt0] = f.functions._polyChknorm.call(u32.const(POLY_TMP), gamma2);
                        const [cntOut, rejRow] = f.ifElse(
                          badCt0,
                          [cntIn, u32.const(1)],
                          () => [cntIn, u32.const(1)],
                          () => {
                            const r032 = f.memory.polys[u32.add(u32.const(POLY_R0), i)].as32('i32');
                            const w1Base = u32.shl(i, 8);
                            const [, cEnd, rEnd] = f.forLoop(
                              [u32.const(0), cntIn, u32.const(0)],
                              (c, _cnt, r) => u32.and(u32.lt(c, u32.const(N)), u32.eqz(r)),
                              (c, cnt, r) => [u32.add(c, u32.const(1)), cnt, r],
                              (c, cnt, _r2) => {
                                const zs = i32.add(r032[c].get(), t32[c].get());
                                const need = u32.or(
                                  i32.gt(zs, gamma2I),
                                  i32.lt(zs, negGamma2I),
                                  u32.and(
                                    i32.eq(zs, negGamma2I),
                                    u32.ne(w1Arr[u32.add(w1Base, c)].get(), u32.const(0))
                                  )
                                );
                                const [nc, nr] = f.ifElse(need, [cnt, u32.const(0)], (cc) => {
                                  const [nc2, nr2] = f.ifElse(
                                    u32.ge(cc, omega),
                                    [cc, u32.const(1)],
                                    () => [cc, u32.const(1)],
                                    () => {
                                      hBuf[cc].set(c);
                                      return [u32.add(cc, u32.const(1)), u32.const(0)];
                                    }
                                  );
                                  return [nc2, nr2];
                                });
                                return [c, nc, nr];
                              }
                            );
                            hBuf[u32.add(omega, i)].set(cEnd);
                            return [cEnd, rEnd];
                          }
                        );
                        return [i, cntOut, rejRow];
                      }
                    );
                    return [u32.eqz(rejH)];
                  }
                );

                return [nextKappa, ok];
              }
            );

            return f.ifElse(
              u32.eqz(doneFinal),
              [u32.const(0)],
              () => [u32.const(2)],
              () => {
                // Pack signature: cTilde || packZ(zOut[0..L-1]) || hintBuf[0..omega+K]
                const sig8 = f.memory.sig.as8();
                const cTilde8 = f.memory.cTilde.as8();
                f.doN([], cTildeLen, (i) => {
                  sig8[i].set(cTilde8[i].get());
                  return [];
                });
                f.doN([], L, (i) => {
                  f.functions._packZ.call(
                    u32.add(cTildeLen, u32.mul(i, zPolyBytes)),
                    u32.add(u32.const(POLY_Z), i),
                    gamma1
                  );
                  return [];
                });
                const hintOff = u32.add(cTildeLen, u32.mul(L, zPolyBytes));
                const hBuf = f.memory.hintBuf.as8();
                f.doN([], u32.add(omega, K), (i) => {
                  sig8[u32.add(hintOff, i)].set(hBuf[i].get());
                  return [];
                });
                return [u32.const(0)];
              }
            );
          }
        );
        return ret;
      },
      { export: true }
    )

    // verify(K, L, eta, gamma1, gamma2, tau, omega, cTildeLen, hasMu, msgLen):
    // reads sig, pk, and either mu (hasMu=1) or msg[0..msgLen] (hasMu=0).
    // returns 1 if valid, 0 if invalid.
    .fn(
      'verify',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'u32',
      (f, K, L, eta, gamma1, gamma2, tau, omega, cTildeLen, hasMu, msgLen) => {
        const { u32, i32x4 } = f.types;
        const zPolyBytes = u32.select(
          u32.eq(gamma1, u32.const(GAMMA1_17)),
          u32.const(576),
          u32.const(640)
        );
        const w1PolyBytes = u32.select(
          u32.eq(gamma2, u32.const(GAMMA2_2)),
          u32.const(128),
          u32.const(192)
        );
        const pkLen = u32.add(u32.const(32), u32.mul(K, u32.const(320)));
        const zBound = u32.sub(gamma1, u32.mul(tau, eta));
        const hintOff = u32.add(cTildeLen, u32.mul(L, zPolyBytes));
        const cTildeInLen = u32.add(u32.const(64), u32.mul(K, w1PolyBytes));
        const sig8 = f.memory.sig.as8();

        // 1. Validate canonical hint encoding
        const [, prevKFinal, badHint1] = f.forLoop(
          [u32.const(0), u32.const(0), u32.const(0)],
          (i, _prev, bad) => u32.and(u32.lt(i, K), u32.eqz(bad)),
          (i, prev, bad) => [u32.add(i, u32.const(1)), prev, bad],
          (i, prev, _bad) => {
            const ki = sig8[u32.add(u32.add(hintOff, omega), i)].get();
            const badRange = u32.or(u32.lt(ki, prev), u32.gt(ki, omega));
            const [badOrder] = f.ifElse(
              badRange,
              [u32.const(1)],
              () => [u32.const(1)],
              () => {
                const [, b] = f.forLoop(
                  [u32.add(prev, u32.const(1)), u32.const(0)],
                  (j, bb) => u32.and(u32.lt(j, ki), u32.eqz(bb)),
                  (j, bb) => [u32.add(j, u32.const(1)), bb],
                  (j, _bb) => {
                    const cur = sig8[u32.add(hintOff, j)].get();
                    const prv = sig8[u32.add(hintOff, u32.sub(j, u32.const(1)))].get();
                    return [j, u32.le(cur, prv)];
                  }
                );
                return [b];
              }
            );
            return [i, ki, badOrder];
          }
        );
        const [badHint] = f.ifElse(
          badHint1,
          [u32.const(1)],
          () => [u32.const(1)],
          () => {
            const [, b] = f.forLoop(
              [prevKFinal, u32.const(0)],
              (j, bb) => u32.and(u32.lt(j, omega), u32.eqz(bb)),
              (j, bb) => [u32.add(j, u32.const(1)), bb],
              (j, _bb) => [j, u32.ne(sig8[u32.add(hintOff, j)].get(), u32.const(0))]
            );
            return [b];
          }
        );

        const [valid] = f.ifElse(
          badHint,
          [u32.const(0)],
          () => [u32.const(0)],
          () => {
            // 2. Decode z, check ||z||∞ < gamma1 - beta, NTT in place
            const [, badZ] = f.forLoop(
              [u32.const(0), u32.const(0)],
              (i, bad) => u32.and(u32.lt(i, L), u32.eqz(bad)),
              (i, bad) => [u32.add(i, u32.const(1)), bad],
              (i, _bad) => {
                const zIdx = u32.add(u32.const(POLY_Z), i);
                f.functions._unpackZFromBuf.call(
                  u32.const(2),
                  u32.add(cTildeLen, u32.mul(i, zPolyBytes)),
                  zIdx,
                  gamma1
                );
                const [err] = f.functions._polyChknorm.call(zIdx, zBound);
                f.ifElse(u32.eqz(err), [], () => {
                  f.functions._nttForward.call(zIdx);
                });
                return [i, err];
              }
            );
            const [res] = f.ifElse(
              badZ,
              [u32.const(0)],
              () => [u32.const(0)],
              () => {
                // 3. Copy rho = pk[0..32], cTilde = sig[0..cTildeLen]
                const pk8 = f.memory.pk.as8();
                const rho8 = f.memory.rho.as8();
                const c8 = f.memory.cTilde.as8();
                f.doN([], u32.const(32), (i) => {
                  rho8[i].set(pk8[i].get());
                  return [];
                });
                f.doN([], cTildeLen, (i) => {
                  c8[i].set(sig8[i].get());
                  return [];
                });
                // Compute tr and mu if !hasMu
                f.ifElse(u32.eqz(hasMu), [], () => {
                  f.functions._hashTr.call(pkLen);
                  f.functions._hashMu.call(msgLen);
                });
                // Copy mu into cTildeIn[0..64]
                const cIn8 = f.memory.cTildeIn.as8();
                const mu8 = f.memory.mu.as8();
                f.doN([], u32.const(64), (i) => {
                  cIn8[i].set(mu8[i].get());
                  return [];
                });
                // Challenge cHat = NTT(SampleInBall(cTilde, tau))
                f.functions._sampleInBall.call(cTildeLen, tau);
                f.functions._nttForward.call(u32.const(POLY_C));
                // Expand A
                f.functions._expandA.call(K, L);

                // For each row i: wApprox = INTT(A[i]*z - cHat * (t1[i] << D)), UseHint + pack
                const hRow = f.memory.hRow.as8();
                hRow.zero();
                const tmpP = f.memory.polys[POLY_TMP];
                const tmp2P = f.memory.polys[POLY_TMP2];
                f.doN([u32.const(0)], K, (i, hStart) => {
                  f.functions._unpackT1ShlD.call(
                    u32.const(POLY_TMP2),
                    u32.add(u32.const(32), u32.mul(i, u32.const(320)))
                  );
                  f.functions._nttForward.call(u32.const(POLY_TMP2));
                  f.functions._polyMulMont.call(
                    u32.const(POLY_TMP2),
                    u32.const(POLY_TMP2),
                    u32.const(POLY_C)
                  );
                  f.functions._matRowMul.call(
                    u32.const(POLY_TMP),
                    u32.mul(i, L),
                    u32.const(POLY_Z),
                    L
                  );
                  f.doN([], u32.const(64), (v) => {
                    tmpP[v].set(i32x4.sub(tmpP[v].get(), tmp2P[v].get()));
                    return [];
                  });
                  f.functions._nttInverse.call(u32.const(POLY_TMP));

                  const hEnd = sig8[u32.add(u32.add(hintOff, omega), i)].get();
                  f.forLoop(
                    [hStart],
                    (j) => u32.lt(j, hEnd),
                    (j) => [u32.add(j, u32.const(1))],
                    (j) => {
                      hRow[sig8[u32.add(hintOff, j)].get()].set(u32.const(1));
                      return [j];
                    }
                  );
                  f.functions._useHintAndPackW1.call(
                    u32.add(u32.const(64), u32.mul(i, w1PolyBytes)),
                    gamma2
                  );
                  f.forLoop(
                    [hStart],
                    (j) => u32.lt(j, hEnd),
                    (j) => [u32.add(j, u32.const(1))],
                    (j) => {
                      hRow[sig8[u32.add(hintOff, j)].get()].set(u32.const(0));
                      return [j];
                    }
                  );
                  return [hEnd];
                });

                f.functions._hashCTilde.call(cTildeInLen, cTildeLen, u32.const(1));
                const c2_8 = f.memory.cTilde2.as8();
                const [diff] = f.doN([u32.const(0)], cTildeLen, (i, d) => [
                  u32.or(d, u32.xor(c8[i].get(), c2_8[i].get())),
                ]);
                return [u32.eqz(diff)];
              }
            );
            return [res];
          }
        );
        return valid;
      },
      { export: true }
    )

    // Wipe all mutable memory
    .fn(
      'wipe',
      [],
      'void',
      (f) => {
        f.memory.polys.as8().zero();
        f.memory.kState1.as8().zero();
        f.memory.kState2.as8().zero();
        f.memory.kBuf0.as8().zero();
        f.memory.kBuf1.as8().zero();
        f.memory.seed.as8().zero();
        f.memory.rho.as8().zero();
        f.memory.rhoPrime.as8().zero();
        f.memory.mu.as8().zero();
        f.memory.rnd.as8().zero();
        f.memory.tr.as8().zero();
        f.memory.cTilde.as8().zero();
        f.memory.cTilde2.as8().zero();
        f.memory.cTildeIn.as8().zero();
        f.memory.w1.as8().zero();
        f.memory.hRow.as8().zero();
        f.memory.hintBuf.as8().zero();
        f.memory.pk.as8().zero();
        f.memory.sk.as8().zero();
        f.memory.sig.as8().zero();
        f.memory.msg.as8().zero();
      },
      { export: true }
    );

  return mod;
}
