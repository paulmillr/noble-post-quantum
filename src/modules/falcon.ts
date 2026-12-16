import { Module, array, type Scope, type Val } from '@awasm/compiler/module.js';
import { KECCAK_RC, keccakF1 } from './keccak.ts';

// Falcon constants
const Q = 12289;
const Q_HALF = 6144;
const QINV = -12287; // Q * QINV === 1 (mod 2^16)
const BARRETT_Q = 5461; // round(2^26 / 12289)
const Q0I = 12287; // -1/Q mod 2^16
const R2_Q = 10952; // 2^32 mod Q

const CHECK_Q = 18433;
const CHECK_QINV = -18431; // CHECK_Q * CHECK_QINV === 1 (mod 2^16)
const BARRETT_CHECK = 3641; // round(2^26 / 18433)

// 26-bit NTRU NTT primes (exact 32-bit unsigned Montgomery with R = 2^32)
const NTRU_P0 = 67104769; // 32766 * 2048 + 1, root 17
const NTRU_P1 = 67090433; // 32759 * 2048 + 1, root 3

const invMod32 = (p: number): number => {
  // Returns -p^-1 mod 2^32 (unsigned)
  let x = 1;
  for (let i = 0; i < 5; i++) x = Math.imul(x, (2 - Math.imul(p, x)) | 0);
  return -x >>> 0;
};
const NTRU_P0_INV = invMod32(NTRU_P0); // -P0^-1 mod 2^32
const NTRU_P1_INV = invMod32(NTRU_P1); // -P1^-1 mod 2^32
const NTRU_P0_R2 = Number((BigInt(1) << BigInt(64)) % BigInt(NTRU_P0));
const NTRU_P1_R2 = Number((BigInt(1) << BigInt(64)) % BigInt(NTRU_P1));

const powModBig = (a: number, e: number, p: number): number => {
  let r = BigInt(1);
  let base = BigInt(a) % BigInt(p);
  let exp = BigInt(e);
  const mod = BigInt(p);
  while (exp > BigInt(0)) {
    if (exp & BigInt(1)) r = (r * base) % mod;
    base = (base * base) % mod;
    exp >>= BigInt(1);
  }
  return Number(r);
};

// Primitive 2048th roots of unity and their inverses mod P0 / P1
const NTRU_PSI0 = powModBig(17, (NTRU_P0 - 1) / 2048, NTRU_P0);
const NTRU_IPSI0 = powModBig(NTRU_PSI0, NTRU_P0 - 2, NTRU_P0);
const NTRU_PSI1 = powModBig(3, (NTRU_P1 - 1) / 2048, NTRU_P1);
const NTRU_IPSI1 = powModBig(NTRU_PSI1, NTRU_P1 - 2, NTRU_P1);
const NTRU_P0_INV_P1 = powModBig(NTRU_P0, NTRU_P1 - 2, NTRU_P1);
// Precompute invN * R^2 mod P (or invN * R mod P) for logn = 0..10
const NTRU_P0_INVN_MONT = new Uint32Array(11);
const NTRU_P1_INVN_MONT = new Uint32Array(11);
for (let l = 0; l <= 10; l++) {
  const inv0 = powModBig(1 << l, NTRU_P0 - 2, NTRU_P0);
  const inv1 = powModBig(1 << l, NTRU_P1 - 2, NTRU_P1);
  // In Montgomery form (normal * R mod P): multiplying a normal value by (invN * R) gives a * invN (normal)!
  // Wait: if inputs to ntt26Fwd are normal, zetas are Mont (z*R), then outputs of ntt26Fwd are normal!
  // Then pointwise mul(a, b) with montMul gives a*b*R^-1!
  // So after ntt26Inv with Mont izetas, we scale by invN * R^2 so montMul(v, invN * R^2) = v * invN * R -> wait:
  // a*b*R^-1 * (invN * R^2) * R^-1 = a * b * invN (normal)!
  NTRU_P0_INVN_MONT[l] = Number((BigInt(inv0) * (BigInt(1) << BigInt(64))) % BigInt(NTRU_P0));
  NTRU_P1_INVN_MONT[l] = Number((BigInt(inv1) * (BigInt(1) << BigInt(64))) % BigInt(NTRU_P1));
}
const NTRU_P0_HALF = (NTRU_P0 - 1) >> 1;
const NTRU_P01 = NTRU_P0 * NTRU_P1;
const NTRU_P01_HALF = Math.floor(NTRU_P01 / 2);

const CHACHA_SIGMA0 = 0x61707865;
const CHACHA_SIGMA1 = 0x3320646e;
const CHACHA_SIGMA2 = 0x79622d32;
const CHACHA_SIGMA3 = 0x6b206574;

const F_INV_Q = 1.0 / Q;
const F_MINUS_INV_Q = -F_INV_Q;
const SIGMA_MAX = 1.8205;
const COMP_LIMIT = 2047;
const MAX_SIGN_ATTEMPTS = 1024;

// Exact binary64 bit patterns matching Round-3 fpr.h
const f64FromBits = (bits: bigint): number => {
  const ab = new ArrayBuffer(8);
  const dv = new DataView(ab);
  dv.setBigUint64(0, bits, false);
  return dv.getFloat64(0, false);
};
const BNORM_MAX = f64FromBits(BigInt('4670353323383631276'));
const INV_SIGMA_512 = f64FromBits(BigInt('4573606369665796042'));
const INV_SIGMA_1024 = f64FromBits(BigInt('4573496814039276259'));
const SIGMA_MIN_512 = f64FromBits(BigInt('4608433670533905013'));
const SIGMA_MIN_1024 = f64FromBits(BigInt('4608525754002622308'));
const L2BOUND_512 = 34034726;
const L2BOUND_1024 = 70265242;

// Precomputed signed Montgomery scalars for nttInverse (N=512, N=1024)
const cmodQ = (x: number): number => {
  const r = ((x % Q) + Q) % Q;
  return r > Q_HALF ? r - Q : r;
};
const z1Q = (() => {
  // bit-reverse of 1 in 10 bits is 512; 7^512 mod 12289
  return powModBig(7, 512, Q);
})();
const R_Q = 65536 % Q;
const F512_MONT = cmodQ(12265 * R_Q);
const Z1F512_MONT = cmodQ(((z1Q * 12265) % Q) * R_Q);
const F512_R2_MONT = cmodQ(12265 * R2_Q);
const Z1F512_R2_MONT = cmodQ(((z1Q * 12265) % Q) * R2_Q);
const F1024_MONT = cmodQ(12277 * R_Q);
const Z1F1024_MONT = cmodQ(((z1Q * 12277) % Q) * R_Q);
const F1024_R2_MONT = cmodQ(12277 * R2_Q);
const Z1F1024_R2_MONT = cmodQ(((z1Q * 12277) % Q) * R2_Q);

const toBytesU32 = (a: Uint32Array): Uint8Array => {
  const out = new Uint8Array(a.length * 4);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < a.length; i++) dv.setUint32(i * 4, a[i], true);
  return out;
};
const toBytesU64 = (a: BigUint64Array | readonly bigint[]): Uint8Array => {
  const out = new Uint8Array(a.length * 8);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < a.length; i++) dv.setBigUint64(i * 8, a[i], true);
  return out;
};

// GAUSS0 72-bit RCDT table (18 entries): split into u64 low + u32 high8
const GAUSS0_RAW = [
  10745844, 3068844, 3741698, 5559083, 1580863, 8248194, 2260429, 13669192, 2736639, 708981,
  4421575, 10046180, 169348, 7122675, 4136815, 30538, 13063405, 7650655, 4132, 14505003, 7826148,
  417, 16768101, 11363290, 31, 8444042, 8086568, 1, 12844466, 265321, 0, 1232676, 13644283, 0,
  38047, 9111839, 0, 870, 6138264, 0, 14, 12545723, 0, 0, 3104126, 0, 0, 28824, 0, 0, 198, 0, 0, 1,
];
const GAUSS0_LO = new BigUint64Array(18);
const GAUSS0_HI = new Uint32Array(18);
for (let i = 0; i < 18; i++) {
  const hi24 = BigInt(GAUSS0_RAW[i * 3]);
  const mid24 = BigInt(GAUSS0_RAW[i * 3 + 1]);
  const lo24 = BigInt(GAUSS0_RAW[i * 3 + 2]);
  const full = (hi24 << BigInt(48)) | (mid24 << BigInt(24)) | lo24;
  GAUSS0_LO[i] = full & BigInt('0xffffffffffffffff');
  GAUSS0_HI[i] = Number(full >> BigInt(64));
}

const GAUSS_1024_U64 = new BigUint64Array([
  BigInt('1283868770400643928'),
  BigInt('6416574995475331444'),
  BigInt('4078260278032692663'),
  BigInt('2353523259288686585'),
  BigInt('1227179971273316331'),
  BigInt('575931623374121527'),
  BigInt('242543240509105209'),
  BigInt('91437049221049666'),
  BigInt('30799446349977173'),
  BigInt('9255276791179340'),
  BigInt('2478152334826140'),
  BigInt(590642893610164),
  BigInt(125206034929641),
  BigInt(23590435911403),
  BigInt(3948334035941),
  BigInt(586753615614),
  BigInt(77391054539),
  BigInt(9056793210),
  BigInt(940121950),
  BigInt(86539696),
  BigInt(7062824),
  BigInt(510971),
  BigInt(32764),
  BigInt(1862),
  BigInt(94),
  BigInt(4),
  BigInt(0),
]);

// fPool layout (32 * 1024 f64s = 256 KiB; offsets in f64 elements)
const FP_B00 = 0;
const FP_B01 = 1024;
const FP_B10 = 2048;
const FP_B11 = 3072;
const FP_T0F = 4096; // also rt3 in reduce
const FP_T1F = 5120; // also rt4 in reduce
const FP_Z0 = 6144; // also Fx in reduce / crtF out
const FP_Z1 = 7168; // also Gx in reduce / crtG out
const FP_T2 = 8192; // also rt5 in reduce
const FP_T3 = 9216;
const FP_SCRATCH = 10240; // 8 * 1024
const FP_TREE = 18432; // 11 * 1024 = ffldlTreeSize(10)
const FP_G00 = 29696;
const FP_G01 = 30720;
const FP_G11 = 31744;

// 3-arg while-loop wrapper around f.forLoop(state, cond, inc, body)
const whileLoop = (
  f: Scope<any, any>,
  state: Val<any>[],
  cond: (...s: any[]) => Val<any>,
  body: (...s: any[]) => Val<any>[]
): Val<any>[] => f.forLoop(state, cond, (...s: any[]) => s, body);

// ---- i32x4 Montgomery & Barrett helpers ----
function montMul4(
  f: Scope<any, any>,
  x: Val<'i32x4'>,
  z: Val<'i32x4'>,
  q: number,
  qinv: number
): Val<'i32x4'> {
  const { i32x4 } = f.types;
  const p = i32x4.mul(x, z);
  const t = i32x4.shr(i32x4.shl(i32x4.mul(p, i32x4.const(qinv)), 16), 16);
  return i32x4.shr(i32x4.sub(p, i32x4.mul(t, i32x4.const(q))), 16);
}

function barrett4(f: Scope<any, any>, v: Val<'i32x4'>, q: number, barrett: number): Val<'i32x4'> {
  const { i32x4 } = f.types;
  const t = i32x4.shr(i32x4.add(i32x4.mul(v, i32x4.const(barrett)), i32x4.const(33554432)), 26);
  return i32x4.sub(v, i32x4.mul(t, i32x4.const(q)));
}

function mont16Scalar(f: Scope<any, any>, p: Val<'i32'>, q: number, qinv: number): Val<'i32'> {
  const { i32 } = f.types;
  const t = i32.shr(i32.shl(i32.mul(p, i32.const(qinv)), 16), 16);
  return i32.shr(i32.sub(p, i32.mul(t, i32.const(q))), 16);
}

function barrettQScalar(f: Scope<any, any>, v: Val<'i32'>): Val<'i32'> {
  const { i32 } = f.types;
  const t = i32.shr(i32.add(i32.mul(v, i32.const(BARRETT_Q)), i32.const(33554432)), 26);
  return i32.sub(v, i32.mul(t, i32.const(Q)));
}

function canonQScalar(f: Scope<any, any>, v: Val<'i32'>): Val<'i32'> {
  const { i32 } = f.types;
  const r = barrettQScalar(f, v);
  const c0 = i32.add(r, i32.and(i32.shr(r, 31), i32.const(Q)));
  const mask = i32.xor(i32.shr(i32.sub(c0, i32.const(Q)), 31), i32.const(-1));
  return i32.sub(c0, i32.and(i32.const(Q), mask));
}

// Falcon unsigned q-field Montgomery multiply: returns x*y*R^-1 mod Q in [0, Q)
function intFieldMul(f: Scope<any, any>, x: Val<'u32'>, y: Val<'u32'>): Val<'u32'> {
  const { u32, i32 } = f.types;
  const z0 = u32.mul(x, y);
  const w = u32.mul(u32.const(Q), u32.and(u32.mul(z0, u32.const(Q0I)), u32.const(0xffff)));
  const zSigned = i32.castFrom('u32', u32.sub(u32.shr(u32.add(z0, w), 16), u32.const(Q)));
  const adj = i32.add(zSigned, i32.and(i32.const(Q), i32.shr(zSigned, 31)));
  const res = u32.castFrom('i32', adj);
  return res;
}

// 32-bit unsigned Montgomery mul mod P (P < 2^26): returns a*b*2^-32 mod P in [0, P)
function montMul32(
  f: Scope<any, any>,
  a: Val<'u32'>,
  b: Val<'u32'>,
  p: Val<'u32'>,
  pinv: Val<'u32'>
): Val<'u32'> {
  const { u32, u64 } = f.types;
  const [a64] = u64.from('u32', a);
  const [b64] = u64.from('u32', b);
  const [p64] = u64.from('u32', p);
  const prod = u64.mul(a64, b64);
  const [prodLo] = u64.to('u32', prod);
  const m = u32.mul(prodLo, pinv);
  const [m64] = u64.from('u32', m);
  const [t] = u64.to('u32', u64.shr(u64.add(prod, u64.mul(m64, p64)), 32));
  return u32.select(u32.ge(t, p), u32.sub(t, p), t);
}

// Exact JS Math.round(x) for finite f64 (rounds half toward +Infinity, matching IEEE/ECMA-262)
function jsRoundF64(f: Scope<any, any>, x: Val<'f64'>): Val<'f64'> {
  const { f64 } = f.types;
  const fl = f64.floor(x);
  return f64.select(f64.ge(f64.sub(x, fl), f64.const(0.5)), f64.add(fl, f64.const(1.0)), fl);
}

// Exact Horner ApproxExp(x, ccs) matching Algorithm 13 bit-for-bit
function approxExpWasm(f: Scope<any, any>, x: Val<'f64'>, ccs: Val<'f64'>): Val<'f64'> {
  const { f64 } = f.types;
  const y = f64.neg(x);
  const coeffs = [
    0.000000002073772366009083061987, 0.000000025299506379442070029551,
    0.000000275607356160477811864927, 0.000002755586350219122514855659,
    0.000024801566833585381209939524, 0.000198412739277311890541063977,
    0.001388888894063186997887560103, 0.008333333327800835146903501993,
    0.041666666666110491190622155955, 0.166666666666984014666397229121,
    0.500000000000019206858326015208, 0.99999999999999489297408672428,
  ];
  let z = f64.const(coeffs[0]);
  for (let i = 1; i < coeffs.length; i++) {
    z = f64.add(f64.mul(z, y), f64.const(coeffs[i]));
  }
  return f64.mul(ccs, f64.add(f64.const(1.0), f64.mul(z, y)));
}

// Helper for 4-lane ChaCha20 quarter-round on u32x4
function chachaQR4(
  f: Scope<any, any>,
  s: Val<'u32x4'>[],
  ai: number,
  bi: number,
  ci: number,
  di: number
): void {
  const { u32x4 } = f.types;
  let a = s[ai];
  let b = s[bi];
  let c = s[ci];
  let d = s[di];
  a = u32x4.add(a, b);
  d = u32x4.rotl(u32x4.xor(d, a), 16);
  c = u32x4.add(c, d);
  b = u32x4.rotl(u32x4.xor(b, c), 12);
  a = u32x4.add(a, b);
  d = u32x4.rotl(u32x4.xor(d, a), 8);
  c = u32x4.add(c, d);
  b = u32x4.rotl(u32x4.xor(b, c), 7);
  s[ai] = a;
  s[bi] = b;
  s[ci] = c;
  s[di] = d;
}

export function genFalconModule() {
  const mod = new Module('falcon')
    // ---- Small read-only tables embedded in WASM ----
    .mem('rc', array('u64', {}, 24), toBytesU64(KECCAK_RC))
    .mem('gauss1024', array('u64', {}, 27), toBytesU64(GAUSS_1024_U64))
    .mem('ntruInvN0', array('u32', {}, 11), toBytesU32(NTRU_P0_INVN_MONT))
    .mem('ntruInvN1', array('u32', {}, 11), toBytesU32(NTRU_P1_INVN_MONT))

    // ---- One-time initialized read-only tables (never wiped; keeps WASM binary compact!) ----
    .mem('roots', array('f64', {}, 2048)) // copied once from JS COMPLEX_ROOTS
    .mem('zetasQ', array('i32', {}, 1024)) // generated by initTables()
    .mem('zetasCheck', array('i32', {}, 1024)) // generated by initTables()
    .mem('ntruZ0', array('u32', {}, 1024)) // generated by initTables()
    .mem('ntruIz0', array('u32', {}, 1024)) // generated by initTables()
    .mem('ntruZ1', array('u32', {}, 1024)) // generated by initTables()
    .mem('ntruIz1', array('u32', {}, 1024)) // generated by initTables()

    // ---- Working & I/O memory (all wiped by wipe()) ----
    .mem('kState', array('u64', {}, 25))
    .mem('kRatePos', array('u32', {}, 2)) // [pos, 0]
    .mem('ioBuf', array('u8', {}, 4096))
    .mem('nonce', array('u8', {}, 48))
    .mem('iPolys', array('i32', {}, 8, 1024)) // 8 * 1024 i32s (32 KiB)
    .mem('sPolys', array('i8', {}, 4, 1024)) // 4 * 1024 i8s: f, g, F, G (4 KiB)
    .mem('s2Out', array('i16', {}, 1024)) // 2 KiB
    .mem('hmBuf', array('u16', {}, 1024)) // 2 KiB
    .mem('pkOut', array('u16', {}, 1024)) // 2 KiB
    .mem('fPool', array('f64', {}, 32768)) // 32 * 1024 f64s (256 KiB)
    .mem('prngSeed', array('u32', {}, 14)) // 56 B
    .mem('prngBuf', array('u32', {}, 128)) // 512 B (8 interleaved ChaCha20 blocks)
    .mem('prngState', array('u32', {}, 4)) // [ctrLo, ctrHi, pos, 0]
    .mem('kgShake', array('u64', {}, 25)) // persistent keygen SHAKE256 state
    .mem('kgRngBuf', array('u8', {}, 256))
    .mem('kgRngPos', array('u32', {}, 2)) // [pos, 0]

    // ---- One-time table generator (avoids embedding 24 KB of static tables in WASM) ----
    .fn('initTables', [], 'void', (f) => {
      const { u32, i32, u64 } = f.types;
      const zQ = f.memory.zetasQ;
      const zC = f.memory.zetasCheck;
      const z0 = f.memory.ntruZ0;
      const iz0 = f.memory.ntruIz0;
      const z1 = f.memory.ntruZ1;
      const iz1 = f.memory.ntruIz1;
      // Use iPolys[0..3] temporarily to hold power tables (1024 entries each)
      const pQ = f.memory.iPolys[0];
      const pC = f.memory.iPolys[1];
      const p0 = f.memory.iPolys[2].as32('u32');
      const ip0 = f.memory.iPolys[3].as32('u32');
      const p1 = f.memory.iPolys[4].as32('u32');
      const ip1 = f.memory.iPolys[5].as32('u32');

      // Powers of 7 mod Q, 19 mod CHECK_Q, and 2048th roots mod NTRU_P0 / NTRU_P1
      const mulMod64 = (a: Val<'u32'>, b: number, mod: number): Val<'u32'> => {
        const [a64] = u64.from('u32', a);
        const [res] = u64.to(
          'u32',
          u64.rem(u64.mul(a64, u64.const(BigInt(b))), u64.const(BigInt(mod)))
        );
        return res;
      };
      f.doN(
        [u32.const(1), u32.const(1), u32.const(1), u32.const(1), u32.const(1), u32.const(1)],
        u32.const(1024),
        (i, vQ, vC, v0, iv0, v1, iv1) => {
          const vQi = i32.castFrom('u32', vQ);
          const vCi = i32.castFrom('u32', vC);
          pQ[i].set(vQi);
          pC[i].set(vCi);
          p0[i].set(v0);
          ip0[i].set(iv0);
          p1[i].set(v1);
          ip1[i].set(iv1);
          return [
            u32.rem(u32.mul(vQ, u32.const(7)), u32.const(Q)),
            u32.rem(u32.mul(vC, u32.const(19)), u32.const(CHECK_Q)),
            mulMod64(v0, NTRU_PSI0, NTRU_P0),
            mulMod64(iv0, NTRU_IPSI0, NTRU_P0),
            mulMod64(v1, NTRU_PSI1, NTRU_P1),
            mulMod64(iv1, NTRU_IPSI1, NTRU_P1),
          ];
        }
      );

      // Bit-reverse index i (10 bits) and convert to Montgomery form
      const cmodSigned = (val: Val<'u32'>, mod: number): Val<'i32'> => {
        const [v64] = u64.from('u32', val);
        const [r] = u64.to('u32', u64.rem(u64.shl(v64, 16), u64.const(BigInt(mod))));
        const ri = i32.castFrom('u32', r);
        const half = (mod - 1) >> 1;
        return i32.select(i32.gt(ri, i32.const(half)), i32.sub(ri, i32.const(mod)), ri);
      };
      const toMont32 = (val: Val<'u32'>, mod: number): Val<'u32'> => {
        const [v64] = u64.from('u32', val);
        const [r] = u64.to('u32', u64.rem(u64.shl(v64, 32), u64.const(BigInt(mod))));
        return r;
      };

      f.doN([], u32.const(1024), (i) => {
        // 10-bit bit-reversal
        const [brv] = f.doN([u32.const(0), i], u32.const(10), (_b, acc, x) => [
          u32.or(u32.shl(acc, 1), u32.and(x, u32.const(1))),
          u32.shr(x, 1),
        ]);
        const pqU = u32.castFrom('i32', pQ[brv].get());
        const pcU = u32.castFrom('i32', pC[brv].get());
        zQ[i].set(cmodSigned(pqU, Q));
        zC[i].set(cmodSigned(pcU, CHECK_Q));
        z0[i].set(toMont32(p0[brv].get(), NTRU_P0));
        iz0[i].set(toMont32(ip0[brv].get(), NTRU_P0));
        z1[i].set(toMont32(p1[brv].get(), NTRU_P1));
        iz1[i].set(toMont32(ip1[brv].get(), NTRU_P1));
        return [];
      });
    })

    // ---- Keccak-f[1600] ----
    .fn('_keccakF1', [], 'void', (f) => {
      const st = f.memory.kState;
      st.set(keccakF1(f, st.get(), f.memory.rc));
    })

    // ---- Streaming SHAKE256 (rate = 136 bytes) ----
    .fn('shakeInit', [], 'void', (f) => {
      const { u32 } = f.types;
      f.memory.kState.as8().zero();
      f.memory.kRatePos[0].set(u32.const(0));
    })

    .fn('shakeAbsorb', ['u32'], 'void', (f, len) => {
      const { u32, u8 } = f.types;
      const safeLen = u32.select(u32.gt(len, u32.const(4096)), u32.const(4096), len);
      const st8 = f.memory.kState.as8();
      const io = f.memory.ioBuf;
      const pos0 = f.memory.kRatePos[0].get();
      const [, posEnd] = whileLoop(
        f,
        [u32.const(0), pos0],
        (i) => u32.lt(i, safeLen),
        (i, p) => {
          st8[p].set(u32.xor(st8[p].get(), u32.from('u8', io[i].get())[0]));
          const pNext = u32.add(p, u32.const(1));
          const [pFinal] = f.ifElse(
            u32.eq(pNext, u32.const(136)),
            [u32.const(0)],
            () => {
              f.functions._keccakF1.call();
              return [u32.const(0)];
            },
            () => [pNext]
          );
          return [u32.add(i, u32.const(1)), pFinal];
        }
      );
      f.memory.kRatePos[0].set(posEnd);
    })

    .fn('_shakeAbsorbNonce', [], 'void', (f) => {
      const { u32, u8 } = f.types;
      const st8 = f.memory.kState.as8();
      const n8 = f.memory.nonce;
      const pos0 = f.memory.kRatePos[0].get();
      const [posEnd] = f.doN([pos0], u32.const(40), (i, p) => {
        st8[p].set(u32.xor(st8[p].get(), u32.from('u8', n8[i].get())[0]));
        const pNext = u32.add(p, u32.const(1));
        return f.ifElse(
          u32.eq(pNext, u32.const(136)),
          [u32.const(0)],
          () => {
            f.functions._keccakF1.call();
            return [u32.const(0)];
          },
          () => [pNext]
        );
      });
      f.memory.kRatePos[0].set(posEnd);
    })

    .fn('shakeFinalize', [], 'void', (f) => {
      const { u32, u8 } = f.types;
      const st8 = f.memory.kState.as8();
      const p = f.memory.kRatePos[0].get();
      st8[p].set(u32.xor(st8[p].get(), u32.const(0x1f)));
      st8[135].set(u32.xor(st8[135].get(), u32.const(0x80)));
      f.functions._keccakF1.call();
      f.memory.kRatePos[0].set(u32.const(0));
    })

    // Squeeze 56 bytes from kState into prngSeed (streaming rate=136)
    .fn('_shakeSqueeze56', [], 'void', (f) => {
      const { u32 } = f.types;
      const st8 = f.memory.kState.as8();
      const dst8 = f.memory.prngSeed.as8();
      const pos0 = f.memory.kRatePos[0].get();
      const [posEnd] = f.doN([pos0], u32.const(56), (i, p) => {
        const [pCur] = f.ifElse(
          u32.eq(p, u32.const(136)),
          [u32.const(0)],
          () => {
            f.functions._keccakF1.call();
            return [u32.const(0)];
          },
          () => [p]
        );
        dst8[i].set(st8[pCur].get());
        return [u32.add(pCur, u32.const(1))];
      });
      f.memory.kRatePos[0].set(posEnd);
    })

    // HashToPoint from finalized kState into hmBuf[0..n-1]
    .fn('_hashToPoint', ['u32'], 'void', (f, n) => {
      const { u32, u16 } = f.types;
      const st8 = f.memory.kState.as8();
      const hm = f.memory.hmBuf;
      const kQ = u32.const(5 * Q);
      whileLoop(
        f,
        [u32.const(0), u32.const(0)],
        (i) => u32.lt(i, n),
        (i, p) => {
          const [pCur] = f.ifElse(
            u32.ge(p, u32.const(136)),
            [u32.const(0)],
            () => {
              f.functions._keccakF1.call();
              return [u32.const(0)];
            },
            () => [p]
          );
          const hi = st8[pCur].get();
          const lo = st8[u32.add(pCur, u32.const(1))].get();
          const w = u32.or(u32.shl(hi, 8), lo);
          const [iNext] = f.ifElse(
            u32.lt(w, kQ),
            [u32.const(0)],
            () => {
              const r1 = u32.select(u32.ge(w, u32.const(24578)), u32.sub(w, u32.const(24578)), w);
              const r2 = u32.select(
                u32.ge(r1, u32.const(24578)),
                u32.sub(r1, u32.const(24578)),
                r1
              );
              const r3 = u32.select(u32.ge(r2, u32.const(Q)), u32.sub(r2, u32.const(Q)), r2);
              const [r16] = u32.to('u16', r3);
              hm[i].set(r16);
              return [u32.add(i, u32.const(1))];
            },
            () => [i]
          );
          return [iNext, u32.add(pCur, u32.const(2))];
        }
      );
    })

    // ---- 14-bit PK decoder: ioBuf[off..off+7*(n/4)] -> iPolys[0][0..n-1]; returns 1 if invalid ----
    .fn('_decodePK14', ['u32', 'u32'], ['i32'], (f, n, off) => {
      const { u32, i32 } = f.types;
      const io = f.memory.ioBuf;
      const h = f.memory.iPolys[0];
      const [, , bad] = whileLoop(
        f,
        [u32.const(0), off, i32.const(0)],
        (i, _p, b) => u32.and(u32.lt(i, n), u32.from('i32', i32.eqz(b))[0]),
        (i, p, _b) => {
          const [b0] = u32.from('u8', io[p].get());
          const [b1] = u32.from('u8', io[u32.add(p, u32.const(1))].get());
          const [b2] = u32.from('u8', io[u32.add(p, u32.const(2))].get());
          const [b3] = u32.from('u8', io[u32.add(p, u32.const(3))].get());
          const [b4] = u32.from('u8', io[u32.add(p, u32.const(4))].get());
          const [b5] = u32.from('u8', io[u32.add(p, u32.const(5))].get());
          const [b6] = u32.from('u8', io[u32.add(p, u32.const(6))].get());
          const c0 = u32.or(u32.shl(b0, 6), u32.shr(b1, 2));
          const c1 = u32.or(
            u32.shl(u32.and(b1, u32.const(3)), 12),
            u32.or(u32.shl(b2, 4), u32.shr(b3, 4))
          );
          const c2 = u32.or(
            u32.shl(u32.and(b3, u32.const(15)), 10),
            u32.or(u32.shl(b4, 2), u32.shr(b5, 6))
          );
          const c3 = u32.or(u32.shl(u32.and(b5, u32.const(63)), 8), b6);
          const qU = u32.const(Q);
          const oob = u32.or(
            u32.or(u32.ge(c0, qU), u32.ge(c1, qU)),
            u32.or(u32.ge(c2, qU), u32.ge(c3, qU))
          );
          const c0i = i32.castFrom('u32', c0);
          const c1i = i32.castFrom('u32', c1);
          const c2i = i32.castFrom('u32', c2);
          const c3i = i32.castFrom('u32', c3);
          h[i].set(c0i);
          h[u32.add(i, u32.const(1))].set(c1i);
          h[u32.add(i, u32.const(2))].set(c2i);
          h[u32.add(i, u32.const(3))].set(c3i);
          const oobI = i32.castFrom('u32', oob);
          return [u32.add(i, u32.const(4)), u32.add(p, u32.const(7)), oobI];
        }
      );
      return [bad];
    })

    // ---- i32x4 SIMD Forward NTT mod Q = 12289 ----
    .fn('_nttForwardQ', ['u32', 'u32'], 'void', (f, slot, n) => {
      const { u32, i32x4 } = f.types;
      const p8 = f.memory.iPolys.as8();
      const baseB = u32.shl(slot, 12); // slot * 1024 * 4 bytes
      const zetas = f.memory.zetasQ;

      // Layers len = n/2 down to 4 (contiguous i32x4!)
      const [, kAfter4] = whileLoop(
        f,
        [u32.shr(n, 1), u32.const(0)],
        (len) => u32.ge(len, u32.const(4)),
        (len, kInit) => {
          const step = u32.shl(len, 1);
          const lenB = u32.shl(len, 2);
          const [, kEnd] = whileLoop(
            f,
            [u32.const(0), kInit],
            (start) => u32.lt(start, n),
            (start, kCur) => {
              const kNext = u32.add(kCur, u32.const(1));
              const zV = i32x4.splat(zetas[kNext].get());
              const end = u32.add(start, len);
              whileLoop(
                f,
                [start],
                (j) => u32.lt(j, end),
                (j) => {
                  const o0 = u32.add(baseB, u32.shl(j, 2));
                  const o1 = u32.add(o0, lenB);
                  const x0 = p8[o0].read('i32x4');
                  const x1 = p8[o1].read('i32x4');
                  const t = montMul4(f, x1, zV, Q, QINV);
                  p8[o0].write('i32x4', i32x4.add(x0, t));
                  p8[o1].write('i32x4', i32x4.sub(x0, t));
                  return [u32.add(j, u32.const(4))];
                }
              );
              return [u32.add(start, step), kNext];
            }
          );
          return [u32.shr(len, 1), kEnd];
        }
      );

      // Layer len = 2 (2 adjacent blocks of 4 -> 4-wide SIMD)
      const [, kAfter2] = whileLoop(
        f,
        [u32.const(0), kAfter4],
        (start) => u32.lt(start, n),
        (start, kCur) => {
          const k1 = u32.add(kCur, u32.const(1));
          const k2 = u32.add(kCur, u32.const(2));
          const z0 = zetas[k1].get();
          const z1 = zetas[k2].get();
          const zV = i32x4.replaceLane(i32x4.replaceLane(i32x4.splat(z0), 2, z1), 3, z1);
          const o0 = u32.add(baseB, u32.shl(start, 2));
          const o1 = u32.add(o0, u32.const(16));
          const v0 = p8[o0].read('i32x4'); // [a0, a1, a2, a3]
          const v1 = p8[o1].read('i32x4'); // [a4, a5, a6, a7]
          const x0 = i32x4.shuffleLanes(v0, v1, [0, 1, 4, 5]);
          const x1 = i32x4.shuffleLanes(v0, v1, [2, 3, 6, 7]);
          const t = montMul4(f, x1, zV, Q, QINV);
          const y0 = i32x4.add(x0, t);
          const y1 = i32x4.sub(x0, t);
          p8[o0].write('i32x4', i32x4.shuffleLanes(y0, y1, [0, 1, 4, 5]));
          p8[o1].write('i32x4', i32x4.shuffleLanes(y0, y1, [2, 3, 6, 7]));
          return [u32.add(start, u32.const(8)), k2];
        }
      );

      // Layer len = 1 (4 adjacent butterflies -> 4-wide SIMD)
      whileLoop(
        f,
        [u32.const(0), kAfter2],
        (start) => u32.lt(start, n),
        (start, kCur) => {
          const k1 = u32.add(kCur, u32.const(1));
          const zV = zetas.as8()[u32.shl(k1, 2)].read('i32x4');
          const o0 = u32.add(baseB, u32.shl(start, 2));
          const o1 = u32.add(o0, u32.const(16));
          const v0 = p8[o0].read('i32x4');
          const v1 = p8[o1].read('i32x4');
          const x0 = i32x4.shuffleLanes(v0, v1, [0, 2, 4, 6]);
          const x1 = i32x4.shuffleLanes(v0, v1, [1, 3, 5, 7]);
          const t = montMul4(f, x1, zV, Q, QINV);
          const y0 = i32x4.add(x0, t);
          const y1 = i32x4.sub(x0, t);
          p8[o0].write('i32x4', i32x4.shuffleLanes(y0, y1, [0, 4, 1, 5]));
          p8[o1].write('i32x4', i32x4.shuffleLanes(y0, y1, [2, 6, 3, 7]));
          return [u32.add(start, u32.const(8)), u32.add(kCur, u32.const(4))];
        }
      );
    })

    // ---- i32x4 SIMD Inverse NTT mod Q = 12289 (Gentleman-Sande with final scaleMont/z1ScaleMont) ----
    .fn(
      '_nttInverseQ',
      ['u32', 'u32', 'i32', 'i32'],
      'void',
      (f, slot, n, scaleMont, z1ScaleMont) => {
        const { u32, i32x4 } = f.types;
        const p8 = f.memory.iPolys.as8();
        const baseB = u32.shl(slot, 12);
        const zetas = f.memory.zetasQ;

        // Layer len = 1 (4 butterflies per iteration, k goes down from n-1)
        const [, kAfter1] = whileLoop(
          f,
          [u32.const(0), u32.sub(n, u32.const(1))],
          (start) => u32.lt(start, n),
          (start, kCur) => {
            // z = [zetas[k], zetas[k-1], zetas[k-2], zetas[k-3]]
            const zRaw = zetas.as8()[u32.shl(u32.sub(kCur, u32.const(3)), 2)].read('i32x4');
            const zV = i32x4.shuffleLanes(zRaw, zRaw, [3, 2, 1, 0]);
            const o0 = u32.add(baseB, u32.shl(start, 2));
            const o1 = u32.add(o0, u32.const(16));
            const v0 = p8[o0].read('i32x4');
            const v1 = p8[o1].read('i32x4');
            const x0 = i32x4.shuffleLanes(v0, v1, [0, 2, 4, 6]);
            const x1 = i32x4.shuffleLanes(v0, v1, [1, 3, 5, 7]);
            const y0 = i32x4.add(x0, x1);
            const y1 = montMul4(f, i32x4.sub(x1, x0), zV, Q, QINV);
            p8[o0].write('i32x4', i32x4.shuffleLanes(y0, y1, [0, 4, 1, 5]));
            p8[o1].write('i32x4', i32x4.shuffleLanes(y0, y1, [2, 6, 3, 7]));
            return [u32.add(start, u32.const(8)), u32.sub(kCur, u32.const(4))];
          }
        );

        // Layer len = 2
        const [, kAfter2] = whileLoop(
          f,
          [u32.const(0), kAfter1],
          (start) => u32.lt(start, n),
          (start, kCur) => {
            const z0 = zetas[kCur].get();
            const z1 = zetas[u32.sub(kCur, u32.const(1))].get();
            const zV = i32x4.replaceLane(i32x4.replaceLane(i32x4.splat(z0), 2, z1), 3, z1);
            const o0 = u32.add(baseB, u32.shl(start, 2));
            const o1 = u32.add(o0, u32.const(16));
            const v0 = p8[o0].read('i32x4');
            const v1 = p8[o1].read('i32x4');
            const x0 = i32x4.shuffleLanes(v0, v1, [0, 1, 4, 5]);
            const x1 = i32x4.shuffleLanes(v0, v1, [2, 3, 6, 7]);
            const y0 = i32x4.add(x0, x1);
            const y1 = montMul4(f, i32x4.sub(x1, x0), zV, Q, QINV);
            p8[o0].write('i32x4', i32x4.shuffleLanes(y0, y1, [0, 1, 4, 5]));
            p8[o1].write('i32x4', i32x4.shuffleLanes(y0, y1, [2, 3, 6, 7]));
            return [u32.add(start, u32.const(8)), u32.sub(kCur, u32.const(2))];
          }
        );

        // Layers len = 4 .. n/4
        const half = u32.shr(n, 1);
        whileLoop(
          f,
          [u32.const(4), kAfter2],
          (len) => u32.lt(len, half),
          (len, kInit) => {
            const step = u32.shl(len, 1);
            const lenB = u32.shl(len, 2);
            const [, kEnd] = whileLoop(
              f,
              [u32.const(0), kInit],
              (start) => u32.lt(start, n),
              (start, kCur) => {
                const zV = i32x4.splat(zetas[kCur].get());
                const end = u32.add(start, len);
                whileLoop(
                  f,
                  [start],
                  (j) => u32.lt(j, end),
                  (j) => {
                    const o0 = u32.add(baseB, u32.shl(j, 2));
                    const o1 = u32.add(o0, lenB);
                    const x0 = p8[o0].read('i32x4');
                    const x1 = p8[o1].read('i32x4');
                    p8[o0].write('i32x4', i32x4.add(x0, x1));
                    p8[o1].write('i32x4', montMul4(f, i32x4.sub(x1, x0), zV, Q, QINV));
                    return [u32.add(j, u32.const(4))];
                  }
                );
                return [u32.add(start, step), u32.sub(kCur, u32.const(1))];
              }
            );
            // Barrett reduce after len = 4 and len = 32 so |x1 - x0| <= 98,336 << 283,984 across all layers
            f.ifElse(
              u32.or(u32.eq(len, u32.const(4)), u32.eq(len, u32.const(32))),
              [],
              () => {
                whileLoop(
                  f,
                  [u32.const(0)],
                  (j) => u32.lt(j, n),
                  (j) => {
                    const o = u32.add(baseB, u32.shl(j, 2));
                    p8[o].write('i32x4', barrett4(f, p8[o].read('i32x4'), Q, BARRETT_Q));
                    return [u32.add(j, u32.const(4))];
                  }
                );
              },
              () => {}
            );
            return [u32.shl(len, 1), kEnd];
          }
        );

        // Final layer len = n/2 with fused scaleMont / z1ScaleMont
        const sV = i32x4.splat(scaleMont);
        const z1sV = i32x4.splat(z1ScaleMont);
        const halfB = u32.shl(half, 2);
        whileLoop(
          f,
          [u32.const(0)],
          (j) => u32.lt(j, half),
          (j) => {
            const o0 = u32.add(baseB, u32.shl(j, 2));
            const o1 = u32.add(o0, halfB);
            const x0 = p8[o0].read('i32x4');
            const x1 = p8[o1].read('i32x4');
            p8[o0].write('i32x4', montMul4(f, i32x4.add(x0, x1), sV, Q, QINV));
            p8[o1].write('i32x4', montMul4(f, i32x4.sub(x1, x0), z1sV, Q, QINV));
            return [u32.add(j, u32.const(4))];
          }
        );
      }
    )

    // ---- i32x4 SIMD Forward Check NTT mod CHECK_Q = 18433 ----
    .fn('_checkNTTForward', ['u32', 'u32'], 'void', (f, slot, n) => {
      const { u32, i32x4 } = f.types;
      const p8 = f.memory.iPolys.as8();
      const baseB = u32.shl(slot, 12);
      const zetas = f.memory.zetasCheck;

      const [, kAfter4] = whileLoop(
        f,
        [u32.shr(n, 1), u32.const(0)],
        (len) => u32.ge(len, u32.const(4)),
        (len, kInit) => {
          const step = u32.shl(len, 1);
          const lenB = u32.shl(len, 2);
          const [, kEnd] = whileLoop(
            f,
            [u32.const(0), kInit],
            (start) => u32.lt(start, n),
            (start, kCur) => {
              const kNext = u32.add(kCur, u32.const(1));
              const zV = i32x4.splat(zetas[kNext].get());
              const end = u32.add(start, len);
              whileLoop(
                f,
                [start],
                (j) => u32.lt(j, end),
                (j) => {
                  const o0 = u32.add(baseB, u32.shl(j, 2));
                  const o1 = u32.add(o0, lenB);
                  const x0 = p8[o0].read('i32x4');
                  const x1 = p8[o1].read('i32x4');
                  const t = montMul4(f, x1, zV, CHECK_Q, CHECK_QINV);
                  p8[o0].write('i32x4', i32x4.add(x0, t));
                  p8[o1].write('i32x4', i32x4.sub(x0, t));
                  return [u32.add(j, u32.const(4))];
                }
              );
              return [u32.add(start, step), kNext];
            }
          );
          return [u32.shr(len, 1), kEnd];
        }
      );

      const [, kAfter2] = whileLoop(
        f,
        [u32.const(0), kAfter4],
        (start) => u32.lt(start, n),
        (start, kCur) => {
          const k1 = u32.add(kCur, u32.const(1));
          const k2 = u32.add(kCur, u32.const(2));
          const z0 = zetas[k1].get();
          const z1 = zetas[k2].get();
          const zV = i32x4.replaceLane(i32x4.replaceLane(i32x4.splat(z0), 2, z1), 3, z1);
          const o0 = u32.add(baseB, u32.shl(start, 2));
          const o1 = u32.add(o0, u32.const(16));
          const v0 = p8[o0].read('i32x4');
          const v1 = p8[o1].read('i32x4');
          const x0 = i32x4.shuffleLanes(v0, v1, [0, 1, 4, 5]);
          const x1 = i32x4.shuffleLanes(v0, v1, [2, 3, 6, 7]);
          const t = montMul4(f, x1, zV, CHECK_Q, CHECK_QINV);
          const y0 = i32x4.add(x0, t);
          const y1 = i32x4.sub(x0, t);
          p8[o0].write('i32x4', i32x4.shuffleLanes(y0, y1, [0, 1, 4, 5]));
          p8[o1].write('i32x4', i32x4.shuffleLanes(y0, y1, [2, 3, 6, 7]));
          return [u32.add(start, u32.const(8)), k2];
        }
      );

      whileLoop(
        f,
        [u32.const(0), kAfter2],
        (start) => u32.lt(start, n),
        (start, kCur) => {
          const k1 = u32.add(kCur, u32.const(1));
          const zV = zetas.as8()[u32.shl(k1, 2)].read('i32x4');
          const o0 = u32.add(baseB, u32.shl(start, 2));
          const o1 = u32.add(o0, u32.const(16));
          const v0 = p8[o0].read('i32x4');
          const v1 = p8[o1].read('i32x4');
          const x0 = i32x4.shuffleLanes(v0, v1, [0, 2, 4, 6]);
          const x1 = i32x4.shuffleLanes(v0, v1, [1, 3, 5, 7]);
          const t = montMul4(f, x1, zV, CHECK_Q, CHECK_QINV);
          const y0 = i32x4.add(x0, t);
          const y1 = i32x4.sub(x0, t);
          p8[o0].write(
            'i32x4',
            barrett4(f, i32x4.shuffleLanes(y0, y1, [0, 4, 1, 5]), CHECK_Q, BARRETT_CHECK)
          );
          p8[o1].write(
            'i32x4',
            barrett4(f, i32x4.shuffleLanes(y0, y1, [2, 6, 3, 7]), CHECK_Q, BARRETT_CHECK)
          );
          return [u32.add(start, u32.const(8)), u32.add(kCur, u32.const(4))];
        }
      );
    })

    // ---- Batch invert NTT(f) in iPolys[fSlot] -> iPolys[outSlot] (uses iPolys[3] as pref) ----
    .fn(
      '_batchInvertNTT',
      ['u32', 'u32', 'u32', 'u32'],
      ['i32'],
      (f, fSlot, outSlot, n, extraR) => {
        const { u32, i32 } = f.types;
        const p8 = f.memory.iPolys.as8();
        const fBase = u32.shl(fSlot, 12);
        const outBase = u32.shl(outSlot, 12);
        const prefBase = u32.const(3 << 12);

        const c0 = canonQScalar(f, p8[fBase].read('i32'));
        return f.ifElse(
          i32.eqz(c0),
          [i32.const(0)],
          () => [i32.const(1)],
          () => {
            p8[fBase].write('i32', c0);
            p8[prefBase].write('i32', c0);
            const c0U = u32.castFrom('i32', c0);
            const [, curEnd, zeroFound] = whileLoop(
              f,
              [u32.const(1), c0U, i32.const(0)],
              (i, _c, zf) => u32.and(u32.lt(i, n), u32.from('i32', i32.eqz(zf))[0]),
              (i, cur, _zf) => {
                const off = u32.shl(i, 2);
                const ti = canonQScalar(f, p8[u32.add(fBase, off)].read('i32'));
                p8[u32.add(fBase, off)].write('i32', ti);
                const tiU = u32.castFrom('i32', ti);
                const next = intFieldMul(f, cur, tiU);
                const nextI = i32.castFrom('u32', next);
                p8[u32.add(prefBase, off)].write('i32', nextI);
                return [u32.add(i, u32.const(1)), next, i32.eqz(ti)];
              }
            );
            return f.ifElse(
              zeroFound,
              [i32.const(0)],
              () => [i32.const(1)],
              () => {
                // Scalar inverse curEnd^(Q-2) * R mod Q via Falcon's addition chain
                const e00 = intFieldMul(f, curEnd, u32.const(R2_Q));
                const e01 = intFieldMul(f, e00, e00);
                const e02 = intFieldMul(f, e01, e00);
                const e03 = intFieldMul(f, e02, e01);
                const e04 = intFieldMul(f, e03, e03);
                const e05 = intFieldMul(f, e04, e04);
                const e06 = intFieldMul(f, e05, e05);
                const e07 = intFieldMul(f, e06, e06);
                const e08 = intFieldMul(f, e07, e07);
                const e09 = intFieldMul(f, e08, e02);
                const e10 = intFieldMul(f, e09, e08);
                const e11 = intFieldMul(f, e10, e10);
                const e12 = intFieldMul(f, e11, e11);
                const e13 = intFieldMul(f, e12, e09);
                const e14 = intFieldMul(f, e13, e13);
                const e15 = intFieldMul(f, e14, e14);
                const e16 = intFieldMul(f, e15, e10);
                const e17 = intFieldMul(f, e16, e16);
                const e18 = intFieldMul(f, e17, e00);
                const acc0 = u32.select(
                  u32.ne(extraR, u32.const(0)),
                  intFieldMul(f, e18, u32.const(R2_Q)),
                  e18
                );
                const [, accEnd] = whileLoop(
                  f,
                  [u32.sub(n, u32.const(1)), acc0],
                  (i) => u32.gt(i, u32.const(0)),
                  (i, acc) => {
                    const off = u32.shl(i, 2);
                    const prevOff = u32.shl(u32.sub(i, u32.const(1)), 2);
                    const prevU = u32.castFrom('i32', p8[u32.add(prefBase, prevOff)].read('i32'));
                    const fiU = u32.castFrom('i32', p8[u32.add(fBase, off)].read('i32'));
                    const oi = i32.castFrom('u32', intFieldMul(f, acc, prevU));
                    p8[u32.add(outBase, off)].write('i32', oi);
                    return [u32.sub(i, u32.const(1)), intFieldMul(f, acc, fiU)];
                  }
                );
                const accEndI = i32.castFrom('u32', accEnd);
                p8[outBase].write('i32', accEndI);
                return [i32.const(0)];
              }
            );
          }
        );
      }
    )

    // ---- computePublic: sPolys[0](f), sPolys[1](g) -> pkOut[0..n-1]; returns 0 ok, 1 non-invertible ----
    .fn('_computePublic', ['u32'], ['i32'], (f, n) => {
      const { u32, i32, i32x4 } = f.types;
      const fPoly = f.memory.sPolys[0];
      const gPoly = f.memory.sPolys[1];
      const p0 = f.memory.iPolys[0]; // fNtt
      const p2 = f.memory.iPolys[2]; // h
      whileLoop(
        f,
        [u32.const(0)],
        (i) => u32.lt(i, n),
        (i) => {
          const [fi] = i32.from('i8', fPoly[i].get());
          const [gi] = i32.from('i8', gPoly[i].get());
          p0[i].set(fi);
          p2[i].set(gi);
          return [u32.add(i, u32.const(1))];
        }
      );
      f.functions._nttForwardQ.call(u32.const(0), n);
      const [err] = f.functions._batchInvertNTT.call(u32.const(0), u32.const(1), n, u32.const(0));
      return f.ifElse(
        err,
        [i32.const(0)],
        () => [i32.const(1)],
        () => {
          f.functions._nttForwardQ.call(u32.const(2), n);
          const p18 = f.memory.iPolys[1].as8();
          const p28 = f.memory.iPolys[2].as8();
          whileLoop(
            f,
            [u32.const(0)],
            (i) => u32.lt(i, n),
            (i) => {
              const o = u32.shl(i, 2);
              const h4 = barrett4(f, p28[o].read('i32x4'), Q, BARRETT_Q);
              const inv4 = p18[o].read('i32x4');
              p28[o].write('i32x4', montMul4(f, h4, inv4, Q, QINV));
              return [u32.add(i, u32.const(4))];
            }
          );
          const is512 = u32.eq(n, u32.const(512));
          const fM = i32.select(is512, i32.const(F512_MONT), i32.const(F1024_MONT));
          const z1fM = i32.select(is512, i32.const(Z1F512_MONT), i32.const(Z1F1024_MONT));
          f.functions._nttInverseQ.call(u32.const(2), n, fM, z1fM);
          const pk = f.memory.pkOut;
          whileLoop(
            f,
            [u32.const(0)],
            (i) => u32.lt(i, n),
            (i) => {
              const cU = u32.castFrom('i32', canonQScalar(f, p2[i].get()));
              const [c16] = u32.to('u16', cU);
              pk[i].set(c16);
              return [u32.add(i, u32.const(1))];
            }
          );
          return [i32.const(0)];
        }
      );
    })

    // ---- Exported getPublicKey: sPolys[0](f), sPolys[1](g) -> ioBuf[0..modqBytesLen] (with header) ----
    .fn('getPublicKey', ['u32'], ['i32'], (f, logn) => {
      const { u32, i32, u8 } = f.types;
      const n = u32.shl(u32.const(1), logn);
      const [err] = f.functions._computePublic.call(n);
      return f.ifElse(
        err,
        [i32.const(0)],
        () => [i32.const(1)],
        () => {
          const io = f.memory.ioBuf;
          const pk = f.memory.pkOut;
          const [hdr] = u32.to('u8', logn);
          io[0].set(hdr);
          whileLoop(
            f,
            [u32.const(0), u32.const(1)],
            (i) => u32.lt(i, n),
            (i, p) => {
              const [c0] = u32.from('u16', pk[i].get());
              const [c1] = u32.from('u16', pk[u32.add(i, u32.const(1))].get());
              const [c2] = u32.from('u16', pk[u32.add(i, u32.const(2))].get());
              const [c3] = u32.from('u16', pk[u32.add(i, u32.const(3))].get());
              const [b0] = u32.to('u8', u32.shr(c0, 6));
              const [b1] = u32.to(
                'u8',
                u32.or(u32.shl(u32.and(c0, u32.const(63)), 2), u32.shr(c1, 12))
              );
              const [b2] = u32.to('u8', u32.and(u32.shr(c1, 4), u32.const(0xff)));
              const [b3] = u32.to(
                'u8',
                u32.or(u32.shl(u32.and(c1, u32.const(15)), 4), u32.shr(c2, 10))
              );
              const [b4] = u32.to('u8', u32.and(u32.shr(c2, 2), u32.const(0xff)));
              const [b5] = u32.to(
                'u8',
                u32.or(u32.shl(u32.and(c2, u32.const(3)), 6), u32.shr(c3, 8))
              );
              const [b6] = u32.to('u8', u32.and(c3, u32.const(0xff)));
              io[p].set(b0);
              io[u32.add(p, u32.const(1))].set(b1);
              io[u32.add(p, u32.const(2))].set(b2);
              io[u32.add(p, u32.const(3))].set(b3);
              io[u32.add(p, u32.const(4))].set(b4);
              io[u32.add(p, u32.const(5))].set(b5);
              io[u32.add(p, u32.const(6))].set(b6);
              return [u32.add(i, u32.const(4)), u32.add(p, u32.const(7))];
            }
          );
          return [i32.const(0)];
        }
      );
    })

    // ---- completePrivate: sPolys[0..2] (f, g, F) -> sPolys[3] (G); returns 0 ok, -1/-2/-3 err ----
    .fn('_completePrivate', ['u32'], ['i32'], (f, n) => {
      const { u32, i32, i32x4 } = f.types;
      const sf = f.memory.sPolys[0];
      const sg = f.memory.sPolys[1];
      const sF = f.memory.sPolys[2];
      const sG = f.memory.sPolys[3];
      const t1 = f.memory.iPolys[0];
      const t2 = f.memory.iPolys[1];
      const tt = f.memory.iPolys[2];
      const invF = f.memory.iPolys[4]; // use slot 4 because _batchInvertNTT uses slot 3 as pref!

      whileLoop(
        f,
        [u32.const(0)],
        (i) => u32.lt(i, n),
        (i) => {
          const [gi] = i32.from('i8', sg[i].get());
          const [Fi] = i32.from('i8', sF[i].get());
          const [fi] = i32.from('i8', sf[i].get());
          t1[i].set(gi);
          t2[i].set(Fi);
          tt[i].set(fi);
          return [u32.add(i, u32.const(1))];
        }
      );
      f.functions._nttForwardQ.call(u32.const(2), n);
      const [invErr] = f.functions._batchInvertNTT.call(
        u32.const(2),
        u32.const(4),
        n,
        u32.const(1)
      );
      return f.ifElse(
        invErr,
        [i32.const(0)],
        () => [i32.const(-1)],
        () => {
          f.functions._nttForwardQ.call(u32.const(0), n);
          f.functions._nttForwardQ.call(u32.const(1), n);
          const t18 = t1.as8();
          const t28 = t2.as8();
          const inv8 = invF.as8();
          whileLoop(
            f,
            [u32.const(0)],
            (i) => u32.lt(i, n),
            (i) => {
              const o = u32.shl(i, 2);
              const a4 = barrett4(f, t18[o].read('i32x4'), Q, BARRETT_Q);
              const b4 = barrett4(f, t28[o].read('i32x4'), Q, BARRETT_Q);
              const gF = montMul4(f, a4, b4, Q, QINV);
              t18[o].write('i32x4', montMul4(f, gF, inv8[o].read('i32x4'), Q, QINV));
              return [u32.add(i, u32.const(4))];
            }
          );
          const is512 = u32.eq(n, u32.const(512));
          const fM = i32.select(is512, i32.const(F512_MONT), i32.const(F1024_MONT));
          const z1fM = i32.select(is512, i32.const(Z1F512_MONT), i32.const(Z1F1024_MONT));
          f.functions._nttInverseQ.call(u32.const(0), n, fM, z1fM);

          const [, oob] = whileLoop(
            f,
            [u32.const(0), i32.const(0)],
            (u, bad) => u32.and(u32.lt(u, n), u32.from('i32', i32.eqz(bad))[0]),
            (u) => {
              const w0 = canonQScalar(f, t1[u].get());
              // w -= Q & ~-((w - Qhalf) >>> 31)  (matches Round-3 threshold Qhalf=6144)
              const wU = u32.castFrom('i32', w0);
              const diff = u32.sub(wU, u32.const(Q_HALF));
              const bit = i32.castFrom('u32', u32.shr(diff, 31));
              const mask = i32.xor(i32.sub(i32.const(0), bit), i32.const(-1));
              const gi = i32.sub(w0, i32.and(i32.const(Q), mask));
              const bad = i32.or(i32.lt(gi, i32.const(-127)), i32.gt(gi, i32.const(127)));
              const [g8] = i32.to('i8', gi);
              sG[u].set(g8);
              return [u32.add(u, u32.const(1)), bad];
            }
          );
          return f.ifElse(
            oob,
            [i32.const(0)],
            () => [i32.const(-2)],
            () => {
              // Exact NTRU basis check mod CHECK_Q = 18433
              whileLoop(
                f,
                [u32.const(0)],
                (i) => u32.lt(i, n),
                (i) => {
                  const [fi] = i32.from('i8', sf[i].get());
                  const [gi] = i32.from('i8', sg[i].get());
                  const [Fi] = i32.from('i8', sF[i].get());
                  const [Gi] = i32.from('i8', sG[i].get());
                  t1[i].set(fi);
                  t2[i].set(gi);
                  tt[i].set(Fi);
                  invF[i].set(Gi);
                  return [u32.add(i, u32.const(1))];
                }
              );
              f.functions._checkNTTForward.call(u32.const(0), n);
              f.functions._checkNTTForward.call(u32.const(1), n);
              f.functions._checkNTTForward.call(u32.const(2), n);
              f.functions._checkNTTForward.call(u32.const(4), n);
              const [, mismatch] = whileLoop(
                f,
                [u32.const(0), i32.const(0)],
                (i) => u32.lt(i, n),
                (i, mm) => {
                  const lhs = i32.sub(
                    i32.sub(i32.mul(t1[i].get(), invF[i].get()), i32.mul(t2[i].get(), tt[i].get())),
                    i32.const(Q)
                  );
                  return [u32.add(i, u32.const(1)), i32.or(mm, i32.rem(lhs, i32.const(CHECK_Q)))];
                }
              );
              return [i32.select(i32.ne(mismatch, i32.const(0)), i32.const(-3), i32.const(0))];
            }
          );
        }
      );
    })

    // ---- Verify core: iPolys[0] = h, s2Out = s2, hmBuf = c0 -> 1 valid / 0 invalid ----
    .fn('_verifyPoint', ['u32'], ['i32'], (f, logn) => {
      const { u32, i32, i32x4 } = f.types;
      const n = u32.shl(u32.const(1), logn);
      const p08 = f.memory.iPolys[0].as8();
      const p1 = f.memory.iPolys[1];
      const p18 = p1.as8();
      const s2 = f.memory.s2Out;
      const c0 = f.memory.hmBuf;

      f.functions._nttForwardQ.call(u32.const(0), n);
      whileLoop(
        f,
        [u32.const(0)],
        (i) => u32.lt(i, n),
        (i) => {
          const [s2i] = i32.from('i16', s2[i].get());
          p1[i].set(s2i);
          return [u32.add(i, u32.const(1))];
        }
      );
      f.functions._nttForwardQ.call(u32.const(1), n);
      whileLoop(
        f,
        [u32.const(0)],
        (i) => u32.lt(i, n),
        (i) => {
          const o = u32.shl(i, 2);
          const h4 = barrett4(f, p08[o].read('i32x4'), Q, BARRETT_Q);
          const s4 = barrett4(f, p18[o].read('i32x4'), Q, BARRETT_Q);
          p18[o].write('i32x4', montMul4(f, s4, h4, Q, QINV));
          return [u32.add(i, u32.const(4))];
        }
      );
      const is512 = u32.eq(logn, u32.const(9));
      const fM = i32.select(is512, i32.const(F512_R2_MONT), i32.const(F1024_R2_MONT));
      const z1fM = i32.select(is512, i32.const(Z1F512_R2_MONT), i32.const(Z1F1024_R2_MONT));
      f.functions._nttInverseQ.call(u32.const(1), n, fM, z1fM);

      const [, sqEnd, ngEnd] = whileLoop(
        f,
        [u32.const(0), u32.const(0), u32.const(0)],
        (i) => u32.lt(i, n),
        (i, sq, ng) => {
          const [c0U] = u32.from('u16', c0[i].get());
          const c0I = i32.castFrom('u32', c0U);
          const z1 = barrettQScalar(f, i32.sub(p1[i].get(), c0I));
          const z1Sq = u32.castFrom('i32', i32.mul(z1, z1));
          const sq1 = u32.add(sq, z1Sq);
          const ng1 = u32.or(ng, sq1);
          const [z2] = i32.from('i16', s2[i].get());
          const z2Sq = u32.castFrom('i32', i32.mul(z2, z2));
          const sq2 = u32.add(sq1, z2Sq);
          const ng2 = u32.or(ng1, sq2);
          return [u32.add(i, u32.const(1)), sq2, ng2];
        }
      );
      const sqFinal = u32.select(
        u32.ne(u32.and(ngEnd, u32.const(0x80000000)), u32.const(0)),
        u32.const(0xffffffff),
        sqEnd
      );
      const bound = u32.select(is512, u32.const(L2BOUND_512), u32.const(L2BOUND_1024));
      const ok = i32.castFrom('u32', u32.le(sqFinal, bound));
      return [ok];
    })

    // Exported verify for external hashPoint (pk in ioBuf[0..pkLen], s2 in s2Out, hm in hmBuf)
    .fn('verifyPoint', ['u32'], ['i32'], (f, logn) => {
      const { u32, i32 } = f.types;
      const n = u32.shl(u32.const(1), logn);
      const [hdr] = u32.from('u8', f.memory.ioBuf[0].get());
      return f.ifElse(
        u32.ne(hdr, logn),
        [i32.const(0)],
        () => [i32.const(0)],
        () => {
          const [badPk] = f.functions._decodePK14.call(n, u32.const(1));
          return f.ifElse(
            badPk,
            [i32.const(0)],
            () => [i32.const(0)],
            () => f.functions._verifyPoint.call(logn)
          );
        }
      );
    })

    // Exported verify fast path: pk in ioBuf[0..pkLen-1], msg in ioBuf[pkLen..pkLen+msgLen-1],
    // nonce in nonce[0..39], s2 in s2Out[0..n-1] (single WASM call when pkLen+msgLen <= 4096!)
    .fn('verifyFast', ['u32', 'u32', 'u32'], ['i32'], (f, logn, pkLen, msgLen) => {
      const { u32, i32, u8 } = f.types;
      const n = u32.shl(u32.const(1), logn);
      const [hdr] = u32.from('u8', f.memory.ioBuf[0].get());
      const badLen = u32.or(
        u32.gt(pkLen, u32.const(4096)),
        u32.gt(msgLen, u32.sub(u32.const(4096), pkLen))
      );
      return f.ifElse(
        u32.or(badLen, u32.ne(hdr, logn)),
        [i32.const(0)],
        () => [i32.const(0)],
        () => {
          const [badPk] = f.functions._decodePK14.call(n, u32.const(1));
          return f.ifElse(
            badPk,
            [i32.const(0)],
            () => [i32.const(0)],
            () => {
              // SHAKE256(nonce || msg)
              f.functions.shakeInit.call();
              f.functions._shakeAbsorbNonce.call();
              const st8 = f.memory.kState.as8();
              const io = f.memory.ioBuf;
              const pos0 = f.memory.kRatePos[0].get();
              const [, posEnd] = whileLoop(
                f,
                [u32.const(0), pos0],
                (i) => u32.lt(i, msgLen),
                (i, p) => {
                  st8[p].set(u32.xor(st8[p].get(), u32.from('u8', io[u32.add(pkLen, i)].get())[0]));
                  const pNext = u32.add(p, u32.const(1));
                  const [pFinal] = f.ifElse(
                    u32.eq(pNext, u32.const(136)),
                    [u32.const(0)],
                    () => {
                      f.functions._keccakF1.call();
                      return [u32.const(0)];
                    },
                    () => [pNext]
                  );
                  return [u32.add(i, u32.const(1)), pFinal];
                }
              );
              f.memory.kRatePos[0].set(posEnd);
              f.functions.shakeFinalize.call();
              f.functions._hashToPoint.call(n);
              return f.functions._verifyPoint.call(logn);
            }
          );
        }
      );
    })

    // Streaming hashToPoint helper (after JS calls shakeInit, shakeAbsorbNonce, shakeAbsorb*msg, shakeFinalize)
    .fn('shakeAbsorbNonce', [], 'void', (f) => {
      f.functions._shakeAbsorbNonce.call();
    })
    .fn('hashToPointFromShake', ['u32'], 'void', (f, logn) => {
      const { u32 } = f.types;
      f.functions._hashToPoint.call(u32.shl(u32.const(1), logn));
    })

    // ---- f64x2 SIMD flatFFT (in-place on fPool[off..off+(1<<logn)-1]) ----
    .fn('_flatFFT', ['u32', 'u32'], 'void', (f, off, logn) => {
      const { u32, f64, f64x2 } = f.types;
      const fp = f.memory.fPool;
      const fp8 = fp.as8();
      const rt = f.memory.roots;
      const n = u32.shl(u32.const(1), logn);
      const hn = u32.shr(n, 1);
      const hnB = u32.shl(hn, 3);
      const baseB = u32.shl(off, 3);

      // Layers u = 1 .. logn - 2 (where ht >= 2, full f64x2 SIMD!)
      const lastU = u32.sub(logn, u32.const(1));
      const [, mAtLast] = whileLoop(
        f,
        [u32.const(1), u32.const(2), hn],
        (u) => u32.lt(u, lastU),
        (u, m, t) => {
          const ht = u32.shr(t, 1);
          const hm = u32.shr(m, 1);
          const htB = u32.shl(ht, 3);
          whileLoop(
            f,
            [u32.const(0), u32.const(0)],
            (i1) => u32.lt(i1, hm),
            (i1, j1) => {
              const rIdx = u32.shl(u32.add(m, i1), 1);
              const sV = f64x2.splat(rt[rIdx].get());
              const siV = f64x2.splat(rt[u32.add(rIdx, u32.const(1))].get());
              const j2 = u32.add(j1, ht);
              whileLoop(
                f,
                [j1],
                (j) => u32.lt(j, j2),
                (j) => {
                  const oRe = u32.add(baseB, u32.shl(j, 3));
                  const oIm = u32.add(oRe, hnB);
                  const oYRe = u32.add(oRe, htB);
                  const oYIm = u32.add(oIm, htB);
                  const xRe = fp8[oRe].read('f64x2');
                  const xIm = fp8[oIm].read('f64x2');
                  const yRe = fp8[oYRe].read('f64x2');
                  const yIm = fp8[oYIm].read('f64x2');
                  const aRe = f64x2.sub(f64x2.mul(yRe, sV), f64x2.mul(yIm, siV));
                  const aIm = f64x2.add(f64x2.mul(yRe, siV), f64x2.mul(yIm, sV));
                  fp8[oRe].write('f64x2', f64x2.add(xRe, aRe));
                  fp8[oIm].write('f64x2', f64x2.add(xIm, aIm));
                  fp8[oYRe].write('f64x2', f64x2.sub(xRe, aRe));
                  fp8[oYIm].write('f64x2', f64x2.sub(xIm, aIm));
                  return [u32.add(j, u32.const(2))];
                }
              );
              return [u32.add(i1, u32.const(1)), u32.add(j1, t)];
            }
          );
          return [u32.add(u, u32.const(1)), u32.shl(m, 1), ht];
        }
      );

      // Final layer u = logn - 1 (when logn >= 2, ht == 1, t == 2)
      f.ifElse(
        u32.ge(logn, u32.const(2)),
        [],
        () => {
          const hm = u32.shr(mAtLast, 1);
          whileLoop(
            f,
            [u32.const(0), u32.const(0)],
            (i1) => u32.lt(i1, hm),
            (i1, j1) => {
              const rIdx = u32.shl(u32.add(mAtLast, i1), 1);
              const s = rt[rIdx].get();
              const si = rt[u32.add(rIdx, u32.const(1))].get();
              const jRe = u32.add(off, j1);
              const jIm = u32.add(jRe, hn);
              const xRe = fp[jRe].get();
              const xIm = fp[jIm].get();
              const yRe = fp[u32.add(jRe, u32.const(1))].get();
              const yIm = fp[u32.add(jIm, u32.const(1))].get();
              const aRe = f64.sub(f64.mul(yRe, s), f64.mul(yIm, si));
              const aIm = f64.add(f64.mul(yRe, si), f64.mul(yIm, s));
              fp[jRe].set(f64.add(xRe, aRe));
              fp[jIm].set(f64.add(xIm, aIm));
              fp[u32.add(jRe, u32.const(1))].set(f64.sub(xRe, aRe));
              fp[u32.add(jIm, u32.const(1))].set(f64.sub(xIm, aIm));
              return [u32.add(i1, u32.const(1)), u32.add(j1, u32.const(2))];
            }
          );
        },
        () => {}
      );
    })

    // ---- f64x2 SIMD flatIFFT (in-place on fPool[off..off+(1<<logn)-1]) ----
    .fn('_flatIFFT', ['u32', 'u32'], 'void', (f, off, logn) => {
      const { u32, f64, f64x2 } = f.types;
      const fp = f.memory.fPool;
      const fp8 = fp.as8();
      const rt = f.memory.roots;
      const n = u32.shl(u32.const(1), logn);
      const hn = u32.shr(n, 1);
      const hnB = u32.shl(hn, 3);
      const baseB = u32.shl(off, 3);

      // First layer u = logn (when logn >= 2, t == 1, dt == 2)
      f.ifElse(
        u32.ge(logn, u32.const(2)),
        [],
        () => {
          whileLoop(
            f,
            [u32.const(0), u32.const(0)],
            (_i1, j1) => u32.lt(j1, hn),
            (i1, j1) => {
              const rIdx = u32.shl(u32.add(hn, i1), 1);
              const s = rt[rIdx].get();
              const si = f64.neg(rt[u32.add(rIdx, u32.const(1))].get());
              const jRe = u32.add(off, j1);
              const jIm = u32.add(jRe, hn);
              const xRe = fp[jRe].get();
              const xIm = fp[jIm].get();
              const yRe = fp[u32.add(jRe, u32.const(1))].get();
              const yIm = fp[u32.add(jIm, u32.const(1))].get();
              fp[jRe].set(f64.add(xRe, yRe));
              fp[jIm].set(f64.add(xIm, yIm));
              const dRe = f64.sub(xRe, yRe);
              const dIm = f64.sub(xIm, yIm);
              fp[u32.add(jRe, u32.const(1))].set(f64.sub(f64.mul(dRe, s), f64.mul(dIm, si)));
              fp[u32.add(jIm, u32.const(1))].set(f64.add(f64.mul(dRe, si), f64.mul(dIm, s)));
              return [u32.add(i1, u32.const(1)), u32.add(j1, u32.const(2))];
            }
          );
        },
        () => {}
      );

      // Remaining layers u = logn - 1 down to 2 (t >= 2, full f64x2 SIMD!)
      whileLoop(
        f,
        [u32.sub(logn, u32.const(1)), u32.const(2), hn],
        (u) => u32.gt(u, u32.const(1)),
        (u, t, m) => {
          const hm = u32.shr(m, 1);
          const dt = u32.shl(t, 1);
          const tB = u32.shl(t, 3);
          whileLoop(
            f,
            [u32.const(0), u32.const(0)],
            (_i1, j1) => u32.lt(j1, hn),
            (i1, j1) => {
              const rIdx = u32.shl(u32.add(hm, i1), 1);
              const sV = f64x2.splat(rt[rIdx].get());
              const siV = f64x2.splat(f64.neg(rt[u32.add(rIdx, u32.const(1))].get()));
              const j2 = u32.add(j1, t);
              whileLoop(
                f,
                [j1],
                (j) => u32.lt(j, j2),
                (j) => {
                  const oRe = u32.add(baseB, u32.shl(j, 3));
                  const oIm = u32.add(oRe, hnB);
                  const oYRe = u32.add(oRe, tB);
                  const oYIm = u32.add(oIm, tB);
                  const xRe = fp8[oRe].read('f64x2');
                  const xIm = fp8[oIm].read('f64x2');
                  const yRe = fp8[oYRe].read('f64x2');
                  const yIm = fp8[oYIm].read('f64x2');
                  fp8[oRe].write('f64x2', f64x2.add(xRe, yRe));
                  fp8[oIm].write('f64x2', f64x2.add(xIm, yIm));
                  const dRe = f64x2.sub(xRe, yRe);
                  const dIm = f64x2.sub(xIm, yIm);
                  fp8[oYRe].write('f64x2', f64x2.sub(f64x2.mul(dRe, sV), f64x2.mul(dIm, siV)));
                  fp8[oYIm].write('f64x2', f64x2.add(f64x2.mul(dRe, siV), f64x2.mul(dIm, sV)));
                  return [u32.add(j, u32.const(2))];
                }
              );
              return [u32.add(i1, u32.const(1)), u32.add(j1, dt)];
            }
          );
          return [u32.sub(u, u32.const(1)), dt, hm];
        }
      );

      // Scale by 1 / hn (f64x2 SIMD for n >= 2)
      const [hnF] = f64.from('u32', hn);
      const ni = f64.div(f64.const(1.0), hnF);
      const niV = f64x2.splat(ni);
      whileLoop(
        f,
        [u32.const(0)],
        (i) => u32.lt(i, n),
        (i) => {
          const o = u32.add(baseB, u32.shl(i, 3));
          fp8[o].write('f64x2', f64x2.mul(fp8[o].read('f64x2'), niV));
          return [u32.add(i, u32.const(2))];
        }
      );
    })

    // ---- f64x2 SIMD splitFFTf ----
    .fn('_splitFFT', ['u32', 'u32', 'u32', 'u32'], 'void', (f, f0Off, f1Off, fOff, logn) => {
      const { u32, f64, f64x2 } = f.types;
      const fp = f.memory.fPool;
      const fp8 = fp.as8();
      const rt = f.memory.roots;
      const rt8 = rt.as8();
      f.ifElse(
        u32.eq(logn, u32.const(1)),
        [],
        () => {
          fp[f0Off].set(fp[fOff].get());
          fp[f1Off].set(fp[u32.add(fOff, u32.const(1))].get());
        },
        () => {
          const n = u32.shl(u32.const(1), logn);
          const hn = u32.shr(n, 1);
          const qn = u32.shr(hn, 1);
          f.ifElse(
            u32.eq(qn, u32.const(1)),
            [],
            () => {
              const aRe = fp[fOff].get();
              const aIm = fp[u32.add(fOff, hn)].get();
              const bRe = fp[u32.add(fOff, u32.const(1))].get();
              const bIm = fp[u32.add(u32.add(fOff, u32.const(1)), hn)].get();
              fp[f0Off].set(f64.mul(f64.add(aRe, bRe), f64.const(0.5)));
              fp[u32.add(f0Off, u32.const(1))].set(f64.mul(f64.add(aIm, bIm), f64.const(0.5)));
              const dRe = f64.sub(aRe, bRe);
              const dIm = f64.sub(aIm, bIm);
              const rIdx = u32.shl(hn, 1);
              const wRe = rt[rIdx].get();
              const wIm = f64.neg(rt[u32.add(rIdx, u32.const(1))].get());
              fp[f1Off].set(f64.mul(f64.sub(f64.mul(dRe, wRe), f64.mul(dIm, wIm)), f64.const(0.5)));
              fp[u32.add(f1Off, u32.const(1))].set(
                f64.mul(f64.add(f64.mul(dRe, wIm), f64.mul(dIm, wRe)), f64.const(0.5))
              );
            },
            () => {
              const halfV = f64x2.const(0.5);
              const hnB = u32.shl(hn, 3);
              const qnB = u32.shl(qn, 3);
              const fB = u32.shl(fOff, 3);
              const f0B = u32.shl(f0Off, 3);
              const f1B = u32.shl(f1Off, 3);
              whileLoop(
                f,
                [u32.const(0)],
                (i) => u32.lt(i, qn),
                (i) => {
                  const sOff = u32.add(fB, u32.shl(i, 4)); // fB + (i*2)*8
                  const [aRe, bRe] = f64x2.deinterleave([
                    fp8[sOff].read('f64x2'),
                    fp8[u32.add(sOff, u32.const(16))].read('f64x2'),
                  ]);
                  const sIm = u32.add(sOff, hnB);
                  const [aIm, bIm] = f64x2.deinterleave([
                    fp8[sIm].read('f64x2'),
                    fp8[u32.add(sIm, u32.const(16))].read('f64x2'),
                  ]);
                  const dOff = u32.shl(i, 3);
                  fp8[u32.add(f0B, dOff)].write('f64x2', f64x2.mul(f64x2.add(aRe, bRe), halfV));
                  fp8[u32.add(u32.add(f0B, dOff), qnB)].write(
                    'f64x2',
                    f64x2.mul(f64x2.add(aIm, bIm), halfV)
                  );
                  const dRe = f64x2.sub(aRe, bRe);
                  const dIm = f64x2.sub(aIm, bIm);
                  const rOff = u32.shl(u32.add(i, hn), 4); // (i+hn)*2*8
                  const [wRe, wImPos] = f64x2.deinterleave([
                    rt8[rOff].read('f64x2'),
                    rt8[u32.add(rOff, u32.const(16))].read('f64x2'),
                  ]);
                  const wIm = f64x2.neg(wImPos);
                  fp8[u32.add(f1B, dOff)].write(
                    'f64x2',
                    f64x2.mul(f64x2.sub(f64x2.mul(dRe, wRe), f64x2.mul(dIm, wIm)), halfV)
                  );
                  fp8[u32.add(u32.add(f1B, dOff), qnB)].write(
                    'f64x2',
                    f64x2.mul(f64x2.add(f64x2.mul(dRe, wIm), f64x2.mul(dIm, wRe)), halfV)
                  );
                  return [u32.add(i, u32.const(2))];
                }
              );
            }
          );
        }
      );
    })

    // ---- f64x2 SIMD splitSelfAdjFFTf ----
    .fn('_splitSelfAdjFFT', ['u32', 'u32', 'u32', 'u32'], 'void', (f, f0Off, f1Off, fOff, logn) => {
      const { u32, f64, f64x2 } = f.types;
      const fp = f.memory.fPool;
      const fp8 = fp.as8();
      const rt = f.memory.roots;
      const rt8 = rt.as8();
      f.ifElse(
        u32.eq(logn, u32.const(1)),
        [],
        () => {
          fp[f0Off].set(fp[fOff].get());
          fp[f1Off].set(f64.const(0.0));
        },
        () => {
          const n = u32.shl(u32.const(1), logn);
          const hn = u32.shr(n, 1);
          const qn = u32.shr(hn, 1);
          f.ifElse(
            u32.eq(qn, u32.const(1)),
            [],
            () => {
              const aRe = fp[fOff].get();
              const aIm = fp[u32.add(fOff, hn)].get();
              const bRe = fp[u32.add(fOff, u32.const(1))].get();
              const bIm = fp[u32.add(u32.add(fOff, u32.const(1)), hn)].get();
              fp[f0Off].set(f64.mul(f64.add(aRe, bRe), f64.const(0.5)));
              fp[u32.add(f0Off, u32.const(1))].set(f64.mul(f64.add(aIm, bIm), f64.const(0.5)));
              const dRe = f64.sub(aRe, bRe);
              const rIdx = u32.shl(hn, 1);
              fp[f1Off].set(f64.mul(f64.mul(rt[rIdx].get(), dRe), f64.const(0.5)));
              fp[u32.add(f1Off, u32.const(1))].set(
                f64.mul(
                  f64.mul(f64.neg(rt[u32.add(rIdx, u32.const(1))].get()), dRe),
                  f64.const(0.5)
                )
              );
            },
            () => {
              const halfV = f64x2.const(0.5);
              const hnB = u32.shl(hn, 3);
              const qnB = u32.shl(qn, 3);
              const fB = u32.shl(fOff, 3);
              const f0B = u32.shl(f0Off, 3);
              const f1B = u32.shl(f1Off, 3);
              whileLoop(
                f,
                [u32.const(0)],
                (i) => u32.lt(i, qn),
                (i) => {
                  const sOff = u32.add(fB, u32.shl(i, 4));
                  const [aRe, bRe] = f64x2.deinterleave([
                    fp8[sOff].read('f64x2'),
                    fp8[u32.add(sOff, u32.const(16))].read('f64x2'),
                  ]);
                  const sIm = u32.add(sOff, hnB);
                  const [aIm, bIm] = f64x2.deinterleave([
                    fp8[sIm].read('f64x2'),
                    fp8[u32.add(sIm, u32.const(16))].read('f64x2'),
                  ]);
                  const dOff = u32.shl(i, 3);
                  fp8[u32.add(f0B, dOff)].write('f64x2', f64x2.mul(f64x2.add(aRe, bRe), halfV));
                  fp8[u32.add(u32.add(f0B, dOff), qnB)].write(
                    'f64x2',
                    f64x2.mul(f64x2.add(aIm, bIm), halfV)
                  );
                  const dRe = f64x2.sub(aRe, bRe);
                  const rOff = u32.shl(u32.add(i, hn), 4);
                  const [wRe, wImPos] = f64x2.deinterleave([
                    rt8[rOff].read('f64x2'),
                    rt8[u32.add(rOff, u32.const(16))].read('f64x2'),
                  ]);
                  fp8[u32.add(f1B, dOff)].write('f64x2', f64x2.mul(f64x2.mul(wRe, dRe), halfV));
                  fp8[u32.add(u32.add(f1B, dOff), qnB)].write(
                    'f64x2',
                    f64x2.mul(f64x2.mul(f64x2.neg(wImPos), dRe), halfV)
                  );
                  return [u32.add(i, u32.const(2))];
                }
              );
            }
          );
        }
      );
    })

    // ---- f64x2 SIMD mergeFFTf ----
    .fn('_mergeFFT', ['u32', 'u32', 'u32', 'u32'], 'void', (f, fOff, f0Off, f1Off, logn) => {
      const { u32, f64, f64x2 } = f.types;
      const fp = f.memory.fPool;
      const fp8 = fp.as8();
      const rt = f.memory.roots;
      const rt8 = rt.as8();
      f.ifElse(
        u32.eq(logn, u32.const(1)),
        [],
        () => {
          fp[fOff].set(fp[f0Off].get());
          fp[u32.add(fOff, u32.const(1))].set(fp[f1Off].get());
        },
        () => {
          const n = u32.shl(u32.const(1), logn);
          const hn = u32.shr(n, 1);
          const qn = u32.shr(hn, 1);
          f.ifElse(
            u32.eq(qn, u32.const(1)),
            [],
            () => {
              const aRe = fp[f0Off].get();
              const aIm = fp[u32.add(f0Off, u32.const(1))].get();
              const bRe = fp[f1Off].get();
              const bIm = fp[u32.add(f1Off, u32.const(1))].get();
              const rIdx = u32.shl(hn, 1);
              const wRe = rt[rIdx].get();
              const wIm = rt[u32.add(rIdx, u32.const(1))].get();
              const cRe = f64.sub(f64.mul(bRe, wRe), f64.mul(bIm, wIm));
              const cIm = f64.add(f64.mul(bRe, wIm), f64.mul(bIm, wRe));
              fp[fOff].set(f64.add(aRe, cRe));
              fp[u32.add(fOff, hn)].set(f64.add(aIm, cIm));
              fp[u32.add(fOff, u32.const(1))].set(f64.sub(aRe, cRe));
              fp[u32.add(u32.add(fOff, u32.const(1)), hn)].set(f64.sub(aIm, cIm));
            },
            () => {
              const hnB = u32.shl(hn, 3);
              const qnB = u32.shl(qn, 3);
              const fB = u32.shl(fOff, 3);
              const f0B = u32.shl(f0Off, 3);
              const f1B = u32.shl(f1Off, 3);
              whileLoop(
                f,
                [u32.const(0)],
                (i) => u32.lt(i, qn),
                (i) => {
                  const sOff = u32.shl(i, 3);
                  const aRe = fp8[u32.add(f0B, sOff)].read('f64x2');
                  const aIm = fp8[u32.add(u32.add(f0B, sOff), qnB)].read('f64x2');
                  const bRe = fp8[u32.add(f1B, sOff)].read('f64x2');
                  const bIm = fp8[u32.add(u32.add(f1B, sOff), qnB)].read('f64x2');
                  const rOff = u32.shl(u32.add(i, hn), 4);
                  const [wRe, wIm] = f64x2.deinterleave([
                    rt8[rOff].read('f64x2'),
                    rt8[u32.add(rOff, u32.const(16))].read('f64x2'),
                  ]);
                  const cRe = f64x2.sub(f64x2.mul(bRe, wRe), f64x2.mul(bIm, wIm));
                  const cIm = f64x2.add(f64x2.mul(bRe, wIm), f64x2.mul(bIm, wRe));
                  const [re0, re1] = f64x2.interleave([f64x2.add(aRe, cRe), f64x2.sub(aRe, cRe)]);
                  const [im0, im1] = f64x2.interleave([f64x2.add(aIm, cIm), f64x2.sub(aIm, cIm)]);
                  const dOff = u32.add(fB, u32.shl(i, 4));
                  fp8[dOff].write('f64x2', re0);
                  fp8[u32.add(dOff, u32.const(16))].write('f64x2', re1);
                  const dIm = u32.add(dOff, hnB);
                  fp8[dIm].write('f64x2', im0);
                  fp8[u32.add(dIm, u32.const(16))].write('f64x2', im1);
                  return [u32.add(i, u32.const(2))];
                }
              );
            }
          );
        }
      );
    })

    // ---- f64x2 SIMD ldlFlat ----
    .fn(
      '_ldlFlat',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, l10Off, d11Off, g00Off, g01Off, g11Off, hn) => {
        const { u32, f64, f64x2 } = f.types;
        const fp = f.memory.fPool;
        const fp8 = fp.as8();
        f.ifElse(
          u32.eq(hn, u32.const(1)),
          [],
          () => {
            const invG00 = f64.div(f64.const(1.0), fp[g00Off].get());
            const g01Re = fp[g01Off].get();
            const g01Im = fp[u32.add(g01Off, u32.const(1))].get();
            const muRe = f64.mul(g01Re, invG00);
            const muIm = f64.mul(g01Im, invG00);
            fp[d11Off].set(
              f64.sub(fp[g11Off].get(), f64.add(f64.mul(muRe, g01Re), f64.mul(muIm, g01Im)))
            );
            fp[u32.add(d11Off, u32.const(1))].set(fp[u32.add(g11Off, u32.const(1))].get());
            fp[l10Off].set(muRe);
            fp[u32.add(l10Off, u32.const(1))].set(f64.neg(muIm));
          },
          () => {
            const oneV = f64x2.const(1.0);
            const hnB = u32.shl(hn, 3);
            const l10B = u32.shl(l10Off, 3);
            const d11B = u32.shl(d11Off, 3);
            const g00B = u32.shl(g00Off, 3);
            const g01B = u32.shl(g01Off, 3);
            const g11B = u32.shl(g11Off, 3);
            whileLoop(
              f,
              [u32.const(0)],
              (i) => u32.lt(i, hn),
              (i) => {
                const o = u32.shl(i, 3);
                const invG00 = f64x2.div(oneV, fp8[u32.add(g00B, o)].read('f64x2'));
                const g01Re = fp8[u32.add(g01B, o)].read('f64x2');
                const g01Im = fp8[u32.add(u32.add(g01B, o), hnB)].read('f64x2');
                const muRe = f64x2.mul(g01Re, invG00);
                const muIm = f64x2.mul(g01Im, invG00);
                const g11Re = fp8[u32.add(g11B, o)].read('f64x2');
                const g11Im = fp8[u32.add(u32.add(g11B, o), hnB)].read('f64x2');
                fp8[u32.add(d11B, o)].write(
                  'f64x2',
                  f64x2.sub(g11Re, f64x2.add(f64x2.mul(muRe, g01Re), f64x2.mul(muIm, g01Im)))
                );
                fp8[u32.add(u32.add(d11B, o), hnB)].write('f64x2', g11Im);
                fp8[u32.add(l10B, o)].write('f64x2', muRe);
                fp8[u32.add(u32.add(l10B, o), hnB)].write('f64x2', f64x2.neg(muIm));
                return [u32.add(i, u32.const(2))];
              }
            );
          }
        );
      }
    )

    // ---- Recursive LDL* tree builder (returns 0 ok, 1 sigma out of range) ----
    .fn(
      '_buildLdlRec',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'f64', 'f64'],
      ['i32'],
      (f, tOff, logn, g00Off, g01Off, g11Off, tmpOff, invSig, sigMin) => {
        const { u32, i32, f64 } = f.types;
        const fp = f.memory.fPool;
        return f.ifElse(
          u32.eq(logn, u32.const(0)),
          [i32.const(0)],
          () => {
            const leaf = f64.mul(f64.sqrt(fp[g00Off].get()), invSig);
            const sigmaPrime = f64.div(f64.const(1.0), leaf);
            const ok = u32.and(
              f64.ge(sigmaPrime, sigMin),
              f64.le(sigmaPrime, f64.const(SIGMA_MAX))
            );
            fp[tOff].set(leaf);
            const err = i32.castFrom('u32', u32.eqz(ok));
            return [err];
          },
          () => {
            const n = u32.shl(u32.const(1), logn);
            const hn = u32.shr(n, 1);
            const d11Off = tmpOff;
            f.functions._ldlFlat.call(tOff, d11Off, g00Off, g01Off, g11Off, hn);
            const d00_0 = u32.add(tmpOff, n);
            const d00_1 = u32.add(d00_0, hn);
            const d11_0 = u32.add(d00_1, hn);
            const d11_1 = u32.add(d11_0, hn);
            const nextTmp = u32.add(d11_1, hn);
            f.functions._splitSelfAdjFFT.call(d00_0, d00_1, g00Off, logn);
            f.functions._splitSelfAdjFFT.call(d11_0, d11_1, d11Off, logn);
            const lm1 = u32.sub(logn, u32.const(1));
            const subSize = u32.shl(logn, lm1); // (lm1 + 1) << lm1
            const [e0] = f.functions._buildLdlRec.call(
              u32.add(tOff, n),
              lm1,
              d00_0,
              d00_1,
              d00_0,
              nextTmp,
              invSig,
              sigMin
            );
            return f.ifElse(
              e0,
              [i32.const(0)],
              () => [i32.const(1)],
              () =>
                f.functions._buildLdlRec.call(
                  u32.add(u32.add(tOff, n), subSize),
                  lm1,
                  d11_0,
                  d11_1,
                  d11_0,
                  nextTmp,
                  invSig,
                  sigMin
                )
            );
          }
        );
      }
    )

    // ---- u32x4 SIMD ChaCha20 PRNG refill (8 interleaved blocks -> prngBuf[0..127], ZERO transpose!) ----
    .fn('_prngRefill', [], 'void', (f) => {
      const { u32, u32x4 } = f.types;
      const sw = f.memory.prngSeed;
      const st = f.memory.prngState;
      const out8 = f.memory.prngBuf.as8();
      const s4 = u32x4.splat(sw[0].get());
      const s5 = u32x4.splat(sw[1].get());
      const s6 = u32x4.splat(sw[2].get());
      const s7 = u32x4.splat(sw[3].get());
      const s8 = u32x4.splat(sw[4].get());
      const s9 = u32x4.splat(sw[5].get());
      const s10 = u32x4.splat(sw[6].get());
      const s11 = u32x4.splat(sw[7].get());
      const s12 = u32x4.splat(sw[8].get());
      const s13 = u32x4.splat(sw[9].get());
      const s14b = u32x4.splat(sw[10].get());
      const s15b = u32x4.splat(sw[11].get());

      const sig0 = u32x4.const(CHACHA_SIGMA0);
      const sig1 = u32x4.const(CHACHA_SIGMA1);
      const sig2 = u32x4.const(CHACHA_SIGMA2);
      const sig3 = u32x4.const(CHACHA_SIGMA3);

      const [loEnd, hiEnd] = f.doN([st[0].get(), st[1].get()], u32.const(2), (halfIdx, lo, hi) => {
        // Build 4 consecutive 64-bit counters (lo+0..lo+3 with carry into hi)
        const lo0 = lo;
        const hi0 = hi;
        const lo1 = u32.add(lo0, u32.const(1));
        const hi1 = u32.add(hi0, u32.eqz(lo1));
        const lo2 = u32.add(lo1, u32.const(1));
        const hi2 = u32.add(hi1, u32.eqz(lo2));
        const lo3 = u32.add(lo2, u32.const(1));
        const hi3 = u32.add(hi2, u32.eqz(lo3));
        const loNext = u32.add(lo3, u32.const(1));
        const hiNext = u32.add(hi3, u32.eqz(loNext));

        let ctrLoV = u32x4.splat(lo0);
        ctrLoV = u32x4.replaceLane(ctrLoV, 1, lo1);
        ctrLoV = u32x4.replaceLane(ctrLoV, 2, lo2);
        ctrLoV = u32x4.replaceLane(ctrLoV, 3, lo3);
        let ctrHiV = u32x4.splat(hi0);
        ctrHiV = u32x4.replaceLane(ctrHiV, 1, hi1);
        ctrHiV = u32x4.replaceLane(ctrHiV, 2, hi2);
        ctrHiV = u32x4.replaceLane(ctrHiV, 3, hi3);

        const s14 = u32x4.xor(s14b, ctrLoV);
        const s15 = u32x4.xor(s15b, ctrHiV);

        const init = [sig0, sig1, sig2, sig3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15];
        const res = f.doN(init, u32.const(10), (_r, ...cur) => {
          const x = cur.slice();
          chachaQR4(f, x, 0, 4, 8, 12);
          chachaQR4(f, x, 1, 5, 9, 13);
          chachaQR4(f, x, 2, 6, 10, 14);
          chachaQR4(f, x, 3, 7, 11, 15);
          chachaQR4(f, x, 0, 5, 10, 15);
          chachaQR4(f, x, 1, 6, 11, 12);
          chachaQR4(f, x, 2, 7, 8, 13);
          chachaQR4(f, x, 3, 4, 9, 14);
          return x;
        });

        // Store directly into interleaved layout: word w at byte offset (w * 32 + halfIdx * 16)
        const hOff = u32.shl(halfIdx, 4);
        for (let w = 0; w < 16; w++) {
          out8[u32.add(u32.const(w * 32), hOff)].write('u32x4', u32x4.add(res[w], init[w]));
        }
        return [loNext, hiNext];
      });
      st[0].set(loEnd);
      st[1].set(hiEnd);
      st[2].set(u32.const(0));
    })

    // ---- Native u64 / f64 SamplerZ (Algorithm 15 + 14 + 13, 100% bit-exact to Round-3) ----
    .fn('_samplerZ', ['f64', 'f64', 'f64'], ['f64'], (f, mu, isigma, sigMin) => {
      const { u32, i32, u64, f64 } = f.types;
      const st = f.memory.prngState;
      const buf8 = f.memory.prngBuf.as8();

      const s = f64.floor(mu);
      const r = f64.sub(mu, s);
      const dss = f64.mul(f64.mul(isigma, isigma), f64.const(0.5));
      const ccs = f64.mul(isigma, sigMin);

      const [, outZ, posFinal] = whileLoop(
        f,
        [u32.const(0), i32.const(0), st[2].get()],
        (done) => u32.eqz(done),
        (_done, _zPrev, p0) => {
          // Read 9 bytes for gaussian0 (refill if pos > 503)
          const [p] = f.ifElse(
            u32.gt(p0, u32.const(503)),
            [u32.const(0)],
            () => {
              f.functions._prngRefill.call();
              return [u32.const(0)];
            },
            () => [p0]
          );
          const pAfter9 = u32.add(p, u32.const(9));

          // Load 72-bit little-endian v = (vHi8 << 64) | vLo64
          const vLo = buf8[p].read('u64');
          const vHi = buf8[u32.add(p, u32.const(8))].get();

          // Compile-time unrolled constant-time GAUSS0 comparison (zero table loads, zero loop overhead)
          const vHiZero = u32.eqz(vHi);
          let z0U = u32.const(0);
          for (let i = 0; i < 18; i++) {
            const ghi = GAUSS0_HI[i];
            const glo = u64.const(GAUSS0_LO[i]);
            const lt =
              ghi === 0
                ? u32.and(vHiZero, u64.lt(vLo, glo))
                : u32.or(
                    u32.lt(vHi, u32.const(ghi)),
                    u32.and(u32.eq(vHi, u32.const(ghi)), u64.lt(vLo, glo))
                  );
            z0U = i === 0 ? lt : u32.add(z0U, lt);
          }
          const z0 = i32.castFrom('u32', z0U);

          // Read 1 byte for sign bit b
          const [pb] = f.ifElse(
            u32.ge(pAfter9, u32.const(512)),
            [u32.const(0)],
            () => {
              f.functions._prngRefill.call();
              return [u32.const(0)];
            },
            () => [pAfter9]
          );
          const bU = buf8[pb].get();
          const pAfterB = u32.add(pb, u32.const(1));
          const b = i32.castFrom('u32', u32.and(bU, u32.const(1)));
          // z = (((z0 << 1) + 1) & -b) - z0
          const z = i32.sub(
            i32.and(i32.add(i32.shl(z0, 1), i32.const(1)), i32.sub(i32.const(0), b)),
            z0
          );

          const [zF] = f64.from('i32', z);
          const [z0F] = f64.from('i32', z0);
          const dx = f64.sub(zF, r);
          const x = f64.sub(
            f64.mul(f64.mul(dx, dx), dss),
            f64.mul(f64.mul(z0F, z0F), f64.const(0.1508650488753727203494747755))
          );

          // Algorithm 14: BerExp(x, ccs) using exact native u64 shift!
          const shF = f64.trunc(f64.mul(x, f64.const(1.4426950408889633870046509401)));
          const rx = f64.sub(x, f64.mul(shF, f64.const(0.69314718055994530941723212146)));
          const e = f64.mul(approxExpWasm(f, rx, ccs), f64.const(2147483648.0));
          const [z1] = f64.to('u32', e);
          const [z1F] = f64.from('u32', z1);
          const [z0b] = f64.to('u32', f64.mul(f64.sub(e, z1F), f64.const(4294967296.0)));
          const [z1_64] = u64.from('u32', z1);
          const [z0b_64] = u64.from('u32', z0b);
          const z64Pre = u64.select(
            u32.ge(z1, u32.const(0x80000000)),
            u64.const(BigInt('0xffffffffffffffff')),
            u64.shl(u64.or(u64.shl(z1_64, 32), z0b_64), 1)
          );

          // Clamp sh into [0, 63] matching `(sh | ((63 - sh) >>> 26)) & 63` without float->int trap
          const shClampedF = f64.min(f64.max(shF, f64.const(0.0)), f64.const(64.0));
          const [shRaw] = f64.to('u32', shClampedF);
          const shU = u32.select(u32.ge(shRaw, u32.const(64)), u32.const(63), shRaw);
          const z64 = u64.shr(z64Pre, i32.castFrom('u32', shU));

          // Compare 8 bytes MSB -> LSB against prngBuf (keeping pos in SSA local!)
          const [, , accepted, pEnd] = whileLoop(
            f,
            [u32.const(0), u32.const(0), u32.const(0), pAfterB],
            (bi, decided) => u32.and(u32.lt(bi, u32.const(8)), u32.eqz(decided)),
            (bi, _dec, _acc, pCur0) => {
              const [pCur] = f.ifElse(
                u32.ge(pCur0, u32.const(512)),
                [u32.const(0)],
                () => {
                  f.functions._prngRefill.call();
                  return [u32.const(0)];
                },
                () => [pCur0]
              );
              const w = buf8[pCur].get();
              const shiftAmt = u32.shl(u32.sub(u32.const(7), bi), 3); // 56, 48, ..., 0
              const [bzFull] = u64.to('u32', u64.shr(z64, i32.castFrom('u32', shiftAmt)));
              const bz = u32.and(bzFull, u32.const(0xff));
              const diff = u32.ne(w, bz);
              const acc = u32.and(diff, u32.lt(w, bz));
              return [u32.add(bi, u32.const(1)), diff, acc, u32.add(pCur, u32.const(1))];
            }
          );
          return [accepted, z, pEnd];
        }
      );
      st[2].set(posFinal);
      const [outZF] = f64.from('i32', outZ);
      return [f64.add(s, outZF)];
    })

    // ---- Recursive ffSampling (f64x2 SIMD split/merge/complex-madd + native SamplerZ) ----
    .fn(
      '_ffsampRec',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'u32', 'f64'],
      'void',
      (f, z0Off, z1Off, t0Off, t1Off, tOff, l, sOff, sigMin) => {
        const { u32, f64, f64x2 } = f.types;
        const fp = f.memory.fPool;
        const fp8 = fp.as8();
        f.ifElse(
          u32.eq(l, u32.const(0)),
          [],
          () => {
            const leaf = fp[tOff].get();
            const [s0] = f.functions._samplerZ.call(fp[t0Off].get(), leaf, sigMin);
            const [s1] = f.functions._samplerZ.call(fp[t1Off].get(), leaf, sigMin);
            fp[z0Off].set(s0);
            fp[z1Off].set(s1);
          },
          () => {
            const nl = u32.shl(u32.const(1), l);
            const hn = u32.shr(nl, 1);
            const lm1 = u32.sub(l, u32.const(1));
            const sub = u32.shl(l, lm1); // ffldlTreeSize(l - 1)
            const t1_0 = sOff;
            const t1_1 = u32.add(t1_0, hn);
            const z1_0 = u32.add(t1_1, hn);
            const z1_1 = u32.add(z1_0, hn);
            f.functions._splitFFT.call(t1_0, t1_1, t1Off, l);
            f.functions._ffsampRec.call(
              z1_0,
              z1_1,
              t1_0,
              t1_1,
              u32.add(u32.add(tOff, nl), sub),
              lm1,
              u32.add(z1_1, hn),
              sigMin
            );
            f.functions._mergeFFT.call(z1Off, z1_0, z1_1, l);

            // tmp = t0 + (t1 - z1) * l_node
            const tmp = sOff;
            f.ifElse(
              u32.eq(hn, u32.const(1)),
              [],
              () => {
                const dRe = f64.sub(fp[t1Off].get(), fp[z1Off].get());
                const dIm = f64.sub(
                  fp[u32.add(t1Off, u32.const(1))].get(),
                  fp[u32.add(z1Off, u32.const(1))].get()
                );
                const lRe = fp[tOff].get();
                const lIm = fp[u32.add(tOff, u32.const(1))].get();
                fp[tmp].set(
                  f64.add(fp[t0Off].get(), f64.sub(f64.mul(lRe, dRe), f64.mul(lIm, dIm)))
                );
                fp[u32.add(tmp, u32.const(1))].set(
                  f64.add(
                    fp[u32.add(t0Off, u32.const(1))].get(),
                    f64.add(f64.mul(lRe, dIm), f64.mul(lIm, dRe))
                  )
                );
              },
              () => {
                const hnB = u32.shl(hn, 3);
                const t0B = u32.shl(t0Off, 3);
                const t1B = u32.shl(t1Off, 3);
                const z1B = u32.shl(z1Off, 3);
                const trB = u32.shl(tOff, 3);
                const tmB = u32.shl(tmp, 3);
                whileLoop(
                  f,
                  [u32.const(0)],
                  (i) => u32.lt(i, hn),
                  (i) => {
                    const o = u32.shl(i, 3);
                    const dRe = f64x2.sub(
                      fp8[u32.add(t1B, o)].read('f64x2'),
                      fp8[u32.add(z1B, o)].read('f64x2')
                    );
                    const dIm = f64x2.sub(
                      fp8[u32.add(u32.add(t1B, o), hnB)].read('f64x2'),
                      fp8[u32.add(u32.add(z1B, o), hnB)].read('f64x2')
                    );
                    const lRe = fp8[u32.add(trB, o)].read('f64x2');
                    const lIm = fp8[u32.add(u32.add(trB, o), hnB)].read('f64x2');
                    fp8[u32.add(tmB, o)].write(
                      'f64x2',
                      f64x2.add(
                        fp8[u32.add(t0B, o)].read('f64x2'),
                        f64x2.sub(f64x2.mul(lRe, dRe), f64x2.mul(lIm, dIm))
                      )
                    );
                    fp8[u32.add(u32.add(tmB, o), hnB)].write(
                      'f64x2',
                      f64x2.add(
                        fp8[u32.add(u32.add(t0B, o), hnB)].read('f64x2'),
                        f64x2.add(f64x2.mul(lRe, dIm), f64x2.mul(lIm, dRe))
                      )
                    );
                    return [u32.add(i, u32.const(2))];
                  }
                );
              }
            );
            const t0_0 = u32.add(tmp, nl);
            const t0_1 = u32.add(t0_0, hn);
            f.functions._splitFFT.call(t0_0, t0_1, tmp, l);
            f.functions._ffsampRec.call(
              tmp,
              u32.add(tmp, hn),
              t0_0,
              t0_1,
              u32.add(tOff, nl),
              lm1,
              u32.add(sOff, u32.shl(nl, 1)),
              sigMin
            );
            f.functions._mergeFFT.call(z0Off, tmp, u32.add(tmp, hn), l);
          }
        );
      }
    )

    // ---- Golomb-Rice compEncode: s2Out[0..n-1] -> ioBuf[0..pos-1]; returns pos or -1 on reject ----
    .fn('_compEncode', ['u32', 'u32'], ['i32'], (f, n, maxLen) => {
      const { u32, i32 } = f.types;
      const s2 = f.memory.s2Out;
      const io = f.memory.ioBuf;
      const [, bufEnd, bufLenEnd, posEnd, failed] = whileLoop(
        f,
        [u32.const(0), u32.const(0), u32.const(0), u32.const(0), i32.const(0)],
        (i, _b, _bl, _p, fail) => u32.and(u32.lt(i, n), u32.from('i32', i32.eqz(fail))[0]),
        (i, buf, bufLen, pos) => {
          const [vSigned] = i32.from('i16', s2[i].get());
          const oob = i32.or(
            i32.lt(vSigned, i32.const(-COMP_LIMIT)),
            i32.gt(vSigned, i32.const(COMP_LIMIT))
          );
          return f.ifElse(
            oob,
            [u32.const(0), u32.const(0), u32.const(0), u32.const(0), i32.const(0)],
            () => [u32.add(i, u32.const(1)), buf, bufLen, pos, i32.const(1)],
            () => {
              const isNeg = i32.lt(vSigned, i32.const(0));
              const sign = u32.select(isNeg, u32.const(1), u32.const(0));
              const vAbs = u32.castFrom(
                'i32',
                i32.select(isNeg, i32.sub(i32.const(0), vSigned), vSigned)
              );
              const b1 = u32.or(
                u32.shl(buf, 8),
                u32.or(u32.shl(sign, 7), u32.and(vAbs, u32.const(0x7f)))
              );
              const bl1 = u32.add(bufLen, u32.const(8));
              const high = u32.add(u32.shr(vAbs, 7), u32.const(1));
              const b2 = u32.or(u32.shl(b1, i32.castFrom('u32', high)), u32.const(1));
              const bl2 = u32.add(bl1, high);
              const [b3, bl3, p3, ovf] = whileLoop(
                f,
                [b2, bl2, pos, i32.const(0)],
                (_b, bl, _p, f0) =>
                  u32.and(u32.ge(bl, u32.const(8)), u32.from('i32', i32.eqz(f0))[0]),
                (bc, blc, pc) => {
                  const blN = u32.sub(blc, u32.const(8));
                  const blNI = i32.castFrom('u32', blN);
                  return f.ifElse(
                    u32.ge(pc, maxLen),
                    [u32.const(0), u32.const(0), u32.const(0), i32.const(0)],
                    () => [bc, blN, pc, i32.const(1)],
                    () => {
                      const [byte] = u32.to('u8', u32.and(u32.shr(bc, blNI), u32.const(0xff)));
                      io[pc].set(byte);
                      const mask = u32.sub(u32.shl(u32.const(1), blNI), u32.const(1));
                      return [u32.and(bc, mask), blN, u32.add(pc, u32.const(1)), i32.const(0)];
                    }
                  );
                }
              );
              return [u32.add(i, u32.const(1)), b3, bl3, p3, ovf];
            }
          );
        }
      );
      return f.ifElse(
        failed,
        [i32.const(0)],
        () => [i32.const(-1)],
        () =>
          f.ifElse(
            u32.gt(bufLenEnd, u32.const(0)),
            [i32.const(0)],
            () =>
              f.ifElse(
                u32.ge(posEnd, maxLen),
                [i32.const(0)],
                () => [i32.const(-1)],
                () => {
                  const [lastB] = u32.to(
                    'u8',
                    u32.and(
                      u32.shl(bufEnd, i32.castFrom('u32', u32.sub(u32.const(8), bufLenEnd))),
                      u32.const(0xff)
                    )
                  );
                  io[posEnd].set(lastB);
                  const res = i32.castFrom('u32', u32.add(posEnd, u32.const(1)));
                  return [res];
                }
              ),
            () => {
              const res = i32.castFrom('u32', posEnd);
              return [res];
            }
          )
      );
    })

    // ---- Full WASM signPoint: sPolys[0..2]=(f,g,F), hmBuf=hm, finalized kState=SHAKE256(seed) ----
    // Returns >=0 (compressed len in ioBuf if compress=1, else n with s2 in s2Out), or negative error code:
    //  -1: non-invertible f, -2: G coeff out of bounds, -3: invalid NTRU basis,
    //  -4: sampler sigma out of range, -5: retry limit exceeded
    .fn('signPoint', ['u32', 'u32', 'u32'], ['i32'], (f, logn, maxLen, compress) => {
      const { u32, i32, u64, f64, f64x2 } = f.types;
      const n = u32.shl(u32.const(1), logn);
      const hn = u32.shr(n, 1);
      const hnB = u32.shl(hn, 3);
      const is512 = u32.eq(logn, u32.const(9));
      const invSig = f64.select(is512, f64.const(INV_SIGMA_512), f64.const(INV_SIGMA_1024));
      const sigMin = f64.select(is512, f64.const(SIGMA_MIN_512), f64.const(SIGMA_MIN_1024));
      const l2Bound = u64.select(
        is512,
        u64.const(BigInt(L2BOUND_512)),
        u64.const(BigInt(L2BOUND_1024))
      );

      const [cpErr] = f.functions._completePrivate.call(n);
      return f.ifElse(
        i32.ne(cpErr, i32.const(0)),
        [i32.const(0)],
        () => [cpErr],
        () => {
          const sf = f.memory.sPolys[0];
          const sg = f.memory.sPolys[1];
          const sF = f.memory.sPolys[2];
          const sG = f.memory.sPolys[3];
          const hm = f.memory.hmBuf;
          const fp = f.memory.fPool;
          const fp8 = fp.as8();

          // Load b00=g, b01=-f, b10=G, b11=-F, t0t(FP_Z0)=hm
          whileLoop(
            f,
            [u32.const(0)],
            (i) => u32.lt(i, n),
            (i) => {
              const [fi] = i32.from('i8', sf[i].get());
              const [gi] = i32.from('i8', sg[i].get());
              const [Fi] = i32.from('i8', sF[i].get());
              const [Gi] = i32.from('i8', sG[i].get());
              const [hmi] = u32.from('u16', hm[i].get());
              const [gF] = f64.from('i32', gi);
              const [nfF] = f64.from('i32', i32.sub(i32.const(0), fi));
              const [GF] = f64.from('i32', Gi);
              const [nFF] = f64.from('i32', i32.sub(i32.const(0), Fi));
              const [hmF] = f64.from('u32', hmi);
              fp[u32.add(u32.const(FP_B00), i)].set(gF);
              fp[u32.add(u32.const(FP_B01), i)].set(nfF);
              fp[u32.add(u32.const(FP_B10), i)].set(GF);
              fp[u32.add(u32.const(FP_B11), i)].set(nFF);
              fp[u32.add(u32.const(FP_Z0), i)].set(hmF);
              return [u32.add(i, u32.const(1))];
            }
          );

          f.functions._flatFFT.call(u32.const(FP_B00), logn);
          f.functions._flatFFT.call(u32.const(FP_B01), logn);
          f.functions._flatFFT.call(u32.const(FP_B10), logn);
          f.functions._flatFFT.call(u32.const(FP_B11), logn);
          f.functions._flatFFT.call(u32.const(FP_Z0), logn);

          // Compute t0f, t1f AND Gram matrix g00, g01, g11 in one f64x2 SIMD pass!
          const invQV = f64x2.const(F_INV_Q);
          const mInvQV = f64x2.const(F_MINUS_INV_Q);
          const zeroV = f64x2.const(0.0);
          whileLoop(
            f,
            [u32.const(0)],
            (i) => u32.lt(i, hn),
            (i) => {
              const o = u32.shl(i, 3);
              const oIm = u32.add(o, hnB);
              const aRe = fp8[u32.add(u32.const(FP_Z0 * 8), o)].read('f64x2');
              const aIm = fp8[u32.add(u32.const(FP_Z0 * 8), oIm)].read('f64x2');
              const r00 = fp8[u32.add(u32.const(FP_B00 * 8), o)].read('f64x2');
              const i00 = fp8[u32.add(u32.const(FP_B00 * 8), oIm)].read('f64x2');
              const r01 = fp8[u32.add(u32.const(FP_B01 * 8), o)].read('f64x2');
              const i01 = fp8[u32.add(u32.const(FP_B01 * 8), oIm)].read('f64x2');
              const r10 = fp8[u32.add(u32.const(FP_B10 * 8), o)].read('f64x2');
              const i10 = fp8[u32.add(u32.const(FP_B10 * 8), oIm)].read('f64x2');
              const r11 = fp8[u32.add(u32.const(FP_B11 * 8), o)].read('f64x2');
              const i11 = fp8[u32.add(u32.const(FP_B11 * 8), oIm)].read('f64x2');

              // t0f = t0t * b11 / Q, t1f = t0t * b01 * (-1/Q)
              fp8[u32.add(u32.const(FP_T0F * 8), o)].write(
                'f64x2',
                f64x2.mul(f64x2.sub(f64x2.mul(aRe, r11), f64x2.mul(aIm, i11)), invQV)
              );
              fp8[u32.add(u32.const(FP_T0F * 8), oIm)].write(
                'f64x2',
                f64x2.mul(f64x2.add(f64x2.mul(aRe, i11), f64x2.mul(aIm, r11)), invQV)
              );
              fp8[u32.add(u32.const(FP_T1F * 8), o)].write(
                'f64x2',
                f64x2.mul(f64x2.sub(f64x2.mul(aRe, r01), f64x2.mul(aIm, i01)), mInvQV)
              );
              fp8[u32.add(u32.const(FP_T1F * 8), oIm)].write(
                'f64x2',
                f64x2.mul(f64x2.add(f64x2.mul(aRe, i01), f64x2.mul(aIm, r01)), mInvQV)
              );

              // Gram matrix: preserve exact JS operation order!
              // g00[i] = ((r00*r00 + i00*i00) + r01*r01) + i01*i01
              const g00Re = f64x2.add(
                f64x2.add(f64x2.add(f64x2.mul(r00, r00), f64x2.mul(i00, i00)), f64x2.mul(r01, r01)),
                f64x2.mul(i01, i01)
              );
              fp8[u32.add(u32.const(FP_G00 * 8), o)].write('f64x2', g00Re);
              fp8[u32.add(u32.const(FP_G00 * 8), oIm)].write('f64x2', zeroV);

              const ni10 = f64x2.neg(i10);
              const ni11 = f64x2.neg(i11);
              const uRe = f64x2.sub(f64x2.mul(r00, r10), f64x2.mul(i00, ni10));
              const uIm = f64x2.add(f64x2.mul(r00, ni10), f64x2.mul(i00, r10));
              const vRe = f64x2.sub(f64x2.mul(r01, r11), f64x2.mul(i01, ni11));
              const vIm = f64x2.add(f64x2.mul(r01, ni11), f64x2.mul(i01, r11));
              fp8[u32.add(u32.const(FP_G01 * 8), o)].write('f64x2', f64x2.add(uRe, vRe));
              fp8[u32.add(u32.const(FP_G01 * 8), oIm)].write('f64x2', f64x2.add(uIm, vIm));

              const g11Re = f64x2.add(
                f64x2.add(f64x2.add(f64x2.mul(r10, r10), f64x2.mul(i10, i10)), f64x2.mul(r11, r11)),
                f64x2.mul(i11, i11)
              );
              fp8[u32.add(u32.const(FP_G11 * 8), o)].write('f64x2', g11Re);
              fp8[u32.add(u32.const(FP_G11 * 8), oIm)].write('f64x2', zeroV);
              return [u32.add(i, u32.const(2))];
            }
          );

          // Build LDL* tree
          const [ldlErr] = f.functions._buildLdlRec.call(
            u32.const(FP_TREE),
            logn,
            u32.const(FP_G00),
            u32.const(FP_G01),
            u32.const(FP_G11),
            u32.const(FP_SCRATCH),
            invSig,
            sigMin
          );
          return f.ifElse(
            ldlErr,
            [i32.const(0)],
            () => [i32.const(-4)],
            () => {
              const pSeed = f.memory.prngSeed;
              const pSt = f.memory.prngState;
              const s2 = f.memory.s2Out;
              // Rejection sampling loop up to MAX_SIGN_ATTEMPTS
              const [, result] = whileLoop(
                f,
                [u32.const(0), i32.const(-5)],
                (att, res) =>
                  u32.and(
                    u32.lt(att, u32.const(MAX_SIGN_ATTEMPTS)),
                    u32.from('i32', i32.lt(res, i32.const(0)))[0]
                  ),
                (att) => {
                  // Squeeze 56 bytes from SHAKE256 into prngSeed, set ctrLo/ctrHi, pos=512
                  f.functions._shakeSqueeze56.call();
                  pSt[0].set(pSeed[12].get());
                  pSt[1].set(pSeed[13].get());
                  pSt[2].set(u32.const(512));

                  // ffSampling
                  f.functions._ffsampRec.call(
                    u32.const(FP_Z0),
                    u32.const(FP_Z1),
                    u32.const(FP_T0F),
                    u32.const(FP_T1F),
                    u32.const(FP_TREE),
                    logn,
                    u32.const(FP_SCRATCH),
                    sigMin
                  );

                  // t2 = b00*z0 + b10*z1, t3 = b11*z1 + b01*z0 (f64x2 SIMD!)
                  whileLoop(
                    f,
                    [u32.const(0)],
                    (i) => u32.lt(i, hn),
                    (i) => {
                      const o = u32.shl(i, 3);
                      const oIm = u32.add(o, hnB);
                      const z0r = fp8[u32.add(u32.const(FP_Z0 * 8), o)].read('f64x2');
                      const z0i = fp8[u32.add(u32.const(FP_Z0 * 8), oIm)].read('f64x2');
                      const z1r = fp8[u32.add(u32.const(FP_Z1 * 8), o)].read('f64x2');
                      const z1i = fp8[u32.add(u32.const(FP_Z1 * 8), oIm)].read('f64x2');
                      const r00 = fp8[u32.add(u32.const(FP_B00 * 8), o)].read('f64x2');
                      const i00 = fp8[u32.add(u32.const(FP_B00 * 8), oIm)].read('f64x2');
                      const r10 = fp8[u32.add(u32.const(FP_B10 * 8), o)].read('f64x2');
                      const i10 = fp8[u32.add(u32.const(FP_B10 * 8), oIm)].read('f64x2');
                      fp8[u32.add(u32.const(FP_T2 * 8), o)].write(
                        'f64x2',
                        f64x2.add(
                          f64x2.sub(f64x2.mul(z0r, r00), f64x2.mul(z0i, i00)),
                          f64x2.sub(f64x2.mul(z1r, r10), f64x2.mul(z1i, i10))
                        )
                      );
                      fp8[u32.add(u32.const(FP_T2 * 8), oIm)].write(
                        'f64x2',
                        f64x2.add(
                          f64x2.add(f64x2.mul(z0r, i00), f64x2.mul(z0i, r00)),
                          f64x2.add(f64x2.mul(z1r, i10), f64x2.mul(z1i, r10))
                        )
                      );
                      const r01 = fp8[u32.add(u32.const(FP_B01 * 8), o)].read('f64x2');
                      const i01 = fp8[u32.add(u32.const(FP_B01 * 8), oIm)].read('f64x2');
                      const r11 = fp8[u32.add(u32.const(FP_B11 * 8), o)].read('f64x2');
                      const i11 = fp8[u32.add(u32.const(FP_B11 * 8), oIm)].read('f64x2');
                      fp8[u32.add(u32.const(FP_T3 * 8), o)].write(
                        'f64x2',
                        f64x2.add(
                          f64x2.sub(f64x2.mul(z1r, r11), f64x2.mul(z1i, i11)),
                          f64x2.sub(f64x2.mul(z0r, r01), f64x2.mul(z0i, i01))
                        )
                      );
                      fp8[u32.add(u32.const(FP_T3 * 8), oIm)].write(
                        'f64x2',
                        f64x2.add(
                          f64x2.add(f64x2.mul(z1r, i11), f64x2.mul(z1i, r11)),
                          f64x2.add(f64x2.mul(z0r, i01), f64x2.mul(z0i, r01))
                        )
                      );
                      return [u32.add(i, u32.const(2))];
                    }
                  );

                  f.functions._flatIFFT.call(u32.const(FP_T2), logn);
                  f.functions._flatIFFT.call(u32.const(FP_T3), logn);

                  // Compute exact sqn (in u64, trap-free) and fill s2Out
                  const [, sqnEnd, ovfEnd] = whileLoop(
                    f,
                    [u32.const(0), u64.const(BigInt(0)), u32.const(0)],
                    (i) => u32.lt(i, n),
                    (i, sqn, ovf) => {
                      const v2 = jsRoundF64(f, fp[u32.add(u32.const(FP_T2), i)].get());
                      const v3 = jsRoundF64(f, fp[u32.add(u32.const(FP_T3), i)].get());
                      const okRange = u32.and(
                        f64.lt(f64.abs(v2), f64.const(2147483647.0)),
                        f64.lt(f64.abs(v3), f64.const(2147483647.0))
                      );
                      return f.ifElse(
                        okRange,
                        [u32.const(0), u64.const(BigInt(0)), u32.const(0)],
                        () => {
                          const [r2] = f64.to('i32', v2);
                          const [r3] = f64.to('i32', v3);
                          const [hmU] = u32.from('u16', hm[i].get());
                          const hmI = i32.castFrom('u32', hmU);
                          const d1 = i32.sub(hmI, r2);
                          const z = i32.sub(i32.const(0), r3);
                          const [z16] = i32.to('i16', z);
                          s2[i].set(z16);
                          const [d1_64] = u64.from('i32', d1);
                          const [z_64] = u64.from('i32', z);
                          const addSq = u64.add(u64.mul(d1_64, d1_64), u64.mul(z_64, z_64));
                          return [u32.add(i, u32.const(1)), u64.add(sqn, addSq), ovf];
                        },
                        () => [u32.add(i, u32.const(1)), sqn, u32.const(1)]
                      );
                    }
                  );

                  const [attRes] = f.ifElse(
                    u32.and(u32.eqz(ovfEnd), u64.le(sqnEnd, l2Bound)),
                    [i32.const(0)],
                    () =>
                      f.ifElse(
                        u32.ne(compress, u32.const(0)),
                        [i32.const(0)],
                        () => {
                          const [encLen] = f.functions._compEncode.call(n, maxLen);
                          return [i32.select(i32.ge(encLen, i32.const(0)), encLen, i32.const(-5))];
                        },
                        () => {
                          const nI = i32.castFrom('u32', n);
                          return [nI];
                        }
                      ),
                    () => [i32.const(-5)]
                  );
                  return [u32.add(att, u32.const(1)), attRes];
                }
              );
              return [result];
            }
          );
        }
      );
    })

    // ---- Keygen SHAKE256 + Candidate Sampler ----
    .fn('kgShakeInit', [], 'void', (f) => {
      const { u32 } = f.types;
      f.memory.kgShake.as8().zero();
      f.memory.kRatePos[0].set(u32.const(0));
      f.memory.kgRngPos[0].set(u32.const(256));
    })

    .fn('kgShakeAbsorb', ['u32'], 'void', (f, len) => {
      const { u32, u8 } = f.types;
      const safeLen = u32.select(u32.gt(len, u32.const(4096)), u32.const(4096), len);
      const st8 = f.memory.kgShake.as8();
      const io = f.memory.ioBuf;
      const pos0 = f.memory.kRatePos[0].get();
      const [, posEnd] = whileLoop(
        f,
        [u32.const(0), pos0],
        (i) => u32.lt(i, safeLen),
        (i, p) => {
          st8[p].set(u32.xor(st8[p].get(), u32.from('u8', io[i].get())[0]));
          const pNext = u32.add(p, u32.const(1));
          const [pFinal] = f.ifElse(
            u32.eq(pNext, u32.const(136)),
            [u32.const(0)],
            () => {
              // Copy kgShake -> kState, permute, copy back
              f.memory.kState.set(f.memory.kgShake.get());
              f.functions._keccakF1.call();
              f.memory.kgShake.set(f.memory.kState.get());
              return [u32.const(0)];
            },
            () => [pNext]
          );
          return [u32.add(i, u32.const(1)), pFinal];
        }
      );
      f.memory.kRatePos[0].set(posEnd);
    })

    .fn('kgShakeFinalize', [], 'void', (f) => {
      const { u32, u8 } = f.types;
      const st8 = f.memory.kgShake.as8();
      const p = f.memory.kRatePos[0].get();
      st8[p].set(u32.xor(st8[p].get(), u32.const(0x1f)));
      st8[135].set(u32.xor(st8[135].get(), u32.const(0x80)));
      f.memory.kState.set(f.memory.kgShake.get());
      f.functions._keccakF1.call();
      f.memory.kgShake.set(f.memory.kState.get());
      f.memory.kRatePos[0].set(u32.const(0));
      f.memory.kgRngPos[0].set(u32.const(256));
    })

    // Refill kgRngBuf[0..255] from kgShake (rate=136 streaming!)
    .fn('_kgRefill', [], 'void', (f) => {
      const { u32 } = f.types;
      const kg8 = f.memory.kgShake.as8();
      const dst = f.memory.kgRngBuf;
      const pos0 = f.memory.kRatePos[0].get();
      const [posEnd] = f.doN([pos0], u32.const(256), (i, p) => {
        const [pCur] = f.ifElse(
          u32.eq(p, u32.const(136)),
          [u32.const(0)],
          () => {
            f.memory.kState.set(f.memory.kgShake.get());
            f.functions._keccakF1.call();
            f.memory.kgShake.set(f.memory.kState.get());
            return [u32.const(0)];
          },
          () => [p]
        );
        dst[i].set(kg8[pCur].get());
        return [u32.add(pCur, u32.const(1))];
      });
      f.memory.kRatePos[0].set(posEnd);
      f.memory.kgRngPos[0].set(u32.const(0));
    })

    // Native u64 gaussSingle(logn)
    .fn('_gaussSingle', ['u32'], ['i32'], (f, logn) => {
      const { u32, i32, u64 } = f.types;
      const gCnt = u32.shl(u32.const(1), u32.sub(u32.const(10), logn));
      const buf8 = f.memory.kgRngBuf.as8();
      const rPos = f.memory.kgRngPos;
      const gTbl = f.memory.gauss1024;
      const g0 = gTbl[0].get();
      const mask63 = u64.const(BigInt('0x7fffffffffffffff'));

      const [, val] = whileLoop(
        f,
        [u32.const(0), i32.const(0)],
        (i) => u32.lt(i, gCnt),
        (i, acc) => {
          const p0 = rPos[0].get();
          const [p] = f.ifElse(
            u32.eq(p0, u32.const(256)),
            [u32.const(0)],
            () => {
              f.functions._kgRefill.call();
              return [u32.const(0)];
            },
            () => [p0]
          );
          rPos[0].set(u32.add(p, u32.const(16)));
          const u = buf8[p].read('u64');
          const w = buf8[u32.add(p, u32.const(8))].read('u64');
          const r1 = u64.and(u, mask63);
          const sign = u64.shr(u, 63);
          const r2 = u64.and(w, mask63);
          const fInit = u64.lt(r1, g0);
          const [, fFlag, vU] = whileLoop(
            f,
            [u32.const(1), fInit, u32.const(0)],
            (k) => u32.lt(k, u32.const(27)),
            (k, fCur, vCur) => {
              const lt = u64.lt(r2, gTbl[k].get());
              const tBit = u32.xor(lt, u32.const(1));
              const cond = u32.and(tBit, u32.xor(fCur, u32.const(1)));
              const condI = i32.castFrom('u32', cond);
              const maskU = u32.castFrom('i32', i32.sub(i32.const(0), condI));
              const vNext = u32.or(vCur, u32.and(k, maskU));
              return [u32.add(k, u32.const(1)), u32.or(fCur, tBit), vNext];
            }
          );
          const vI = i32.castFrom('u32', vU);
          const [sign32] = u64.to('u32', sign);
          const delta = i32.select(u32.eq(sign32, u32.const(1)), i32.sub(i32.const(0), vI), vI);
          return [u32.add(i, u32.const(1)), i32.add(acc, delta)];
        }
      );
      return [val];
    })

    .fn('_polyGauss', ['u32', 'u32'], 'void', (f, slot, logn) => {
      const { u32, i32 } = f.types;
      const n = u32.shl(u32.const(1), logn);
      const nm1 = u32.sub(n, u32.const(1));
      const dst8 = f.memory.sPolys.as8();
      const base = u32.shl(slot, 10); // slot * 1024
      whileLoop(
        f,
        [u32.const(0), i32.const(0)],
        (u) => u32.lt(u, n),
        (u, mod2) => {
          const isLast = u32.eq(u, nm1);
          const [, sVal] = whileLoop(
            f,
            [u32.const(0), i32.const(0)],
            (ok) => u32.eqz(ok),
            () => {
              const [s] = f.functions._gaussSingle.call(logn);
              const inRange = i32.and(i32.ge(s, i32.const(-127)), i32.le(s, i32.const(127)));
              const parityOk = u32.or(
                u32.eqz(isLast),
                u32.from('i32', i32.ne(i32.xor(mod2, i32.and(s, i32.const(1))), i32.const(0)))[0]
              );
              const inRangeU = u32.castFrom('i32', inRange);
              return [u32.and(inRangeU, parityOk), s];
            }
          );
          const [sByte] = i32.to('i8', sVal);
          dst8[u32.add(base, u)].write('i8', sByte);
          const mod2Next = i32.select(isLast, mod2, i32.xor(mod2, i32.and(sVal, i32.const(1))));
          return [u32.add(u, u32.const(1)), mod2Next];
        }
      );
    })

    // Sample candidate (f, g, h) in WASM until fgBits, smallSqnorm, bnorm, and computePublic all pass!
    // Returns 1 on success (f in sPolys[0], g in sPolys[1], h in pkOut), 0 if maxTries exceeded.
    .fn('kgSampleCandidate', ['u32', 'u32', 'u32'], ['i32'], (f, logn, fgBits, maxTries) => {
      const { u32, i32, f64, f64x2 } = f.types;
      const n = u32.shl(u32.const(1), logn);
      const hn = u32.shr(n, 1);
      const hnB = u32.shl(hn, 3);
      const lim = i32.shl(i32.const(1), i32.sub(i32.castFrom('u32', fgBits), i32.const(1)));
      const nlim = i32.sub(i32.const(0), lim);
      const sf = f.memory.sPolys[0];
      const sg = f.memory.sPolys[1];
      const fp = f.memory.fPool;
      const fp8 = fp.as8();

      const [, found] = whileLoop(
        f,
        [u32.const(0), i32.const(0)],
        (tries, ok) => u32.and(u32.lt(tries, maxTries), u32.from('i32', i32.eqz(ok))[0]),
        (tries) => {
          f.functions._polyGauss.call(u32.const(0), logn);
          f.functions._polyGauss.call(u32.const(1), logn);

          // Combined fgBits bound check + smallSqnorm(f) + smallSqnorm(g)
          const [, badLim, nf, ngf, ng2, ngg] = whileLoop(
            f,
            [u32.const(0), i32.const(0), u32.const(0), u32.const(0), u32.const(0), u32.const(0)],
            (u, bl) => u32.and(u32.lt(u, n), u32.from('i32', i32.eqz(bl))[0]),
            (u, _bl, sfAcc, ngfAcc, sgAcc, nggAcc) => {
              const [fi] = i32.from('i8', sf[u].get());
              const [gi] = i32.from('i8', sg[u].get());
              const bad = i32.or(
                i32.or(i32.ge(fi, lim), i32.le(fi, nlim)),
                i32.or(i32.ge(gi, lim), i32.le(gi, nlim))
              );
              const fSq = u32.castFrom('i32', i32.mul(fi, fi));
              const gSq = u32.castFrom('i32', i32.mul(gi, gi));
              const nf1 = u32.add(sfAcc, fSq);
              const ng1 = u32.add(sgAcc, gSq);
              return [
                u32.add(u, u32.const(1)),
                bad,
                nf1,
                u32.or(ngfAcc, nf1),
                ng1,
                u32.or(nggAcc, ng1),
              ];
            }
          );
          const normf = u32.or(nf, u32.sub(u32.const(0), u32.shr(ngf, 31)));
          const normg = u32.or(ng2, u32.sub(u32.const(0), u32.shr(ngg, 31)));
          const norm = u32.or(
            u32.add(normf, normg),
            u32.sub(u32.const(0), u32.shr(u32.or(normf, normg), 31))
          );

          const [ok] = f.ifElse(
            u32.and(u32.from('i32', i32.eqz(badLim))[0], u32.lt(norm, u32.const(16823))),
            [i32.const(0)],
            () => {
              // Exact bnorm check using f64x2 SIMD FFT/iFFT
              whileLoop(
                f,
                [u32.const(0)],
                (u) => u32.lt(u, n),
                (u) => {
                  const [fi] = i32.from('i8', sf[u].get());
                  const [gi] = i32.from('i8', sg[u].get());
                  const [fF] = f64.from('i32', fi);
                  const [gF] = f64.from('i32', gi);
                  fp[u32.add(u32.const(FP_B00), u)].set(fF);
                  fp[u32.add(u32.const(FP_B01), u)].set(gF);
                  return [u32.add(u, u32.const(1))];
                }
              );
              f.functions._flatFFT.call(u32.const(FP_B00), logn);
              f.functions._flatFFT.call(u32.const(FP_B01), logn);
              const qV = f64x2.const(Q);
              const oneV = f64x2.const(1.0);
              whileLoop(
                f,
                [u32.const(0)],
                (u) => u32.lt(u, hn),
                (u) => {
                  const o = u32.shl(u, 3);
                  const oIm = u32.add(o, hnB);
                  const r1 = fp8[u32.add(u32.const(FP_B00 * 8), o)].read('f64x2');
                  const i1 = fp8[u32.add(u32.const(FP_B00 * 8), oIm)].read('f64x2');
                  const r2 = fp8[u32.add(u32.const(FP_B01 * 8), o)].read('f64x2');
                  const i2 = fp8[u32.add(u32.const(FP_B01 * 8), oIm)].read('f64x2');
                  const denom = f64x2.add(
                    f64x2.add(f64x2.add(f64x2.mul(r1, r1), f64x2.mul(i1, i1)), f64x2.mul(r2, r2)),
                    f64x2.mul(i2, i2)
                  );
                  const invN = f64x2.div(oneV, denom);
                  fp8[u32.add(u32.const(FP_B00 * 8), o)].write(
                    'f64x2',
                    f64x2.mul(f64x2.mul(r1, qV), invN)
                  );
                  fp8[u32.add(u32.const(FP_B00 * 8), oIm)].write(
                    'f64x2',
                    f64x2.mul(f64x2.mul(f64x2.neg(i1), qV), invN)
                  );
                  fp8[u32.add(u32.const(FP_B01 * 8), o)].write(
                    'f64x2',
                    f64x2.mul(f64x2.mul(r2, qV), invN)
                  );
                  fp8[u32.add(u32.const(FP_B01 * 8), oIm)].write(
                    'f64x2',
                    f64x2.mul(f64x2.mul(f64x2.neg(i2), qV), invN)
                  );
                  return [u32.add(u, u32.const(2))];
                }
              );
              f.functions._flatIFFT.call(u32.const(FP_B00), logn);
              f.functions._flatIFFT.call(u32.const(FP_B01), logn);

              // Exact sequential sum order (reals then imags) matching src/falcon.ts!
              const [, bn1] = whileLoop(
                f,
                [u32.const(0), f64.const(0.0)],
                (u) => u32.lt(u, hn),
                (u, acc) => {
                  const a = fp[u32.add(u32.const(FP_B00), u)].get();
                  const b = fp[u32.add(u32.const(FP_B01), u)].get();
                  return [
                    u32.add(u, u32.const(1)),
                    f64.add(f64.add(acc, f64.mul(a, a)), f64.mul(b, b)),
                  ];
                }
              );
              const [, bnorm] = whileLoop(
                f,
                [u32.const(0), bn1],
                (u) => u32.lt(u, hn),
                (u, acc) => {
                  const idx = u32.add(u, hn);
                  const a = fp[u32.add(u32.const(FP_B00), idx)].get();
                  const b = fp[u32.add(u32.const(FP_B01), idx)].get();
                  return [
                    u32.add(u, u32.const(1)),
                    f64.add(f64.add(acc, f64.mul(a, a)), f64.mul(b, b)),
                  ];
                }
              );
              return f.ifElse(
                f64.lt(bnorm, f64.const(BNORM_MAX)),
                [i32.const(0)],
                () => {
                  const [pubErr] = f.functions._computePublic.call(n);
                  return [i32.eqz(pubErr)];
                },
                () => [i32.const(0)]
              );
            },
            () => [i32.const(0)]
          );
          return [u32.add(tries, u32.const(1)), ok];
        }
      );
      return [found];
    })

    // ---- Keygen reduce() FFT helpers (f64x2 SIMD) ----
    // Expects rt3 in fPool[FP_T0F..+n], rt4 in fPool[FP_T1F..+n]; computes conjugated rt3, rt4 and rt5 in fPool[FP_T2]
    .fn('reduceInit', ['u32'], 'void', (f, logn) => {
      const { u32, f64, f64x2 } = f.types;
      const fp = f.memory.fPool;
      const fp8 = fp.as8();
      const n = u32.shl(u32.const(1), logn);
      const hn = u32.shr(n, 1);
      f.functions._flatFFT.call(u32.const(FP_T0F), logn);
      f.functions._flatFFT.call(u32.const(FP_T1F), logn);
      f.ifElse(
        u32.eq(hn, u32.const(1)),
        [],
        () => {
          const i3 = f64.neg(fp[FP_T0F + 1].get());
          const i4 = f64.neg(fp[FP_T1F + 1].get());
          fp[FP_T0F + 1].set(i3);
          fp[FP_T1F + 1].set(i4);
          const r3 = fp[FP_T0F].get();
          const r4 = fp[FP_T1F].get();
          fp[FP_T2].set(
            f64.div(
              f64.const(1.0),
              f64.add(
                f64.add(f64.add(f64.mul(r3, r3), f64.mul(i3, i3)), f64.mul(r4, r4)),
                f64.mul(i4, i4)
              )
            )
          );
        },
        () => {
          const hnB = u32.shl(hn, 3);
          const oneV = f64x2.const(1.0);
          whileLoop(
            f,
            [u32.const(0)],
            (i) => u32.lt(i, hn),
            (i) => {
              const o = u32.shl(i, 3);
              const oIm = u32.add(o, hnB);
              const r3 = fp8[u32.add(u32.const(FP_T0F * 8), o)].read('f64x2');
              const i3 = f64x2.neg(fp8[u32.add(u32.const(FP_T0F * 8), oIm)].read('f64x2'));
              const r4 = fp8[u32.add(u32.const(FP_T1F * 8), o)].read('f64x2');
              const i4 = f64x2.neg(fp8[u32.add(u32.const(FP_T1F * 8), oIm)].read('f64x2'));
              fp8[u32.add(u32.const(FP_T0F * 8), oIm)].write('f64x2', i3);
              fp8[u32.add(u32.const(FP_T1F * 8), oIm)].write('f64x2', i4);
              const denom = f64x2.add(
                f64x2.add(f64x2.add(f64x2.mul(r3, r3), f64x2.mul(i3, i3)), f64x2.mul(r4, r4)),
                f64x2.mul(i4, i4)
              );
              fp8[u32.add(u32.const(FP_T2 * 8), o)].write('f64x2', f64x2.div(oneV, denom));
              return [u32.add(i, u32.const(2))];
            }
          );
        }
      );
    })

    // Expects Fx in fPool[FP_Z0..+n], Gx in fPool[FP_Z1..+n]; outputs kNum in iPolys[3][0..n-1]; returns maxK or -1 on overflow
    .fn('reduceStep', ['u32', 'f64'], ['i32'], (f, logn, pdc) => {
      const { u32, i32, f64, f64x2 } = f.types;
      const fp = f.memory.fPool;
      const fp8 = fp.as8();
      const kNum = f.memory.iPolys[3];
      const n = u32.shl(u32.const(1), logn);
      const hn = u32.shr(n, 1);

      f.functions._flatFFT.call(u32.const(FP_Z1), logn);
      f.functions._flatFFT.call(u32.const(FP_Z0), logn);

      f.ifElse(
        u32.eq(hn, u32.const(1)),
        [],
        () => {
          const gr = fp[FP_Z1].get();
          const gi = fp[FP_Z1 + 1].get();
          const r4 = fp[FP_T1F].get();
          const i4 = fp[FP_T1F + 1].get();
          const t2r = f64.sub(f64.mul(gr, r4), f64.mul(gi, i4));
          const t2i = f64.add(f64.mul(gr, i4), f64.mul(gi, r4));
          const fr = fp[FP_Z0].get();
          const fi = fp[FP_Z0 + 1].get();
          const r3 = fp[FP_T0F].get();
          const i3 = fp[FP_T0F + 1].get();
          const t1r = f64.sub(f64.mul(fr, r3), f64.mul(fi, i3));
          const t1i = f64.add(f64.mul(fr, i3), f64.mul(fi, r3));
          const invN = fp[FP_T2].get();
          fp[FP_Z1].set(f64.mul(f64.add(t2r, t1r), invN));
          fp[FP_Z1 + 1].set(f64.mul(f64.add(t2i, t1i), invN));
        },
        () => {
          const hnB = u32.shl(hn, 3);
          whileLoop(
            f,
            [u32.const(0)],
            (i) => u32.lt(i, hn),
            (i) => {
              const o = u32.shl(i, 3);
              const oIm = u32.add(o, hnB);
              const gr = fp8[u32.add(u32.const(FP_Z1 * 8), o)].read('f64x2');
              const gi = fp8[u32.add(u32.const(FP_Z1 * 8), oIm)].read('f64x2');
              const r4 = fp8[u32.add(u32.const(FP_T1F * 8), o)].read('f64x2');
              const i4 = fp8[u32.add(u32.const(FP_T1F * 8), oIm)].read('f64x2');
              const t2r = f64x2.sub(f64x2.mul(gr, r4), f64x2.mul(gi, i4));
              const t2i = f64x2.add(f64x2.mul(gr, i4), f64x2.mul(gi, r4));
              const fr = fp8[u32.add(u32.const(FP_Z0 * 8), o)].read('f64x2');
              const fi = fp8[u32.add(u32.const(FP_Z0 * 8), oIm)].read('f64x2');
              const r3 = fp8[u32.add(u32.const(FP_T0F * 8), o)].read('f64x2');
              const i3 = fp8[u32.add(u32.const(FP_T0F * 8), oIm)].read('f64x2');
              const t1r = f64x2.sub(f64x2.mul(fr, r3), f64x2.mul(fi, i3));
              const t1i = f64x2.add(f64x2.mul(fr, i3), f64x2.mul(fi, r3));
              const invN = fp8[u32.add(u32.const(FP_T2 * 8), o)].read('f64x2');
              fp8[u32.add(u32.const(FP_Z1 * 8), o)].write(
                'f64x2',
                f64x2.mul(f64x2.add(t2r, t1r), invN)
              );
              fp8[u32.add(u32.const(FP_Z1 * 8), oIm)].write(
                'f64x2',
                f64x2.mul(f64x2.add(t2i, t1i), invN)
              );
              return [u32.add(i, u32.const(2))];
            }
          );
        }
      );

      f.functions._flatIFFT.call(u32.const(FP_Z1), logn);

      const [, maxK, fail] = whileLoop(
        f,
        [u32.const(0), i32.const(0), i32.const(0)],
        (i, _mk, fl) => u32.and(u32.lt(i, n), u32.from('i32', i32.eqz(fl))[0]),
        (i, mk) => {
          const val = f64.mul(fp[u32.add(u32.const(FP_Z1), i)].get(), pdc);
          const ok = u32.and(
            f64.gt(val, f64.const(-2147483647.0)),
            f64.lt(val, f64.const(2147483647.0))
          );
          return f.ifElse(
            ok,
            [u32.const(0), i32.const(0), i32.const(0)],
            () => {
              const [ki] = f64.to('i32', jsRoundF64(f, val));
              kNum[i].set(ki);
              const aki = i32.select(i32.lt(ki, i32.const(0)), i32.sub(i32.const(0), ki), ki);
              const mkNext = i32.select(i32.gt(aki, mk), aki, mk);
              return [u32.add(i, u32.const(1)), mkNext, i32.const(0)];
            },
            () => [u32.add(i, u32.const(1)), mk, i32.const(1)]
          );
        }
      );
      return [i32.select(fail, i32.const(-1), maxK)];
    })

    // ---- Pure-integer u64 26-bit Montgomery NTT for NTRUSolve (primeIdx: 0=P0, 1=P1) ----
    // Operates on iPolys[slot] as u32[0..n-1] (inputs normal [0, P), outputs normal [0, P)!)
    .fn('_ntt26Fwd', ['u32', 'u32', 'u32'], 'void', (f, slot, n, primeIdx) => {
      const { u32 } = f.types;
      const p8 = f.memory.iPolys.as8();
      const baseB = u32.shl(slot, 12);
      const isP0 = u32.eqz(primeIdx);
      const p = u32.select(isP0, u32.const(NTRU_P0), u32.const(NTRU_P1));
      const pinv = u32.select(isP0, u32.const(NTRU_P0_INV), u32.const(NTRU_P1_INV));
      const z0 = f.memory.ntruZ0;
      const z1 = f.memory.ntruZ1;

      whileLoop(
        f,
        [u32.shr(n, 1), u32.const(1)],
        (len) => u32.ge(len, u32.const(1)),
        (len, kInit) => {
          const step = u32.shl(len, 1);
          const lenB = u32.shl(len, 2);
          const [, kEnd] = whileLoop(
            f,
            [u32.const(0), kInit],
            (start) => u32.lt(start, n),
            (start, kCur) => {
              const z = u32.select(isP0, z0[kCur].get(), z1[kCur].get());
              const end = u32.add(start, len);
              whileLoop(
                f,
                [start],
                (j) => u32.lt(j, end),
                (j) => {
                  const o0 = u32.add(baseB, u32.shl(j, 2));
                  const o1 = u32.add(o0, lenB);
                  const aj = p8[o0].read('u32');
                  const ajl = p8[o1].read('u32');
                  const t = montMul32(f, ajl, z, p, pinv);
                  const sum = u32.add(aj, t);
                  const u = u32.select(u32.ge(sum, p), u32.sub(sum, p), sum);
                  const v = u32.select(u32.ge(aj, t), u32.sub(aj, t), u32.sub(u32.add(aj, p), t));
                  p8[o0].write('u32', u);
                  p8[o1].write('u32', v);
                  return [u32.add(j, u32.const(1))];
                }
              );
              return [u32.add(start, step), u32.add(kCur, u32.const(1))];
            }
          );
          return [u32.shr(len, 1), kEnd];
        }
      );
    })

    // Pointwise mul(aSlot, bSlot) into dstSlot, then inverse NTT26 scaled by invN*R^2 -> normal [0, P)
    .fn(
      '_ntt26MulInv',
      ['u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, dstSlot, aSlot, bSlot, logn, primeIdx) => {
        const { u32 } = f.types;
        const n = u32.shl(u32.const(1), logn);
        const p8 = f.memory.iPolys.as8();
        const dBase = u32.shl(dstSlot, 12);
        const aBase = u32.shl(aSlot, 12);
        const bBase = u32.shl(bSlot, 12);
        const isP0 = u32.eqz(primeIdx);
        const p = u32.select(isP0, u32.const(NTRU_P0), u32.const(NTRU_P1));
        const pinv = u32.select(isP0, u32.const(NTRU_P0_INV), u32.const(NTRU_P1_INV));
        const iz0 = f.memory.ntruIz0;
        const iz1 = f.memory.ntruIz1;

        // Pointwise montMul -> a*b*R^-1
        whileLoop(
          f,
          [u32.const(0)],
          (i) => u32.lt(i, n),
          (i) => {
            const o = u32.shl(i, 2);
            const av = p8[u32.add(aBase, o)].read('u32');
            const bv = p8[u32.add(bBase, o)].read('u32');
            p8[u32.add(dBase, o)].write('u32', montMul32(f, av, bv, p, pinv));
            return [u32.add(i, u32.const(1))];
          }
        );

        // Inverse Gentleman-Sande butterflies
        whileLoop(
          f,
          [u32.const(1)],
          (len) => u32.lt(len, n),
          (len) => {
            const step = u32.shl(len, 1);
            const lenB = u32.shl(len, 2);
            const kStart = u32.div(n, step);
            whileLoop(
              f,
              [u32.const(0), kStart],
              (start) => u32.lt(start, n),
              (start, kCur) => {
                const z = u32.select(isP0, iz0[kCur].get(), iz1[kCur].get());
                const end = u32.add(start, len);
                whileLoop(
                  f,
                  [start],
                  (j) => u32.lt(j, end),
                  (j) => {
                    const o0 = u32.add(dBase, u32.shl(j, 2));
                    const o1 = u32.add(o0, lenB);
                    const aj = p8[o0].read('u32');
                    const ajl = p8[o1].read('u32');
                    const sum = u32.add(aj, ajl);
                    const u = u32.select(u32.ge(sum, p), u32.sub(sum, p), sum);
                    const d = u32.select(
                      u32.ge(aj, ajl),
                      u32.sub(aj, ajl),
                      u32.sub(u32.add(aj, p), ajl)
                    );
                    p8[o0].write('u32', u);
                    p8[o1].write('u32', montMul32(f, d, z, p, pinv));
                    return [u32.add(j, u32.const(1))];
                  }
                );
                return [u32.add(start, step), u32.add(kCur, u32.const(1))];
              }
            );
            return [step];
          }
        );

        // Scale by invN * R^2 mod P -> cancels R^-1 from pointwise mul -> exact normal [0, P)!
        const s = u32.select(isP0, f.memory.ntruInvN0[logn].get(), f.memory.ntruInvN1[logn].get());
        whileLoop(
          f,
          [u32.const(0)],
          (i) => u32.lt(i, n),
          (i) => {
            const o = u32.add(dBase, u32.shl(i, 2));
            p8[o].write('u32', montMul32(f, p8[o].read('u32'), s, p, pinv));
            return [u32.add(i, u32.const(1))];
          }
        );
      }
    )

    // Exported ntt26Fwd (converts signed i32 in iPolys[slot] to [0, P) and runs NTT)
    .fn('ntt26Load', ['u32', 'u32', 'u32'], 'void', (f, slot, n, primeIdx) => {
      const { u32, i32 } = f.types;
      const p8 = f.memory.iPolys.as8();
      const baseB = u32.shl(slot, 12);
      const isP0 = u32.eqz(primeIdx);
      const pI = i32.select(isP0, i32.const(NTRU_P0), i32.const(NTRU_P1));
      whileLoop(
        f,
        [u32.const(0)],
        (i) => u32.lt(i, n),
        (i) => {
          const o = u32.add(baseB, u32.shl(i, 2));
          const r = i32.rem(p8[o].read('i32'), pI);
          const v = i32.select(i32.lt(r, i32.const(0)), i32.add(r, pI), r);
          p8[o].write('i32', v);
          return [u32.add(i, u32.const(1))];
        }
      );
      f.functions._ntt26Fwd.call(slot, n, primeIdx);
    })

    // Exported ntt26MulInv (slot dst = a * b, optional centered conversion to signed i32 when center=1)
    .fn(
      'ntt26MulInv',
      ['u32', 'u32', 'u32', 'u32', 'u32', 'u32'],
      'void',
      (f, dstSlot, aSlot, bSlot, logn, primeIdx, center) => {
        const { u32, i32 } = f.types;
        f.functions._ntt26MulInv.call(dstSlot, aSlot, bSlot, logn, primeIdx);
        f.ifElse(
          u32.ne(center, u32.const(0)),
          [],
          () => {
            const n = u32.shl(u32.const(1), logn);
            const p8 = f.memory.iPolys.as8();
            const dBase = u32.shl(dstSlot, 12);
            whileLoop(
              f,
              [u32.const(0)],
              (i) => u32.lt(i, n),
              (i) => {
                const o = u32.add(dBase, u32.shl(i, 2));
                const v = p8[o].read('i32');
                const c = i32.select(
                  i32.gt(v, i32.const(NTRU_P0_HALF)),
                  i32.sub(v, i32.const(NTRU_P0)),
                  v
                );
                p8[o].write('i32', c);
                return [u32.add(i, u32.const(1))];
              }
            );
          },
          () => {}
        );
      }
    )

    // Exported 2-prime CRT combine: iPolys[slot0] (mod P0) & iPolys[slot1] (mod P1) -> fPool[fpOutOff..+n] (exact signed f64!)
    .fn('ntt26CRT', ['u32', 'u32', 'u32', 'u32'], 'void', (f, slot0, slot1, fpOutOff, n) => {
      const { u32, u64, i64, f64 } = f.types;
      const p8 = f.memory.iPolys.as8();
      const b0 = u32.shl(slot0, 12);
      const b1 = u32.shl(slot1, 12);
      const fp = f.memory.fPool;
      const p1U = u32.const(NTRU_P1);
      const p0_64 = u64.const(BigInt(NTRU_P0));
      const p1_64 = u64.const(BigInt(NTRU_P1));
      const inv64 = u64.const(BigInt(NTRU_P0_INV_P1));
      const p01 = u64.const(BigInt(NTRU_P01));
      const p01Half = u64.const(BigInt(NTRU_P01_HALF));
      whileLoop(
        f,
        [u32.const(0)],
        (i) => u32.lt(i, n),
        (i) => {
          const o = u32.shl(i, 2);
          const x0 = p8[u32.add(b0, o)].read('u32');
          const x1 = p8[u32.add(b1, o)].read('u32');
          const x0ModP1 = u32.rem(x0, p1U);
          const d = u32.select(
            u32.ge(x1, x0ModP1),
            u32.sub(x1, x0ModP1),
            u32.sub(u32.add(x1, p1U), x0ModP1)
          );
          const [d64] = u64.from('u32', d);
          const k = u64.rem(u64.mul(d64, inv64), p1_64);
          const [x0_64] = u64.from('u32', x0);
          const v = u64.add(x0_64, u64.mul(k, p0_64));
          const vSigned = i64.castFrom('u64', u64.select(u64.gt(v, p01Half), u64.sub(v, p01), v));
          const [vF] = f64.from('i64', vSigned);
          fp[u32.add(fpOutOff, i)].set(vF);
          return [u32.add(i, u32.const(1))];
        }
      );
    })

    // ---- Wipe ALL working & I/O memory (never wipes RO tables) ----
    .fn('wipe', [], 'void', (f) => {
      f.memory.kState.as8().zero();
      f.memory.kRatePos.as8().zero();
      f.memory.ioBuf.as8().zero();
      f.memory.nonce.as8().zero();
      f.memory.iPolys.as8().zero();
      f.memory.sPolys.as8().zero();
      f.memory.s2Out.as8().zero();
      f.memory.hmBuf.as8().zero();
      f.memory.pkOut.as8().zero();
      f.memory.fPool.as8().zero();
      f.memory.prngSeed.as8().zero();
      f.memory.prngBuf.as8().zero();
      f.memory.prngState.as8().zero();
      f.memory.kgShake.as8().zero();
      f.memory.kgRngBuf.as8().zero();
      f.memory.kgRngPos.as8().zero();
    });

  return mod;
}
