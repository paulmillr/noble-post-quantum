import { ecb } from '@noble/ciphers/aes.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { makeRng } from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepStrictEqual as notEql, throws } from 'node:assert';
import { readFileSync } from 'node:fs';
import { join as pjoin } from 'node:path';
import { __tests, hqc1, hqc3, hqc5, PARAMS } from '../src/hqc.ts';
import { randomBytes } from '../src/utils.ts';
import { __dirname } from './util.ts';

const SLOW = ['1', 'true'].includes(process.env.SLOW_TESTS);

const {
  newSponge,
  cleanSponge,
  xofInit,
  gfMul,
  gfMul4x1,
  gfInverse,
  buildFftTables,
  fftPow2OddDIF,
  fftPow2EvenDIF,
  fftPow2OddDIT,
  fftPow2EvenDIT,
  outerDifRadix3,
  outerDifRadix5,
  combineDitRadix3,
  combineDitRadix5,
  unpackShift7,
  unpackShift8,
  fftForward,
  fftMulInverseReduce,
  barrettReduce,
  bytesToU32,
  u32ToBytes,
  sampleVect,
  sampleFixedWeight1,
  sampleFixedWeight2,
  rmEncode,
  rmDecode,
  buildRSTables,
  rsEncode,
  rsComputeSyndromes,
  rsComputeSigma,
  rsEvalPolyAll,
  gfBatchInverse,
  rsDecode,
  selectKey,
} = __tests;

// Reference GF(2^8) multiplication modulo 0x11B.
function refGfMul(a: number, b: number): number {
  let prod = 0;
  for (let i = 0; i < 8; i++) if ((b >>> i) & 1) prod ^= a << i;
  for (let bit = 15; bit >= 8; bit--) if (prod & (1 << bit)) prod ^= 0x11b << (bit - 8);
  return prod & 0xff;
}

function refGfPow(a: number, exp: number): number {
  let res = 1;
  let base = a;
  let e = exp;
  while (e > 0) {
    if (e & 1) res = refGfMul(res, base);
    e >>>= 1;
    if (e > 0) base = refGfMul(base, base);
  }
  return res;
}

// Reference BigInt polynomial multiplication modulo (X^N - 1) over GF(2)[X].
// Note: includes all bits present in `b` (including any non-zero padding bits in final byte)
// to match C reference memcpy(s, ek + 32, VEC_N_SIZE_BYTES) behavior.
function u32ToBigInt(arr: Uint32Array): bigint {
  let v = 0n;
  for (let i = arr.length - 1; i >= 0; i--) v = (v << 32n) | BigInt(arr[i] >>> 0);
  return v;
}
function bigIntToU32(v: bigint, len: number): Uint32Array {
  const out = new Uint32Array(len);
  let x = v;
  for (let i = 0; i < len; i++) {
    out[i] = Number(x & 0xffffffffn);
    x >>= 32n;
  }
  return out;
}
function refVectMulBigInt(a: Uint32Array, b: Uint32Array, N: number): Uint32Array {
  const av = u32ToBigInt(a);
  const bv = u32ToBigInt(b);
  let prod = 0n;
  const totalBits = a.length * 32;
  for (let i = 0; i < totalBits; i++) if ((av >> BigInt(i)) & 1n) prod ^= bv << BigInt(i);
  const mask = (1n << BigInt(N)) - 1n;
  const reduced = ((prod & mask) ^ (prod >> BigInt(N))) & mask;
  return bigIntToU32(reduced, a.length);
}

// NIST AES-256-CTR-DRBG matching tmp/hqc/lib/nist-rng/rng.c for official KAT replay.
function makeNistDrbg(seed48: Uint8Array): (len: number) => Uint8Array {
  const Key = new Uint8Array(32);
  const V = new Uint8Array(16);
  const aes256Ecb = (key: Uint8Array, block: Uint8Array) =>
    ecb(key, { disablePadding: true }).encrypt(block);
  const incV = () => {
    for (let j = 15; j >= 0; j--) {
      if (V[j] === 0xff) V[j] = 0;
      else {
        V[j]++;
        break;
      }
    }
  };
  const update = (provided: Uint8Array | null) => {
    const temp = new Uint8Array(48);
    for (let i = 0; i < 3; i++) {
      incV();
      temp.set(aes256Ecb(Key, V), 16 * i);
    }
    if (provided) for (let i = 0; i < 48; i++) temp[i] ^= provided[i];
    Key.set(temp.subarray(0, 32));
    V.set(temp.subarray(32, 48));
  };
  update(seed48);
  return (xlen: number) => {
    const out = new Uint8Array(xlen);
    let pos = 0;
    let rem = xlen;
    while (rem > 0) {
      incV();
      const blk = aes256Ecb(Key, V);
      const take = Math.min(16, rem);
      out.set(blk.subarray(0, take), pos);
      pos += take;
      rem -= take;
    }
    update(null);
    return out;
  };
}

function popcountU32(v: Uint32Array): number {
  let wt = 0;
  for (let i = 0; i < v.length; i++) {
    let x = v[i] >>> 0;
    while (x) {
      x &= x - 1;
      wt++;
    }
  }
  return wt;
}

const HQC_VARIANTS = [
  {
    name: 'hqc-1',
    kem: hqc1,
    param: PARAMS[1],
    fft: {
      L: 12288,
      rad: 3,
      shift: 7,
      dif: fftPow2OddDIF,
      outerDif: outerDifRadix3,
      dit: fftPow2OddDIT,
      combineDit: combineDitRadix3,
      unpack: unpackShift7,
    },
  },
  {
    name: 'hqc-3',
    kem: hqc3,
    param: PARAMS[3],
    fft: {
      L: 24576,
      rad: 3,
      shift: 7,
      dif: fftPow2EvenDIF,
      outerDif: outerDifRadix3,
      dit: fftPow2EvenDIT,
      combineDit: combineDitRadix3,
      unpack: unpackShift7,
    },
  },
  {
    name: 'hqc-5',
    kem: hqc5,
    param: PARAMS[5],
    fft: {
      L: 40960,
      rad: 5,
      shift: 8,
      dif: fftPow2EvenDIF,
      outerDif: outerDifRadix5,
      dit: fftPow2EvenDIT,
      combineDit: combineDitRadix5,
      unpack: unpackShift8,
    },
  },
] as const;

describe('HQC', () => {
  describe('GF(2^8) arithmetic', () => {
    it('gfMul & gfMul4x1: exhaustive scalar + random 4-way SWAR', () => {
      for (let a = 0; a < 256; a++) {
        for (let b = 0; b < 256; b++) {
          const got = gfMul(a, b);
          const want = refGfMul(a, b);
          if (got !== want) throw new Error(`gfMul(${a}, ${b}) = ${got}, expected ${want}`);
        }
      }
      const rnd = makeRng('hqc gfMul4x1');
      for (let t = 0; t < 2000; t++) {
        const a0 = Math.floor(rnd() * 256);
        const a1 = Math.floor(rnd() * 256);
        const a2 = Math.floor(rnd() * 256);
        const a3 = Math.floor(rnd() * 256);
        const y = Math.floor(rnd() * 256);
        const res = gfMul4x1(a0 | (a1 << 8) | (a2 << 16) | (a3 << 24), y);
        eql(res & 0xff, refGfMul(a0, y));
        eql((res >>> 8) & 0xff, refGfMul(a1, y));
        eql((res >>> 16) & 0xff, refGfMul(a2, y));
        eql(res >>> 24, refGfMul(a3, y));
      }
    });

    it('gfInverse & gfBatchInverse: exhaustive over all 256 elements', () => {
      eql(gfInverse(0), 0);
      for (let a = 1; a < 256; a++) {
        const inv = gfInverse(a);
        eql(inv, refGfPow(a, 254));
        eql(gfMul(a, inv), 1);
      }
      const vals = Uint8Array.from([0, 1, 2, 3, 0, 127, 128, 255, 0, 42]);
      const invs = new Uint8Array(vals.length);
      gfBatchInverse(invs, vals, vals.length);
      for (let i = 0; i < vals.length; i++) {
        if (vals[i] !== 0) eql(invs[i], gfInverse(vals[i]));
      }
    });

    it('RS generator polynomials match HQC v5.1 specification', () => {
      const expected = {
        1: [
          74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87,
          113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
        ],
        3: [
          56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11, 231,
          1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1,
        ],
        5: [
          35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82,
          164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5,
          142, 213, 238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1,
        ],
      };
      for (const id of [1, 3, 5] as const) {
        const p = PARAMS[id];
        eql(Array.from(buildRSTables(p.N1, p.K, p.T).genPoly), expected[id]);
      }
    });
  });

  describe('Mixed-Radix Real-FFT GF(2)[X] / (X^N - 1) multiplication', () => {
    it('FFT multiplication matches BigInt on random and adversarial inputs with tiny rounding error', () => {
      const rnd = makeRng('hqc fftMul');
      for (const { name, param, fft } of HQC_VARIANTS) {
        const { N, OMEGA_R } = param;
        const nBytes = (N + 7) >>> 3;
        const nWords32 = (N + 31) >>> 5;
        const rem32 = N & 31;
        const invRem32 = 32 - rem32;
        const topMask32 = (1 << rem32) - 1;
        const tbl = buildFftTables(fft.L, fft.rad, nBytes);
        const C = tbl.C;
        const slab = new Float64Array(6 * C);
        const slabI32 = new Int32Array(slab.buffer);
        const aRe = slab.subarray(0, C);
        const aIm = slab.subarray(C, 2 * C);
        const bRe = slab.subarray(2 * C, 3 * C);
        const bIm = slab.subarray(3 * C, 4 * C);
        const bReI32 = slabI32.subarray(4 * C, 6 * C);
        const bImI32 = slabI32.subarray(6 * C, 8 * C);
        const tRe = slab.subarray(4 * C, 5 * C);
        const tIm = slab.subarray(5 * C, 6 * C);
        const prod32 = new Uint32Array(2 * nWords32 + 2);
        const out32 = new Uint32Array(nWords32);

        // Measure the inverse before rounding, then run the production path on the
        // original scratch buffers so every case also checks the packed product.
        const checkInverse = (
          re: Float64Array,
          im: Float64Array,
          tmpRe: Float64Array,
          tmpIm: Float64Array,
          ...args: any[]
        ) => {
          const { P, twP, twOuter, M } = tbl;
          fft.combineDit(re, im, tmpRe.slice(), tmpIm.slice(), P, twP, twOuter, fft.dit, 0);
          let maxErr = 0;
          for (let k = 0; k < M; k++) {
            maxErr = Math.max(
              maxErr,
              Math.abs(re[k] - Math.round(re[k])),
              Math.abs(im[k] - Math.round(im[k]))
            );
          }
          if (!(maxErr < 0.01))
            throw new Error(`${name} FFT max rounding error ${maxErr} exceeded test tolerance`);
          fft.combineDit(re, im, tmpRe, tmpIm, ...args);
        };

        const runCheck = (label: string, a32: Uint32Array, b32: Uint32Array) => {
          fftForward(aRe, aIm, a32, nWords32, fft.shift, tbl, fft.dif, fft.outerDif, tRe, tIm);
          fftForward(bRe, bIm, b32, nWords32, fft.shift, tbl, fft.dif, fft.outerDif, tRe, tIm);
          fftMulInverseReduce(
            out32,
            aRe,
            aIm,
            bRe,
            bIm,
            nWords32,
            rem32,
            invRem32,
            topMask32,
            tbl,
            fft.dit,
            checkInverse,
            fft.unpack,
            tRe,
            tIm,
            bRe,
            bIm,
            bReI32,
            bImI32,
            prod32
          );
          eql(out32, refVectMulBigInt(a32, b32, N), `${name} ${label}`);
        };

        // Clustered support with and without nonzero padding in the last byte.
        const clusteredA = new Uint32Array(nWords32);
        for (let i = 0; i < OMEGA_R; i++) clusteredA[i >>> 5] |= 1 << (i & 31);
        const allOnesBytes = new Uint8Array(nBytes).fill(0xff);
        const unmaskedTopB = new Uint32Array(nWords32);
        bytesToU32(unmaskedTopB, allOnesBytes, nBytes);
        runCheck('clustered_a x unmasked_top_b', clusteredA, unmaskedTopB);

        const maskedAllOnesB = unmaskedTopB.slice();
        maskedAllOnesB[nWords32 - 1] &= topMask32;
        runCheck('clustered_a x all_ones_b', clusteredA, maskedAllOnesB);

        // Put every sparse bit in the highest lane of every other packed triple.
        // On HQC-5 this produces larger rounding errors than contiguous support.
        const spacedA = new Uint32Array(nWords32);
        for (let i = 0; i < OMEGA_R; i++) {
          const pos = 6 * i + 2;
          spacedA[pos >>> 5] |= 1 << (pos & 31);
        }
        runCheck('spaced_a x all_ones_b', spacedA, maskedAllOnesB);

        const altB = new Uint32Array(nWords32).fill(0x55555555);
        altB[nWords32 - 1] &= topMask32;
        runCheck('clustered_a x alternating_b', clusteredA, altB);

        // Random sparse a (exact weight OMEGA_R) x random dense b.
        const trials = SLOW ? 10 : 3;
        for (let trial = 0; trial < trials; trial++) {
          const a32 = new Uint32Array(nWords32);
          const picked = new Set<number>();
          while (picked.size < OMEGA_R) picked.add(Math.floor(rnd() * N));
          for (const pos of picked) a32[pos >>> 5] |= 1 << (pos & 31);
          const bBytes = Uint8Array.from({ length: nBytes }, () => Math.floor(rnd() * 256));
          const b32 = new Uint32Array(nWords32);
          bytesToU32(b32, bBytes, nBytes);
          runCheck(`random[${trial}]`, a32, b32);
        }
      }
    });
  });

  describe('Sampling & Barrett reduction', () => {
    it('barrettReduce matches x % N across boundary and random values', () => {
      const rnd = makeRng('hqc barrett');
      for (const { name, param } of HQC_VARIANTS) {
        const N = param.N;
        const nMu = Math.floor(2 ** 32 / N);
        if (SLOW) {
          for (let x = 0; x < 1 << 24; x++) {
            const got = barrettReduce(x, N, nMu);
            if (got !== x % N) throw new Error(`${name}: barrettReduce(${x}) = ${got}`);
          }
        } else {
          const edges = [0, 1, N - 1, N, N + 1, 2 * N - 1, 2 * N, (1 << 24) - 1];
          for (const x of edges) eql(barrettReduce(x, N, nMu), x % N);
          for (let k = 1; k * N < 1 << 24; k += 13) {
            for (const d of [-1, 0, 1]) {
              const x = k * N + d;
              if (x >= 0 && x < 1 << 24) eql(barrettReduce(x, N, nMu), x % N);
            }
          }
          for (let i = 0; i < 5000; i++) {
            const x = Math.floor(rnd() * (1 << 24));
            eql(barrettReduce(x, N, nMu), x % N);
          }
        }
      }
    });

    it('fixed-weight and uniform vector samplers produce valid weights and masked top bits', () => {
      const sp = newSponge();
      try {
        for (const { name, param } of HQC_VARIANTS) {
          const { N, OMEGA, OMEGA_R } = param;
          const nBytes = (N + 7) >>> 3;
          const nWords32 = (N + 31) >>> 5;
          const maskN = (1 << (N & 7)) - 1;
          const topMask32 = (1 << (N & 31)) - 1;
          const nMu = Math.floor(2 ** 32 / N);
          const rejThreshold = Math.floor(2 ** 24 / N) * N;
          const out = new Uint32Array(nWords32);
          const buf = new Uint8Array(nBytes);
          for (let i = 0; i < 10; i++) {
            const seed = new Uint8Array(32).fill(i + 1);
            xofInit(sp, seed);
            sampleFixedWeight1(sp, out, OMEGA, N, nMu, rejThreshold, nWords32);
            eql(popcountU32(out), OMEGA, `${name} weight1`);
            eql(out[nWords32 - 1] & ~topMask32, 0, `${name} weight1 top bits`);

            xofInit(sp, seed);
            sampleFixedWeight2(sp, out, OMEGA_R, N, nWords32);
            eql(popcountU32(out), OMEGA_R, `${name} weight2`);
            eql(out[nWords32 - 1] & ~topMask32, 0, `${name} weight2 top bits`);

            sampleVect(sp, seed, out, nBytes, maskN, buf);
            eql(out[nWords32 - 1] & ~topMask32, 0, `${name} sampleVect top bits`);
          }
        }
      } finally {
        cleanSponge(sp);
      }
    });
  });

  describe('Reed-Muller RM(1, 7) and Reed-Solomon codes', () => {
    it('RM(1, 7): all 256 symbols round-trip and correct errors up to (64*mult - 1)/2', () => {
      const rnd = makeRng('hqc rm');
      for (const mult of [3, 5]) {
        const msg = Uint8Array.from({ length: 256 }, (_, i) => i);
        const cdw = new Uint32Array(256 * mult * 4);
        const dec = new Uint8Array(256);
        rmEncode(cdw, msg, 256, mult);
        rmDecode(dec, cdw, 256, mult);
        eql(dec, msg, `RM mult=${mult} clean round-trip`);

        // Flip maxErr distinct bits in each of 16 symbols.
        const maxErr = (64 * mult - 1) >>> 1;
        const nBits = 128 * mult;
        const sampleMsg = Uint8Array.from({ length: 16 }, () => Math.floor(rnd() * 256));
        const sampleCdw = new Uint32Array(16 * mult * 4);
        const sampleDec = new Uint8Array(16);
        rmEncode(sampleCdw, sampleMsg, 16, mult);
        for (let i = 0; i < 16; i++) {
          const picked = new Set<number>();
          while (picked.size < maxErr) picked.add(Math.floor(rnd() * nBits));
          const base = i * mult * 4;
          for (const bitPos of picked) sampleCdw[base + (bitPos >>> 5)] ^= 1 << (bitPos & 31);
        }
        rmDecode(sampleDec, sampleCdw, 16, mult);
        eql(sampleDec, sampleMsg, `RM mult=${mult} corrects ${maxErr} bit flips`);
      }
    });

    it('Reed-Solomon: official HQC v5.1.1 test vectors (all 8 scenarios)', () => {
      const rsVectors = JSON.parse(
        readFileSync(pjoin(__dirname, 'vectors/hqc/rs.json'), 'utf8')
      ) as Record<string, any[]>;
      for (const { name, param } of HQC_VARIANTS) {
        const { N1, K, T } = param;
        const tables = buildRSTables(N1, K, T);
        const vecs = rsVectors[name];
        for (let idx = 0; idx < vecs.length; idx++) {
          const v = vecs[idx];
          const msg = hexToBytes(v.message);
          const cw = new Uint8Array(N1);
          rsEncode(cw, msg, N1, K, tables.genPoly);
          eql(bytesToHex(cw), v.codeword, `${name} RS[${idx}] ${v.scenario} encode`);

          const corrupted = hexToBytes(v.corrupted);
          const syn = new Uint8Array(2 * T);
          rsComputeSyndromes(syn, corrupted, N1, 2 * T, tables.alphaPacked);
          eql(bytesToHex(syn), v.syndromes, `${name} RS[${idx}] ${v.scenario} syndromes`);

          const sig = new Uint8Array(T + 1);
          rsComputeSigma(sig, syn, T);
          eql(bytesToHex(sig), v.sigma, `${name} RS[${idx}] ${v.scenario} sigma`);

          const evals = new Uint8Array(K);
          rsEvalPolyAll(evals, sig, tables.evalAlphaPacked, K, T);
          const errPos = Uint8Array.from(evals, (val) => (val === 0 ? 1 : 0));
          eql(bytesToHex(errPos), v.errorPositions, `${name} RS[${idx}] ${v.scenario} errPos`);

          const dec = new Uint8Array(K);
          rsDecode(dec, corrupted, N1, K, T, tables);
          eql(bytesToHex(dec), v.decoded, `${name} RS[${idx}] ${v.scenario} decode`);
        }
      }
    });
  });

  describe('Official NIST KATs (HQC v5.1.1)', () => {
    it('PQCkemKAT_32 vectors for HQC-1, HQC-3, HQC-5', () => {
      const katVectors = JSON.parse(
        readFileSync(pjoin(__dirname, 'vectors/hqc/kat.json'), 'utf8')
      ) as Record<string, any[]>;
      const limit = SLOW ? 100 : 10;
      for (const { name, kem, param } of HQC_VARIANTS) {
        const list = katVectors[name].slice(0, limit);
        for (const v of list) {
          const drbg = makeNistDrbg(hexToBytes(v.seed));
          const seedKem = drbg(32);
          const keys = kem.keygen(seedKem);
          eql(bytesToHex(keys.secretKey), v.sk, `${name} #${v.count} sk`);
          eql(bytesToHex(sha256(keys.publicKey)), v.pkSha256, `${name} #${v.count} pk sha256`);
          if (v.pk) eql(bytesToHex(keys.publicKey), v.pk, `${name} #${v.count} pk full`);
          eql(kem.getPublicKey(keys.secretKey), keys.publicKey, `${name} #${v.count} getPublicKey`);

          const m = drbg(param.K);
          const salt = drbg(16);
          const enc = kem.encapsulate(keys.publicKey, concatBytes(m, salt));
          eql(bytesToHex(sha256(enc.cipherText)), v.ctSha256, `${name} #${v.count} ct sha256`);
          if (v.ct) eql(bytesToHex(enc.cipherText), v.ct, `${name} #${v.count} ct full`);
          eql(bytesToHex(enc.sharedSecret), v.ss, `${name} #${v.count} ss`);

          const dec = kem.decapsulate(enc.cipherText, keys.secretKey);
          eql(bytesToHex(dec), v.ss, `${name} #${v.count} decaps`);
        }
      }
    });
  });

  describe('KEM properties & edge cases', () => {
    it('implicit rejection equals J(H(ek) || sigma || ct) for u, v, salt, and padding-bit corruption', () => {
      for (const { name, kem, param } of HQC_VARIANTS) {
        const seed = randomBytes(32);
        const { publicKey, secretKey } = kem.keygen(seed);
        const { cipherText, sharedSecret } = kem.encapsulate(publicKey);
        eql(kem.decapsulate(cipherText, secretKey), sharedSecret);

        // Independently derive H(ek) and sigma from seed_kem.
        const kemXof = shake256.create({}).update(seed).update(Uint8Array.of(param.K));
        kemXof.xof(32); // seed_pke
        const sigma = kemXof.xof(param.K);
        const hEk = sha3_256.create().update(publicKey).update(Uint8Array.of(1)).digest();

        const nBytes = (param.N + 7) >>> 3;
        const n1n2Bytes = param.N1N2 >>> 3;
        const mutations: [string, (ct: Uint8Array) => void][] = [
          ['u bit 0', (ct) => (ct[0] ^= 1)],
          ['u unused top padding bit', (ct) => (ct[nBytes - 1] ^= 0x80)],
          ['v bit 0', (ct) => (ct[nBytes] ^= 1)],
          ['salt bit 0', (ct) => (ct[nBytes + n1n2Bytes] ^= 1)],
          [
            'u & salt',
            (ct) => {
              ct[1] ^= 0x04;
              ct[ct.length - 1] ^= 0x01;
            },
          ],
        ];
        for (const [label, mutate] of mutations) {
          const bad = cipherText.slice();
          mutate(bad);
          const rej = kem.decapsulate(bad, secretKey);
          notEql(rej, sharedSecret, `${name} (${label}): must differ`);
          const wantRej = sha3_256
            .create()
            .update(hEk)
            .update(sigma)
            .update(bad)
            .update(Uint8Array.of(3))
            .digest();
          eql(rej, wantRej, `${name} (${label}): exact J(H(ek) || sigma || ct)`);
          // Deterministic on repeat
          eql(kem.decapsulate(bad, secretKey), rej);
        }

        // Corrupted secret key yields deterministic rejection distinct from valid ss
        const badSk = secretKey.slice();
        badSk[0] ^= 1;
        const rejSk = kem.decapsulate(cipherText, badSk);
        notEql(rejSk, sharedSecret, `${name}: corrupted sk must differ`);
        eql(kem.decapsulate(cipherText, badSk), rejSk);
      }
    });

    it('cross-parameter domain separation: same seed yields unrelated seed_ek', () => {
      const seed = new Uint8Array(32).fill(0x42);
      const pk1 = hqc1.keygen(seed).publicKey.subarray(0, 32);
      const pk3 = hqc3.keygen(seed).publicKey.subarray(0, 32);
      const pk5 = hqc5.keygen(seed).publicKey.subarray(0, 32);
      notEql(pk1, pk3);
      notEql(pk1, pk5);
      notEql(pk3, pk5);
    });

    it('input validation rejects wrong lengths and non-byte inputs', () => {
      for (const { kem } of HQC_VARIANTS) {
        const { publicKey, secretKey } = kem.keygen();
        const { cipherText } = kem.encapsulate(publicKey);
        throws(() => kem.keygen(new Uint8Array(31)));
        throws(() => kem.keygen(new Uint8Array(33)));
        throws(() => kem.keygen('bad' as any), TypeError);
        throws(() => kem.getPublicKey(new Uint8Array(31)));
        throws(() => kem.getPublicKey(undefined as any), TypeError);
        throws(() => kem.encapsulate(publicKey.subarray(0, publicKey.length - 1)));
        throws(() => kem.encapsulate(publicKey, new Uint8Array(kem.lengths.msgRand! - 1)));
        throws(() => kem.encapsulate(publicKey, new Uint8Array(kem.lengths.msgRand! + 1)));
        throws(
          () => kem.decapsulate(cipherText.subarray(0, cipherText.length - 1), secretKey),
          RangeError
        );
        throws(() => kem.decapsulate(cipherText, new Uint8Array(31)), RangeError);
      }
    });

    it('selectKey & byte conversions', () => {
      const a = new Uint8Array([1, 2, 3]);
      const b = new Uint8Array([1, 2, 3]);
      const c = new Uint8Array([1, 2, 4]);
      const k1 = new Uint8Array(32).fill(0xaa);
      const k2 = new Uint8Array(32).fill(0x55);
      eql(selectKey(a, b, k1, k2), k1);
      eql(selectKey(a, c, k1, k2), k2);

      // All tail-byte lengths round-trip cleanly through u32 helpers
      for (const len of [1, 2, 3, 4, 5, 2209, 4482, 7205]) {
        const src = randomBytes(len);
        const words = new Uint32Array((len + 3) >>> 2);
        const dst = new Uint8Array(len);
        bytesToU32(words, src, len);
        u32ToBytes(dst, 0, words, len);
        eql(dst, src);
      }
    });
  });
});

should.runWhen(import.meta.url);
