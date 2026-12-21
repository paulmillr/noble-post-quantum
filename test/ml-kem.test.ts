/**
 * ML-KEM arithmetic-seam and differential tests.
 *
 * The optimized code in src/ml-kem.ts reduces lazily with 16-bit Montgomery arithmetic inside
 * NTT/INTT, accumulates K <= 4 base-multiplications before a 2-step int32 Barrett reduction, and
 * uses branchless Barrett canonicalization and fused Compress/Decompress bit-packers.
 *
 * These tests work at three levels, mirroring test/ml-dsa.test.ts:
 * - seams: every lazy consumer (`barrettCanon`, `barrettLarge`, `canonModQ`, fused packers,
 *   `cbd2`/`cbd3`, `sampleNTT`, `selectKey`) is swept over the full domain its producer can emit
 *   and compared against plain FIPS 203 definitions.
 * - kernels: `nttForward`, `nttInverse`, `baseMulAccum`, `baseMulAccumG`, and `baseMulDotG` are
 *   checked on extremal inputs against textbook NTT / BigInt arithmetic and their documented
 *   bounds (test/misc/unrolled-mlkem.js also proves the NTT/INTT intervals statically).
 * - whole algorithm: byte-for-byte comparison with the pre-optimization implementation kept in
 *   test/misc/reference-mlkem.ts across keygen, encapsulate, decapsulate (valid and implicit
 *   reject), and prepared keys.
 */
import { shake128 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { makeRng } from '@paulmillr/jsbt/random.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { genCrystals } from '../src/_crystals.ts';
import { __tests, ml_kem1024, ml_kem512, ml_kem768 } from '../src/ml-kem.ts';
import { equalBytes, randomBytes } from '../src/utils.ts';
import * as reference from './misc/reference-mlkem.ts';

const SLOW = ['1', 'true'].includes(process.env.SLOW_TESTS);

const {
  nttForward,
  nttInverse,
  baseMulAccum,
  precomputeBaseMulG,
  baseMulAccumG,
  baseMulDotG,
  reducePolyForINTT,
  barrettCanon,
  barrettLarge,
  canonModQ,
  pack12,
  unpack12,
  unpack12Checked,
  compressPack1,
  unpackDecompress1,
  compressPack4,
  unpackDecompress4,
  compressPack5,
  unpackDecompress5,
  compressPack10,
  unpackDecompress10,
  compressPack11,
  unpackDecompress11,
  newSponge,
  cleanSponge,
  sampleNTT,
  cbd2,
  cbd3,
  selectKey,
} = __tests;

const N = 256;
const Q = 3329;
const Q_HALF = (Q - 1) >> 1; // 1664
const ROOT_OF_UNITY = 17;
const F = 3303;

const mod = (a: number, m: number = Q): number => ((a % m) + m) % m;
const centered = (rp: number): number => (rp > Q_HALF ? rp - Q : rp);

// Exact BigInt FIPS 203 Compress_d / Decompress_d (Definitions 4.7 & 4.8).
const refCompress = (x: number, d: number): number =>
  Number((((BigInt(x) << BigInt(d + 1)) + BigInt(Q)) / BigInt(2 * Q)) & ((1n << BigInt(d)) - 1n));
const refDecompress = (y: number, d: number): number =>
  Number(((BigInt(y) * BigInt(Q) + (1n << BigInt(d - 1))) >> BigInt(d)) % BigInt(Q));

// Exact bit-by-bit FIPS 203 ByteEncode_d / ByteDecode_d.
const refByteEncode = (poly: Int32Array, d: number): Uint8Array => {
  const out = new Uint8Array((N * d) / 8);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    const v = poly[i];
    for (let b = 0; b < d; b++, bitPos++) {
      if ((v >>> b) & 1) out[bitPos >> 3] |= 1 << (bitPos & 7);
    }
  }
  return out;
};
const refByteDecode = (bytes: Uint8Array, d: number): Int32Array => {
  const out = new Int32Array(N);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    let v = 0;
    for (let b = 0; b < d; b++, bitPos++) {
      if ((bytes[bitPos >> 3] >>> (bitPos & 7)) & 1) v |= 1 << b;
    }
    out[i] = d === 12 ? v % Q : v;
  }
  return out;
};

// Exact FIPS 203 Algorithm 8 SamplePolyCBD_eta.
const refCBD = (buf: Uint8Array, eta: number): Int32Array => {
  const out = new Int32Array(N);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    let a = 0;
    let b = 0;
    for (let j = 0; j < eta; j++, bitPos++) a += (buf[bitPos >> 3] >>> (bitPos & 7)) & 1;
    for (let j = 0; j < eta; j++, bitPos++) b += (buf[bitPos >> 3] >>> (bitPos & 7)) & 1;
    out[i] = a - b;
  }
  return out;
};

// Exact FIPS 203 Algorithm 7 SampleNTT from SHAKE128(rho || x || y).
const refSampleNTT = (rho: Uint8Array, x: number, y: number): Int32Array => {
  const out = new Int32Array(N);
  const h = shake128.create({}).update(rho).update(Uint8Array.of(x, y));
  const blk = new Uint8Array(168);
  let j = 0;
  while (j < N) {
    h.xofInto(blk);
    for (let i = 0; i < 168 && j < N; i += 3) {
      const d1 = blk[i] | ((blk[i + 1] & 0x0f) << 8);
      const d2 = (blk[i + 1] >> 4) | (blk[i + 2] << 4);
      if (d1 < Q) out[j++] = d1;
      if (j < N && d2 < Q) out[j++] = d2;
    }
  }
  return out;
};

// Textbook FIPS 203 Algorithm 11 MultiplyNTTs using BigInt to avoid any int32 assumptions.
const textbook = genCrystals({
  N,
  Q,
  F,
  ROOT_OF_UNITY,
  newPoly: (n: number) => new Uint16Array(n),
  brvBits: 7,
  isKyber: true,
});
const refBaseMulAdd = (acc: Int32Array, a: Int32Array, b: Int32Array): void => {
  for (let i = 0; i < 128; i++) {
    let g = BigInt(textbook.nttZetas[64 + (i >> 1)]);
    if (i & 1) g = -g;
    const a0 = BigInt(a[2 * i]);
    const a1 = BigInt(a[2 * i + 1]);
    const b0 = BigInt(b[2 * i]);
    const b1 = BigInt(b[2 * i + 1]);
    const c0 = (a0 * b0 + a1 * b1 * g) % BigInt(Q);
    const c1 = (a0 * b1 + a1 * b0) % BigInt(Q);
    acc[2 * i] = mod(acc[2 * i] + Number(c0));
    acc[2 * i + 1] = mod(acc[2 * i + 1] + Number(c1));
  }
};

function edgePolys(max: number, label: string): Int32Array[] {
  const rnd = makeRng(`ml-kem ${label}`);
  const int = (lo: number, hi: number) => lo + Math.floor(rnd() * (hi - lo + 1));
  const out: Int32Array[] = [];
  for (const c of [0, 1, -1, max, -max, max - 1, 1 - max]) out.push(new Int32Array(N).fill(c));
  out.push(Int32Array.from({ length: N }, (_, i) => (i & 1 ? -max : max)));
  out.push(Int32Array.from({ length: N }, (_, i) => (i & 1 ? max : -max)));
  for (const i of [0, 1, 127, 128, 255]) {
    for (const c of [max, -max]) {
      const p = new Int32Array(N);
      p[i] = c;
      out.push(p);
    }
  }
  const random = SLOW ? 2000 : 100;
  for (let r = 0; r < random; r++) {
    out.push(Int32Array.from({ length: N }, () => (rnd() < 0.5 ? max : -max)));
    out.push(Int32Array.from({ length: N }, () => int(-max, max)));
  }
  return out;
}
const maxAbs = (p: Int32Array): number => p.reduce((acc, v) => Math.max(acc, Math.abs(v)), 0);
const canon = (p: Int32Array) => Uint16Array.from(p, (v) => mod(v));

const KEMS = {
  ml_kem512: { fast: ml_kem512, ref: reference.ml_kem512 },
  ml_kem768: { fast: ml_kem768, ref: reference.ml_kem768 },
  ml_kem1024: { fast: ml_kem1024, ref: reference.ml_kem1024 },
};
type KEMName = keyof typeof KEMS;

describe('ML-KEM', () => {
  describe('lazy-arithmetic seams', () => {
    it('barrettCanon: exhaustive over [-75000, 75000] (documented [-50000, 50000] + slack)', () => {
      for (let v = -75000; v <= 75000; v++) {
        const got = barrettCanon(v);
        const want = mod(v);
        if (got !== want) throw new Error(`barrettCanon(${v}) = ${got}, expected ${want}`);
      }
    });

    it('barrettLarge & canonModQ: exact across all 2^14 chunks in [-6e8, 6e8]', () => {
      const check = (v: number) => {
        const got = barrettLarge(v);
        const wantC = centered(mod(v));
        if (got !== wantC) throw new Error(`barrettLarge(${v}) = ${got}, expected ${wantC}`);
        const gotU = canonModQ(v);
        const wantU = mod(v);
        if (gotU !== wantU) throw new Error(`canonModQ(${v}) = ${gotU}, expected ${wantU}`);
      };
      // `barrettLarge` shifts by 14 to pick `q1`, so `r1 = v - q1*Q` is linear within each
      // 16384-wide block [h<<14, (h<<14)+16383]. Checking both endpoints of every block covers
      // the global extremum of `|r1|` across the entire 1.2e9 range.
      const hMax = Math.ceil(600_000_000 / 16384) + 1;
      for (let h = -hMax; h <= hMax; h++) {
        const base = h * 16384;
        check(base);
        check(base + 16383);
      }
      // Dense sweep around 0 and around ±6e8, including exact multiples of Q.
      for (let v = -10_000; v <= 10_000; v++) check(v);
      for (let d = -2000; d <= 2000; d++) {
        check(600_000_000 + d);
        check(-600_000_000 + d);
      }
      if (SLOW) {
        for (let v = -600_000_000; v <= 600_000_000; v += 997) check(v);
      }
    });

    it('pack12 / unpack12 / unpack12Checked: all 4096 12-bit values in both lanes', () => {
      // Check every 12-bit value 0..4095 in both even and odd coefficient positions.
      const p = new Int32Array(2 * N);
      const bytes = new Uint8Array(1 + 384 + 1);
      for (let base = 0; base < 4096; base += N) {
        // Test pack12 on canonical values [0, Q - 1].
        p.fill(0x5a5a5a5a);
        for (let i = 0; i < N; i++) p[N + i] = (base + i) % Q;
        bytes.fill(0xa5);
        pack12(bytes, 1, p, N);
        eql([bytes[0], bytes[385]], [0xa5, 0xa5], 'pack12 neighbours untouched');
        eql(bytes.subarray(1, 385), refByteEncode(p.subarray(N), 12));

        // Build raw 12-bit bytes covering `base .. base+255` (including >= Q) in both lanes.
        for (const shift of [0, 1]) {
          const raw = Int32Array.from({ length: N }, (_, i) => (base + i + shift) & 0xfff);
          const enc = refByteEncode(raw, 12);
          const padded = new Uint8Array(2 + 384);
          padded.fill(0x5a);
          padded.set(enc, 1);

          const out = new Int32Array(3 * N).fill(0x5a5a5a5a);
          unpack12(out, N, padded, 1);
          eql([out[N - 1], out[2 * N]], [0x5a5a5a5a, 0x5a5a5a5a], 'unpack12 neighbours untouched');
          eql(out.subarray(N, 2 * N), refByteDecode(enc, 12));

          const hasBad = raw.some((v) => v >= Q);
          if (hasBad) {
            throws(
              () => unpack12Checked(out, N, padded, 1, 'encapsulate'),
              /ML-KEM\.encapsulate: wrong publicKey modulus/
            );
          } else {
            out.fill(0x5a5a5a5a);
            unpack12Checked(out, N, padded, 1, 'encapsulate');
            eql(out.subarray(N, 2 * N), raw);
          }
        }
      }
      // Explicitly verify every single out-of-range value Q..4095 individually in both lanes.
      const single = new Int32Array(N);
      const out = new Int32Array(N);
      for (const lane of [0, 1]) {
        for (let v = Q; v < 4096; v++) {
          single.fill(0);
          single[lane] = v;
          const enc = refByteEncode(single, 12);
          throws(
            () => unpack12Checked(out, 0, enc, 0, 'prepare'),
            /ML-KEM\.prepare: wrong publicKey modulus/
          );
          unpack12(out, 0, enc, 0);
          eql(out[lane], v - Q);
        }
      }
    });

    const PACKERS = [
      { d: 1, pack: compressPack1, unpack: unpackDecompress1, lanes: 8 },
      { d: 4, pack: compressPack4, unpack: unpackDecompress4, lanes: 2 },
      { d: 5, pack: compressPack5, unpack: unpackDecompress5, lanes: 8 },
      { d: 10, pack: compressPack10, unpack: unpackDecompress10, lanes: 4 },
      { d: 11, pack: compressPack11, unpack: unpackDecompress11, lanes: 8 },
    ];
    for (const { d, pack, unpack, lanes } of PACKERS) {
      it(`compressPack${d} / unpackDecompress${d}: exhaustive over [0, Q) and [0, 2^${d}) across all lanes`, () => {
        const polyBytes = (N * d) / 8;
        const p = new Int32Array(N);
        const outBuf = new Uint8Array(2 + polyBytes);
        // Sweep all x in [0, Q - 1] shifted across every unrolled lane.
        for (let lane = 0; lane < lanes; lane++) {
          for (let base = 0; base < Q; base += N) {
            const refComp = new Int32Array(N);
            for (let i = 0; i < N; i++) {
              const x = (base + i + lane) % Q;
              p[i] = x;
              refComp[i] = refCompress(x, d);
            }
            outBuf.fill(0xa5);
            pack(outBuf, 1, p);
            eql([outBuf[0], outBuf[1 + polyBytes]], [0xa5, 0xa5], `pack${d} neighbours untouched`);
            eql(outBuf.subarray(1, 1 + polyBytes), refByteEncode(refComp, d));
          }
        }
        // Sweep all y in [0, 2^d - 1] shifted across every unrolled lane.
        const maxY = 1 << d;
        const decOut = new Int32Array(N);
        for (let lane = 0; lane < lanes; lane++) {
          for (let base = 0; base < maxY; base += N) {
            const ys = new Int32Array(N);
            const refDecomp = new Int32Array(N);
            for (let i = 0; i < N; i++) {
              const y = (base + i + lane) & (maxY - 1);
              ys[i] = y;
              refDecomp[i] = refDecompress(y, d);
            }
            const enc = refByteEncode(ys, d);
            const padded = new Uint8Array(2 + polyBytes);
            padded.fill(0x5a);
            padded.set(enc, 1);
            unpack(decOut, padded, 1);
            eql(decOut, refDecomp);
          }
        }
      });
    }

    it('cbd2 & cbd3: boundary bit patterns (incl. bit 31) and offsets vs FIPS 203 Alg 8', () => {
      const rnd = makeRng('ml-kem cbd');
      for (const [eta, fn, len] of [
        [2, cbd2, 128],
        [3, cbd3, 192],
      ] as const) {
        const inputs: Uint8Array[] = [
          new Uint8Array(len).fill(0x00),
          new Uint8Array(len).fill(0xff),
          new Uint8Array(len).fill(0xaa),
          new Uint8Array(len).fill(0x55),
          new Uint8Array(len).fill(0x80),
          new Uint8Array(len).fill(0x01),
        ];
        for (let r = 0; r < 64; r++) {
          inputs.push(Uint8Array.from({ length: len }, () => Math.floor(rnd() * 256)));
        }
        const out = new Int32Array(3 * N);
        for (const buf of inputs) {
          out.fill(0x5a5a5a5a);
          fn(out, N, buf);
          eql([out[N - 1], out[2 * N]], [0x5a5a5a5a, 0x5a5a5a5a], `cbd${eta} neighbours untouched`);
          eql(out.subarray(N, 2 * N), refCBD(buf, eta));
        }
      }
    });

    it('sampleNTT: boundary j = 254 / 255 at end of 168-byte SHAKE128 block and offset safety', () => {
      // Frozen (t, x, y) tuples that hit every (j in {254, 255}) x (d1 < Q, d2 < Q) combination
      // at the final 3-byte triple (i = 165) of a 168-byte SHAKE128 block.
      const cases: [string, number, number, number][] = [
        ['254:00', 18946, 2, 0],
        ['254:01', 2261, 5, 2],
        ['254:10', 4091, 3, 7],
        ['254:11', 262, 6, 0],
        ['255:00', 13318, 6, 0],
        ['255:01', 4284, 4, 7],
        ['255:10', 1011, 3, 6],
        ['255:11', 330, 2, 1],
      ];
      const rho = new Uint8Array(32);
      const sp = newSponge();
      const out = new Int32Array(3 * N);
      for (const [wantTag, t, x, y] of cases) {
        rho.fill(0);
        rho[0] = t & 0xff;
        rho[1] = (t >> 8) & 0xff;
        rho[2] = (t >> 16) & 0xff;
        // Confirm the tuple genuinely hits `wantTag` at i = 165.
        const h = shake128.create({}).update(rho).update(Uint8Array.of(x, y));
        const blk = new Uint8Array(168);
        let j = 0;
        let tag = '';
        while (j < N) {
          h.xofInto(blk);
          for (let i = 0; i < 168 && j < N; i += 3) {
            const d1 = blk[i] | ((blk[i + 1] & 0x0f) << 8);
            const d2 = (blk[i + 1] >> 4) | (blk[i + 2] << 4);
            if (i === 165 && (j === 254 || j === 255)) {
              tag = `${j}:${d1 < Q ? 1 : 0}${d2 < Q ? 1 : 0}`;
            }
            if (d1 < Q) j++;
            if (j < N && d2 < Q) j++;
          }
        }
        eql(tag, wantTag, `tuple ${t} did not hit expected tail state ${wantTag}`);
        out.fill(0x5a5a5a5a);
        sampleNTT(sp, out, N, rho, x, y);
        eql([out[N - 1], out[2 * N]], [0x5a5a5a5a, 0x5a5a5a5a], `sampleNTT ${wantTag} OOB write`);
        eql(out.subarray(N, 2 * N), refSampleNTT(rho, x, y), `sampleNTT mismatch for ${wantTag}`);
      }
      // Also pin the j <= 240 branchless fast-path guard (16 candidates per 3-lane group):
      // j = 240 with all 16 accepted (writes up to off+255), j = 240 with 15 accepted + 16th
      // rejected (overwrites off+255 on the next group), and j = 241 entering the guarded tail.
      const groupCases: [string, number, number, number][] = [
        ['240:all16', 339, 0, 0],
        ['240:15rej16', 3127, 0, 0],
        ['241:tail', 4, 0, 0],
      ];
      for (const [wantTag, t, x, y] of groupCases) {
        rho.fill(0);
        rho[0] = t & 0xff;
        rho[1] = (t >> 8) & 0xff;
        rho[2] = (t >> 16) & 0xff;
        const h = shake128.create({}).update(rho).update(Uint8Array.of(x, y));
        const blk = new Uint8Array(168);
        let j = 0;
        let hit = '';
        while (j < N) {
          h.xofInto(blk);
          for (let g = 0; g < 7 && j < N; g++) {
            const startJ = j;
            let acc = 0;
            let lastAcc = false;
            for (let k = 0; k < 8; k++) {
              const p = g * 24 + k * 3;
              const d1 = blk[p] | ((blk[p + 1] & 0x0f) << 8);
              const d2 = (blk[p + 1] >> 4) | (blk[p + 2] << 4);
              if (d1 < Q) {
                acc++;
                if (j < N) j++;
              }
              lastAcc = d2 < Q;
              if (d2 < Q) {
                acc++;
                if (j < N) j++;
              }
            }
            if (startJ === 240 && acc === 16) hit = '240:all16';
            if (startJ === 240 && acc === 15 && !lastAcc) hit = '240:15rej16';
            if (startJ === 241) hit = '241:tail';
          }
        }
        eql(hit, wantTag, `tuple ${t} did not hit expected group state ${wantTag}`);
        out.fill(0x5a5a5a5a);
        sampleNTT(sp, out, N, rho, x, y);
        eql([out[N - 1], out[2 * N]], [0x5a5a5a5a, 0x5a5a5a5a], `sampleNTT ${wantTag} OOB write`);
        eql(out.subarray(N, 2 * N), refSampleNTT(rho, x, y), `sampleNTT mismatch for ${wantTag}`);
      }
      cleanSponge(sp);
    });

    it('selectKey: exact constant-time selection for diff = 0 and all single-bit diffs', () => {
      const ct = Uint8Array.from({ length: 1088 }, (_, i) => (i * 37 + 11) & 0xff);
      const Khat = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
      const Kbar = Uint8Array.from({ length: 32 }, (_, i) => 0xff - i);
      const same = selectKey(ct, ct.slice(), Khat, Kbar);
      eql(same, Khat);
      // Returned buffer must be detached from Khat.
      same[0] ^= 0xff;
      eql(Khat[0], 1);

      for (const pos of [0, 1, 511, 512, ct.length - 2, ct.length - 1]) {
        for (let bit = 0; bit < 8; bit++) {
          const bad = ct.slice();
          bad[pos] ^= 1 << bit;
          const got = selectKey(ct, bad, Khat, Kbar);
          eql(got, Kbar, `failed at pos=${pos} bit=${bit}`);
        }
      }
    });
  });

  describe('NTT & BaseMul kernels: reference values and documented intervals', () => {
    const inPlace = (kernel: (a: Int32Array, off: number) => void, p: Int32Array): Int32Array => {
      const a = new Int32Array(3 * N).fill(0x5a5a5a5a);
      a.set(p, N);
      kernel(a, N);
      eql([a[N - 1], a[2 * N]], [0x5a5a5a5a, 0x5a5a5a5a], 'neighbours untouched');
      return a.slice(N, 2 * N);
    };

    it('nttForward: |in| < Q stays < 17000 and |in| <= 3 stays < 13000', () => {
      for (const p of edgePolys(Q - 1, 'nttForward Q-1')) {
        const out = inPlace(nttForward, p);
        eql(canon(out), textbook.NTT.encode(canon(p)));
        eql(maxAbs(out) < 17000, true, `|out| = ${maxAbs(out)} >= 17000`);
      }
      for (const p of edgePolys(3, 'nttForward cbd')) {
        const out = inPlace(nttForward, p);
        eql(canon(out), textbook.NTT.encode(canon(p)));
        eql(maxAbs(out) < 13000, true, `|out| = ${maxAbs(out)} >= 13000`);
      }
    });

    it('nttInverse: |in| <= Q/2 stays <= Q-1 and |in| < Q stays < 6000', () => {
      for (const p of edgePolys(Q_HALF, 'nttInverse Q/2')) {
        const out = inPlace(nttInverse, p);
        eql(canon(out), textbook.NTT.decode(canon(p)));
        eql(maxAbs(out) <= Q - 1, true, `|out| = ${maxAbs(out)} > Q - 1`);
      }
      for (const p of edgePolys(Q - 1, 'nttInverse Q-1')) {
        const out = inPlace(nttInverse, p);
        eql(canon(out), textbook.NTT.decode(canon(p)));
        eql(maxAbs(out) < 6000, true, `|out| = ${maxAbs(out)} >= 6000`);
      }
    });

    it('baseMulAccum / baseMulAccumG / baseMulDotG: worst-case K = 4 accumulation stays < 6e8', () => {
      const K = 4;
      // Worst-case operands: a in [0, Q - 1] (SampleNTT / dkPKE / tHat), b in [-16600, 16600]
      // (nttForward output on attacker-controlled u).
      const as = edgePolys(Q - 1, 'baseMul a');
      const bs = edgePolys(16600, 'baseMul b');
      const aVec = new Int32Array(K * N);
      const bVec = new Int32Array(K * N);
      const bG = new Int32Array(K * 128);
      const acc1 = new Int32Array(N);
      const acc2 = new Int32Array(N);
      const dotOut = new Int32Array(N);
      const refAcc = new Int32Array(N);

      const cases = Math.min(as.length, bs.length);
      for (let t = 0; t < cases; t++) {
        for (let j = 0; j < K; j++) {
          // Make all K terms share extremal signs on t = 0..6 so worst-case accumulation compounds.
          const ai = t < 7 ? as[t] : as[(t + j * 17) % as.length];
          const bi = t < 7 ? bs[t] : bs[(t + j * 31) % bs.length];
          aVec.set(ai, j * N);
          bVec.set(bi, j * N);
        }
        precomputeBaseMulG(bVec, bG, K);
        acc1.fill(0);
        acc2.fill(0);
        refAcc.fill(0);
        for (let j = 0; j < K; j++) {
          baseMulAccum(acc1, aVec, j * N, bVec, j * N);
          baseMulAccumG(acc2, aVec.subarray(j * N, (j + 1) * N), bVec, j * N, bG, j * 128);
          refBaseMulAdd(
            refAcc,
            aVec.subarray(j * N, (j + 1) * N),
            bVec.subarray(j * N, (j + 1) * N)
          );
        }
        eql(maxAbs(acc1) <= 600_000_000, true, `baseMulAccum |acc| = ${maxAbs(acc1)} > 6e8`);
        eql(maxAbs(acc2) <= 600_000_000, true, `baseMulAccumG |acc| = ${maxAbs(acc2)} > 6e8`);

        reducePolyForINTT(acc1);
        reducePolyForINTT(acc2);
        baseMulDotG(dotOut, aVec, 0, bVec, bG, K);

        eql(maxAbs(acc1) <= Q_HALF, true, `reducePolyForINTT out of [-Q/2, Q/2]`);
        eql(maxAbs(acc2) <= Q_HALF, true, `reducePolyForINTT (G) out of [-Q/2, Q/2]`);
        eql(maxAbs(dotOut) <= Q_HALF, true, `baseMulDotG out of [-Q/2, Q/2]`);
        eql(canon(acc1), canon(refAcc), `baseMulAccum mismatch t=${t}`);
        eql(canon(acc2), canon(refAcc), `baseMulAccumG mismatch t=${t}`);
        eql(canon(dotOut), canon(refAcc), `baseMulDotG mismatch t=${t}`);

        // Seam into nttInverse + post-INTT add + barrettCanon.
        const inv = dotOut.slice();
        nttInverse(inv, 0);
        eql(maxAbs(inv) <= Q - 1, true, `post-baseMul nttInverse |v| = ${maxAbs(inv)} > Q-1`);
        const wantInv = textbook.NTT.decode(canon(refAcc));
        for (let i = 0; i < N; i++) {
          const added = barrettCanon((inv[i] + 3 + 1665) | 0);
          eql(added, mod(wantInv[i] + 3 + 1665));
        }
      }
    });
  });

  describe('differential vs reference implementation', () => {
    for (const name of Object.keys(KEMS) as KEMName[]) {
      const { fast, ref } = KEMS[name];

      it(`${name}: keygen and getPublicKey`, () => {
        const iters = SLOW ? 10_000 : 200;
        for (let i = 0; i < iters; i++) {
          const seed = randomBytes(64);
          const a = fast.keygen(seed);
          const b = ref.keygen(seed);
          const ok =
            equalBytes(a.publicKey, b.publicKey) &&
            equalBytes(a.secretKey, b.secretKey) &&
            equalBytes(fast.getPublicKey(b.secretKey), b.publicKey);
          if (!ok) throw new Error(`${name} keygen differs for seed ${bytesToHex(seed)}`);
        }
      });

      it(`${name}: encapsulate, decapsulate, and prepare`, () => {
        const iters = SLOW ? 2000 : 50;
        for (let i = 0; i < iters; i++) {
          const seed = randomBytes(64);
          const { publicKey, secretKey } = ref.keygen(seed);
          const prepFast = fast.prepare(publicKey);
          const prepRef = ref.prepare(publicKey);
          try {
            const msg = randomBytes(32);
            const encF = fast.encapsulate(publicKey, msg);
            const encR = ref.encapsulate(publicKey, msg);
            const encPF = prepFast.encapsulate(msg);
            const encPR = prepRef.encapsulate(msg);
            const repro = `${name} seed ${bytesToHex(seed)} msg ${bytesToHex(msg)}`;
            eql(encF.cipherText, encR.cipherText, `cipherText mismatch: ${repro}`);
            eql(encF.sharedSecret, encR.sharedSecret, `sharedSecret mismatch: ${repro}`);
            eql(encPF.cipherText, encPR.cipherText, `prepared cipherText mismatch: ${repro}`);
            eql(encPF.sharedSecret, encPR.sharedSecret, `prepared sharedSecret mismatch: ${repro}`);

            // Valid decapsulation.
            eql(
              fast.decapsulate(encF.cipherText, secretKey),
              encR.sharedSecret,
              `decaps: ${repro}`
            );
            eql(
              prepFast.decapsulate(encF.cipherText, secretKey),
              encR.sharedSecret,
              `prepared decaps: ${repro}`
            );

            // Damaged ciphertexts: implicit-rejection shared secrets must match byte-for-byte.
            for (let m = 0; m < 4; m++) {
              const bad = encF.cipherText.slice();
              const r = randomBytes(3);
              const pos = (r[0] | (r[1] << 8)) % bad.length;
              bad[pos] ^= 1 << (r[2] & 7);
              const rejF = fast.decapsulate(bad, secretKey);
              const rejR = ref.decapsulate(bad, secretKey);
              const rejPF = prepFast.decapsulate(bad, secretKey);
              eql(rejF, rejR, `implicit reject mismatch: ${repro}`);
              eql(rejPF, rejR, `prepared implicit reject mismatch: ${repro}`);
            }
          } finally {
            prepFast.clean();
            prepRef.clean();
          }
        }
      });
    }
  });
});

it.runWhen(import.meta.url);
