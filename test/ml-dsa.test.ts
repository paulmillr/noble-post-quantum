/**
 * ML-DSA arithmetic-seam and differential tests.
 *
 * The optimized code in src/ml-dsa.ts reduces lazily: a kernel hands its consumer values in a
 * range wider than the canonical `[0, Q-1]`, and the consumer has to cope with all of it. A
 * consumer that assumes a narrower range than its producer emits goes wrong on a handful of
 * coefficient values out of 8.4M, so random end-to-end tests need tens of thousands of keys to
 * notice. ML-DSA keygen once rounded `t + s2 < -Q` wrongly: about 1 seed in 8,000 to 75,000.
 *
 * So these tests work at three levels:
 * - seams: every lazy consumer is swept over the whole range its producer can emit and compared
 *   with the plain FIPS 204 algorithm. Boundaries and a strided pass by default, every single
 *   input under `SLOW_TESTS=1`.
 * - kernels: the NTT kernels are checked against a textbook NTT and against the output intervals
 *   their comments promise (test/misc/unrolled-mldsa.js proves the same intervals statically).
 * - whole algorithm: byte-for-byte comparison with the pre-optimization implementation kept in
 *   test/misc/reference-mldsa.ts, plus frozen seeds known to reach the rare keygen path.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { makeRng } from '@paulmillr/jsbt/random.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { genCrystals } from '../src/_crystals.ts';
import { __tests, ml_dsa44, ml_dsa65, ml_dsa87 } from '../src/ml-dsa.ts';
import { equalBytes, randomBytes } from '../src/utils.ts';
import * as reference from './misc/reference-mldsa.ts';

const SLOW = ['1', 'true'].includes(process.env.SLOW_TESTS);

const { nttForward, nttInverse, mulNTTInto, polyCenter, power2RoundInto, getRounding } = __tests;

const N = 256;
const Q = 8380417;
const Q_HALF = (Q - 1) / 2;
const D = 13;
const MAX_ETA = 4;
const MAX_BETA = 196; // TAU * ETA for ML-DSA-65, the largest of the three
// nttInverse documents its output as `[-Q, Q]`. Its float-estimated quotient can in principle be
// off by one for operands near 2^31, which would leave a result a couple of units outside that,
// so every consumer is swept slightly further than the documented range.
const SLACK = 4;
const GAMMAS = [
  { name: 'gamma2 = (q-1)/88 (ML-DSA-44)', gamma2: (Q - 1) / 88, bits: 6 },
  { name: 'gamma2 = (q-1)/32 (ML-DSA-65/87)', gamma2: (Q - 1) / 32, bits: 4 },
];

// Plain FIPS 204 arithmetic on canonical representatives, used as the expected value everywhere.
const mod = (a: number, m: number = Q): number => ((a % m) + m) % m;
// mod± q: the representative in [-(q-1)/2, (q-1)/2].
const centered = (rp: number): number => (rp > Q_HALF ? rp - Q : rp);
// Algorithm 35 (Power2Round): r0 = r+ mod± 2^d, in (-2^(d-1), 2^(d-1)].
const power2RoundLow = (rp: number): number => {
  const r0 = rp % (1 << D);
  return r0 > 1 << (D - 1) ? r0 - (1 << D) : r0;
};
// Algorithm 36 (Decompose): r0 = r+ mod± 2*gamma2, with the `r+ - r0 = q - 1` corner case.
const lowBits = (rp: number, gamma2: number): number => {
  let r0 = rp % (2 * gamma2);
  if (r0 > gamma2) r0 -= 2 * gamma2;
  return rp - r0 === Q - 1 ? r0 - 1 : r0;
};
const highBits = (rp: number, gamma2: number): number => {
  let r0 = rp % (2 * gamma2);
  if (r0 > gamma2) r0 -= 2 * gamma2;
  return rp - r0 === Q - 1 ? 0 : (rp - r0) / (2 * gamma2);
};
// Algorithm 40 (UseHint).
const useHint = (h: number, rp: number, gamma2: number): number => {
  const r1 = highBits(rp, gamma2);
  if (h !== 1) return r1;
  const m = (Q - 1) / (2 * gamma2);
  return lowBits(rp, gamma2) > 0 ? mod(r1 + 1, m) : mod(r1 - 1, m);
};
// i-th `bits`-wide little-endian field of a SimpleBitPack-ed polynomial.
const getBits = (bytes: Uint8Array, i: number, bits: number): number => {
  let v = 0;
  for (let b = 0, pos = i * bits; b < bits; b++, pos++) {
    v |= ((bytes[pos >> 3] >> (pos & 7)) & 1) << b;
  }
  return v;
};

// Default (fast) sweeps visit every value within EDGE of a boundary, then stride through the
// rest of the range. SLOW_TESTS visits every value.
const EDGE = 32;
const STRIDE = 251;
type Visit = (vals: Int32Array, n: number) => void;
// Calls `visit` with polynomial-sized chunks of the integers in [lo, hi]; only the first `n`
// entries of a chunk are meaningful (the rest repeat the last one).
// `lane` shifts where each value lands inside a chunk. Kernels unrolled 2 or 4 coefficients per
// iteration have separate code for each position, and a value has to reach all of them.
function sweep(lo: number, hi: number, edges: number[], visit: Visit, lane = 0): void {
  const buf = new Int32Array(N).fill(lo);
  let n = lane;
  const push = (v: number) => {
    buf[n++] = v;
    if (n < N) return;
    visit(buf, n);
    n = 0;
  };
  if (SLOW) for (let v = lo; v <= hi; v++) push(v);
  else {
    for (const e of edges) {
      for (let v = Math.max(lo, e - EDGE); v <= Math.min(hi, e + EDGE); v++) push(v);
    }
    for (let v = lo; v <= hi; v += STRIDE) push(v);
  }
  if (n === 0) return;
  buf.fill(buf[n - 1], n);
  visit(buf, n);
}
// Sweep everything a lazy producer can hand over: its documented `[-Q, Q]` first, so a failure
// reports an in-contract input when there is one, then the SLACK ring on both sides.
function sweepLazy(edges: number[], visit: Visit, lane = 0): void {
  sweep(-Q, Q, edges, visit, lane);
  sweep(-Q - SLACK, -Q - 1, [], visit, lane);
  sweep(Q + 1, Q + SLACK, [], visit, lane);
}
const LANES = [0, 1, 2, 3];
// Range ends, the centering point, and every boundary of a rounding step whose buckets are
// `2 * half` wide: both the canonical value and its negative alias `value - Q`.
function roundingEdges(half: number): number[] {
  const out = [-Q, -Q_HALF, 0, Q_HALF, Q];
  for (let e = half; e < Q; e += half) out.push(e, e - Q);
  return out;
}
const mismatch = (what: string, input: object, got: object, want: object) => {
  const [i, g, w] = [input, got, want].map((o) => JSON.stringify(o));
  throw new Error(`${what}: input ${i} gave ${g}, expected ${w}`);
};

// Deterministic polynomials with |coefficient| <= max: constants, alternating signs, single
// spikes, random signs at full magnitude (worst case for lazy growth), and uniform random.
function edgePolys(max: number, label: string): Int32Array[] {
  const rnd = makeRng(`ml-dsa ${label}`);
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

// Seeds for which KeyGen has a coefficient with `t + s2 < -Q` before Power2Round, where `t` is
// the lazy NTT^-1 output. One conditional `+Q` leaves that sum negative and yields `t1 = 0`
// instead of 1023: a self-consistent keypair, but not the one FIPS 204 defines for the seed.
// Columns: parameter set, seed, sha256(publicKey), sha256(secretKey). Expected values come from
// the reference implementation; the public keys were also cross-checked against OpenSSL 3.5.
const KEYGEN_EDGE_SEEDS: [string, string, string, string][] = [
  [
    'ml_dsa44',
    'c2817150913d24a349e1dfce74dacac596153676704713cc39c037a46ab7a242',
    '02a3861ba554290ae183f0d7a63f7be26f2068e1a6111dc99a18de84d2c5d30c',
    '9ee47d4b1fa66d181dc4da03efcfd9407e81920186b40820aa4fb781aed5445c',
  ],
  [
    'ml_dsa44',
    'd5dab3625bc998c509d4782d2294defa8674b2d6ebc18719208a3724a5d48519',
    '429c18c99653a61eec7351fd656c62cbf036acf2ae0fc84056377b9cef266aea',
    'ad46beea4bfb121a1e3ed639a645b62b299957882606d03002d921b09cc60d7b',
  ],
  [
    'ml_dsa44',
    'df2b98ca6afb4aa87e1f2243e5aab460ebd7596a9e56be659272a59b6ae220bd',
    '6b087ab7bba1af95765c4af08833061d7de0f17392c10eac80508dea38fc8cf4',
    '617fa332fca7514a38cab43c57d97707ac7f6a607c2668f7a56f5a99787412f3',
  ],
  [
    'ml_dsa44',
    'e3e05adf80a097f117431c4dd21dab5f16f30906fe530b0044a61b7d60907ee3',
    '58c9071afdbaaf8d05a50a90be8084b62c71e6077d56841a6aec15f3c93f167f',
    'bfd8fb89c52f39bb9a13959cd29f8b0ace0d6156bed221063f87666c4cd57741',
  ],
  [
    'ml_dsa44',
    '84dc3b1b97ff029fe6d83dac3635abf2d4f81026dec112ad76b9feb4c5fb81a0',
    '3d968e8c1206dfbae2c7fd5966c774805b0c8c762125a576e12553e0a6268a7c',
    'dd354f89fd7cdb6e2f031bed3de788f47386e5425f81de7d55600beb005ec681',
  ],
  [
    'ml_dsa65',
    '29ded05c0a04e8a441447626a4e92402f4971407ba633c557fb1a6e5bb64fbc1',
    'c1a2ed8561c0d16d0f29a709dd4c4492602a3c522d06797e7f2524dcc5bb24a4',
    '3c62c975d21fa78b8eb3a3031fb4c95bfc44952b8a7ee343af0aa21ab53533c8',
  ],
  [
    'ml_dsa65',
    '021047475324d56ccacafa6732461dabc54b2fbe3b24d279ead2b5dde6e249ed',
    '6e1cb97ebbc3c18eeb1818a96d3f8b8a0f73ff6ba34d3bb9a1778f33a5034e06',
    '13a7ff5ce19373a39d1a74bf3f773cabbfee60cd6983a638b55153ad18c51bfd',
  ],
  [
    'ml_dsa65',
    'e97296c7477d2b1bfaf137aa98f6bcd2d5a197a390eda4188b036db9dbb2dacc',
    'a5d9139d3d8045cb0f4381472c513f907ade7676cecbe25949818871a900a2bf',
    '42edf8e589a689eec25fa64ab071885238e4c96b3d0c86f6300f8fd963a54096',
  ],
  [
    'ml_dsa65',
    '9bcbad3b82853fa99c613aa6eb4435c3303e362b94e83b58164d37a1958b3b09',
    '33cb71b2ad6b0f6230271d9a01cac250f2c70c43e574bc30968029246c547572',
    '7f3934c8947f440a4a81944c8203098bca93904569d0a13da3e1f893e285d46c',
  ],
  [
    'ml_dsa65',
    '8ec9df6dbaab6cda7adc4db68731b8cfd2089b54ad4f19b6dc2a87359d0de867',
    '00b19fba0ec1766ab7dded28f3aaec61ce4dfd956fd55ebae0a81549475e7157',
    'b67ba18457b93c7097dcea1c0f6772b4473eb3484501e6793c9a25d5309d7372',
  ],
  [
    'ml_dsa87',
    '6569c0f7bb2761b3797ca2f6bfddb490cff41989cfcbcaff3e29f29a00dc3107',
    'c67a325e8c5a74c281e3ea0a047f4172700b5211122a058f2a0f1f3ba1556004',
    'e5e8e4731a739d7e07101a9fbd3d1204c7535191a6ec1cb4c28be4037f52d8fb',
  ],
  [
    'ml_dsa87',
    '94417a666fd810bd5ec8d590e01a3fc69ddfc469160c98bcfb700ef4d143fcca',
    '4da7dd925239b215b121928668513244419355a1cecfce510e24a322ff3d9453',
    '85268355d1d870a236ce6529e7108089fcb12668ab3e76ec595b6e681cbd469d',
  ],
  [
    'ml_dsa87',
    '147c288fcac889f281741b8f55da62da0a8e35b4da86ae7375508ca0a1dcaf76',
    '8bd3c225195108fbcbc4e0f5f7b2bc9cb4797103ff9637d23b5d665192e08e7e',
    'eec92c5d0f093aa76ce5ce62861da617a6ab01d958caf54ae97e0a61f8529319',
  ],
  [
    'ml_dsa87',
    '0fcadd192947dc8a1ae4f8e011eeee7e5ce885961340ff4f05eb759d82b56af8',
    'a02eb49cdfb88cc5c2a0b526e46b77ae621ba0927e533a9bd688636b8b857cad',
    '37bd9ad116d9513163ed7a9381421b3a12b504313f6bddce92973405d4884514',
  ],
  [
    'ml_dsa87',
    '70511cf85b0bd8dd6cf70b30ad513a11a0ed461815d565d69cb0aea880a6541f',
    'f4bc79152d83e6ebfc295d2072ca06cde170360184f4c56fc8a0a6d07076ad1f',
    '5d1e7b14fec2873bbdd403423f4fda26f3575321635738493a7b4e7f68eb2a99',
  ],
];

const DSAS = {
  ml_dsa44: { fast: ml_dsa44, ref: reference.ml_dsa44 },
  ml_dsa65: { fast: ml_dsa65, ref: reference.ml_dsa65 },
  ml_dsa87: { fast: ml_dsa87, ref: reference.ml_dsa87 },
};
type DSAName = keyof typeof DSAS;

describe('ML-DSA', () => {
  describe('lazy-arithmetic seams', () => {
    it('polyCenter: mod± q over the lazy range', () => {
      const p = new Int32Array(N);
      sweepLazy([-Q, -Q_HALF, 0, Q_HALF, Q], (vals, n) => {
        p.set(vals);
        polyCenter(p);
        for (let c = 0; c < n; c++) {
          const want = centered(mod(vals[c]));
          if (p[c] !== want) mismatch('polyCenter', { t: vals[c] }, { out: p[c] }, { out: want });
        }
      });
    });

    it('power2RoundInto: Power2Round((t + s2) mod q) over the lazy range', () => {
      const t1 = new Int32Array(N);
      const t0 = new Int32Array(N);
      const aliased = new Int32Array(N);
      const t1Aliased = new Int32Array(N);
      // s2 is read at an offset: poison what must not be read.
      const s2 = new Int32Array(2 * N).fill(1 << 20);
      const edges = roundingEdges(1 << (D - 1));
      for (let s = -MAX_ETA; s <= MAX_ETA; s++) {
        s2.fill(s, N);
        sweepLazy(edges, (t, n) => {
          power2RoundInto(t1, t0, t, s2, N);
          // getPublicKey() lets t0 overwrite t.
          aliased.set(t);
          power2RoundInto(t1Aliased, aliased, aliased, s2, N);
          for (let c = 0; c < n; c++) {
            const rp = mod(t[c] + s);
            const r0 = power2RoundLow(rp);
            const r1 = (rp - r0) >> D;
            const input = { t: t[c], s2: s };
            if (t1[c] !== r1 || t0[c] !== r0) {
              mismatch('power2RoundInto', input, { t1: t1[c], t0: t0[c] }, { t1: r1, t0: r0 });
            }
            if (t1Aliased[c] !== r1 || aliased[c] !== r0) {
              const got = { t1: t1Aliased[c], t0: aliased[c] };
              mismatch('power2RoundInto (t0 aliasing t)', input, got, { t1: r1, t0: r0 });
            }
          }
        });
      }
    });

    for (const { name, gamma2, bits } of GAMMAS) {
      const { highBitsAndPackW1, lowBitsSubCheck, useHintAndPackW1 } = getRounding(gamma2);
      const edges = roundingEdges(gamma2);

      it(`highBitsAndPackW1: HighBits(w mod q), ${name}`, () => {
        // Work at offset N with poisoned neighbours, as sign() does for rows i > 0.
        const w = new Int32Array(3 * N);
        const w1 = new Uint8Array(3 * N);
        const packed = new Uint8Array(1 + (N * bits) / 8);
        const body = packed.subarray(1);
        const visit: Visit = (vals, n) => {
          w.fill(0x5a5a5a5a);
          w.set(vals, N);
          highBitsAndPackW1(w, N, w1, packed, 1);
          for (let c = 0; c < n; c++) {
            const rp = mod(vals[c]);
            const want = highBits(rp, gamma2);
            const canon = w[N + c];
            const packedW1 = getBits(body, c, bits);
            if (w1[N + c] !== want || packedW1 !== want) {
              const got = { w1: w1[N + c], packed: packedW1 };
              mismatch('highBitsAndPackW1', { w: vals[c] }, got, { w1: want, packed: want });
            }
            // w is left reduced for lowBitsSub(): canonical whenever the input was in contract.
            const inContract = Math.abs(vals[c]) <= Q;
            if (mod(canon) !== rp || (inContract && (canon < 0 || canon >= Q))) {
              mismatch('highBitsAndPackW1 canonical w', { w: vals[c] }, { canon }, { canon: rp });
            }
          }
          eql([w[N - 1], w[2 * N]], [0x5a5a5a5a, 0x5a5a5a5a], 'neighbours untouched');
        };
        for (const lane of LANES) sweepLazy(edges, visit, lane);
      });

      it(`lowBitsSubCheck: LowBits((w - cs2) mod q), ${name}`, () => {
        const w = new Int32Array(2 * N);
        const cs2 = new Int32Array(N);
        const r0 = new Int32Array(2 * N);
        const check = (wVal: number, cVal: number, got: number) => {
          const want = lowBits(mod(wVal - cVal), gamma2);
          if (got !== want)
            mismatch('lowBitsSubCheck', { w: wVal, cs2: cVal }, { r0: got }, { r0: want });
        };
        // w as highBitsAndPackW1() leaves it ([0, Q-1], or just below zero for slack inputs),
        // against the small values c*s2 really takes, in each lazy encoding NTT^-1 may pick.
        for (const small of [0, 1, -1, MAX_BETA, -MAX_BETA]) {
          for (const cVal of [small, small - Q, small + Q]) {
            if (Math.abs(cVal) > Q + SLACK) continue;
            cs2.fill(cVal);
            sweep(-SLACK, Q - 1, edges, (vals, n) => {
              w.set(vals, N);
              eql(lowBitsSubCheck(r0, N, w, cs2, gamma2 + 1), false);
              for (let c = 0; c < n; c++) check(vals[c], cVal, r0[N + c]);
            });
          }
        }
        // Any lazy cs2 against boundary values of w.
        for (const wVal of [-SLACK, -1, 0, 1, gamma2, Q_HALF, Q_HALF + 1, Q - 2, Q - 1]) {
          w.fill(wVal, N);
          sweepLazy(edges, (vals, n) => {
            cs2.set(vals);
            eql(lowBitsSubCheck(r0, N, w, cs2, gamma2 + 1), false);
            for (let c = 0; c < n; c++) check(wVal, vals[c], r0[N + c]);
          });
        }
        // Norm-check rejection boundary: |r0| >= bound rejects, |r0| < bound accepts.
        w.fill(0);
        cs2.fill(0);
        w[N + 17] = gamma2 - 1;
        eql(lowBitsSubCheck(r0, N, w, cs2, gamma2), false);
        w[N + 17] = gamma2;
        eql(lowBitsSubCheck(r0, N, w, cs2, gamma2), true);
        w[N + 17] = Q - gamma2;
        eql(lowBitsSubCheck(r0, N, w, cs2, gamma2), true);
      });

      it(`useHintAndPackW1: UseHint(h, w mod q), ${name}`, () => {
        const hRow = new Uint8Array(N);
        const packed = new Uint8Array(1 + (N * bits) / 8);
        const body = packed.subarray(1);
        const visit: Visit = (vals, n) => {
          useHintAndPackW1(vals, hRow, packed, 1);
          for (let c = 0; c < n; c++) {
            const want = useHint(hRow[c], mod(vals[c]), gamma2);
            const got = getBits(body, c, bits);
            if (got !== want) {
              mismatch('useHintAndPackW1', { w: vals[c], h: hRow[c] }, { w1: got }, { w1: want });
            }
          }
        };
        // Hint clear / set everywhere, with every value in every unrolled position.
        for (const h of [0, 1]) {
          hRow.fill(h);
          for (const lane of LANES) sweepLazy(edges, visit, lane);
        }
        // Mixed rows: each coefficient must follow its own hint bit, not a neighbour's.
        for (const parity of [0, 1]) {
          for (let c = 0; c < N; c++) hRow[c] = (c & 1) ^ parity;
          sweepLazy(edges, visit);
        }
      });
    }
  });

  describe('NTT kernels: reference values and documented intervals', () => {
    const textbook = genCrystals({
      N,
      Q,
      F: 8347681,
      ROOT_OF_UNITY: 1753,
      newPoly: (n: number) => new Int32Array(n),
      brvBits: 8,
      isKyber: false,
    }).NTT;
    const canon = (p: Int32Array) => Int32Array.from(p, (v) => mod(v));
    // Run an in-place kernel at offset N and make sure it stays inside its polynomial.
    const inPlace = (kernel: (a: Int32Array, off: number) => void, p: Int32Array): Int32Array => {
      const a = new Int32Array(3 * N).fill(0x5a5a5a5a);
      a.set(p, N);
      kernel(a, N);
      eql([a[N - 1], a[2 * N]], [0x5a5a5a5a, 0x5a5a5a5a], 'neighbours untouched');
      return a.slice(N, 2 * N);
    };

    it('nttForward: |in| < Q gives NTT(in) mod q within [-9Q, 9Q]', () => {
      for (const p of edgePolys(Q - 1, 'nttForward')) {
        const out = inPlace(nttForward, p);
        eql(canon(out), textbook.encode(canon(p)));
        eql(maxAbs(out) <= 9 * Q, true, `|out| = ${maxAbs(out)} exceeds 9Q`);
      }
    });

    it('nttInverse: |in| <= Q gives NTT^-1(in) mod q within [-Q, Q]', () => {
      for (const p of edgePolys(Q, 'nttInverse')) {
        const out = inPlace(nttInverse, p);
        eql(canon(out), textbook.decode(canon(p)));
        eql(maxAbs(out) <= Q, true, `|out| = ${maxAbs(out)} exceeds Q`);
      }
    });

    it('mulNTTInto: |a|, |b| <= 9Q gives a*b mod q within [-Q, Q]', () => {
      const as = edgePolys(9 * Q, 'mulNTTInto a');
      const bs = edgePolys(9 * Q, 'mulNTTInto b');
      const dst = new Int32Array(N);
      const padded = new Int32Array(2 * N);
      for (let i = 0; i < as.length; i++) {
        const a = as[i];
        padded.set(a, N);
        // Same-shaped partner (extreme times extreme), then a differently shaped one.
        for (const b of [bs[i], bs[bs.length - 1 - i]]) {
          mulNTTInto(dst, padded, N, b);
          // |a * b| <= 81 Q^2 < 2^53, so the float product below is exact.
          eql(
            canon(dst),
            Int32Array.from(a, (v, c) => mod(v * b[c]))
          );
          eql(maxAbs(dst) <= Q, true, `|out| = ${maxAbs(dst)} exceeds Q`);
        }
      }
    });
  });

  describe('keygen seeds with t + s2 < -Q', () => {
    for (const [name, seedHex, pkHash, skHash] of KEYGEN_EDGE_SEEDS) {
      it(`${name} ${seedHex.slice(0, 16)}`, () => {
        const { fast, ref } = DSAS[name as DSAName];
        const seed = hexToBytes(seedHex);
        const { publicKey, secretKey } = fast.keygen(seed);
        eql(bytesToHex(sha256(publicKey)), pkHash, 'publicKey');
        eql(bytesToHex(sha256(secretKey)), skHash, 'secretKey');
        eql(bytesToHex(sha256(fast.getPublicKey(secretKey))), pkHash, 'getPublicKey');
        // The key must be usable, and the oracle must agree with the frozen hashes.
        const msg = new Uint8Array([1, 2, 3]);
        eql(fast.verify(fast.sign(msg, secretKey), msg, publicKey), true);
        eql(bytesToHex(sha256(ref.keygen(seed).publicKey)), pkHash, 'reference publicKey');
      });
    }
  });

  describe('differential vs reference implementation', () => {
    for (const name of Object.keys(DSAS) as DSAName[]) {
      const { fast, ref } = DSAS[name];

      it(`${name}: keygen and getPublicKey`, () => {
        const iters = SLOW ? 100_000 : 200;
        for (let i = 0; i < iters; i++) {
          const seed = randomBytes(32);
          const a = fast.keygen(seed);
          const b = ref.keygen(seed);
          const ok =
            equalBytes(a.publicKey, b.publicKey) &&
            equalBytes(a.secretKey, b.secretKey) &&
            equalBytes(fast.getPublicKey(b.secretKey), b.publicKey);
          if (!ok) throw new Error(`${name} keygen differs for seed ${bytesToHex(seed)}`);
        }
      });

      it(`${name}: sign and verify`, () => {
        const iters = SLOW ? 2000 : 10;
        for (let i = 0; i < iters; i++) {
          const seed = randomBytes(32);
          const { publicKey, secretKey } = ref.keygen(seed);
          const msg = randomBytes(i % 5 === 0 ? 0 : 1 + (randomBytes(1)[0] % 200));
          const context = randomBytes(i % 3 === 0 ? 0 : randomBytes(1)[0]);
          const repro = `${name} seed ${bytesToHex(seed)} msg ${bytesToHex(msg)} ctx ${bytesToHex(context)}`;
          for (const extraEntropy of [false as const, randomBytes(32)]) {
            const opts = { extraEntropy, context };
            const sig = fast.sign(msg, secretKey, opts);
            if (!equalBytes(sig, ref.sign(msg, secretKey, opts))) {
              const rnd = extraEntropy ? bytesToHex(extraEntropy) : 'false';
              throw new Error(`signature differs: ${repro} extraEntropy ${rnd}`);
            }
            eql(fast.verify(sig, msg, publicKey, { context }), true, `fast verify: ${repro}`);
            eql(ref.verify(sig, msg, publicKey, { context }), true, `reference verify: ${repro}`);
            // Damaged inputs: both implementations must reach the same verdict.
            for (let m = 0; m < 4; m++) {
              const bad = sig.slice();
              const r = randomBytes(3);
              // One flip in the hint encoding at the tail, the rest anywhere.
              const pos =
                m === 0 ? bad.length - 1 - (r[0] % 64) : (r[0] | (r[1] << 8)) % bad.length;
              bad[pos] ^= 1 << (r[2] & 7);
              eql(
                fast.verify(bad, msg, publicKey, { context }),
                ref.verify(bad, msg, publicKey, { context }),
                `verify of damaged signature ${bytesToHex(bad)}: ${repro}`
              );
            }
            const badPk = publicKey.slice();
            badPk[32 + (randomBytes(1)[0] % 64)] ^= 1;
            eql(
              fast.verify(sig, msg, badPk, { context }),
              ref.verify(sig, msg, badPk, { context }),
              `verify under damaged public key: ${repro}`
            );
          }
        }
      });
    }
  });
});

it.runWhen(import.meta.url);
