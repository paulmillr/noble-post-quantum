/**
 * Falcon pq-friendly signature algorithm.
 * Will change in backwards-incompatible way once FIPS-206 gets finalized.
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import {
  abytes,
  bytesToHex,
  createView,
  hexToBytes,
  randomBytes,
  swap32IfBE,
  type TypedArray,
  u32,
} from '@noble/hashes/utils.js';
import { keccakAbsorbBI, keccakP1600BI, keccakSqueezeBytesBI, unpackBILanes } from './_hashes.ts';
import {
  baswap64If,
  type BytesCoderLen,
  checkOptKeys,
  cleanBytes,
  copyBytes,
  type Coder,
  type CryptoKeys,
  getMask,
  type Signer,
  type SigOpts,
  splitCoder,
  validateSigOpts,
  validateVerOpts,
  SIG_OPT_KEYS,
  type VerOpts,
} from './utils.ts';
/*
FIPS-206 would likely improve the situation with spec.

Falcon (non-FIPS) spec is terrible. Two main issues: non-deterministic keys & floats.

## Summary

- NIST round3 KATs pass
- No interop with other JS libraries, because they are incorrect
- No recoverPublicKey: it requires s1, which is calculated from public+s2. Sig only has s2.
- Code has verify_recover, but it's unused
- Mediocre code quality, primarily because it follows implementation-specific (C lib) tidbits
- Samplers are fragile

## Non-deterministic keys

Falcon spec doesn't provide enough data to re-create keys from KAT vectors. Spec mentions:
> This process reduces the maximum sizes of coefficients of F and G
> by about 30 bits at each iteration
While actual implementation reduces them by 25 bits (scale_k), which is very important detail.

There are also various implementation checks not mentioned in spec, like
> let's skip this perfectly valid key, because it doesn't fit into our bigint implementation

Without these, it's hard to produce correct keys. This means that,
unless NIST specifies full process with all operations,
**all keys are implementation-specific**.

Which means, we cannot use any key derivation schemes here: same seed will return
different keys in different implementations.

This also complicates testing a lot. If a key succesfully signs a message and other implementations
confirm it, there is still zero assurance with regards to quality / entropy of the key.
One can create a valid key, which nevertheless doesn't have enough entropy.

## Floats

Partially fixed by "fixed point" primitive. Falcon basically impelements floats on top of u64.

It's more constant-time, but in JS there is no **fast** u64:

- Using bigint backend would drop const-timeness
- Using u32 {hi, low} tuples means unnecessary allocations / jit deopt,
  and is still 4 times slower than Floats

Then, there are rounding issues. This is implementation specific.
This matters more for C, since 'double' is not neccesarily binary64.
In js, floats guaranteed to be IEEE-754 binary64.

In theory floats are nice, but since fixed point format is not specified in spec
(other that "it is binary64"), this is even more fragile, since it doesn't implement exact
full spec of binary64 (two zeros/subnomarls/nans/etc). Those parts should not be used inside falcon,
but may cause some differences.

Lack of specification is also hard to debug, brings precision loss (a+b+c !== a+c+b):
there are no serialized floats, all float arithmetic happens inside of an algorithm, so
we can produce same results (small differences rounded at the end).

For byte-to-byte result in falcon, one needs to copy implementation-specific details, unspecced.

## CSPRNG

NIST KATs randomness situation is bad:

1. aes-drbg generates seed
2. The seed passes CSPRNG into sign, which uses shake256 to produce another seed and nonce
3. Then a separate rejection sampling chacha20 CSPRNG is created, based on that seed.

## Detached vs non-detached

The API is different between detached / non-detached signatures,
however only non-detached (sm) is included in KAT, so we implement them
(crypto_sign_open instead of crypto_sign_verify).
*/

type TypedCons<T extends TypedArray> = (n: number) => T;

function shake256OneShot(
  outLen: number,
  in1: Uint8Array,
  in2: Uint8Array | null = null,
  in3: Uint8Array | null = null
): Uint8Array<ArrayBuffer> {
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const buf = new Uint8Array(136);
  const out = new Uint8Array(outLen);
  try {
    keccakAbsorbBI(s, t, buf, 136, 0x1f, in1, in2, in3);
    keccakSqueezeBytesBI(s, t, 17, out);
    return out;
  } finally {
    cleanBytes(s, t, buf);
  }
}

// Single-seed streaming SHAKE256 backed by the bit-interleaved lane-complemented Keccak-p[1600]
// kernel in _hashes.ts. Caller owns the instance and wipes it via destroy().
class Shake256BI {
  private s = new Int32Array(50);
  private t = new Int32Array(50);
  private buf = new Uint8Array(136);
  private pos = 0;
  constructor(seed: Uint8Array) {
    keccakAbsorbBI(this.s, this.t, this.buf, 136, 0x1f, seed);
    unpackBILanes(this.buf, 0, this.s, 17);
  }
  xofInto(dst: Uint8Array): Uint8Array {
    const { s, t, buf } = this;
    const len = dst.length;
    if (this.pos + len <= 136) {
      for (let i = 0, p = this.pos; i < len; i++) dst[i] = buf[p + i];
      this.pos += len;
      return dst;
    }
    let off = 0;
    while (off < len) {
      if (this.pos === 136) {
        keccakP1600BI(s, t);
        unpackBILanes(buf, 0, s, 17);
        this.pos = 0;
      }
      const take = Math.min(len - off, 136 - this.pos);
      dst.set(buf.subarray(this.pos, this.pos + take), off);
      this.pos += take;
      off += take;
    }
    return dst;
  }
  destroy(): void {
    cleanBytes(this.s, this.t, this.buf);
    this.pos = 0;
  }
}
const hexByte = (b: number | undefined): string =>
  b === undefined ? 'none' : `0x${b.toString(16).padStart(2, '0')}`;
const wrongTag = (expected: number, got: number | undefined): Error =>
  new Error(`wrong tag: expected ${hexByte(expected)}, got ${hexByte(got)}`);
// Matches `@noble/hashes` `isBytes`: accepts real same-realm and cross-realm typed arrays,
// while `ArrayBuffer.isView` rejects Proxies and plain objects.
const isU16 = (a: unknown): a is Uint16Array =>
  ArrayBuffer.isView(a) &&
  (a instanceof Uint16Array ||
    (a.constructor?.name === 'Uint16Array' && (a as Uint16Array).BYTES_PER_ELEMENT === 2));
const isI16 = (a: unknown): a is Int16Array =>
  ArrayBuffer.isView(a) &&
  (a instanceof Int16Array ||
    (a.constructor?.name === 'Int16Array' && (a as Int16Array).BYTES_PER_ELEMENT === 2));

// Utils
// MSB first. Current Falcon uses are byte-aligned only, and outer wrappers must still enforce
// exact body lengths / canonical padding because this helper neither flushes nor rejects a final
// partial field on its own.
const bitsCoderMSB = <T extends TypedArray>(
  newPoly: TypedCons<T>,
  N: number,
  d: number,
  c: Coder<number, number>
): BytesCoderLen<T> => {
  const mask = getMask(d);
  const bytesLen = d * (N / 8);
  return {
    bytesLen,
    encode: (poly: T): Uint8Array<ArrayBuffer> => {
      if (poly.length !== N) throw new Error(`wrong length: expected ${N}, got ${poly.length}`);
      const r = new Uint8Array(bytesLen);
      for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < poly.length; i++) {
        buf = (buf << d) | (c.encode(poly[i]) & mask);
        bufLen += d;
        for (; bufLen >= 8; bufLen -= 8) r[pos++] = (buf >>> (bufLen - 8)) & 0xff;
      }
      return r;
    },
    decode: (bytes: Uint8Array): T => {
      const r = newPoly(N);
      for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < bytes.length; i++) {
        buf = (buf << 8) | bytes[i];
        bufLen += 8;
        for (; bufLen >= d; bufLen -= d) r[pos++] = c.decode((buf >>> (bufLen - d)) & mask);
      }
      return r;
    },
  };
};
// Adds a single leading tag byte. Exact body validation is delegated to `restCoder.decode()`.
// encode() zeroizes the temporary encoded body after copying, so wrapped encoders must return
// owned scratch bytes rather than caller-owned buffers.
const headerCoder = <T>(tag: number, restCoder: BytesCoderLen<T>): BytesCoderLen<T> => {
  const coder = restCoder as BytesCoderLen<T>;
  return {
    bytesLen: 1 + coder.bytesLen,
    encode(value: T): Uint8Array<ArrayBuffer> {
      const body = coder.encode(value as T);
      const out = new Uint8Array(1 + body.length);
      out[0] = tag;
      out.set(body, 1);
      cleanBytes(body);
      return out;
    },
    decode(data: Uint8Array): T {
      if (data[0] !== tag) throw wrongTag(tag, data[0]);
      return coder.decode(data.subarray(1));
    },
  };
};

// Falcon-specific Golomb-Rice compressed format:
// Vec<[1bit sign, 7 bit low, array(1 terminated).length==high <<7]>.
// Single-pass canonical encoder/decoder matching Algorithm 17 / Algorithm 18.
const COMP_LIMIT = 2047;
function compEncode(data: Int16Array, n: number, maxLen?: number): Uint8Array<ArrayBuffer> | null {
  if (data.length !== n) throw new Error('wrong length');
  const limit = maxLen !== undefined ? maxLen : n * 3;
  const out = new Uint8Array(limit);
  let buf = 0;
  let bufLen = 0;
  let pos = 0;
  for (let i = 0; i < n; i++) {
    let v = data[i];
    if (!Number.isInteger(v) || v < -COMP_LIMIT || v > COMP_LIMIT) {
      cleanBytes(out);
      if (maxLen !== undefined && Number.isInteger(v)) return null;
      throw new Error(`data[${i}]=${v} out of range`);
    }
    const sign = v < 0 ? 1 : 0;
    if (v < 0) v = -v;
    buf = (buf << 8) | (sign << 7) | (v & 0x7f);
    bufLen += 8;
    const high = (v >>> 7) + 1;
    buf = (buf << high) | 1;
    bufLen += high;
    while (bufLen >= 8) {
      bufLen -= 8;
      if (pos >= limit) {
        if (maxLen !== undefined) {
          cleanBytes(out);
          return null;
        }
        throw new Error('compressed buffer overflow');
      }
      out[pos++] = (buf >>> bufLen) & 0xff;
      buf &= (1 << bufLen) - 1;
    }
  }
  if (bufLen > 0) {
    if (pos >= limit) {
      if (maxLen !== undefined) {
        cleanBytes(out);
        return null;
      }
      throw new Error('compressed buffer overflow');
    }
    out[pos++] = (buf << (8 - bufLen)) & 0xff;
  }
  if (pos === out.length) return out;
  const res = out.slice(0, pos);
  cleanBytes(out);
  return res;
}
function compDecode(data: Uint8Array, n: number, padded: boolean): Int16Array<ArrayBuffer> {
  const res = new Int16Array(n);
  const len = data.length;
  let acc = 0;
  let accLen = 0;
  let pos = 0;
  for (let i = 0; i < n; i++) {
    if (accLen < 8) {
      if (pos >= len)
        throw new Error(`end of buffer: len=${accLen} buf=${acc} lastByte=${data[pos]}`);
      acc = (acc << 8) | data[pos++];
      accLen += 8;
    }
    accLen -= 8;
    const b = (acc >>> accLen) & 0xff;
    const sign = b >>> 7;
    let v = b & 0x7f;
    // Reference comp_decode adds 128 for each unary zero and rejects immediately above 2047.
    for (;;) {
      if (accLen === 0) {
        if (pos >= len)
          throw new Error(`end of buffer: len=${accLen} buf=${acc} lastByte=${data[pos]}`);
        acc = data[pos++];
        accLen = 8;
      }
      accLen--;
      if ((acc >>> accLen) & 1) break;
      v += 128;
      if (v > COMP_LIMIT) throw new Error(`limit: ${v} > ${COMP_LIMIT}`);
    }
    if (sign && v === 0) throw new Error('negative zero encoding');
    res[i] = sign ? -v : v;
  }
  if ((acc & ((1 << accLen) - 1)) !== 0) throw new Error('non-empty accumulator');
  if (padded) {
    while (pos < len) if (data[pos++] !== 0) throw new Error('non-zero padding');
  } else {
    if (pos !== len) throw new Error('wrong signature length');
  }
  return res;
}

// Alias a Float64Array as bytes for the root-table hash pin; not a portable serialization.
const u8f = (arr: Float64Array): Uint8Array<ArrayBuffer> =>
  new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength) as Uint8Array<ArrayBuffer>;

// Exact big-endian binary64 hex helper for constants. Only decode() is currently used; malformed
// inputs fail through lower-level hex / DataView checks instead of an explicit wrapper guard.
const Float = /* @__PURE__ */ Object.freeze({
  encode(n: number): string {
    const bytes = new Uint8Array(8);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    view.setFloat64(0, n, false);
    return bytesToHex(bytes);
  },
  decode(s: string): number {
    const bytes = hexToBytes(s);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return view.getFloat64(0, false);
  },
});
// Decode a 64-bit bigint bit pattern into the exact binary64 value.
const _f64View = /* @__PURE__ */ new DataView(new ArrayBuffer(8));
const f64b = (n: bigint): number => {
  _f64View.setBigUint64(0, n, false);
  return _f64View.getFloat64(0, false);
};

// Types
type SignatureRaw = {
  msg: Uint8Array;
  nonce: Uint8Array;
  s2: Uint8Array;
};
type BPoly = bigint[];
type SPoly = Int8Array; // Small poly (f/g/F/G)
type IPoly = Uint16Array<ArrayBuffer>; // Integer poly mod Q

// Constants
// ChaCha20 state words 0..3, "expand 32-byte k" (RFC 8439 §2.3).
const CHACHA_SIGMA0 = 0x61707865;
const CHACHA_SIGMA1 = 0x3320646e;
const CHACHA_SIGMA2 = 0x79622d32;
const CHACHA_SIGMA3 = 0x6b206574;
// Falcon's randomized hashing salt r is always 320 bits / 40 bytes, and the same width
// also drives the detached and attached signature wire formats.
const NONCELEN = 40;
const MAX_SIGN_ATTEMPTS = 1024;

// Falcon's public modulus q = 12289 is also the NTT parameter chosen in round 3.
const Q: number = 12289; // 12 * 1024 + 1
// Falcon's midpoint floor(q/2); the only live use is the mirrored G-reconstruction reduction below.
const Qhalf: number = Q >> 1;
const QBig = BigInt(Q);
const _0n = /* @__PURE__ */ BigInt(0);
const _1n = /* @__PURE__ */ BigInt(1);
const _10n = /* @__PURE__ */ BigInt(10);
const _25n = /* @__PURE__ */ BigInt(25);
const _31n = /* @__PURE__ */ BigInt(31);
//const R = 4091; // 2^16 mod q
// This 16-bit Montgomery kernel uses R = 2^16, so mul(x, R2) converts x into Montgomery form.
const R2 = 10952; // 2^32 mod q
// falcon.pdf page 55 says "1/q mod 2^16",
// but the reduction formula and the round-3 Falcon code both require -1/q.
const Q0I = 12287; // -1/q mod 2^16
const F_INV_Q = 1.0 / Q;
const F_MINUS_INV_Q = -F_INV_Q;
// Round-3 bigint keygen keeps these tables coupled: MAX_BL_SMALL and MAX_BL_LARGE are measured
// 31-bit word bounds, and BITLENGTH is the measured avg/stddev heuristic. Edits must recheck the
// next-depth relation and the current 31 * wordCount headroom used by reduce().
const MAX_BL_SMALL = [1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209];
// Unreduced F/G word bounds for reduce(); the same round-3 source also couples this table to the
// top-10-word floating approximation there,
// so it must stay in sync with MAX_BL_SMALL and BITLENGTH.
const MAX_BL_LARGE = [2, 2, 5, 7, 12, 21, 40, 78, 157, 308];
// Exact binary64 encoding of Falcon's Gram-Schmidt keygen bound (1.17^2) * q = 16822.4121.
const BNORM_MAX = f64b(BigInt('4670353323383631276'));
// Measured round-3 bigint-keygen heuristic, not a normative Falcon parameter table or proof bound.
const BITLENGTH = [
  { avg: 4, std: 0 },
  { avg: 11, std: 1 },
  { avg: 24, std: 1 },
  { avg: 50, std: 1 },
  { avg: 102, std: 1 },
  { avg: 202, std: 2 },
  { avg: 401, std: 4 },
  { avg: 794, std: 5 },
  { avg: 1577, std: 8 },
  { avg: 3138, std: 13 },
  { avg: 6308, std: 25 },
];
// First entry is P(x = 0); the remaining entries are conditional tail thresholds scaled by 2^63,
// split into three 21-bit limbs [l0, l1, l2] for branchless 32-bit comparisons in gaussSingle().
// Smaller Falcon dimensions reuse the N = 1024, q = 12289 table by summing 2^(10-logn) draws.
const GAUSS_1024_LIMBS = /* @__PURE__ */ (() => {
  const raw = [
    '1283868770400643928',
    '6416574995475331444',
    '4078260278032692663',
    '2353523259288686585',
    '1227179971273316331',
    '575931623374121527',
    '242543240509105209',
    '91437049221049666',
    '30799446349977173',
    '9255276791179340',
    '2478152334826140',
    '590642893610164',
    '125206034929641',
    '23590435911403',
    '3948334035941',
    '586753615614',
    '77391054539',
    '9056793210',
    '940121950',
    '86539696',
    '7062824',
    '510971',
    '32764',
    '1862',
    '94',
    '4',
    '0',
  ];
  const mask21 = BigInt(0x1fffff);
  const s21 = BigInt(21);
  const s42 = BigInt(42);
  const out = new Uint32Array(raw.length * 3);
  for (let i = 0; i < raw.length; i++) {
    const v = BigInt(raw[i]);
    out[i * 3] = Number(v & mask21);
    out[i * 3 + 1] = Number((v >> s21) & mask21);
    out[i * 3 + 2] = Number((v >> s42) & mask21);
  }
  return out;
})();

// Exact binary64 1/sigma payloads from round-3 fpr.h. Nearby decimal spellings round 1 ULP low in
// JS, so keep these as decoded bit patterns and recheck the raw payloads after edits.
const INV_SIGMA = /* @__PURE__ */ Object.freeze([
  0.0, // unused
  f64b(BigInt('4574611497772390042')),
  f64b(BigInt('4574501679055810265')),
  f64b(BigInt('4574396282908341804')),
  f64b(BigInt('4574245855758572086')),
  f64b(BigInt('4574103865040221165')),
  f64b(BigInt('4573969550563515544')),
  f64b(BigInt('4573842244705920822')),
  f64b(BigInt('4573721358406441454')),
  f64b(BigInt('4573606369665796042')),
  f64b(BigInt('4573496814039276259')),
]);

// Exact binary64 sigma_min constants from round-3 fpr.h indexed by logn; despite one PQClean
// summary comment, these are sigma_min itself, not 1/sigma_min, which is why this table stays
// separate from INV_SIGMA.
const SIGMA_MIN = /* @__PURE__ */ Object.freeze([
  0.0, // unused
  f64b(BigInt('4607707126469777035')),
  f64b(BigInt('4607777455861499430')),
  f64b(BigInt('4607846828256951418')),
  f64b(BigInt('4607949175006100261')),
  f64b(BigInt('4608049571757433526')),
  f64b(BigInt('4608148125896792003')),
  f64b(BigInt('4608244935301382692')),
  f64b(BigInt('4608340089478362016')),
  f64b(BigInt('4608433670533905013')),
  f64b(BigInt('4608525754002622308')),
]);
// Upper end of the SamplerZ proof interval from Falcon section 3.9.1. The per-leaf sigma is
// derived from the reconstructed private basis, so imported keys must be checked against it.
const SIGMA_MAX = 1.8205;

// Falcon Table 3.1 RCDT values for chi, split into 24-bit limbs; storage is [high, mid, low],
// so gaussian0() intentionally compares them against v0, v1, v2 in reverse order. The final
// RCDT[18] = 0 row is omitted because the algorithm iterates only over i = 0..17.
const GAUSS0 = new Uint32Array([
  10745844, 3068844, 3741698, 5559083, 1580863, 8248194, 2260429, 13669192, 2736639, 708981,
  4421575, 10046180, 169348, 7122675, 4136815, 30538, 13063405, 7650655, 4132, 14505003, 7826148,
  417, 16768101, 11363290, 31, 8444042, 8086568, 1, 12844466, 265321, 0, 1232676, 13644283, 0,
  38047, 9111839, 0, 870, 6138264, 0, 14, 12545723, 0, 0, 3104126, 0, 0, 28824, 0, 0, 198, 0, 0, 1,
]);

// Exact round-3 Falcon complex roots of unity in bit-reversed order (2048 binary64 values).
// Derived lazily and deterministically via 128-bit BigInt fixed-point angle-addition recurrence on
// the first octant (m = 1..256) with IEEE-754 round-to-nearest-even and octant symmetry, avoiding
// both engine-dependent Math.sin/Math.cos and a 32 KB hex table. Pinned by SHAKE256 below.
let _complexRoots: Float64Array<ArrayBuffer> | undefined;
function getComplexRoots(): Float64Array<ArrayBuffer> {
  if (_complexRoots) return _complexRoots;
  const _0 = BigInt(0);
  const _1 = BigInt(1);
  const _52 = BigInt(52);
  const _53 = BigInt(53);
  const _128 = BigInt(128);
  const ONE = _1 << _128;
  const MASK52 = (_1 << _52) - _1;
  // theta = pi / 1024 in Q128: floor(pi * 2^128) >> 10.
  const TH = BigInt('0x3243f6a8885a308d313198a2e03707344') >> BigInt(10);
  const TH2 = (TH * TH) >> _128;
  // 6 Taylor terms suffice for theta ~ 0.003 (theta^12 / 12! < 2^-130).
  let c1 = ONE;
  let s1 = TH;
  let tc = ONE;
  let ts = TH;
  for (let k = 1; k <= 6; k++) {
    tc = ((tc * TH2) >> _128) / BigInt((2 * k - 1) * (2 * k));
    ts = ((ts * TH2) >> _128) / BigInt(2 * k * (2 * k + 1));
    c1 += k & 1 ? -tc : tc;
    s1 += k & 1 ? -ts : ts;
  }
  const toF64 = (x: bigint): number => {
    const b = x.toString(2).length - 1;
    const sh = BigInt(b - 52);
    let mant = x >> sh;
    const half = _1 << (sh - _1);
    const rem = x & ((_1 << sh) - _1);
    if (rem > half || (rem === half && (mant & _1) !== _0)) mant += _1;
    let exp = b + 895; // b - 128 + 1023
    if (mant === _1 << _53) {
      mant >>= _1;
      exp++;
    }
    return f64b((BigInt(exp) << _52) | (mant & MASK52));
  };
  const cosOct = new Float64Array(257);
  const sinOct = new Float64Array(257);
  for (let m = 1, c = c1, s = s1; m <= 256; m++) {
    cosOct[m] = toF64(c);
    sinOct[m] = toF64(s);
    const nc = (c * c1 - s * s1) >> _128;
    const ns = (s * c1 + c * s1) >> _128;
    c = nc;
    s = ns;
  }
  const roots = new Float64Array(2048);
  roots[2] = -0;
  roots[3] = 1;
  for (let k = 2; k < 1024; k++) {
    let m = 0;
    for (let i = 0, x = k; i < 10; i++, x >>= 1) m = (m << 1) | (x & 1);
    if (m <= 256) {
      roots[2 * k] = cosOct[m];
      roots[2 * k + 1] = sinOct[m];
    } else if (m <= 512) {
      roots[2 * k] = sinOct[512 - m];
      roots[2 * k + 1] = cosOct[512 - m];
    } else if (m <= 768) {
      roots[2 * k] = -sinOct[m - 512];
      roots[2 * k + 1] = cosOct[m - 512];
    } else {
      roots[2 * k] = -cosOct[1024 - m];
      roots[2 * k + 1] = sinOct[1024 - m];
    }
  }
  // Sanity check: catch any precision, endianness, or layout drift against the round-3 table.
  const rootBytes = u8f(baswap64If(Float64Array.from(roots)));
  const hash = bytesToHex(shake256OneShot(32, rootBytes));
  if (hash !== 'f45a496cf56ccc6e3e3395a20209206d81d71a7905a661447bd5bc0e24e0af1e') {
    throw new Error('COMPLEX_ROOTS mismatch');
  }
  _complexRoots = roots;
  return roots;
}

// Signed 16-bit Montgomery & Barrett constants for Falcon's two NTT moduli:
// q = 12289 (public/verify) and q_chk = 18433 (exact NTRU basis check).
const QINV = -12287; // Q * QINV === 1 (mod 2^16)
const BARRETT_Q = 5461; // round(2^26 / 12289)
const CHECK_Q = 18433; // prime, 9 * 2048 + 1; 19 has order 2048, so x^N + 1 splits mod it
const CHECK_QINV = -18431; // CHECK_Q * CHECK_QINV === 1 (mod 2^16)
const BARRETT_CHECK = 3641; // round(2^26 / 18433)

const NTT_TABLES = /* @__PURE__ */ (() => {
  const buildZetas = (q: number, root: number) => {
    const half = (q - 1) >> 1;
    const pows = new Uint16Array(1024);
    for (let i = 0, p = 1; i < 1024; i++, p = (p * root) % q) pows[i] = p;
    const out = new Int16Array(1024);
    let z1 = 0;
    for (let i = 0; i < 1024; i++) {
      let brv = 0;
      for (let b = 0, x = i; b < 10; b++, x >>= 1) brv = (brv << 1) | (x & 1);
      const z = pows[brv];
      if (i === 1) z1 = z;
      const r = (((z * 65536) % q) + q) % q;
      out[i] = r > half ? r - q : r;
    }
    return { out, z1 };
  };
  const main = buildZetas(Q, 7);
  const chk = buildZetas(CHECK_Q, 19);
  return {
    zetasMont: main.out,
    checkZetasMont: chk.out,
    z1: main.z1,
  };
})();

// BEGIN generated Falcon NTT
// Generated by test/misc/unrolled-falcon.js from Falcon NTT schedules. Do not edit by hand.
// prettier-ignore
function nttForward(a: Int32Array, n: number): void {
  const zetas = NTT_TABLES.zetasMont;
  let k = 0;
  let len = n >> 1;
  for (; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < n; start += step) {
      const z0 = zetas[++k], k1 = k << 1;
      const z1 = zetas[k1], z2 = zetas[k1 + 1];
      for (let j = start, end = start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const p2 = Math.imul(x2, z0);
        const t2 = (p2 - Math.imul((Math.imul(p2, QINV) << 16) >> 16, Q)) >> 16;
        const p3 = Math.imul(x3, z0);
        const t3 = (p3 - Math.imul((Math.imul(p3, QINV) << 16) >> 16, Q)) >> 16;
        const y0 = (x0 + t2) | 0, y2 = (x0 - t2) | 0, y1 = (x1 + t3) | 0, y3 = (x1 - t3) | 0;
        const q1 = Math.imul(y1, z1);
        const u1 = (q1 - Math.imul((Math.imul(q1, QINV) << 16) >> 16, Q)) >> 16;
        const q3 = Math.imul(y3, z2);
        const u3 = (q3 - Math.imul((Math.imul(q3, QINV) << 16) >> 16, Q)) >> 16;
        a[j] = (y0 + u1) | 0; a[j1] = (y0 - u1) | 0;
        a[j2] = (y2 + u3) | 0; a[j3] = (y2 - u3) | 0;
      }
    }
    k += n / len;
  }
  if (len === 1) {
    for (let start = 0; start < n; start += 2) {
      const z = zetas[++k];
      const x0 = a[start], x1 = a[start + 1], p0 = Math.imul(x1, z);
      const t0 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;
      a[start] = (x0 + t0) | 0; a[start + 1] = (x0 - t0) | 0;
    }
  }
}

// prettier-ignore
function nttInverse(a: Int32Array, n: number, scaleMont: number, z1ScaleMont: number): void {
  const zetas = NTT_TABLES.zetasMont;
  let len = 1;
  if (n === 512) {
    let k = 511;
    for (let start = 0; start < 512; start += 2) {
      const z = zetas[k--];
      const x0 = a[start], x1 = a[start + 1], d0 = (x1 - x0) | 0, p0 = Math.imul(d0, z);
      a[start] = (x0 + x1) | 0;
      a[start + 1] = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;
    }
    len = 2;
  }
  const qtr = n >> 2;
  for (; len < qtr; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = (n / dbl) - 1; start < n; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL = zetas[kL], zR = zetas[kR], zP = zetas[kp];
      for (let j = start, end = start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0, p0 = Math.imul(d0, zL);
        const y1 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;
        const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0, p1 = Math.imul(d1, zR);
        const y3 = (p1 - Math.imul((Math.imul(p1, QINV) << 16) >> 16, Q)) >> 16;
        a[j] = (y0 + y2) | 0;
        const d2 = (y2 - y0) | 0, p2 = Math.imul(d2, zP);
        a[j2] = (p2 - Math.imul((Math.imul(p2, QINV) << 16) >> 16, Q)) >> 16;
        a[j1] = (y1 + y3) | 0;
        const d3 = (y3 - y1) | 0, p3 = Math.imul(d3, zP);
        a[j3] = (p3 - Math.imul((Math.imul(p3, QINV) << 16) >> 16, Q)) >> 16;
      }
    }
    for (let i = 0; i < n; i++) {
      const v = a[i];
      a[i] = (v - Math.imul((Math.imul(v, BARRETT_Q) + 33554432) >> 26, Q)) | 0;
    }
  }
  const half = n >> 1, zL = zetas[3], zR = zetas[2];
  for (let j = 0; j < qtr; j++) {
    const j1 = j + qtr, j2 = j + half, j3 = j2 + qtr;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0, p0 = Math.imul(d0, zL);
    const y1 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;
    const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0, p1 = Math.imul(d1, zR);
    const y3 = (p1 - Math.imul((Math.imul(p1, QINV) << 16) >> 16, Q)) >> 16;
    const s0 = (y0 + y2) | 0, pS0 = Math.imul(s0, scaleMont);
    a[j] = (pS0 - Math.imul((Math.imul(pS0, QINV) << 16) >> 16, Q)) >> 16;
    const d2 = (y2 - y0) | 0, pD2 = Math.imul(d2, z1ScaleMont);
    a[j2] = (pD2 - Math.imul((Math.imul(pD2, QINV) << 16) >> 16, Q)) >> 16;
    const s1 = (y1 + y3) | 0, pS1 = Math.imul(s1, scaleMont);
    a[j1] = (pS1 - Math.imul((Math.imul(pS1, QINV) << 16) >> 16, Q)) >> 16;
    const d3 = (y3 - y1) | 0, pD3 = Math.imul(d3, z1ScaleMont);
    a[j3] = (pD3 - Math.imul((Math.imul(pD3, QINV) << 16) >> 16, Q)) >> 16;
  }
}

// prettier-ignore
function checkNTTForward(a: Int32Array, n: number): void {
  const zetas = NTT_TABLES.checkZetasMont;
  let k = 0;
  let len = n >> 1;
  for (; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < n; start += step) {
      const z0 = zetas[++k], k1 = k << 1;
      const z1 = zetas[k1], z2 = zetas[k1 + 1];
      for (let j = start, end = start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const p2 = Math.imul(x2, z0);
        const t2 = (p2 - Math.imul((Math.imul(p2, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;
        const p3 = Math.imul(x3, z0);
        const t3 = (p3 - Math.imul((Math.imul(p3, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;
        const y0 = (x0 + t2) | 0, y2 = (x0 - t2) | 0, y1 = (x1 + t3) | 0, y3 = (x1 - t3) | 0;
        const q1 = Math.imul(y1, z1);
        const u1 = (q1 - Math.imul((Math.imul(q1, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;
        const q3 = Math.imul(y3, z2);
        const u3 = (q3 - Math.imul((Math.imul(q3, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;
        a[j] = (y0 + u1) | 0; a[j1] = (y0 - u1) | 0;
        a[j2] = (y2 + u3) | 0; a[j3] = (y2 - u3) | 0;
      }
    }
    k += n / len;
    // Mid-pass Barrett for N=1024 only (N=512 visits 256, 64, 16, 4, 1 and stays within bounds).
    if (len === 32) {
      for (let i = 0; i < n; i++) {
        const v = a[i];
        a[i] = (v - Math.imul((Math.imul(v, BARRETT_CHECK) + 33554432) >> 26, CHECK_Q)) | 0;
      }
    }
  }
  if (len === 1) {
    for (let start = 0; start < n; start += 2) {
      const z = zetas[++k];
      const x0 = a[start], x1 = a[start + 1], p0 = Math.imul(x1, z);
      const t0 = (p0 - Math.imul((Math.imul(p0, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;
      a[start] = (x0 + t0) | 0; a[start + 1] = (x0 - t0) | 0;
    }
  }
  for (let i = 0; i < n; i++) {
    const v = a[i];
    a[i] = (v - Math.imul((Math.imul(v, BARRETT_CHECK) + 33554432) >> 26, CHECK_Q)) | 0;
  }
}
// END generated Falcon NTT

const barrettQ = (v: number): number =>
  (v - Math.imul((Math.imul(v, BARRETT_Q) + 33554432) >> 26, Q)) | 0;
const canonQ = (v: number): number => {
  const r = barrettQ(v);
  let c = r + ((r >> 31) & Q);
  c -= Q & ~((c - Q) >> 31);
  return c;
};
const mont16Q = (p: number): number => (p - Math.imul((Math.imul(p, QINV) << 16) >> 16, Q)) >> 16;

// Falcon's q-field Montgomery kernel for scalar inversion (used once per batch inversion).
const intField = {
  mul(x: number, y: number) {
    let z = Math.imul(x, y);
    let w = Math.imul(Q, Math.imul(z, Q0I) & 0xffff);
    z = ((z + w) >>> 16) - Q;
    z += Q & (z >> 31);
    return z >>> 0;
  },
  inv(y: number): number {
    // y^(q-2) mod q -> returns y^-1 * R mod q
    if (y === 0) throw new Error('divison by zero');
    const e00 = this.mul(y, R2); // e0 = 1
    const e01 = this.mul(e00, e00); // 2 * e0 = 2
    const e02 = this.mul(e01, e00); // e1 + e0 = 3
    const e03 = this.mul(e02, e01); // e3 = e2 + e1 = 5
    const e04 = this.mul(e03, e03); // e4 = 2 * e3 = 10
    const e05 = this.mul(e04, e04); // e5 = 2 * e4 = 20
    const e06 = this.mul(e05, e05); // e6 = 2 * e5 = 40
    const e07 = this.mul(e06, e06); // e7 = 2 * e6 = 80
    const e08 = this.mul(e07, e07); // e8 = 2 * e7 = 160
    const e09 = this.mul(e08, e02); // e9 = e8 + e2 = 163
    const e10 = this.mul(e09, e08); // e10 = e9 + e8 = 323
    const e11 = this.mul(e10, e10); // e11 = 2 * e10 = 646
    const e12 = this.mul(e11, e11); // e12 = 2 * e11 = 1292
    const e13 = this.mul(e12, e09); // e13 = e12 + e9 = 1455
    const e14 = this.mul(e13, e13); // e14 = 2 * e13 = 2910
    const e15 = this.mul(e14, e14); // e15 = 2 * e14 = 5820
    const e16 = this.mul(e15, e10); // e16 = e15 + e10 = 6143
    const e17 = this.mul(e16, e16); // e17 = 2 * e16 = 12286
    const e18 = this.mul(e17, e00); // e18 = e17 + e0 = 12287
    return e18;
  },
};

// Montgomery batch inversion of NTT(f): checks every lane is nonzero and writes
// f_i^-1 * R (extraR=false) or f_i^-1 * R^2 (extraR=true) into `out`.
function batchInvertNTT(fNtt: Int32Array, out: Int32Array, n: number, extraR: boolean): void {
  const pref = new Int32Array(n);
  try {
    let cur = canonQ(fNtt[0]);
    if (cur === 0) throw new RangeError('invalid secretKey: non-invertible f');
    fNtt[0] = cur;
    pref[0] = cur;
    for (let i = 1; i < n; i++) {
      const ti = canonQ(fNtt[i]);
      if (ti === 0) throw new RangeError('invalid secretKey: non-invertible f');
      fNtt[i] = ti;
      cur = intField.mul(cur, ti);
      pref[i] = cur;
    }
    let acc = intField.inv(cur); // prod(ti)^-1 * R^n
    if (extraR) acc = intField.mul(acc, R2); // prod(ti)^-1 * R^(n+1)
    for (let i = n - 1; i > 0; i--) {
      out[i] = intField.mul(acc, pref[i - 1]);
      acc = intField.mul(acc, fNtt[i]);
    }
    out[0] = acc;
  } finally {
    pref.fill(0);
  }
}

function smallSqnorm(f: SPoly, n: number): number {
  let s = 0;
  let ng = 0;
  for (let u = 0; u < n; u++) {
    const z = f[u];
    s = (s + z * z) >>> 0;
    ng |= s;
  }
  return (s | -(ng >>> 31)) >>> 0;
}

// Bit-exact flat Float64Array FFT / iFFT / split / merge / LDL* tree kernels.
// Layout matches round-3 Falcon: f[0..hn-1] = real parts, f[hn..n-1] = imaginary parts.
function flatFFT(f: Float64Array, logn: number): void {
  const roots = getComplexRoots();
  const n = 1 << logn;
  const hn = n >> 1;
  let t = hn;
  for (let u = 1, m = 2; u < logn; u++, m <<= 1) {
    const ht = t >> 1;
    const hm = m >> 1;
    for (let i1 = 0, j1 = 0; i1 < hm; i1++, j1 += t) {
      const s = roots[(m + i1) << 1];
      const si = roots[((m + i1) << 1) + 1];
      for (let j = j1, j2 = j1 + ht; j < j2; j++) {
        const xRe = f[j];
        const xIm = f[j + hn];
        const yRe = f[j + ht];
        const yIm = f[j + ht + hn];
        const aRe = yRe * s - yIm * si;
        const aIm = yRe * si + yIm * s;
        f[j] = xRe + aRe;
        f[j + hn] = xIm + aIm;
        f[j + ht] = xRe - aRe;
        f[j + ht + hn] = xIm - aIm;
      }
    }
    t = ht;
  }
}

function flatIFFT(f: Float64Array, logn: number): void {
  const roots = getComplexRoots();
  const n = 1 << logn;
  const hn = n >> 1;
  let t = 1;
  let m = n;
  for (let u = logn; u > 1; u--) {
    const hm = m >> 1;
    const dt = t << 1;
    for (let i1 = 0, j1 = 0; j1 < hn; i1++, j1 += dt) {
      const s = roots[(hm + i1) << 1];
      const si = -roots[((hm + i1) << 1) + 1];
      for (let j = j1, j2 = j1 + t; j < j2; j++) {
        const xRe = f[j];
        const xIm = f[j + hn];
        const yRe = f[j + t];
        const yIm = f[j + t + hn];
        f[j] = xRe + yRe;
        f[j + hn] = xIm + yIm;
        const dRe = xRe - yRe;
        const dIm = xIm - yIm;
        f[j + t] = dRe * s - dIm * si;
        f[j + t + hn] = dRe * si + dIm * s;
      }
    }
    t = dt;
    m = hm;
  }
  const ni = 1.0 / hn;
  for (let i = 0; i < n; i++) f[i] *= ni;
}

function splitFFTf(
  f0: Float64Array,
  f0Off: number,
  f1: Float64Array,
  f1Off: number,
  f: Float64Array,
  fOff: number,
  logn: number
): void {
  const n = 1 << logn;
  const hn = n >> 1;
  const qn = hn >> 1;
  if (logn === 1) {
    f0[f0Off] = f[fOff];
    f1[f1Off] = f[fOff + 1];
    return;
  }
  const roots = getComplexRoots();
  for (let i = 0; i < qn; i++) {
    const idx = fOff + (i << 1);
    const aRe = f[idx];
    const aIm = f[idx + hn];
    const bRe = f[idx + 1];
    const bIm = f[idx + 1 + hn];
    f0[f0Off + i] = (aRe + bRe) * 0.5;
    f0[f0Off + i + qn] = (aIm + bIm) * 0.5;
    const dRe = aRe - bRe;
    const dIm = aIm - bIm;
    const rIdx = (i + hn) << 1;
    const wRe = roots[rIdx];
    const wIm = -roots[rIdx + 1];
    f1[f1Off + i] = (dRe * wRe - dIm * wIm) * 0.5;
    f1[f1Off + i + qn] = (dRe * wIm + dIm * wRe) * 0.5;
  }
}

function splitSelfAdjFFTf(
  f0: Float64Array,
  f0Off: number,
  f1: Float64Array,
  f1Off: number,
  f: Float64Array,
  fOff: number,
  logn: number
): void {
  const n = 1 << logn;
  const hn = n >> 1;
  const qn = hn >> 1;
  if (logn === 1) {
    f0[f0Off] = f[fOff];
    f1[f1Off] = 0.0;
    return;
  }
  const roots = getComplexRoots();
  for (let i = 0; i < qn; i++) {
    const idx = fOff + (i << 1);
    const aRe = f[idx];
    const aIm = f[idx + hn];
    const bRe = f[idx + 1];
    const bIm = f[idx + 1 + hn];
    f0[f0Off + i] = (aRe + bRe) * 0.5;
    f0[f0Off + i + qn] = (aIm + bIm) * 0.5;
    const dRe = aRe - bRe;
    const rIdx = (i + hn) << 1;
    f1[f1Off + i] = roots[rIdx] * dRe * 0.5;
    f1[f1Off + i + qn] = -roots[rIdx + 1] * dRe * 0.5;
  }
}

function mergeFFTf(
  f: Float64Array,
  fOff: number,
  f0: Float64Array,
  f0Off: number,
  f1: Float64Array,
  f1Off: number,
  logn: number
): void {
  const n = 1 << logn;
  const hn = n >> 1;
  const qn = hn >> 1;
  if (logn === 1) {
    f[fOff] = f0[f0Off];
    f[fOff + 1] = f1[f1Off];
    return;
  }
  const roots = getComplexRoots();
  for (let i = 0; i < qn; i++) {
    const aRe = f0[f0Off + i];
    const aIm = f0[f0Off + i + qn];
    const bRe = f1[f1Off + i];
    const bIm = f1[f1Off + i + qn];
    const rIdx = (i + hn) << 1;
    const wRe = roots[rIdx];
    const wIm = roots[rIdx + 1];
    const cRe = bRe * wRe - bIm * wIm;
    const cIm = bRe * wIm + bIm * wRe;
    const idx = fOff + (i << 1);
    f[idx] = aRe + cRe;
    f[idx + hn] = aIm + cIm;
    f[idx + 1] = aRe - cRe;
    f[idx + 1 + hn] = aIm - cIm;
  }
}

const ffldlTreeSize = (logn: number): number => (logn + 1) << logn;

// Algorithm 8: LDL*(G) on flat [re..., im...] halves of length hn each:
// l10 = conj(g01 / g00) and d11 = g11 - |g01|^2 / g00. g00 and g11 are self-adjoint, so only
// their real halves enter the arithmetic and d11 keeps g11's imaginary half. The Gram inputs are
// read-only: buildLDLTree() aliases g00 and g11 for both children of a node.
function ldlFlat(
  l10: Float64Array,
  l10Off: number,
  d11: Float64Array,
  d11Off: number,
  g00: Float64Array,
  g00Off: number,
  g01: Float64Array,
  g01Off: number,
  g11: Float64Array,
  g11Off: number,
  hn: number
): void {
  for (let i = 0; i < hn; i++) {
    const invG00 = 1.0 / g00[g00Off + i];
    const g01Re = g01[g01Off + i];
    const g01Im = g01[g01Off + i + hn];
    const muRe = g01Re * invG00;
    const muIm = g01Im * invG00;
    d11[d11Off + i] = g11[g11Off + i] - (muRe * g01Re + muIm * g01Im);
    d11[d11Off + i + hn] = g11[g11Off + i + hn];
    l10[l10Off + i] = muRe;
    l10[l10Off + i + hn] = -muIm;
  }
}

// Precompute the flat LDL* tree T for basis B in FFT form and validate every leaf sigma'.
function buildLDLTree(
  lognTop: number,
  invSig: number,
  sigMin: number,
  b00: Float64Array,
  b01: Float64Array,
  b10: Float64Array,
  b11: Float64Array
): Float64Array<ArrayBuffer> {
  const nTop = 1 << lognTop;
  const hnTop = nTop >> 1;
  const tree = new Float64Array(ffldlTreeSize(lognTop));
  const g00 = new Float64Array(nTop);
  const g01 = new Float64Array(nTop);
  const g11 = new Float64Array(nTop);
  const tmp = new Float64Array(nTop * 8);
  try {
    for (let i = 0; i < hnTop; i++) {
      const r00 = b00[i];
      const i00 = b00[i + hnTop];
      const r01 = b01[i];
      const i01 = b01[i + hnTop];
      const r10 = b10[i];
      const i10 = b10[i + hnTop];
      const r11 = b11[i];
      const i11 = b11[i + hnTop];
      g00[i] = r00 * r00 + i00 * i00 + r01 * r01 + i01 * i01;
      const uRe = r00 * r10 - i00 * -i10;
      const uIm = r00 * -i10 + i00 * r10;
      const vRe = r01 * r11 - i01 * -i11;
      const vIm = r01 * -i11 + i01 * r11;
      g01[i] = uRe + vRe;
      g01[i + hnTop] = uIm + vIm;
      g11[i] = r10 * r10 + i10 * i10 + r11 * r11 + i11 * i11;
    }
    const rec = (
      tOff: number,
      logn: number,
      g00Buf: Float64Array,
      g00Off: number,
      g01Buf: Float64Array,
      g01Off: number,
      g11Buf: Float64Array,
      g11Off: number,
      tmpOff: number
    ): void => {
      if (logn === 0) {
        const leaf = Math.sqrt(g00Buf[g00Off]) * invSig;
        const sigmaPrime = 1 / leaf;
        if (!(sigmaPrime >= sigMin && sigmaPrime <= SIGMA_MAX))
          throw new RangeError('invalid secretKey: sampler sigma out of range');
        tree[tOff] = leaf;
        return;
      }
      const n = 1 << logn;
      const hn = n >> 1;
      const d11Off = tmpOff;
      ldlFlat(tree, tOff, tmp, d11Off, g00Buf, g00Off, g01Buf, g01Off, g11Buf, g11Off, hn);
      const d00_0 = tmpOff + n;
      const d00_1 = d00_0 + hn;
      const d11_0 = d00_1 + hn;
      const d11_1 = d11_0 + hn;
      splitSelfAdjFFTf(tmp, d00_0, tmp, d00_1, g00Buf, g00Off, logn);
      splitSelfAdjFFTf(tmp, d11_0, tmp, d11_1, tmp, d11Off, logn);
      const subSize = ffldlTreeSize(logn - 1);
      // Left child = T0 (from g00), Right child = T1 (from d11).
      rec(tOff + n, logn - 1, tmp, d00_0, tmp, d00_1, tmp, d00_0, d11_1 + hn);
      rec(tOff + n + subSize, logn - 1, tmp, d11_0, tmp, d11_1, tmp, d11_0, d11_1 + hn);
    };
    rec(0, lognTop, g00, 0, g01, 0, g11, 0, 0);
    return tree;
  } catch (e) {
    tree.fill(0);
    throw e;
  } finally {
    cleanBytes(g00, g01, g11, tmp);
  }
}

// Unrolled Algorithm 13: ApproxExp(x, ccs) — exact Horner evaluation with zero allocations.
function ApproxExp(x: number, ccs: number): number {
  const y = -x;
  let z = 0.000000002073772366009083061987;
  z = z * y + 0.000000025299506379442070029551;
  z = z * y + 0.000000275607356160477811864927;
  z = z * y + 0.000002755586350219122514855659;
  z = z * y + 0.000024801566833585381209939524;
  z = z * y + 0.000198412739277311890541063977;
  z = z * y + 0.001388888894063186997887560103;
  z = z * y + 0.008333333327800835146903501993;
  z = z * y + 0.041666666666110491190622155955;
  z = z * y + 0.166666666666984014666397229121;
  z = z * y + 0.500000000000019206858326015208;
  z = z * y + 0.99999999999999489297408672428;
  return ccs * (1.0 + z * y);
}

// Actual api
type FalconOpts = {
  N: number;
  // Table 3.3 total padded detached bytes. In padded mode it drives `.lengths.signature` and the
  // payload width `sigLen - 1 - NONCELEN`.
  sigLen: number;
  padded: boolean;
  fgBits: number;
  FGBits: number;
  // Compressed-s payload bytes only, excluding the detached header byte and 40-byte nonce.
  paddedLen: number;
  // Maximum compressed-s payload emitted by sign(). Unpadded detached verification enforces the
  // same Round-3 ceiling before decoding.
  maxS2Len: number;
  invSigma: number;
  sigmaMin: number;
  l2Bound: number;
};

type FalconRandom = (bytesLength?: number) => Uint8Array;
type FalconSigOpts = SigOpts & { random?: FalconRandom };
// Supplies the public nonce and the sampler seed for one signature.
type SignCoins = (sk: Uint8Array, msg: Uint8Array) => { nonce: Uint8Array; seed: Uint8Array };
/** Falcon attached-signature API. */
export type FalconAttached = CryptoKeys & {
  /** Key lengths plus the 48-byte sampler-seed hook for signing. */
  lengths: CryptoKeys['lengths'] & { signRand?: number };
  /**
   * Signs a message and appends it to the returned attached signature.
   * @param msg Message bytes to sign.
   * @param secretKey Falcon secret key bytes.
   * @param opts Optional Falcon signing options.
   * @returns Attached signature containing both the message and signature.
   */
  seal(msg: Uint8Array, secretKey: Uint8Array, opts?: FalconSigOpts): Uint8Array<ArrayBuffer>;
  /**
   * Verifies an attached signature and returns the embedded message.
   * @param sig Attached Falcon signature bytes.
   * @param publicKey Falcon public key bytes.
   * @param opts Optional verification options.
   * @returns Fresh message bytes that do not alias either input when the signature is valid.
   */
  open(sig: Uint8Array, publicKey: Uint8Array, opts?: VerOpts): Uint8Array<ArrayBuffer>;
};
/** Options of `internal.sign`. */
export type FalconInternalSignOpts = {
  /**
   * Source of the 48-byte sampler seed. For tests only. Default:
   * SHAKE256("noble-falcon-internal-v1" || secretKey || hash point packed like a public key),
   * so the same key and point give the same s2.
   */
  random?: FalconRandom;
};
/**
 * Falcon on an externally computed hash point, for protocols that replace the SHAKE256
 * hash-to-point (e.g. on-chain verifiers). Same idea as ML-DSA `internal` + `externalMu`.
 * A signature is also valid for any point close to the signed one (s1 only has to stay short):
 * the caller's hash-to-point must be a cryptographic hash, never a raw or attacker-chosen point.
 * Signing is deterministic: the sampler seed comes from the secret key and the hash point. Two
 * different signatures of one point would leak key material, so signing a point again must give
 * the same s2.
 * May change or be removed once FN-DSA (FIPS-206) is out.
 */
export type FalconInternal = {
  /**
   * Signs a hash point. Deterministic: the same key and point give the same s2.
   * @param hashPoint - N coefficients in [0, q), output of the caller's hash-to-point.
   * @param secretKey - Falcon secret key bytes.
   * @param opts - Optional internal signing options. See {@link FalconInternalSignOpts}.
   * @returns Raw signed s2 polynomial (uncompressed). Unlike `sign`, it skips the
   * compressed-length check, so it may not fit this scheme's signature encoding (padded variants
   * give the same s2 as unpadded ones).
   */
  sign(
    hashPoint: Uint16Array,
    secretKey: Uint8Array,
    opts?: FalconInternalSignOpts
  ): Int16Array<ArrayBuffer>;
  /**
   * Checks a raw s2 polynomial against a hash point.
   * Returns `false` for invalid signatures or malformed/non-canonical public keys.
   * Throws on malformed argument types, wrong lengths, or out-of-range hash-point coefficients.
   * @param s2 - Raw signed s2 polynomial.
   * @param hashPoint - N coefficients in [0, q).
   * @param publicKey - Falcon public key bytes.
   * @returns Whether s2 is a valid signature of the hash point.
   */
  verify(s2: Int16Array, hashPoint: Uint16Array, publicKey: Uint8Array): boolean;
};
/** Falcon detached-signature API with an attached-signature helper. */
export type Falcon = Signer & {
  /** Attached-signature helper for the same Falcon parameter set. */
  attached: FalconAttached;
  /** Sign / verify an externally computed hash point. */
  internal: FalconInternal;
};

// 26-bit Float64-exact NTT primes (p = k * 2048 + 1 < 2^26, so p^2 < 2^52 < 2^53)
// and balanced Kronecker BigInt helpers for exact NTRUSolve polynomial arithmetic.
const NTRU_P0 = 67104769; // 32766 * 2048 + 1, primitive root 17
const NTRU_P1 = 67090433; // 32759 * 2048 + 1, primitive root 3
const NTRU_INV_P0 = 1 / NTRU_P0;
const NTRU_INV_P1 = 1 / NTRU_P1;
const NTRU_P0_HALF = 33552384; // (P0 - 1) / 2
const NTRU_P01 = NTRU_P0 * NTRU_P1; // 4502088159254777 < 2^52 (exact in Float64)
const NTRU_P01_HALF = Math.floor(NTRU_P01 / 2);

const powModF64 = (a: number, e: number, p: number): number => {
  let r = 1;
  a %= p;
  while (e > 0) {
    if (e & 1) r = (r * a) % p;
    a = (a * a) % p;
    e >>>= 1;
  }
  return r;
};

type NtruNttTable = {
  zetas: Float64Array<ArrayBuffer>;
  izetas: Float64Array<ArrayBuffer>;
  invN: Float64Array<ArrayBuffer>;
};
let _ntruNtt: { t0: NtruNttTable; t1: NtruNttTable; p0InvP1: number } | undefined;
function getNtruNtt() {
  if (_ntruNtt) return _ntruNtt;
  const build = (p: number, g: number): NtruNttTable => {
    const psi = powModF64(g, (p - 1) / 2048, p);
    const invPsi = powModF64(psi, p - 2, p);
    const zetas = new Float64Array(1024);
    const izetas = new Float64Array(1024);
    const invN = new Float64Array(11);
    for (let i = 0; i < 1024; i++) {
      let brv = 0;
      for (let b = 0, x = i; b < 10; b++, x >>= 1) brv = (brv << 1) | (x & 1);
      zetas[i] = powModF64(psi, brv, p);
      izetas[i] = powModF64(invPsi, brv, p);
    }
    for (let l = 0; l <= 10; l++) invN[l] = powModF64(1 << l, p - 2, p);
    return { zetas, izetas, invN };
  };
  _ntruNtt = {
    t0: build(NTRU_P0, 17),
    t1: build(NTRU_P1, 3),
    p0InvP1: powModF64(NTRU_P0, NTRU_P1 - 2, NTRU_P1),
  };
  return _ntruNtt;
}

function ntt26Fwd(a: Float64Array, n: number, p: number, invP: number, zetas: Float64Array): void {
  let k = 1;
  for (let len = n >> 1; len >= 1; len >>= 1) {
    for (let start = 0; start < n; start += len << 1) {
      const z = zetas[k++];
      for (let j = start, end = start + len; j < end; j++) {
        const aj = a[j];
        const prod = a[j + len] * z;
        let t = prod - Math.floor(prod * invP) * p;
        if (t >= p) t -= p;
        else if (t < 0) t += p;
        let u = aj + t;
        if (u >= p) u -= p;
        let v = aj - t;
        if (v < 0) v += p;
        a[j] = u;
        a[j + len] = v;
      }
    }
  }
}

function ntt26Inv(
  a: Float64Array,
  n: number,
  logn: number,
  p: number,
  invP: number,
  izetas: Float64Array,
  invN: Float64Array
): void {
  for (let len = 1; len < n; len <<= 1) {
    let k = n / (len << 1);
    for (let start = 0; start < n; start += len << 1) {
      const z = izetas[k++];
      for (let j = start, end = start + len; j < end; j++) {
        const aj = a[j];
        const ajl = a[j + len];
        let u = aj + ajl;
        if (u >= p) u -= p;
        let d = aj - ajl;
        if (d < 0) d += p;
        const prod = d * z;
        let v = prod - Math.floor(prod * invP) * p;
        if (v >= p) v -= p;
        else if (v < 0) v += p;
        a[j] = u;
        a[j + len] = v;
      }
    }
  }
  const s = invN[logn];
  for (let i = 0; i < n; i++) {
    const prod = a[i] * s;
    let v = prod - Math.floor(prod * invP) * p;
    if (v >= p) v -= p;
    else if (v < 0) v += p;
    a[i] = v;
  }
}

function bigIntBitLen(x: bigint): number {
  if (x === _0n) return 0;
  const ax = x < _0n ? -x : x;
  return ax.toString(16).length * 4;
}

function maxPolyAbsBig(a: BPoly): bigint {
  let m = _0n;
  for (let i = 0; i < a.length; i++) {
    const v = a[i] < _0n ? -a[i] : a[i];
    if (v > m) m = v;
  }
  return m;
}

const MAX_SAFE_BIG = /* @__PURE__ */ BigInt(Number.MAX_SAFE_INTEGER);

function packBalancedBig(a: BPoly, W: number): bigint {
  const Wb = BigInt(W);
  const rec = (lo: number, hi: number): bigint => {
    const len = hi - lo;
    if (len === 1) return a[lo];
    if (len === 2) return a[lo] + (a[lo + 1] << Wb);
    const mid = lo + (len >> 1);
    return rec(lo, mid) + (rec(mid, hi) << BigInt((mid - lo) * W));
  };
  return rec(0, a.length);
}

function packBalancedI32(a: Int32Array, W: number): bigint {
  const Wb = BigInt(W);
  const rec = (lo: number, hi: number): bigint => {
    const len = hi - lo;
    if (len === 1) return BigInt(a[lo]);
    if (len === 2) return BigInt(a[lo]) + (BigInt(a[lo + 1]) << Wb);
    const mid = lo + (len >> 1);
    return rec(lo, mid) + (rec(mid, hi) << BigInt((mid - lo) * W));
  };
  return rec(0, a.length);
}

function unpackBalancedNegacyclic(P: bigint, n: number, W: number): BPoly {
  const out: BPoly = new Array(n << 1);
  const splitRec = (val: bigint, off: number, len: number): void => {
    if (len === 1) {
      out[off] = val;
      return;
    }
    const half = len >> 1;
    const shift = BigInt(half * W);
    const base = _1n << shift;
    let lo = val & (base - _1n);
    let hi = val >> shift;
    if (lo >= base >> _1n) {
      lo -= base;
      hi += _1n;
    }
    splitRec(lo, off, half);
    splitRec(hi, off + half, len - half);
  };
  splitRec(P, 0, n << 1);
  const res: BPoly = new Array(n);
  for (let i = 0; i < n; i++) res[i] = out[i] - out[i + n];
  return res;
}

const ntt26Mod = (prod: number, p: number, invP: number): number => {
  let v = prod - Math.floor(prod * invP) * p;
  if (v >= p) v -= p;
  else if (v < 0) v += p;
  return v;
};

function ntt26Load(
  dst: Float64Array,
  src: BPoly | Int32Array,
  n: number,
  p: number,
  invP: number,
  zetas: Float64Array
): void {
  for (let i = 0; i < n; i++) {
    let v = Number(src[i]) % p;
    if (v < 0) v += p;
    dst[i] = v;
  }
  ntt26Fwd(dst, n, p, invP, zetas);
}

function ntt26MulInv(
  out: Float64Array,
  a: Float64Array,
  b: Float64Array,
  n: number,
  logn: number,
  p: number,
  invP: number,
  t: { izetas: Float64Array; invN: Float64Array }
): void {
  for (let i = 0; i < n; i++) out[i] = ntt26Mod(a[i] * b[i], p, invP);
  ntt26Inv(out, n, logn, p, invP, t.izetas, t.invN);
}

const crt26 = (x0: number, x1: number): number => {
  let d = x1 - (x0 % NTRU_P1);
  if (d < 0) d += NTRU_P1;
  let v = x0 + ntt26Mod(d * getNtruNtt().p0InvP1, NTRU_P1, NTRU_INV_P1) * NTRU_P0;
  if (v > NTRU_P01_HALF) v -= NTRU_P01;
  return v;
};

// Exact negacyclic product b * c mod (x^n + 1) over Z:
// dispatches to schoolbook (n <= 16), 1- or 2-prime 26-bit Float64 NTT, or balanced Kronecker.
function mulNegacyclicBig(n: number, logn: number, b: BPoly, c: BPoly, same = false): BPoly {
  if (n <= 16) {
    const out: BPoly = new Array(n);
    for (let k = 0; k < n; k++) {
      let s = _0n;
      for (let i = 0; i <= k; i++) s += b[i] * c[k - i];
      for (let i = k + 1; i < n; i++) s -= b[i] * c[k + n - i];
      out[k] = s;
    }
    return out;
  }
  const maxB = maxPolyAbsBig(b);
  const maxC = same ? maxB : maxPolyAbsBig(c);
  if (maxB === _0n || maxC === _0n) return new Array(n).fill(_0n);
  if (maxB <= MAX_SAFE_BIG && maxC <= MAX_SAFE_BIG) {
    const bound = n * Number(maxB) * Number(maxC);
    if (bound < NTRU_P01_HALF) {
      const { t0, t1 } = getNtruNtt();
      const a0 = new Float64Array(n);
      ntt26Load(a0, b, n, NTRU_P0, NTRU_INV_P0, t0.zetas);
      const b0 = same ? a0 : new Float64Array(n);
      if (!same) ntt26Load(b0, c, n, NTRU_P0, NTRU_INV_P0, t0.zetas);
      ntt26MulInv(a0, a0, b0, n, logn, NTRU_P0, NTRU_INV_P0, t0);
      const out: BPoly = new Array(n);
      if (bound < NTRU_P0_HALF) {
        for (let i = 0; i < n; i++) {
          let v = a0[i];
          if (v > NTRU_P0_HALF) v -= NTRU_P0;
          out[i] = BigInt(v);
        }
        return out;
      }
      const a1 = new Float64Array(n);
      ntt26Load(a1, b, n, NTRU_P1, NTRU_INV_P1, t1.zetas);
      const b1 = same ? a1 : new Float64Array(n);
      if (!same) ntt26Load(b1, c, n, NTRU_P1, NTRU_INV_P1, t1.zetas);
      ntt26MulInv(a1, a1, b1, n, logn, NTRU_P1, NTRU_INV_P1, t1);
      for (let i = 0; i < n; i++) out[i] = BigInt(crt26(a0[i], a1[i]));
      return out;
    }
  }
  const W = bigIntBitLen(maxB) + bigIntBitLen(maxC) + logn + 2;
  const B = packBalancedBig(b, W);
  const C = same ? B : packBalancedBig(c, W);
  return unpackBalancedNegacyclic(B * C, n, W);
}

// Extended Euclidean modular inverse for NTRUSolve base case (n = 1, positive a, m).
function invertBigInt(a: bigint, m: bigint): bigint | null {
  if (m <= _1n) return null;
  let r0 = m;
  let r1 = a % m;
  let t0 = _0n;
  let t1 = _1n;
  while (r1 !== _0n) {
    const q = r0 / r1;
    const r2 = r0 - q * r1;
    r0 = r1;
    r1 = r2;
    const t2 = t0 - q * t1;
    t0 = t1;
    t1 = t2;
  }
  if (r0 !== _1n) return null;
  return t0 < _0n ? t0 + m : t0;
}

function genFalcon(opts: FalconOpts): Falcon {
  const { N, invSigma, sigmaMin, l2Bound } = opts;
  const logn = Math.log2(N);
  const cmodQ = (x: number) => {
    const r = ((x % Q) + Q) % Q;
    return r > Qhalf ? r - Q : r;
  };
  const R = 65536 % Q;
  const fInv = N === 512 ? 12265 : 12277; // N^-1 mod 12289
  const z1f = (NTT_TABLES.z1 * fInv) % Q;
  const fMont = cmodQ(fInv * R);
  const z1fMont = cmodQ(z1f * R);
  const fR2Mont = cmodQ(fInv * R2);
  const z1fR2Mont = cmodQ(z1f * R2);
  // Kinda like FFT Sampler: single function, but a lot of private deps and internal rng stake
  class NTRU {
    private logn: number;
    private shake: Shake256BI;
    private rngBuf = new Uint8Array(256);
    private rngPos = 256;
    constructor(logn: number, seed: Uint8Array) {
      this.logn = logn;
      this.shake = new Shake256BI(seed);
    }
    private gaussSingle(): number {
      const g = 1 << (10 - this.logn);
      const buf = this.rngBuf;
      const g0_0 = GAUSS_1024_LIMBS[0];
      const g0_1 = GAUSS_1024_LIMBS[1];
      const g0_2 = GAUSS_1024_LIMBS[2];
      let val = 0;
      for (let i = 0; i < g; i++) {
        if (this.rngPos === 256) {
          this.shake.xofInto(buf);
          this.rngPos = 0;
        }
        const p = this.rngPos;
        this.rngPos = p + 16;
        // Split 63-bit little-endian r1 and r2 into three 21-bit limbs for branchless comparison.
        const u0 = buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16) | (buf[p + 3] << 24);
        const u1 =
          buf[p + 4] | (buf[p + 5] << 8) | (buf[p + 6] << 16) | ((buf[p + 7] & 0x7f) << 24);
        const sign = buf[p + 7] >>> 7;
        const r1_0 = u0 & 0x1fffff;
        const r1_1 = ((u0 >>> 21) | (u1 << 11)) & 0x1fffff;
        const r1_2 = (u1 >>> 10) & 0x1fffff;
        let f = (r1_0 - g0_0) >>> 31;
        f = (((r1_1 - g0_1) | 0) - f) >>> 31;
        f = (((r1_2 - g0_2) | 0) - f) >>> 31;

        const w0 = buf[p + 8] | (buf[p + 9] << 8) | (buf[p + 10] << 16) | (buf[p + 11] << 24);
        const w1 =
          buf[p + 12] | (buf[p + 13] << 8) | (buf[p + 14] << 16) | ((buf[p + 15] & 0x7f) << 24);
        const r2_0 = w0 & 0x1fffff;
        const r2_1 = ((w0 >>> 21) | (w1 << 11)) & 0x1fffff;
        const r2_2 = (w1 >>> 10) & 0x1fffff;
        let v = 0;
        for (let k = 1, o = 3; k < 27; k++, o += 3) {
          let lt = (r2_0 - GAUSS_1024_LIMBS[o]) >>> 31;
          lt = (((r2_1 - GAUSS_1024_LIMBS[o + 1]) | 0) - lt) >>> 31;
          lt = (((r2_2 - GAUSS_1024_LIMBS[o + 2]) | 0) - lt) >>> 31;
          const tBit = lt ^ 1;
          v |= k & -(tBit & (f ^ 1));
          f |= tBit;
        }
        val += sign === 1 ? -v : v;
      }
      return val;
    }
    private polyGauss(): SPoly {
      const n = 1 << this.logn;
      let mod2 = 0; // xor sum of previous elements
      const f = new Int8Array(n);
      for (let u = 0; u < n; u++) {
        let s;
        while (true) {
          s = this.gaussSingle();
          if (s < -127 || s > 127) continue;
          if (u === n - 1) if ((mod2 ^ (s & 1)) === 0) continue;
          break;
        }
        if (u < n - 1) mod2 ^= s & 1;
        f[u] = s;
      }
      return f;
    }
    private galoisNorm(logn: number, a: BPoly): BPoly {
      const n = 1 << logn;
      const hn = n >>> 1;
      if (hn <= 16) {
        const d: BPoly = new Array(hn);
        for (let k = 0; k < n; k += 2) {
          let s: bigint = _0n;
          for (let i = 0; i <= k; i += 2) s += a[i] * a[k - i];
          for (let i = k + 2; i < n; i += 2) s -= a[i] * a[k + n - i];
          d[k >>> 1] = s;
        }
        for (let k = 0; k < n; k += 2) {
          let s: bigint = _0n;
          for (let i = 1; i < k; i += 2) s += a[i] * a[k - i];
          for (let i = k + 1; i < n; i += 2) s -= a[i] * a[k + n - i];
          d[k >>> 1] -= s;
        }
        return d;
      }
      // N(a)(y) = a_e(y)^2 - y * a_o(y)^2 mod (y^hn + 1)
      const ae: BPoly = new Array(hn);
      const ao: BPoly = new Array(hn);
      for (let i = 0; i < hn; i++) {
        ae[i] = a[i << 1];
        ao[i] = a[(i << 1) + 1];
      }
      const pE = mulNegacyclicBig(hn, logn - 1, ae, ae, true);
      const pO = mulNegacyclicBig(hn, logn - 1, ao, ao, true);
      const d: BPoly = new Array(hn);
      d[0] = pE[0] + pO[hn - 1];
      for (let i = 1; i < hn; i++) d[i] = pE[i] - pO[i - 1];
      return d;
    }
    private mulConjD(logn: number, d: BPoly, a: BPoly, b: BPoly): BPoly {
      const n = 1 << logn;
      const hn = n >>> 1;
      if (hn <= 16) {
        for (let k = 0; k < n; k++) {
          let s: bigint = _0n;
          for (let i = 0; i <= k; i += 2) s += b[i >>> 1] * a[k - i];
          for (let i = k + 2 - (k & 1); i < n; i += 2) s -= b[i >>> 1] * a[k + n - i];
          d[k] = (k & 1) === 0 ? s : -s;
        }
        return d;
      }
      // d_even = b * a_e mod (y^hn + 1), d_odd = -(b * a_o mod (y^hn + 1))
      const ae: BPoly = new Array(hn);
      const ao: BPoly = new Array(hn);
      for (let i = 0; i < hn; i++) {
        ae[i] = a[i << 1];
        ao[i] = a[(i << 1) + 1];
      }
      const pE = mulNegacyclicBig(hn, logn - 1, b, ae);
      const pO = mulNegacyclicBig(hn, logn - 1, b, ao);
      for (let i = 0; i < hn; i++) {
        d[i << 1] = pE[i];
        d[(i << 1) + 1] = -pO[i];
      }
      return d;
    }
    private subMulSchool(n: number, a: BPoly, b: BPoly, c: Int32Array, e: bigint): void {
      for (let k = 0; k < n; k++) {
        let s: bigint = _0n;
        for (let i = 0; i <= k; i++) s += b[i] * BigInt(c[k - i]);
        for (let i = k + 1; i < n; i++) s -= b[i] * BigInt(c[k + n - i]);
        a[k] -= s << e;
      }
    }
    private reduce(logn: number, f: BPoly, g: BPoly, F: BPoly, G: BPoly, logn_top: number) {
      const n = 1 << logn;
      const hn = n >> 1;
      const depth = logn_top - logn;
      const slen = MAX_BL_SMALL[depth];
      const llen = MAX_BL_LARGE[depth];
      let maxFGBits = BigInt(31 * llen);
      let FGlen = BigInt(llen);
      const scalefg = BigInt(31 * (slen - 10));
      const fgMaxBits = BITLENGTH[depth].avg + 6 * BITLENGTH[depth].std;
      const fgMinBits = BITLENGTH[depth].avg - 6 * BITLENGTH[depth].std;
      let scaleK = BigInt(Math.round(31 * llen - fgMinBits));
      const rt3 = new Float64Array(n);
      const rt4 = new Float64Array(n);
      for (let i = 0; i < n; i++) {
        rt3[i] = Number(f[i] >> scalefg);
        rt4[i] = Number(g[i] >> scalefg);
      }
      flatFFT(rt3, logn);
      flatFFT(rt4, logn);
      const rt5 = new Float64Array(hn);
      for (let i = 0; i < hn; i++) {
        rt3[i + hn] = -rt3[i + hn];
        rt4[i + hn] = -rt4[i + hn];
        const r3 = rt3[i];
        const i3 = rt3[i + hn];
        const r4 = rt4[i];
        const i4 = rt4[i + hn];
        rt5[i] = 1.0 / (r3 * r3 + i3 * i3 + r4 * r4 + i4 * i4);
      }

      // Precompute reusable NTT / Kronecker representations of invariant (f, g) across iterations.
      const maxF = maxPolyAbsBig(f);
      const maxG = maxPolyAbsBig(g);
      const maxFG = maxF > maxG ? maxF : maxG;
      const useNTT = n >= 32 && maxFG <= BigInt(10000000);
      const maxFGNum = useNTT ? Number(maxFG) : 0;
      let f0: Float64Array | null = null;
      let g0: Float64Array | null = null;
      let f1: Float64Array | null = null;
      let g1: Float64Array | null = null;
      let k0: Float64Array | null = null;
      let k1: Float64Array | null = null;
      let p0: Float64Array | null = null;
      let p1: Float64Array | null = null;
      let kronW = 0;
      let fPack = _0n;
      let gPack = _0n;
      if (useNTT) {
        const { t0 } = getNtruNtt();
        f0 = new Float64Array(n);
        g0 = new Float64Array(n);
        k0 = new Float64Array(n);
        p0 = new Float64Array(n);
        ntt26Load(f0, f, n, NTRU_P0, NTRU_INV_P0, t0.zetas);
        ntt26Load(g0, g, n, NTRU_P0, NTRU_INV_P0, t0.zetas);
      } else if (n >= 16) {
        kronW = bigIntBitLen(maxFG) + 31 + logn + 2;
        fPack = packBalancedBig(f, kronW);
        gPack = packBalancedBig(g, kronW);
      }

      const Fx = new Float64Array(n);
      const Gx = new Float64Array(n);
      const kNum = new Int32Array(n);
      while (true) {
        let scaleFG = _31n * (FGlen - _10n);
        for (let i = 0; i < n; i++) {
          Fx[i] = Number(F[i] >> scaleFG);
          Gx[i] = Number(G[i] >> scaleFG);
        }
        flatFFT(Gx, logn);
        flatFFT(Fx, logn);
        for (let i = 0; i < hn; i++) {
          const gr = Gx[i];
          const gi = Gx[i + hn];
          const r4 = rt4[i];
          const i4 = rt4[i + hn];
          const t2r = gr * r4 - gi * i4;
          const t2i = gr * i4 + gi * r4;
          const fr = Fx[i];
          const fi = Fx[i + hn];
          const r3 = rt3[i];
          const i3 = rt3[i + hn];
          const t1r = fr * r3 - fi * i3;
          const t1i = fr * i3 + fi * r3;
          const invN = rt5[i];
          Gx[i] = (t2r + t1r) * invN;
          Gx[i + hn] = (t2i + t1i) * invN;
        }
        flatIFFT(Gx, logn);
        const pdc = 2 ** Number(scaleFG - scalefg - scaleK);
        let maxK = 0;
        for (let i = 0; i < n; i++) {
          const BOUND = 2147483647.0;
          const val = Gx[i] * pdc;
          if (!(val > -BOUND && val < BOUND)) return false;
          const ki = Math.round(val) | 0;
          kNum[i] = ki;
          const aki = ki < 0 ? -ki : ki;
          if (aki > maxK) maxK = aki;
        }
        if (maxK > 0) {
          if (n <= 8) {
            this.subMulSchool(n, F, f, kNum, scaleK);
            this.subMulSchool(n, G, g, kNum, scaleK);
          } else if (useNTT && n * maxFGNum * maxK < NTRU_P01_HALF) {
            const { t0, t1 } = getNtruNtt();
            const onePrime = n * maxFGNum * maxK < NTRU_P0_HALF;
            ntt26Load(k0!, kNum, n, NTRU_P0, NTRU_INV_P0, t0.zetas);
            if (onePrime) {
              ntt26MulInv(p0!, k0!, f0!, n, logn, NTRU_P0, NTRU_INV_P0, t0);
              for (let i = 0; i < n; i++) {
                let v = p0![i];
                if (v > NTRU_P0_HALF) v -= NTRU_P0;
                F[i] -= BigInt(v) << scaleK;
              }
              ntt26MulInv(p0!, k0!, g0!, n, logn, NTRU_P0, NTRU_INV_P0, t0);
              for (let i = 0; i < n; i++) {
                let v = p0![i];
                if (v > NTRU_P0_HALF) v -= NTRU_P0;
                G[i] -= BigInt(v) << scaleK;
              }
            } else {
              if (f1 === null) {
                f1 = new Float64Array(n);
                g1 = new Float64Array(n);
                k1 = new Float64Array(n);
                p1 = new Float64Array(n);
                ntt26Load(f1, f, n, NTRU_P1, NTRU_INV_P1, t1.zetas);
                ntt26Load(g1, g, n, NTRU_P1, NTRU_INV_P1, t1.zetas);
              }
              ntt26Load(k1!, kNum, n, NTRU_P1, NTRU_INV_P1, t1.zetas);
              ntt26MulInv(p0!, k0!, f0!, n, logn, NTRU_P0, NTRU_INV_P0, t0);
              ntt26MulInv(p1!, k1!, f1, n, logn, NTRU_P1, NTRU_INV_P1, t1);
              for (let i = 0; i < n; i++) F[i] -= BigInt(crt26(p0![i], p1![i])) << scaleK;
              ntt26MulInv(p0!, k0!, g0!, n, logn, NTRU_P0, NTRU_INV_P0, t0);
              ntt26MulInv(p1!, k1!, g1!, n, logn, NTRU_P1, NTRU_INV_P1, t1);
              for (let i = 0; i < n; i++) G[i] -= BigInt(crt26(p0![i], p1![i])) << scaleK;
            }
          } else {
            if (kronW === 0) {
              kronW = bigIntBitLen(maxFG) + 31 + logn + 2;
              fPack = packBalancedBig(f, kronW);
              gPack = packBalancedBig(g, kronW);
            }
            const kPack = packBalancedI32(kNum, kronW);
            const kf = unpackBalancedNegacyclic(fPack * kPack, n, kronW);
            const kg = unpackBalancedNegacyclic(gPack * kPack, n, kronW);
            for (let i = 0; i < n; i++) {
              F[i] -= kf[i] << scaleK;
              G[i] -= kg[i] << scaleK;
            }
          }
        }
        const maxfgNew = scaleK + BigInt(Math.round(fgMaxBits)) + _10n;
        if (maxfgNew < maxFGBits) maxFGBits = maxfgNew;
        if (FGlen > _1n && FGlen * _31n >= maxFGBits + _31n) FGlen--;
        if (scaleK <= _0n) break;
        scaleK -= _25n;
        if (scaleK < _0n) scaleK = _0n;
      }
      return true;
    }
    // This is recursive thing that goes from logn to 0
    private solveBranch(logn: number, f: BPoly, g: BPoly, F: BPoly, G: BPoly, logn_top?: number) {
      if (logn === 0) {
        const xf = f[0];
        const xg = g[0];
        if (xf <= _0n || xg <= _0n) return false;
        const u1 = invertBigInt(xf, xg);
        if (u1 === null) return false;
        const v1 = (_1n - u1 * xf) / xg;
        F[0] = -v1 * QBig;
        G[0] = u1 * QBig;
        return true;
      }
      if (logn_top === undefined) logn_top = logn;
      const n = 1 << logn;
      const hn = n >>> 1;
      if (!f || f.length < n || !g || g.length < n) return false;
      const fp = this.galoisNorm(logn, f); // 8:     f' ← N(f)
      const gp = this.galoisNorm(logn, g); // 9:     g' ← N(g)
      const Fp = new Array(hn); // 10:    (F', G') ← NTRUSolve_{n/2,q}(f', g')
      const Gp = new Array(hn);
      // 10:     (F', G') ← NTRUSolve_{n/2,q}(f', g')
      //         ▷ Recursive call
      if (!this.solveBranch(logn - 1, fp, gp, Fp, Gp, logn_top)) return false;
      F = this.mulConjD(logn, F, g, Fp); // 11:    F ← F'(x²)g(-x)
      G = this.mulConjD(logn, G, f, Gp); // 12:    G ← G'(x²)f(-x)
      // 13:     Reduce(f, g, F, G)
      //         ▷ (F, G) is reduced with respect to (f, g)
      return this.reduce(logn, f, g, F, G, logn_top);
    }
    private solve(f: SPoly, g: SPoly) {
      // Algorithm 5: NTRUGen(φ, q)
      // (Page 34)
      // Require: A monic polynomial φ ∈ Z[x] of degree n, a modulus q
      // Ensure: Polynomials f, g, F, G
      // 1: σ{f,g} ← 1.17√q/2n ▷ σ{f,g} is chosen so that E[||(f, g)||] = 1.17√q
      // 2: for i from 0 to n-1 do
      // 3:     fᵢ ← DZ,σ{f,g},0 ▷ See also (3.29)
      // 4:     gᵢ ← DZ,σ{f,g},0
      // 5: f ← Σᵢ fᵢxⁱ ▷ f ∈ Z[x]/(φ)
      // 6: g ← Σᵢ gᵢxⁱ ▷ g ∈ Z[x]/(φ)
      // 7: if NTT(f) contains 0 as a coefficient then ▷ Check that f is invertible mod q
      // 8:     restart
      // 9: γ ← max{||(g, -f)||, ||( (qf*)/(ff*+gg*), (qg*)/(ff*+gg*) )||}
      //    ▷ Using (3.9) with (3.8) or (3.10)
      // 10: if γ > 1.17√q then ▷ Check that γ = ||B||_GS is short
      // 11:     restart
      // 12: F, G ← NTRUSolve_{n,q}(f, g) ▷ Computing F, G such that fG - gF = q mod φ
      // 13: if (F, G) = ⊥ then
      // 14:     restart
      // 15: return f, g, F, G
      const n = 1 << logn;
      const bf = Array.from(f).map(BigInt);
      const bg = Array.from(g).map(BigInt);
      const bF = new Array(n);
      const bG = new Array(n);
      // 12: F, G ← NTRUSolve_{n,q}(f, g)
      //     ▷ Computing F, G such that fG - gF = q mod φ
      if (!this.solveBranch(logn, bf, bg, bF, bG)) return false;
      const F = new Int8Array(n);
      const G = new Int8Array(n);
      for (let i = 0; i < n; i++) {
        const x = bF[i];
        const y = bG[i];
        if (x < -127 || x > +127 || y < -127 || y > +127) return false;
        F[i] = Number(x);
        G[i] = Number(y);
      }
      return [F, G];
    }
    generate(): [SPoly, SPoly, SPoly, SPoly, IPoly] {
      try {
        let max = 1_000_000;
        let curr = 0;
        while (true) {
          if (curr++ === max) throw new Error("can't generate key");
          const f = this.polyGauss();
          const g = this.polyGauss();
          let lim = 1 << (opts.fgBits - 1);
          for (let u = 0; u < N; u++) {
            if (f[u] >= lim || f[u] <= -lim || g[u] >= lim || g[u] <= -lim) {
              lim = -1;
              break;
            }
          }
          if (lim < 0) continue;
          const normf = smallSqnorm(f, N);
          const normg = smallSqnorm(g, N);
          const norm = (normf + normg) | -((normf | normg) >>> 31);
          // Cheap integer prefilter for the same 1.17^2*q Gram-Schmidt bound;
          // ceil(BNORM_MAX) = 16823.
          if (norm >= 16823) continue;
          const hn = N >> 1;
          const rt1 = new Float64Array(N);
          const rt2 = new Float64Array(N);
          for (let u = 0; u < N; u++) {
            rt1[u] = f[u];
            rt2[u] = g[u];
          }
          flatFFT(rt1, logn);
          flatFFT(rt2, logn);
          for (let u = 0; u < hn; u++) {
            const r1 = rt1[u];
            const i1 = rt1[u + hn];
            const r2 = rt2[u];
            const i2 = rt2[u + hn];
            const invN = 1.0 / (r1 * r1 + i1 * i1 + r2 * r2 + i2 * i2);
            rt1[u] = r1 * Q * invN;
            rt1[u + hn] = -i1 * Q * invN;
            rt2[u] = r2 * Q * invN;
            rt2[u + hn] = -i2 * Q * invN;
          }
          flatIFFT(rt1, logn);
          flatIFFT(rt2, logn);
          // Separate reals and then imaginary to enforce numerical stability
          let bnorm = 0;
          for (let u = 0; u < hn; u++) {
            bnorm += rt1[u] * rt1[u];
            bnorm += rt2[u] * rt2[u];
          }
          for (let u = 0; u < hn; u++) {
            bnorm += rt1[u + hn] * rt1[u + hn];
            bnorm += rt2[u + hn] * rt2[u + hn];
          }
          if (!(bnorm < BNORM_MAX)) continue;
          let pub;
          try {
            pub = computePublic(f, g);
          } catch (_) {
            continue;
          }
          const solved = this.solve(f, g);
          if (solved === false) continue;
          return [f, g, solved[0], solved[1], pub]; // f g F G h
        }
      } finally {
        this.shake.destroy();
        this.rngBuf.fill(0);
      }
    }
  }
  const modqBytesLen = 14 * (N / 8);
  const decodePK14Into = (bytes: Uint8Array, off: number, out: Int32Array | Uint16Array): void => {
    for (let i = 0, p = off; i < N; i += 4, p += 7) {
      const b0 = bytes[p];
      const b1 = bytes[p + 1];
      const b2 = bytes[p + 2];
      const b3 = bytes[p + 3];
      const b4 = bytes[p + 4];
      const b5 = bytes[p + 5];
      const b6 = bytes[p + 6];
      const c0 = (b0 << 6) | (b1 >>> 2);
      const c1 = ((b1 & 3) << 12) | (b2 << 4) | (b3 >>> 4);
      const c2 = ((b3 & 15) << 10) | (b4 << 2) | (b5 >>> 6);
      const c3 = ((b5 & 63) << 8) | b6;
      if (c0 >= Q || c1 >= Q || c2 >= Q || c3 >= Q)
        throw new Error('public key coeff out of range');
      out[i] = c0;
      out[i + 1] = c1;
      out[i + 2] = c2;
      out[i + 3] = c3;
    }
  };
  const modqCoder = (): BytesCoderLen<IPoly> => ({
    bytesLen: modqBytesLen,
    encode(poly: IPoly): Uint8Array<ArrayBuffer> {
      if (poly.length !== N) throw new Error(`wrong length: expected ${N}, got ${poly.length}`);
      const out = new Uint8Array(modqBytesLen);
      for (let i = 0, p = 0; i < N; i += 4, p += 7) {
        const c0 = poly[i];
        const c1 = poly[i + 1];
        const c2 = poly[i + 2];
        const c3 = poly[i + 3];
        if (c0 >= Q || c1 >= Q || c2 >= Q || c3 >= Q)
          throw new Error('public key coeff out of range');
        out[p] = c0 >>> 6;
        out[p + 1] = ((c0 & 63) << 2) | (c1 >>> 12);
        out[p + 2] = (c1 >>> 4) & 0xff;
        out[p + 3] = ((c1 & 15) << 4) | (c2 >>> 10);
        out[p + 4] = (c2 >>> 2) & 0xff;
        out[p + 5] = ((c2 & 3) << 6) | (c3 >>> 8);
        out[p + 6] = c3 & 0xff;
      }
      return out;
    },
    decode(bytes: Uint8Array): IPoly {
      if (bytes.length !== modqBytesLen) throw new Error('wrong public key length');
      const poly = new Uint16Array(N);
      decodePK14Into(bytes, 0, poly);
      return poly;
    },
  });
  const trimI8Coder = (bits: number) => {
    const shift = 32 - bits;
    const coder = bitsCoderMSB((len) => new Int8Array(len), N, bits, {
      encode: (v) => v & ((1 << bits) - 1),
      decode: (w) => ((w & getMask(bits)) << shift) >> shift,
    }) as BytesCoderLen<SPoly>;
    return {
      bytesLen: coder.bytesLen,
      encode(poly: Int8Array) {
        // Secret-key trim encodings keep a symmetric signed range and reserve the most-negative
        // value as a non-canonical sentinel,
        // so encode() and decode() intentionally use different bounds.
        const max = (1 << (bits - 1)) - 1;
        const min = -max;
        for (let i = 0; i < poly.length; i++)
          if (poly[i] < min || poly[i] > max) throw new Error('private key coeff out of range');
        return coder.encode(poly);
      },
      decode(bytes: Uint8Array) {
        const poly = coder.decode(bytes);
        const min = -(1 << (bits - 1));
        for (let i = 0; i < poly.length; i++)
          if (poly[i] === min) throw new Error('forbidden private key coeff');
        return poly;
      },
    };
  };
  const fgCoder = trimI8Coder(opts.fgBits);
  const FGCoder = trimI8Coder(opts.FGBits);
  // Current utils.splitCoder requires a label first;
  // without it Falcon key/sig encodings drift and KATs fail.
  // 0x50 + logn || f || g || F
  const secretKeyCoder = headerCoder(
    0x50 + logn,
    splitCoder('falcon.secretKey', fgCoder, fgCoder, FGCoder)
  ) as BytesCoderLen<[Int8Array, Int8Array, Int8Array]>;
  const pkBodyCoder = modqCoder();
  const publicKeyCoder = headerCoder(0x00 + logn, pkBodyCoder) as BytesCoderLen<IPoly>;
  type DecodedAttached = { msg: Uint8Array; nonce: Uint8Array; s2: Int16Array<ArrayBuffer> };
  // Unpadded: [ 2B sig_len ] [ 40B nonce ] [ message ] [ 1B header ] [ compressed_sig ]
  // Padded:   [ 1B header ] [ 40B nonce ] [ compressed_sig ] [ padding ] | [ message ]
  const SignatureCoderBasic = (logn: number) => {
    const TYPE_BYTE = 0x20 + logn;
    return {
      encode({ msg, nonce, s2 }: SignatureRaw): Uint8Array<ArrayBuffer> {
        const payloadLen = 1 + s2.length;
        const totalLen = 2 + NONCELEN + msg.length + payloadLen;
        const out = new Uint8Array(totalLen);
        let i = 0;
        out[i++] = (payloadLen >> 8) & 0xff;
        out[i++] = payloadLen & 0xff;
        out.set(nonce, i);
        i += NONCELEN;
        out.set(msg, i);
        i += msg.length;
        out[i++] = TYPE_BYTE;
        out.set(s2, i);
        return out;
      },
      decode(data: Uint8Array): DecodedAttached {
        if (!data || data.length < NONCELEN + 3) throw new Error('signature coder: wrong length');
        const len = (data[0] << 8) | data[1];
        const s2Len = len - 1;
        const msgLen = data.length - NONCELEN - 3 - s2Len;
        if (msgLen < 0) throw new Error('signature coder: wrong msg length');
        const typeByte = data[2 + NONCELEN + msgLen];
        if (typeByte !== TYPE_BYTE) throw new Error('signature coder: wrong type byte');
        const nonce = data.subarray(2, 2 + NONCELEN);
        const msg = data.subarray(2 + NONCELEN, 2 + NONCELEN + msgLen);
        const s2Bytes = data.subarray(2 + NONCELEN + msgLen + 1);
        if (s2Bytes.length !== s2Len) throw new Error('signature coder: wrong s2 length');
        const s2 = compDecode(s2Bytes, N, false);
        return { msg, nonce, s2 };
      },
    };
  };
  const SignatureCoderPadded = (logn: number) => {
    const sigLen = opts.paddedLen;
    const tag = 0x30 + logn;
    return {
      encode({ msg, nonce, s2 }: SignatureRaw): Uint8Array<ArrayBuffer> {
        const out = new Uint8Array(1 + NONCELEN + sigLen + msg.length);
        out[0] = tag;
        out.set(nonce, 1);
        out.set(s2, 1 + NONCELEN);
        out.set(msg, 1 + NONCELEN + sigLen);
        return out;
      },
      decode(data: Uint8Array): DecodedAttached {
        // Keep API misuse on the coder's TypeError path before reading the container length.
        abytes(data, undefined, 'signature');
        const msgLen = data.length - NONCELEN - sigLen - 1;
        if (msgLen < 0) throw new Error('signature coder: wrong length');
        if (data[0] !== tag) throw wrongTag(tag, data[0]);
        const nonce = data.subarray(1, 1 + NONCELEN);
        const s2 = compDecode(data.subarray(1 + NONCELEN, 1 + NONCELEN + sigLen), N, true);
        const msg = data.subarray(1 + NONCELEN + sigLen);
        return { nonce, s2, msg };
      },
    };
  };
  // [ 1B header ] [ 40B nonce ] [ compressed_sig ]
  const SignatureCoderDetached = (logn: number) => {
    const paddedSigLen = opts.sigLen - 1 - NONCELEN;
    const tag = 0x30 + logn;
    return {
      encode({ nonce, s2 }: { nonce: Uint8Array; s2: Uint8Array }): Uint8Array<ArrayBuffer> {
        const payloadLen = opts.padded ? paddedSigLen : s2.length;
        const out = new Uint8Array(1 + NONCELEN + payloadLen);
        out[0] = tag;
        out.set(nonce, 1);
        out.set(s2, 1 + NONCELEN);
        return out;
      },
      decode(data: Uint8Array): { nonce: Uint8Array; s2: Int16Array<ArrayBuffer> } {
        // Unpadded Round-3 signatures have parameter-set maxima (header + nonce + s2):
        // 752 bytes for Falcon-512 and 1462 for Falcon-1024. Reject before creating views or
        // entering the bit decoder so attacker-sized inputs cannot cause proportional work.
        if (!opts.padded && data.length > 1 + NONCELEN + opts.maxS2Len)
          throw new Error('detached signature too long');
        const payloadLen = opts.padded ? paddedSigLen : data.length - NONCELEN - 1;
        if (payloadLen < 0 || data.length !== 1 + NONCELEN + payloadLen)
          throw new Error('detached signature wrong length');
        if (data[0] !== tag) throw wrongTag(tag, data[0]);
        const nonce = data.subarray(1, 1 + NONCELEN);
        const s2 = compDecode(data.subarray(1 + NONCELEN), N, opts.padded);
        return { nonce, s2 };
      },
    };
  };
  const SignatureCoder = (opts.padded ? SignatureCoderPadded : SignatureCoderBasic)(logn);
  const detachedCoder = SignatureCoderDetached(logn);

  function computePublic(f: SPoly, g: SPoly): IPoly {
    const fNtt = new Int32Array(N);
    const invF = new Int32Array(N);
    const h = new Int32Array(N);
    try {
      for (let i = 0; i < N; i++) {
        fNtt[i] = f[i];
        h[i] = g[i];
      }
      nttForward(fNtt, N);
      batchInvertNTT(fNtt, invF, N, false); // invF[i] = f_i^-1 * R
      nttForward(h, N);
      for (let i = 0; i < N; i++) h[i] = mont16Q(Math.imul(barrettQ(h[i]), invF[i]));
      nttInverse(h, N, fMont, z1fMont);
      const res = new Uint16Array(N);
      for (let i = 0; i < N; i++) res[i] = canonQ(h[i]);
      return res;
    } finally {
      cleanBytes(fNtt, invF, h);
    }
  }

  // Reconstruct the omitted secret-key limb G as g*F/f mod q, then mirror round-3 Falcon's centered
  // reduction and small-coefficient check. Validate the exact basis before using it for signing.
  function completePrivate(f: SPoly, g: SPoly, F: SPoly): Int8Array {
    const t1 = new Int32Array(N);
    const t2 = new Int32Array(N);
    const tt = new Int32Array(N);
    const invF = new Int32Array(N);
    const G = new Int8Array(N);
    try {
      for (let i = 0; i < N; i++) {
        t1[i] = g[i];
        t2[i] = F[i];
        tt[i] = f[i];
      }
      nttForward(tt, N);
      batchInvertNTT(tt, invF, N, true); // invF[i] = f_i^-1 * R^2
      nttForward(t1, N);
      nttForward(t2, N);
      for (let i = 0; i < N; i++) {
        const gF = mont16Q(Math.imul(barrettQ(t1[i]), barrettQ(t2[i]))); // g*F*R^-1
        t1[i] = mont16Q(Math.imul(gF, invF[i])); // g*F/f (normal domain)
      }
      nttInverse(t1, N, fMont, z1fMont);
      for (let u = 0; u < N; u++) {
        let w = canonQ(t1[u]);
        // This mirrors round-3 Falcon's secret-key G reconstruction, not a generic centered reduction
        // helper: the threshold is floor(q/2), and w = Qhalf maps to -Qhalf - 1 here on purpose.
        w -= Q & ~-((w - Qhalf) >>> 31);
        const gi = w | 0;
        if (gi < -127 || gi > 127) {
          cleanBytes(G);
          throw new Error('Coefficient out of bounds');
        }
        G[u] = gi;
      }
      // In Z[x]/(x^N + 1), f*G - g*F - q vanishes modulo q by construction. Each
      // coefficient has magnitude at most 2 * N * 127^2 + q, below q * CHECK_Q.
      // Vanishing modulo the second prime therefore proves exact equality.
      for (let i = 0; i < N; i++) {
        t1[i] = f[i];
        t2[i] = g[i];
        tt[i] = F[i];
        invF[i] = G[i];
      }
      checkNTTForward(t1, N);
      checkNTTForward(t2, N);
      checkNTTForward(tt, N);
      checkNTTForward(invF, N);
      let mismatch = 0;
      for (let i = 0; i < N; i++)
        mismatch |= (Math.imul(t1[i], invF[i]) - Math.imul(t2[i], tt[i]) - Q) % CHECK_Q;
      if (mismatch !== 0) {
        cleanBytes(G);
        throw new RangeError('invalid secretKey: invalid NTRU basis');
      }
      return G;
    } finally {
      cleanBytes(t1, t2, tt, invF);
    }
  }
  function hashToPointInto(
    nonce: Uint8Array,
    msg: Uint8Array,
    out: Int32Array | Uint16Array
  ): void {
    const s = new Int32Array(50);
    const t = new Int32Array(50);
    const block = new Uint8Array(136);
    try {
      keccakAbsorbBI(s, t, block, 136, 0x1f, nonce, msg);
      const kQ = 5 * Q;
      let i = 0;
      let first = true;
      while (i < N) {
        if (!first) keccakP1600BI(s, t);
        first = false;
        unpackBILanes(block, 0, s, 17);
        for (let p = 0; p < 136 && i < N; p += 2) {
          const w = (block[p] << 8) | block[p + 1];
          if (w < kQ) {
            let r = w;
            if (r >= 24578) r -= 24578;
            if (r >= 24578) r -= 24578;
            if (r >= Q) r -= Q;
            out[i++] = r;
          }
        }
      }
    } finally {
      cleanBytes(s, t, block);
    }
  }
  function HashToPoint(nonce: Uint8Array, msg: Uint8Array): IPoly {
    const c = new Uint16Array(N);
    hashToPointInto(nonce, msg, c);
    return c;
  }
  // Flat Float64Array Falcon fast Fourier sampler with scalar-register ChaCha20 PRNG.
  class FFSampler {
    private logn: number;
    private sigMin: number;
    // Shake
    private shake: Shake256BI;
    private shakeBuf: Uint8Array;
    private seedWords: Uint32Array;
    private ctrView: DataView;
    // ChaCha (8 interleaved blocks = 512 bytes)
    private ctrLo = 0;
    private ctrHi = 0;
    private buf: Uint8Array;
    private buf32: Uint32Array;
    private pos: number;
    // Precomputed LDL* tree + caller-owned recursion scratch
    private tree: Float64Array<ArrayBuffer>;
    private scratch: Float64Array<ArrayBuffer>;

    constructor(
      logn: number,
      seed: Uint8Array,
      b00: Float64Array,
      b01: Float64Array,
      b10: Float64Array,
      b11: Float64Array
    ) {
      this.logn = logn;
      this.sigMin = sigmaMin;
      this.tree = buildLDLTree(logn, invSigma, sigmaMin, b00, b01, b10, b11);
      this.scratch = new Float64Array((1 << logn) * 8);
      this.shake = new Shake256BI(seed);
      this.shakeBuf = new Uint8Array(56);
      this.seedWords = u32(this.shakeBuf.subarray(0, 48));
      this.ctrView = createView(this.shakeBuf.subarray(48, 56));
      this.buf = new Uint8Array(512);
      this.buf32 = u32(this.buf);
      this.pos = 512;
    }
    destroy() {
      this.shake.destroy();
      cleanBytes(this.shakeBuf, this.buf, this.tree, this.scratch);
    }
    private refill(): void {
      const sw = this.seedWords;
      const s4 = sw[0];
      const s5 = sw[1];
      const s6 = sw[2];
      const s7 = sw[3];
      const s8 = sw[4];
      const s9 = sw[5];
      const s10 = sw[6];
      const s11 = sw[7];
      const s12 = sw[8];
      const s13 = sw[9];
      const s14b = sw[10];
      const s15b = sw[11];
      const out32 = this.buf32;
      let lo = this.ctrLo;
      let hi = this.ctrHi;
      for (let i = 0; i < 8; i++) {
        const s14 = s14b ^ lo;
        const s15 = s15b ^ hi;
        lo = (lo + 1) >>> 0;
        if (lo === 0) hi = (hi + 1) >>> 0;
        let x0 = CHACHA_SIGMA0;
        let x1 = CHACHA_SIGMA1;
        let x2 = CHACHA_SIGMA2;
        let x3 = CHACHA_SIGMA3;
        let x4 = s4;
        let x5 = s5;
        let x6 = s6;
        let x7 = s7;
        let x8 = s8;
        let x9 = s9;
        let x10 = s10;
        let x11 = s11;
        let x12 = s12;
        let x13 = s13;
        let x14 = s14;
        let x15 = s15;
        for (let r = 0; r < 10; r++) {
          x0 = (x0 + x4) | 0;
          x12 ^= x0;
          x12 = (x12 << 16) | (x12 >>> 16);
          x8 = (x8 + x12) | 0;
          x4 ^= x8;
          x4 = (x4 << 12) | (x4 >>> 20);
          x0 = (x0 + x4) | 0;
          x12 ^= x0;
          x12 = (x12 << 8) | (x12 >>> 24);
          x8 = (x8 + x12) | 0;
          x4 ^= x8;
          x4 = (x4 << 7) | (x4 >>> 25);
          x1 = (x1 + x5) | 0;
          x13 ^= x1;
          x13 = (x13 << 16) | (x13 >>> 16);
          x9 = (x9 + x13) | 0;
          x5 ^= x9;
          x5 = (x5 << 12) | (x5 >>> 20);
          x1 = (x1 + x5) | 0;
          x13 ^= x1;
          x13 = (x13 << 8) | (x13 >>> 24);
          x9 = (x9 + x13) | 0;
          x5 ^= x9;
          x5 = (x5 << 7) | (x5 >>> 25);
          x2 = (x2 + x6) | 0;
          x14 ^= x2;
          x14 = (x14 << 16) | (x14 >>> 16);
          x10 = (x10 + x14) | 0;
          x6 ^= x10;
          x6 = (x6 << 12) | (x6 >>> 20);
          x2 = (x2 + x6) | 0;
          x14 ^= x2;
          x14 = (x14 << 8) | (x14 >>> 24);
          x10 = (x10 + x14) | 0;
          x6 ^= x10;
          x6 = (x6 << 7) | (x6 >>> 25);
          x3 = (x3 + x7) | 0;
          x15 ^= x3;
          x15 = (x15 << 16) | (x15 >>> 16);
          x11 = (x11 + x15) | 0;
          x7 ^= x11;
          x7 = (x7 << 12) | (x7 >>> 20);
          x3 = (x3 + x7) | 0;
          x15 ^= x3;
          x15 = (x15 << 8) | (x15 >>> 24);
          x11 = (x11 + x15) | 0;
          x7 ^= x11;
          x7 = (x7 << 7) | (x7 >>> 25);
          x0 = (x0 + x5) | 0;
          x15 ^= x0;
          x15 = (x15 << 16) | (x15 >>> 16);
          x10 = (x10 + x15) | 0;
          x5 ^= x10;
          x5 = (x5 << 12) | (x5 >>> 20);
          x0 = (x0 + x5) | 0;
          x15 ^= x0;
          x15 = (x15 << 8) | (x15 >>> 24);
          x10 = (x10 + x15) | 0;
          x5 ^= x10;
          x5 = (x5 << 7) | (x5 >>> 25);
          x1 = (x1 + x6) | 0;
          x12 ^= x1;
          x12 = (x12 << 16) | (x12 >>> 16);
          x11 = (x11 + x12) | 0;
          x6 ^= x11;
          x6 = (x6 << 12) | (x6 >>> 20);
          x1 = (x1 + x6) | 0;
          x12 ^= x1;
          x12 = (x12 << 8) | (x12 >>> 24);
          x11 = (x11 + x12) | 0;
          x6 ^= x11;
          x6 = (x6 << 7) | (x6 >>> 25);
          x2 = (x2 + x7) | 0;
          x13 ^= x2;
          x13 = (x13 << 16) | (x13 >>> 16);
          x8 = (x8 + x13) | 0;
          x7 ^= x8;
          x7 = (x7 << 12) | (x7 >>> 20);
          x2 = (x2 + x7) | 0;
          x13 ^= x2;
          x13 = (x13 << 8) | (x13 >>> 24);
          x8 = (x8 + x13) | 0;
          x7 ^= x8;
          x7 = (x7 << 7) | (x7 >>> 25);
          x3 = (x3 + x4) | 0;
          x14 ^= x3;
          x14 = (x14 << 16) | (x14 >>> 16);
          x9 = (x9 + x14) | 0;
          x4 ^= x9;
          x4 = (x4 << 12) | (x4 >>> 20);
          x3 = (x3 + x4) | 0;
          x14 ^= x3;
          x14 = (x14 << 8) | (x14 >>> 24);
          x9 = (x9 + x14) | 0;
          x4 ^= x9;
          x4 = (x4 << 7) | (x4 >>> 25);
        }
        // Interleave like Falcon's AVX2 layout (by u32 chunks from 8 parallel chacha20).
        out32[i] = (x0 + CHACHA_SIGMA0) | 0;
        out32[i + 8] = (x1 + CHACHA_SIGMA1) | 0;
        out32[i + 16] = (x2 + CHACHA_SIGMA2) | 0;
        out32[i + 24] = (x3 + CHACHA_SIGMA3) | 0;
        out32[i + 32] = (x4 + s4) | 0;
        out32[i + 40] = (x5 + s5) | 0;
        out32[i + 48] = (x6 + s6) | 0;
        out32[i + 56] = (x7 + s7) | 0;
        out32[i + 64] = (x8 + s8) | 0;
        out32[i + 72] = (x9 + s9) | 0;
        out32[i + 80] = (x10 + s10) | 0;
        out32[i + 88] = (x11 + s11) | 0;
        out32[i + 96] = (x12 + s12) | 0;
        out32[i + 104] = (x13 + s13) | 0;
        out32[i + 112] = (x14 + s14) | 0;
        out32[i + 120] = (x15 + s15) | 0;
      }
      this.ctrLo = lo;
      this.ctrHi = hi;
      swap32IfBE(out32);
      this.pos = 0;
    }
    private samplerZ(mu: number, isigma: number): number {
      const s = Math.floor(mu);
      const r = mu - s;
      const dss = isigma * isigma * 0.5;
      const ccs = isigma * this.sigMin;
      const buf = this.buf;
      for (;;) {
        if (this.pos > 503) this.refill();
        const p = this.pos;
        this.pos = p + 9;
        const v0 = buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16);
        const v1 = buf[p + 3] | (buf[p + 4] << 8) | (buf[p + 5] << 16);
        const v2 = buf[p + 6] | (buf[p + 7] << 8) | (buf[p + 8] << 16);
        let z0 = 0;
        for (let i = 0; i < 54; i += 3) {
          let cc = (v0 - GAUSS0[i + 2]) >>> 31;
          cc = (((v1 - GAUSS0[i + 1]) | 0) - cc) >>> 31;
          cc = (((v2 - GAUSS0[i]) | 0) - cc) >>> 31;
          z0 += cc;
        }
        if (this.pos >= 512) this.refill();
        const b = buf[this.pos++] & 1;
        const z = (((z0 << 1) + 1) & -b) - z0;
        let x = z - r;
        x = x * x * dss - z0 * z0 * 0.1508650488753727203494747755;
        // Algorithm 14: BerExp(x, ccs)
        let sh = Math.trunc(x * 1.4426950408889633870046509401);
        const rx = x - sh * 0.69314718055994530941723212146;
        let e = ApproxExp(rx, ccs) * 2147483648.0;
        let z1 = e | 0;
        let z0b = ((e - z1) * 4294967296.0) | 0;
        z1 = (z1 << 1) | (z0b >>> 31);
        z0b <<= 1;
        sh = (sh | ((63 - sh) >>> 26)) & 63;
        const sm = -(sh >>> 5) | 0;
        z0b ^= sm & (z0b ^ z1);
        z1 &= ~sm;
        sh &= 31;
        z0b = (z0b >>> sh) | ((z1 << (31 - sh)) << 1);
        z1 >>>= sh;
        let accepted = false;
        for (let j = 0; j < 2; j++) {
          let decided = false;
          for (let bi = 24; bi >= 0; bi -= 8) {
            if (this.pos >= 512) this.refill();
            const w = buf[this.pos++];
            const bz = (z1 >>> bi) & 0xff;
            if (w !== bz) {
              accepted = w < bz;
              decided = true;
              break;
            }
          }
          if (decided) break;
          z1 = z0b;
        }
        if (accepted) return s + z;
      }
    }
    private ffsampRec(
      z0b: Float64Array,
      z0Off: number,
      z1b: Float64Array,
      z1Off: number,
      t0b: Float64Array,
      t0Off: number,
      t1b: Float64Array,
      t1Off: number,
      tOff: number,
      l: number,
      sOff: number
    ): void {
      if (l === 0) {
        const leaf = this.tree[tOff];
        z0b[z0Off] = this.samplerZ(t0b[t0Off], leaf);
        z1b[z1Off] = this.samplerZ(t1b[t1Off], leaf);
        return;
      }
      const nl = 1 << l;
      const hn = nl >> 1;
      const sub = ffldlTreeSize(l - 1);
      const sc = this.scratch;
      const tree = this.tree;
      const t1_0 = sOff;
      const t1_1 = t1_0 + hn;
      const z1_0 = t1_1 + hn;
      const z1_1 = z1_0 + hn;
      splitFFTf(sc, t1_0, sc, t1_1, t1b, t1Off, l);
      this.ffsampRec(sc, z1_0, sc, z1_1, sc, t1_0, sc, t1_1, tOff + nl + sub, l - 1, z1_1 + hn);
      mergeFFTf(z1b, z1Off, sc, z1_0, sc, z1_1, l);
      // t0tmp = t0 + (t1 - z1) * l_node
      const tmp = sOff;
      for (let i = 0; i < hn; i++) {
        const dRe = t1b[t1Off + i] - z1b[z1Off + i];
        const dIm = t1b[t1Off + i + hn] - z1b[z1Off + i + hn];
        const lRe = tree[tOff + i];
        const lIm = tree[tOff + i + hn];
        sc[tmp + i] = t0b[t0Off + i] + (lRe * dRe - lIm * dIm);
        sc[tmp + i + hn] = t0b[t0Off + i + hn] + (lRe * dIm + lIm * dRe);
      }
      const t0_0 = tmp + nl;
      const t0_1 = t0_0 + hn;
      splitFFTf(sc, t0_0, sc, t0_1, sc, tmp, l);
      this.ffsampRec(sc, tmp, sc, tmp + hn, sc, t0_0, sc, t0_1, tOff + nl, l - 1, sOff + (nl << 1));
      mergeFFTf(z0b, z0Off, sc, tmp, sc, tmp + hn, l);
    }
    sampleInto(t0f: Float64Array, t1f: Float64Array, z0: Float64Array, z1: Float64Array): void {
      this.shake.xofInto(this.shakeBuf);
      swap32IfBE(this.seedWords);
      this.ctrLo = this.ctrView.getUint32(0, true);
      this.ctrHi = this.ctrView.getUint32(4, true);
      // prng_init starts every attempt on the new stream. Refill on the first read.
      this.pos = 512;
      this.ffsampRec(z0, 0, z1, 0, t0f, 0, t1f, 0, 0, this.logn, 0);
    }
  }

  // Shared signing core over a validated hash point `hm` and sampler `seed`.
  // `accept` receives each short candidate `s2` and returns a non-null result to accept it.
  const signPoint = <T>(
    sk: Uint8Array,
    hm: IPoly,
    seed: Uint8Array,
    accept: (s2: Int16Array<ArrayBuffer>) => T | null
  ): T => {
    const [f, g, F] = secretKeyCoder.decode(sk);
    try {
      const G = completePrivate(f, g, F);
      const hn = N >> 1;
      const b00 = new Float64Array(N);
      const b01 = new Float64Array(N);
      const b10 = new Float64Array(N);
      const b11 = new Float64Array(N);
      const t0t = new Float64Array(N);
      const t0f = new Float64Array(N);
      const t1f = new Float64Array(N);
      const z0 = new Float64Array(N);
      const z1 = new Float64Array(N);
      const t2 = new Float64Array(N);
      const t3 = new Float64Array(N);
      const s2 = new Int16Array(N);
      let sampler: FFSampler | undefined;
      try {
        for (let i = 0; i < N; i++) {
          b00[i] = g[i];
          b01[i] = -f[i];
          b10[i] = G[i];
          b11[i] = -F[i];
          t0t[i] = hm[i];
        }
        flatFFT(b00, logn);
        flatFFT(b01, logn);
        flatFFT(b10, logn);
        flatFFT(b11, logn);
        flatFFT(t0t, logn);
        for (let i = 0; i < hn; i++) {
          const aRe = t0t[i];
          const aIm = t0t[i + hn];
          const r11 = b11[i];
          const i11 = b11[i + hn];
          t0f[i] = (aRe * r11 - aIm * i11) * F_INV_Q;
          t0f[i + hn] = (aRe * i11 + aIm * r11) * F_INV_Q;
          const r01 = b01[i];
          const i01 = b01[i + hn];
          t1f[i] = (aRe * r01 - aIm * i01) * F_MINUS_INV_Q;
          t1f[i + hn] = (aRe * i01 + aIm * r01) * F_MINUS_INV_Q;
        }
        t0t.fill(0);
        sampler = new FFSampler(logn, seed, b00, b01, b10, b11);
        for (let attempt = 0; attempt < MAX_SIGN_ATTEMPTS; attempt++) {
          sampler.sampleInto(t0f, t1f, z0, z1);
          // t2 = b00*z0 + b10*z1, t3 = b11*z1 + b01*z0
          for (let i = 0; i < hn; i++) {
            const z0r = z0[i];
            const z0i = z0[i + hn];
            const z1r = z1[i];
            const z1i = z1[i + hn];
            const r00 = b00[i];
            const i00 = b00[i + hn];
            const r10 = b10[i];
            const i10 = b10[i + hn];
            t2[i] = z0r * r00 - z0i * i00 + (z1r * r10 - z1i * i10);
            t2[i + hn] = z0r * i00 + z0i * r00 + (z1r * i10 + z1i * r10);
            const r01 = b01[i];
            const i01 = b01[i + hn];
            const r11 = b11[i];
            const i11 = b11[i + hn];
            t3[i] = z1r * r11 - z1i * i11 + (z0r * r01 - z0i * i01);
            t3[i + hn] = z1r * i11 + z1i * r11 + (z0r * i01 + z0i * r01);
          }
          flatIFFT(t2, logn);
          flatIFFT(t3, logn);
          let sqn = 0;
          for (let i = 0; i < hn; i++) {
            sqn += (hm[i] - (Math.round(t2[i]) | 0)) ** 2;
            sqn += (hm[hn + i] - (Math.round(t2[hn + i]) | 0)) ** 2;
            const z = -Math.round(t3[i]);
            sqn += z * z;
            s2[i] = z & 0xffff;
            const z2 = -Math.round(t3[hn + i]);
            sqn += z2 * z2;
            s2[i + hn] = z2 & 0xffff;
          }
          if (!(sqn <= l2Bound)) continue;
          const out = accept(s2);
          if (out !== null) return out;
        }
        throw new Error('Falcon signing retry limit exceeded');
      } finally {
        sampler?.destroy();
        cleanBytes(s2, z0, z1, t2, t3, t0t, t0f, t1f, b00, b01, b10, b11, G);
      }
    } finally {
      cleanBytes(f, g, F);
    }
  };

  const signRaw = (
    sk: Uint8Array,
    msg: Uint8Array,
    maxLen: number,
    coins: SignCoins
  ): SignatureRaw => {
    abytes(msg, undefined, 'msg');
    abytes(sk, secretKeyCoder.bytesLen, 'secretKey');
    // One snapshot of the key for both the coins and the basis: a key changing mid-call
    // (e.g. a SharedArrayBuffer) must not mix seeds and bases from different keys.
    const ownedSk = copyBytes(sk);
    try {
      // The provider runs after the msg/secretKey checks above and returns the public 40-byte
      // nonce r and the sampler seed, in that order.
      const { nonce, seed } = coins(ownedSk, msg);
      const hm = HashToPoint(nonce, msg); // 2: c ← HashToPoint(r||m, q, n)
      try {
        const s2 = signPoint(ownedSk, hm, seed, (raw) => compEncode(raw, N, maxLen));
        return { s2, nonce, msg };
      } finally {
        cleanBytes(seed);
      }
    } finally {
      cleanBytes(ownedSk);
    }
  };

  // Decodes a public key into h. Throws on a wrong tag or a non-canonical coefficient; callers
  // decide whether to translate those failures into false or an exception.
  const decodePublicKey = (pk: Uint8Array): Int32Array => {
    if (pk[0] !== logn) throw wrongTag(logn, pk[0]);
    const h = new Int32Array(N);
    decodePK14Into(pk, 1, h);
    return h;
  };
  // Algorithm 16: Verify(m, sig, pk, [β²]), after decoding and hashing. `h` is consumed.
  // Callers must pass owned snapshots with |s2[i]| < Q and 0 <= c0[i] < Q.
  const verifyPoint = (h: Int32Array, s2: Int16Array, c0: Int32Array | Uint16Array): boolean => {
    nttForward(h, N);
    const s1 = new Int32Array(N);
    for (let i = 0; i < N; i++) s1[i] = s2[i];
    nttForward(s1, N);
    for (let i = 0; i < N; i++) s1[i] = mont16Q(Math.imul(s1[i], barrettQ(h[i])));
    nttInverse(s1, N, fR2Mont, z1fR2Mont);
    let sq = 0 >>> 0;
    let ng = 0 >>> 0;
    for (let i = 0; i < N; i++) {
      // The norm needs the exactly centered residue in [-6144, 6144]. barrettQ() only returns it
      // for |v| <= 30721; test/misc/unrolled-falcon.js proves |s1[i]| + q - 1 stays below that.
      const z1 = barrettQ((s1[i] - c0[i]) | 0);
      sq = (sq + (Math.imul(z1, z1) >>> 0)) >>> 0;
      ng |= sq;
      const z2 = s2[i];
      sq = (sq + (Math.imul(z2, z2) >>> 0)) >>> 0;
      ng |= sq;
    }
    if (ng & 0x80000000) sq = 0xffffffff;
    return sq <= l2Bound;
  };

  const verifyRaw = (pk: Uint8Array, s2: Int16Array, nonce: Uint8Array, msg: Uint8Array) => {
    const h = decodePublicKey(pk);
    const c0 = new Uint16Array(N);
    hashToPointInto(nonce, msg, c0); // c0 = HashToPoint(r || m)
    return verifyPoint(h, s2, c0);
  };

  const info = Object.freeze({ type: 'falcon' });
  const keyLengths = Object.freeze({
    seed: 48,
    publicKey: publicKeyCoder.bytesLen,
    secretKey: secretKeyCoder.bytesLen,
  });
  // Falcon takes a sampler callback the other schemes do not, and rejects `context`
  // with its own message; both stay in the accepted set so the specific errors fire.
  const FALCON_SIG_OPT_KEYS = [...SIG_OPT_KEYS, 'random'] as const;
  // Domain separator for the hedged signing stream below.
  const SIGN_DERIVE_LABEL = Uint8Array.from('noble-falcon-sign-v1', (c) => c.charCodeAt(0));
  // Deterministic Falcon (Lazar-Peikert, github.com/algorand/falcon) fixed salt, version 0:
  //   salt_version || logn || "FALCON_DET" || zero padding to 40 bytes
  const DET_SALT_VERSION = 0;
  const DET_SALT = new Uint8Array(NONCELEN);
  DET_SALT.set([DET_SALT_VERSION, logn]);
  DET_SALT.set(
    Uint8Array.from('FALCON_DET', (c) => c.charCodeAt(0)),
    2
  );
  // Reads the nonce first and the sampler seed second: KAT streams depend on that order.
  // Keep the raw 40-byte check in sync with NONCELEN: Falcon's r <- {0,1}^320 nonce feeds
  // HashToPoint(r || m) and the public signature framing, so callback bugs must fail fast.
  const coinsFromRandom =
    (rnd: FalconRandom): SignCoins =>
    () => {
      const nonce = rnd(NONCELEN);
      abytes(nonce, NONCELEN, 'nonce');
      const seed = rnd(48);
      // Falcon implementations here use a fixed 48-byte sampler seed; reject callback bugs up front.
      abytes(seed, 48, 'seed');
      return { nonce, seed };
    };
  // Signing randomness. The sampler coins must be secret and must never repeat across different
  // (key, message) pairs: ffSampling is only secure with fresh per-signature coins.
  //
  // - default: nonce and seed come from the system CSPRNG.
  // - `random`: raw hook that supplies both, for test-vector reproduction.
  // - `extraEntropy: false`, unpadded: Deterministic Falcon. The nonce is the fixed salt above and
  //   the sampler stream is SHAKE256(logn || secretKey || msg), so the output is the "salted"
  //   form of an algorand/falcon deterministic signature and matches its KATs byte-for-byte.
  // - `extraEntropy: bytes` (hedged), and `false` in padded mode: nonce and seed are
  //     SHAKE256(label || logn || maxS2Len || secretKey || flag || extraEntropy || msg)
  //   Padded mode cannot share the Deterministic Falcon salt: it rejects attempts that the unpadded
  //   mode accepts, so one key used in both modes would sign the same hashed point twice with
  //   different outputs. `maxS2Len` is bound here for the same reason.
  const getCoins = (sigOpts: FalconSigOpts): SignCoins => {
    // `context` stays in the accepted set so the specific "not supported" error below
    // still fires, rather than the generic unexpected-option one.
    const so = validateSigOpts(sigOpts, FALCON_SIG_OPT_KEYS);
    if (so.context !== undefined) throw new Error('context is not supported');
    if (so.random !== undefined && typeof so.random !== 'function')
      throw new TypeError('"opts.random" expected function, got type=' + typeof so.random);
    if (so.random !== undefined) {
      const { random } = so;
      // The hook owns its outputs: it may reuse one buffer for both calls, and signRaw wipes the
      // seed. Copy each output before the next call.
      return coinsFromRandom((len) => copyBytes(random(len)));
    }
    if (so.extraEntropy === undefined) return coinsFromRandom(randomBytes);
    const entropy = so.extraEntropy === false ? undefined : so.extraEntropy;
    if (entropy !== undefined) abytes(entropy, 48, 'opts.extraEntropy');
    if (entropy === undefined && !opts.padded)
      return (sk, msg) => {
        // FFSampler absorbs the seed into SHAKE256, which gives SHAKE256(logn || secretKey || msg).
        const seed = new Uint8Array(1 + sk.length + msg.length);
        seed[0] = logn;
        seed.set(sk, 1);
        seed.set(msg, 1 + sk.length);
        return { nonce: DET_SALT.slice(), seed };
      };
    return (sk, msg) => {
      const prefix = new Uint8Array(SIGN_DERIVE_LABEL.length + 3 + sk.length + 1);
      prefix.set(SIGN_DERIVE_LABEL, 0);
      prefix.set([logn, opts.maxS2Len >>> 8, opts.maxS2Len & 0xff], SIGN_DERIVE_LABEL.length);
      prefix.set(sk, SIGN_DERIVE_LABEL.length + 3);
      prefix[prefix.length - 1] = entropy === undefined ? 0 : 1;
      let stream: Uint8Array;
      try {
        stream = shake256OneShot(NONCELEN + 48, prefix, entropy ?? null, msg);
      } finally {
        cleanBytes(prefix);
      }
      const nonce = stream.slice(0, NONCELEN);
      const seed = stream.slice(NONCELEN);
      cleanBytes(stream);
      return { nonce, seed };
    };
  };
  const checkVerOpts = (opts: VerOpts = {}) => {
    const normalized = validateVerOpts(opts);
    if (normalized.context !== undefined) throw new Error('context is not supported');
  };
  // No seed-length check: third-party vectors seed keygen with SHAKE256 over arbitrary bytes.
  const keygenRaw = (seed: Uint8Array) => {
    const [f, g, F, _G, pub] = new NTRU(logn, seed).generate();
    const sk = secretKeyCoder.encode([f, g, F]);
    const pk = publicKeyCoder.encode(pub);
    cleanBytes(f, g, F, _G);
    return { publicKey: pk, secretKey: sk };
  };
  const tests = Object.freeze({
    publicKeyCoder: Object.freeze(publicKeyCoder),
    privateKeyCoder: Object.freeze(secretKeyCoder),
    maxS2Len: opts.maxS2Len,
    keygenRaw,
  });
  // `signRand` documents only the sampler-seed input length;
  // detached/attached signatures still include their own 40-byte nonce.
  const attachedLengths = Object.freeze({ ...keyLengths, signRand: 48 });
  const lengths = opts.padded
    ? Object.freeze({ ...attachedLengths, signature: opts.sigLen })
    : attachedLengths;
  const keygen = (
    seed?: Uint8Array
  ): { publicKey: Uint8Array<ArrayBuffer>; secretKey: Uint8Array<ArrayBuffer> } => {
    const randSeed = seed === undefined;
    if (randSeed) seed = randomBytes(48);
    abytes(seed!, 48, 'seed');
    const res = keygenRaw(seed!);
    if (randSeed) cleanBytes(seed!);
    return res;
  };
  const getPublicKey = (sk: Uint8Array): Uint8Array<ArrayBuffer> => {
    abytes(sk, secretKeyCoder.bytesLen, 'secretKey');
    const [f, g, F] = secretKeyCoder.decode(sk);
    try {
      const h = computePublic(f, g);
      cleanBytes(f, g, F);
      return publicKeyCoder.encode(h);
    } catch (e) {
      cleanBytes(f, g, F);
      throw e;
    }
  };
  const sign = (
    msg: Uint8Array,
    sk: Uint8Array,
    sigOpts: FalconSigOpts = {}
  ): Uint8Array<ArrayBuffer> => {
    const { s2, nonce } = signRaw(sk, msg, opts.maxS2Len, getCoins(sigOpts));
    return detachedCoder.encode({ nonce, s2 });
  };
  /** Verify one detached Falcon signature.
   * Returns `false` for malformed detached signature encodings, non-canonical detached signatures
   * or public keys, and well-formed signatures that do not validate. Throws on malformed API
   * argument types, wrong-length fixed-size inputs (public key; signature in padded mode), or
   * unsupported verification options.
   */
  const verify = (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, verOpts: VerOpts = {}) => {
    checkVerOpts(verOpts);
    // Fixed-size inputs with a wrong length are misuse and throw. Unpadded signatures are
    // variable-length, so their length is checked by the decoder below and folds into `false`.
    abytes(sig, opts.padded ? opts.sigLen : undefined, 'signature');
    abytes(msg, undefined, 'msg');
    // Non-canonical public-key encodings are decoded below and return false.
    abytes(pk, publicKeyCoder.bytesLen, 'publicKey');
    try {
      const { s2, nonce } = detachedCoder.decode(sig);
      return verifyRaw(pk, s2, nonce, msg);
    } catch {
      return false;
    }
  };
  const attached: FalconAttached = Object.freeze({
    info,
    lengths: attachedLengths,
    keygen,
    getPublicKey,
    seal(msg: Uint8Array, sk: Uint8Array, sigOpts: FalconSigOpts = {}) {
      const { s2, nonce } = signRaw(sk, msg, opts.maxS2Len, getCoins(sigOpts));
      return SignatureCoder.encode({ msg, nonce, s2 });
    },
    open(sig: Uint8Array, pk: Uint8Array, verOpts: VerOpts = {}) {
      checkVerOpts(verOpts);
      // Wrong argument types and wrong-length public keys are caller bugs and throw
      // (TypeError / RangeError); only what happens after this is untrusted input. Detached
      // verify() checks the public key the same way, so open() does too: a non-canonical key
      // folds into the single rejection below rather than leaking a raw codec error, exactly
      // as detached verify() folds it into `false`.
      abytes(sig, undefined, 'signature');
      abytes(pk, publicKeyCoder.bytesLen, 'publicKey');
      // Decode and verify owned snapshots. Apart from keeping the authenticated result stable
      // after open() returns, this ensures every verification step observes the same bytes when
      // an input is backed by SharedArrayBuffer or has subclass-overridden view methods.
      const ownedSig = copyBytes(sig);
      const ownedPk = copyBytes(pk);
      // Decode failures and malformed-key failures are rejected signatures, not internal
      // faults. Letting the codec's own errors out gave a caller handling untrusted input
      // several different messages for one corrupt byte, including "end of buffer: len=2
      // buf=0 lastByte=undefined", which reads as a library bug. Detached verify already
      // treats every such failure uniformly; open() collapses them into one Error (the
      // original preserved as `cause`). A well-formed signature that simply does not
      // validate falls through to the same message with no cause.
      try {
        let verifiedMsg: Uint8Array | undefined;
        try {
          const { s2, nonce, msg } = SignatureCoder.decode(ownedSig);
          if (verifyRaw(ownedPk, s2, nonce, msg)) verifiedMsg = msg;
        } catch (cause) {
          throw new Error('invalid signature', { cause });
        }
        if (verifiedMsg === undefined) throw new Error('invalid signature');
        // Do not retain or expose the full attached-signature allocation through `.buffer`.
        return copyBytes(verifiedMsg);
      } finally {
        cleanBytes(ownedSig, ownedPk);
      }
    },
  });
  // Sign / verify an externally computed hash point (e.g. a VM-friendly hash-to-point used by
  // on-chain verifiers), like ML-DSA `internal` + `externalMu`.
  const INTERNAL_SIGN_OPT_KEYS = ['random'] as const;
  const INTERNAL_SIGN_DERIVE_LABEL = Uint8Array.from('noble-falcon-internal-v1', (c) =>
    c.charCodeAt(0)
  );
  const describeType = (x: unknown): string => {
    if (ArrayBuffer.isView(x)) return x.constructor?.name || 'ArrayBufferView';
    if (x === null) return 'null';
    if (Array.isArray(x)) return 'Array';
    return typeof x === 'object' ? 'non-TypedArray object' : typeof x;
  };
  const copyHashPoint = (hashPoint: Uint16Array): IPoly => {
    if (!isU16(hashPoint))
      throw new TypeError(`"hashPoint" expected Uint16Array, got ${describeType(hashPoint)}`);
    if (hashPoint.length !== N)
      throw new RangeError(
        `"hashPoint" expected Uint16Array of length ${N}, got ${hashPoint.length}`
      );
    // Copy through the typed-array constructor (internal byte storage, not Symbol.iterator)
    // before validating so SharedArrayBuffer mutations cannot race the coefficient bound check.
    const copy = new Uint16Array(hashPoint);
    if (copy.length !== N)
      throw new RangeError(`"hashPoint" expected Uint16Array of length ${N}, got ${copy.length}`);
    for (let i = 0; i < N; i++)
      if (copy[i] >= Q) throw new RangeError('hashPoint: coefficient out of range');
    return copy;
  };
  const copyS2 = (s2: Int16Array): Int16Array<ArrayBuffer> => {
    if (!isI16(s2)) throw new TypeError(`"s2" expected Int16Array, got ${describeType(s2)}`);
    if (s2.length !== N)
      throw new RangeError(`"s2" expected Int16Array of length ${N}, got ${s2.length}`);
    const copy = new Int16Array(s2);
    if (copy.length !== N)
      throw new RangeError(`"s2" expected Int16Array of length ${N}, got ${copy.length}`);
    return copy;
  };
  const internal: FalconInternal = Object.freeze({
    sign(
      hashPoint: Uint16Array,
      sk: Uint8Array,
      signOpts: FalconInternalSignOpts = {}
    ): Int16Array<ArrayBuffer> {
      const internalOpts = checkOptKeys(signOpts, INTERNAL_SIGN_OPT_KEYS);
      if (internalOpts.random !== undefined && typeof internalOpts.random !== 'function')
        throw new TypeError(
          '"opts.random" expected function, got type=' + typeof internalOpts.random
        );
      const hm = copyHashPoint(hashPoint);
      abytes(sk, secretKeyCoder.bytesLen, 'secretKey');
      // One snapshot of the key for both the seed and the basis (see signRaw).
      const ownedSk = copyBytes(sk);
      const ownSeed = internalOpts.random === undefined;
      // Default seed: SHAKE256("noble-falcon-internal-v1" || secretKey || hash point packed like
      // a public key), 48 bytes. So the same key and point always give the same s2. Two different
      // s2 for one point would leak key material: their difference is a short pair (s1, s2) with
      // s2·h = s1 mod q, the relation f·h = g of the secret key.
      try {
        const seed = ownSeed
          ? shake256OneShot(48, INTERNAL_SIGN_DERIVE_LABEL, ownedSk, pkBodyCoder.encode(hm))
          : internalOpts.random!(48);
        try {
          abytes(seed, 48, 'seed');
          return signPoint(ownedSk, hm, seed, (raw) => raw.slice());
        } finally {
          if (ownSeed) cleanBytes(seed);
        }
      } finally {
        cleanBytes(ownedSk);
      }
    },
    verify(s2: Int16Array, hashPoint: Uint16Array, pk: Uint8Array): boolean {
      const ownedS2 = copyS2(s2);
      const hm = copyHashPoint(hashPoint);
      abytes(pk, publicKeyCoder.bytesLen, 'publicKey');
      const ownedPk = copyBytes(pk);
      // The NTT in verifyPoint is proven only for |input| <= q - 1 (test/misc/unrolled-falcon.js).
      // Public verify only gets decoded s2 (|s2[i]| <= 2047), but here the caller gives any s2.
      // A coefficient of q or more, in absolute value, is never part of a short s2.
      for (let i = 0; i < N; i++) if (ownedS2[i] >= Q || ownedS2[i] <= -Q) return false;
      let h: Int32Array;
      try {
        h = decodePublicKey(ownedPk);
      } catch {
        return false; // wrong tag or non-canonical coefficient
      }
      return verifyPoint(h, ownedS2, hm);
    },
  });
  const res = {
    info,
    lengths,
    attached,
    keygen,
    getPublicKey,
    sign,
    verify,
    internal,
  };
  (res as any).__test = tests;
  return Object.freeze(res);
}

const falcon512opts = {
  N: 512,
  // Keep the mode an own property: omitted config fields must not inherit from Object.prototype.
  padded: false,
  // Table 3.3 fixed padded detached bytes, including the detached header byte and 40-byte nonce.
  sigLen: 666,
  fgBits: 6,
  FGBits: 8,
  // Compressed-s payload bytes only, excluding the detached header byte and 40-byte nonce.
  paddedLen: 625,
  invSigma: /* @__PURE__ */ f64b(BigInt('4573606369665796042')),
  sigmaMin: /* @__PURE__ */ f64b(BigInt('4608433670533905013')),
  l2Bound: 34034726,
};
/**
 * Falcon-512 detached-signature API with the attached helper exposed as `.attached`.
 * @example
 * Generate a Falcon-512 keypair and verify one detached signature.
 * ```ts
 * const { secretKey, publicKey } = falcon512.keygen();
 * const msg = new Uint8Array([1, 2, 3]);
 * const sig = falcon512.sign(msg, secretKey);
 * falcon512.verify(sig, msg, publicKey);
 * ```
 */
export const falcon512: Falcon = /* @__PURE__ */ (() =>
  genFalcon({ ...falcon512opts, maxS2Len: 711 }))();
/**
 * Falcon-512 padded detached-signature API with the attached helper exposed as `.attached`.
 * @example
 * Generate a Falcon-512 padded keypair and verify one detached signature.
 * ```ts
 * const { secretKey, publicKey } = falcon512padded.keygen();
 * const msg = new Uint8Array([1, 2, 3]);
 * const sig = falcon512padded.sign(msg, secretKey);
 * falcon512padded.verify(sig, msg, publicKey);
 * ```
 */
export const falcon512padded: Falcon = /* @__PURE__ */ (() =>
  genFalcon({
    ...falcon512opts,
    padded: true,
    maxS2Len: 625,
  }))();

const falcon1024opts = {
  N: 1024,
  padded: false,
  // Table 3.3 fixed padded detached bytes, including the detached header byte and 40-byte nonce.
  sigLen: 1280,
  fgBits: 5,
  FGBits: 8,
  // Compressed-s payload bytes only, excluding the detached header byte and 40-byte nonce.
  paddedLen: 1239,
  invSigma: /* @__PURE__ */ f64b(BigInt('4573496814039276259')),
  sigmaMin: /* @__PURE__ */ f64b(BigInt('4608525754002622308')),
  l2Bound: 70265242,
};
/**
 * Falcon-1024 detached-signature API with the attached helper exposed as `.attached`.
 * @example
 * Generate a Falcon-1024 keypair and verify one detached signature.
 * ```ts
 * const { secretKey, publicKey } = falcon1024.keygen();
 * const msg = new Uint8Array([1, 2, 3]);
 * const sig = falcon1024.sign(msg, secretKey);
 * falcon1024.verify(sig, msg, publicKey);
 * ```
 */
export const falcon1024: Falcon = /* @__PURE__ */ (() =>
  genFalcon({
    ...falcon1024opts,
    maxS2Len: 1421,
  }))();
/**
 * Falcon-1024 padded detached-signature API with the attached helper exposed as `.attached`.
 * @example
 * Generate a Falcon-1024 padded keypair and verify one detached signature.
 * ```ts
 * const { secretKey, publicKey } = falcon1024padded.keygen();
 * const msg = new Uint8Array([1, 2, 3]);
 * const sig = falcon1024padded.sign(msg, secretKey);
 * falcon1024padded.verify(sig, msg, publicKey);
 * ```
 */
export const falcon1024padded: Falcon = /* @__PURE__ */ (() =>
  genFalcon({
    ...falcon1024opts,
    padded: true,
    maxS2Len: 1239,
  }))();

// NOTE: for tests only, don't use
export const __tests: any = /* @__PURE__ */ (() =>
  Object.freeze({
    BNORM_MAX,
    get COMPLEX_ROOTS() {
      return getComplexRoots().slice();
    },
    Float,
    INV_SIGMA,
    SIGMA_MIN,
    getFloatPoly: (logn: number) => ({
      to: (f: Float64Array) => f.slice(),
      from: (f: Float64Array) => f.slice(),
      FFT: (f: Float64Array) => {
        flatFFT(f, logn);
        return f;
      },
      iFFT: (f: Float64Array) => {
        flatIFFT(f, logn);
        return f;
      },
    }),
    // Runs the production LDL* kernel used by buildLDLTree() on flat [re..., im...] polynomials.
    ldlFFT: (logn: number, g00: Float64Array, g01: Float64Array, g11: Float64Array) => {
      const n = 1 << logn;
      const l10 = new Float64Array(n);
      const d11 = new Float64Array(n);
      ldlFlat(l10, 0, d11, 0, g00, 0, g01, 0, g11, 0, n >> 1);
      return { l10, d11 };
    },
    falcon512: (falcon512 as any).__test,
    falcon512padded: (falcon512padded as any).__test,
    falcon1024: (falcon1024 as any).__test,
    falcon1024padded: (falcon1024padded as any).__test,
  }))();
