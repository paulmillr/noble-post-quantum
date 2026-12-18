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
import {
  initLCState,
  KECCAK_LC_MASK,
  keccakAbsorbBI,
  keccakP1600BI,
  keccakSqueezeBytesBI,
  writeBILane,
  xorBytesBI,
} from './_hashes.ts';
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

function squeezeRate136BI(dst: Uint8Array, s: Int32Array): void {
  for (let lane = 0; lane < 17; lane++) {
    const m = (KECCAK_LC_MASK >>> lane) & 1 ? -1 : 0;
    writeBILane(dst, lane << 3, s[lane << 1] ^ m, s[(lane << 1) + 1] ^ m);
  }
}

// Streaming SHAKE256 backed by the bit-interleaved lane-complemented Keccak-p[1600] kernel
// in _hashes.ts. Caller owns the instance and wipes it via destroy().
class Shake256BI {
  private s = new Int32Array(50);
  private t = new Int32Array(50);
  private buf = new Uint8Array(136);
  private pos = 0;
  private finished = false;
  constructor() {
    initLCState(this.s);
  }
  update(src: Uint8Array): this {
    const { s, t, buf } = this;
    let off = 0;
    const len = src.length;
    if (this.pos > 0) {
      const need = 136 - this.pos;
      if (len < need) {
        buf.set(src, this.pos);
        this.pos += len;
        return this;
      }
      buf.set(src.subarray(0, need), this.pos);
      xorBytesBI(s, 0, buf, 0, 17);
      keccakP1600BI(s, t);
      off = need;
      this.pos = 0;
    }
    while (off + 136 <= len) {
      xorBytesBI(s, 0, src, off, 17);
      keccakP1600BI(s, t);
      off += 136;
    }
    if (off < len) {
      buf.set(src.subarray(off), 0);
      this.pos = len - off;
    }
    return this;
  }
  private finish(): void {
    const { s, t, buf, pos } = this;
    const tailLanes = (pos + 8) >>> 3;
    buf.fill(0, pos, tailLanes << 3);
    buf[pos] = pos === 135 ? 0x9f : 0x1f;
    xorBytesBI(s, 0, buf, 0, tailLanes);
    if (pos < 135) s[33] ^= 0x80000000 | 0;
    keccakP1600BI(s, t);
    squeezeRate136BI(buf, s);
    this.pos = 0;
    this.finished = true;
  }
  xofInto(dst: Uint8Array): Uint8Array {
    if (!this.finished) this.finish();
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
        squeezeRate136BI(buf, s);
        this.pos = 0;
      }
      const take = Math.min(len - off, 136 - this.pos);
      dst.set(buf.subarray(this.pos, this.pos + take), off);
      this.pos += take;
      off += take;
    }
    return dst;
  }
  xof(len: number): Uint8Array<ArrayBuffer> {
    return this.xofInto(new Uint8Array(len)) as Uint8Array<ArrayBuffer>;
  }
  destroy(): void {
    this.s.fill(0);
    this.t.fill(0);
    this.buf.fill(0);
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

// Alias bytes as Float64Array lanes. Falcon's exact binary64 tables are stored as little-endian
// payload bytes, so BE runtimes must decode lane-by-lane instead of aliasing host-endian floats.
// Copy/truncate to whole 8-byte lanes first
// so BE byte swaps cannot mutate caller-owned bytes
// or read a partial float.
const f64a = (arr: Uint8Array): Float64Array<ArrayBuffer> =>
  new Float64Array(
    baswap64If(Uint8Array.from(arr.subarray(0, Math.floor(arr.byteLength / 8) * 8))).buffer
  );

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

// Inclusive floor(beta^2) signature-acceptance bounds indexed by logn; the Falcon PDF publishes
// only Falcon-512 and Falcon-1024 directly, while the smaller rows are mirrored from the round-3
// NIST submission package.
const L2BOUND = [
  0, // unused
  101498,
  208714,
  428865,
  892039,
  1852696,
  3842630,
  7959734,
  16468416,
  34034726,
  70265242,
];

// 32kb in hex.
// Could be 4x smaller by using 2 bytes per root. However, that would mean using sin/cos.
// Different JS engines give different sin / cos result, which means the result would be unreliable.
// See "COMPLEX ROOT GENERATION FOR FALCON" in tests.
// Those exact roots are taken from the round-3 Falcon submission, preserving its original
// bit-reversed order here and remapping it only later for FFTCore.
const COMPLEX_ROOTS = /** @__PURE__ */ (() => {
  const roots = f64a(
    hexToBytes(
      '000000000000000000000000000000000000000000000080000000000000f03fcd3b7f669ea0e63fcd3b7f66' +
        '9ea0e63fcd3b7f669ea0e6bfcd3b7f669ea0e63f468d32cf6b90ed3f63a9aea6e27dd83f63a9aea6e27dd8bf' +
        '468d32cf6b90ed3f63a9aea6e27dd83f468d32cf6b90ed3f468d32cf6b90edbf63a9aea6e27dd83fb05cf7cf' +
        '9762ef3f0ba6693cb8f8c83f0ba6693cb8f8c8bfb05cf7cf9762ef3fc868ae393bc7e13fa3a10e29669bea3f' +
        'a3a10e29669beabfc868ae393bc7e13fa3a10e29669bea3fc868ae393bc7e13fc868ae393bc7e1bfa3a10e29' +
        '669bea3f0ba6693cb8f8c83fb05cf7cf9762ef3fb05cf7cf9762efbf0ba6693cb8f8c83f2625d1a38dd8ef3f' +
        '2cb429bca617b93f2cb429bca617b9bf2625d1a38dd8ef3fd61d0925f34ce43f4117156b80bce83f4117156b' +
        '80bce8bfd61d0925f34ce43fb1bd80f1b238ec3f3bf606385d2bde3f3bf606385d2bdebfb1bd80f1b238ec3f' +
        '069fd52e0694d23fda2dc656419fee3fda2dc656419feebf069fd52e0694d23fda2dc656419fee3f069fd52e' +
        '0694d23f069fd52e0694d2bfda2dc656419fee3f3bf606385d2bde3fb1bd80f1b238ec3fb1bd80f1b238ecbf' +
        '3bf606385d2bde3f4117156b80bce83fd61d0925f34ce43fd61d0925f34ce4bf4117156b80bce83f2cb429bc' +
        'a617b93f2625d1a38dd8ef3f2625d1a38dd8efbf2cb429bca617b93f7e6d79e321f6ef3f14d80df1651fa93f' +
        '14d80df1651fa9bf7e6d79e321f6ef3fa0ec8c34697de53fafaf6a22dfb5e73fafaf6a22dfb5e7bfa0ec8c34' +
        '697de53f73c73cf47aedec3fc05ce109105ddb3fc05ce109105ddbbf73c73cf47aedec3fdd1fab759a8fd53f' +
        'e586f6042121ee3fe586f6042121eebfdd1fab759a8fd53fd73092fb7e0aef3f1b5f217bf919cf3f1b5f217b' +
        'f919cfbfd73092fb7e0aef3feeff22998773e03f3e6e19458372eb3f3e6e19458372ebbfeeff22998773e03f' +
        '4187f347e0b3e93f3570e1fcf70fe33f3570e1fcf70fe3bf4187f347e0b3e93f3a618e6e10c8c23f17a5087f' +
        '55a7ef3f17a5087f55a7efbf3a618e6e10c8c23f17a5087f55a7ef3f3a618e6e10c8c23f3a618e6e10c8c2bf' +
        '17a5087f55a7ef3f3570e1fcf70fe33f4187f347e0b3e93f4187f347e0b3e9bf3570e1fcf70fe33f3e6e1945' +
        '8372eb3feeff22998773e03feeff22998773e0bf3e6e19458372eb3f1b5f217bf919cf3fd73092fb7e0aef3f' +
        'd73092fb7e0aefbf1b5f217bf919cf3fe586f6042121ee3fdd1fab759a8fd53fdd1fab759a8fd5bfe586f604' +
        '2121ee3fc05ce109105ddb3f73c73cf47aedec3f73c73cf47aedecbfc05ce109105ddb3fafaf6a22dfb5e73f' +
        'a0ec8c34697de53fa0ec8c34697de5bfafaf6a22dfb5e73f14d80df1651fa93f7e6d79e321f6ef3f7e6d79e3' +
        '21f6efbf14d80df1651fa93f0dcd846088fdef3f7e66a3f75521993f7e66a3f7552199bf0dcd846088fdef3f' +
        'df2c1d55b710e63f96ffef37082de73f96ffef37082de7bfdf2c1d55b710e63f3ac94dd13441ed3f8aeda843' +
        '79efd93f8aeda84379efd9bf3ac94dd13441ed3f9f45fa308508d73f3cc2ccb613dbed3f3cc2ccb613dbedbf' +
        '9f45fa308508d73f89e564acf338ef3f634f7e6a820bcc3f634f7e6a820bccbf89e564acf338ef3f234b1b54' +
        'b31ee13f000215580a09eb3f000215580a09ebbf234b1b54b31ee13f822746a0a729ea3fdf12dd4c056de23f' +
        'df12dd4c056de2bf822746a0a729ea3fc63f8b4414e2c53fa94b71fa6487ef3fa94b71fa6487efbfc63f8b44' +
        '14e2c53fd39fe17064c2ef3f0e73a9564e56bf3f0e73a9564e56bfbfd39fe17064c2ef3fb9502029faafe33f' +
        'fb639249223ae93ffb639249223ae9bfb9502029faafe33f2a956facc0d7eb3fba9af8dba48bdf3fba9af8db' +
        'a48bdfbf2a956facc0d7eb3f77f6b162d211d13f634968e740d7ee3f634968e740d7eebf77f6b162d211d13f' +
        '12e148ec8862ee3f016617945c13d43f016617945c13d4bf12e148ec8862ee3f5ec431996ec6dc3ff5113421' +
        '4b95ec3ff51134214b95ecbf5ec431996ec6dc3f6e97ff0b0e3be83fe9e5e3bbcae6e43fe9e5e3bbcae6e4bf' +
        '6e97ff0b0e3be83ff619ce9220d5b23f3a8801adcde9ef3f3a8801adcde9efbff619ce9220d5b23f3a8801ad' +
        'cde9ef3ff619ce9220d5b23ff619ce9220d5b2bf3a8801adcde9ef3fe9e5e3bbcae6e43f6e97ff0b0e3be83f' +
        '6e97ff0b0e3be8bfe9e5e3bbcae6e43ff51134214b95ec3f5ec431996ec6dc3f5ec431996ec6dcbff5113421' +
        '4b95ec3f016617945c13d43f12e148ec8862ee3f12e148ec8862eebf016617945c13d43f634968e740d7ee3f' +
        '77f6b162d211d13f77f6b162d211d1bf634968e740d7ee3fba9af8dba48bdf3f2a956facc0d7eb3f2a956fac' +
        'c0d7ebbfba9af8dba48bdf3ffb639249223ae93fb9502029faafe33fb9502029faafe3bffb639249223ae93f' +
        '0e73a9564e56bf3fd39fe17064c2ef3fd39fe17064c2efbf0e73a9564e56bf3fa94b71fa6487ef3fc63f8b44' +
        '14e2c53fc63f8b4414e2c5bfa94b71fa6487ef3fdf12dd4c056de23f822746a0a729ea3f822746a0a729eabf' +
        'df12dd4c056de23f000215580a09eb3f234b1b54b31ee13f234b1b54b31ee1bf000215580a09eb3f634f7e6a' +
        '820bcc3f89e564acf338ef3f89e564acf338efbf634f7e6a820bcc3f3cc2ccb613dbed3f9f45fa308508d73f' +
        '9f45fa308508d7bf3cc2ccb613dbed3f8aeda84379efd93f3ac94dd13441ed3f3ac94dd13441edbf8aeda843' +
        '79efd93f96ffef37082de73fdf2c1d55b710e63fdf2c1d55b710e6bf96ffef37082de73f7e66a3f75521993f' +
        '0dcd846088fdef3f0dcd846088fdefbf7e66a3f75521993fdb929b1662ffef3f84c7defcd121893f84c7defc' +
        'd12189bfdb929b1662ffef3f3d78f0251959e63fafa8ea5444e7e63fafa8ea5444e7e6bf3d78f0251959e63f' +
        '8be6c9736169ed3fd793bc632a37d93fd793bc632a37d9bf8be6c9736169ed3fe7cc1d31a9c3d73f9ba03862' +
        '52b6ed3f9ba0386252b6edbfe7cc1d31a9c3d73f2d2f0b3b604eef3f5104b025a082ca3f5104b025a082cabf' +
        '2d2f0b3b604eef3f49dbde634d73e13f11d5219ebcd2ea3f11d5219ebcd2eabf49dbde634d73e13fe2fa021b' +
        '0963ea3f59eb3399791ae23f59eb3399791ae2bfe2fa021b0963ea3f31bf50ded96dc73f7720a1a39975ef3f' +
        '7720a1a39975efbf31bf50ded96dc73f7ba66dfd15ceef3fd5c29ec78537bc3fd5c29ec78537bcbf7ba66dfd' +
        '15ceef3fd4564553d9fee33f0d94efa3ccfbe83f0d94efa3ccfbe8bfd4564553d9fee33f49557226c408ec3f' +
        'd678ef5219dcde3fd678ef5219dcdebf49557226c408ec3f3edb4c3f44d3d13f740bdfc8d8bbee3f740bdfc8' +
        'd8bbeebf3edb4c3f44d3d13f0dd14cab7b81ee3f5281e1c21054d33f5281e1c21054d3bf0dd14cab7b81ee3f' +
        '89e3865b7779dd3f9b7388348b67ec3f9b7388348b67ecbf89e3865b7779dd3fbf2eba0f407ce83f39099b9b' +
        '449ae43f39099b9b449ae4bfbf2eba0f407ce83f19a49a0ad0f6b53f095bbdfccae1ef3f095bbdfccae1efbf' +
        '19a49a0ad0f6b53fad718e6595f0ef3fe020f8796e65af3fe020f8796e65afbfad718e6595f0ef3f9655a392' +
        '8232e53f711757e3ecf8e73f711757e3ecf8e7bf9655a3928232e53f5cfcfcf3f0c1ec3fe71e01d84912dc3f' +
        'e71e01d84912dcbf5cfcfcf3f0c1ec3f6ae77842e2d1d43f7ec12b4b6a42ee3f7ec12b4b6a42eebf6ae77842' +
        'e2d1d43fc273e4a378f1ee3faefd370eb84fd03faefd370eb84fd0bfc273e4a378f1ee3fb73e4c87fc1ce03f' +
        'd2903567aaa5eb3fd2903567aaa5ebbfb73e4c87fc1ce03f42d7c7f47e77e93ff35906b15860e33ff35906b1' +
        '5860e3bf42d7c7f47e77e93f77f5dacef039c13f41d7957179b5ef3f41d7957179b5efbf77f5dacef039c13f' +
        '9b09c924f997ef3f5a3e29b17655c43f5a3e29b17655c4bf9b09c924f997ef3feaf3fa25dbbee23f94af29ef' +
        '43efe93f94af29ef43efe9bfeaf3fa25dbbee23f1257f53e4d3eeb3f8f895d4d70c9e03f8f895d4d70c9e0bf' +
        '1257f53e4d3eeb3f114345e54f93cd3fda3a76f75222ef3fda3a76f75222efbf114345e54f93cd3f2bbe2d62' +
        'aefeed3fc6273fdd7d4cd63fc6273fdd7d4cd6bf2bbe2d62aefeed3fca3f6d2bc8a6da3fdc353e74e717ed3f' +
        'dc353e74e717edbfca3f6d2bc8a6da3f6172035fe771e73f8c0165be7bc7e53f8c0165be7bc7e5bf6172035f' +
        'e771e73fcd55947565d8a23f5df7feef72faef3f5df7feef72faefbfcd55947565d8a23f5df7feef72faef3f' +
        'cd55947565d8a23fcd55947565d8a2bf5df7feef72faef3f8c0165be7bc7e53f6172035fe771e73f6172035f' +
        'e771e7bf8c0165be7bc7e53fdc353e74e717ed3fca3f6d2bc8a6da3fca3f6d2bc8a6dabfdc353e74e717ed3f' +
        'c6273fdd7d4cd63f2bbe2d62aefeed3f2bbe2d62aefeedbfc6273fdd7d4cd63fda3a76f75222ef3f114345e5' +
        '4f93cd3f114345e54f93cdbfda3a76f75222ef3f8f895d4d70c9e03f1257f53e4d3eeb3f1257f53e4d3eebbf' +
        '8f895d4d70c9e03f94af29ef43efe93feaf3fa25dbbee23feaf3fa25dbbee2bf94af29ef43efe93f5a3e29b1' +
        '7655c43f9b09c924f997ef3f9b09c924f997efbf5a3e29b17655c43f41d7957179b5ef3f77f5dacef039c13f' +
        '77f5dacef039c1bf41d7957179b5ef3ff35906b15860e33f42d7c7f47e77e93f42d7c7f47e77e9bff35906b1' +
        '5860e33fd2903567aaa5eb3fb73e4c87fc1ce03fb73e4c87fc1ce0bfd2903567aaa5eb3faefd370eb84fd03f' +
        'c273e4a378f1ee3fc273e4a378f1eebfaefd370eb84fd03f7ec12b4b6a42ee3f6ae77842e2d1d43f6ae77842' +
        'e2d1d4bf7ec12b4b6a42ee3fe71e01d84912dc3f5cfcfcf3f0c1ec3f5cfcfcf3f0c1ecbfe71e01d84912dc3f' +
        '711757e3ecf8e73f9655a3928232e53f9655a3928232e5bf711757e3ecf8e73fe020f8796e65af3fad718e65' +
        '95f0ef3fad718e6595f0efbfe020f8796e65af3f095bbdfccae1ef3f19a49a0ad0f6b53f19a49a0ad0f6b5bf' +
        '095bbdfccae1ef3f39099b9b449ae43fbf2eba0f407ce83fbf2eba0f407ce8bf39099b9b449ae43f9b738834' +
        '8b67ec3f89e3865b7779dd3f89e3865b7779ddbf9b7388348b67ec3f5281e1c21054d33f0dd14cab7b81ee3f' +
        '0dd14cab7b81eebf5281e1c21054d33f740bdfc8d8bbee3f3edb4c3f44d3d13f3edb4c3f44d3d1bf740bdfc8' +
        'd8bbee3fd678ef5219dcde3f49557226c408ec3f49557226c408ecbfd678ef5219dcde3f0d94efa3ccfbe83f' +
        'd4564553d9fee33fd4564553d9fee3bf0d94efa3ccfbe83fd5c29ec78537bc3f7ba66dfd15ceef3f7ba66dfd' +
        '15ceefbfd5c29ec78537bc3f7720a1a39975ef3f31bf50ded96dc73f31bf50ded96dc7bf7720a1a39975ef3f' +
        '59eb3399791ae23fe2fa021b0963ea3fe2fa021b0963eabf59eb3399791ae23f11d5219ebcd2ea3f49dbde63' +
        '4d73e13f49dbde634d73e1bf11d5219ebcd2ea3f5104b025a082ca3f2d2f0b3b604eef3f2d2f0b3b604eefbf' +
        '5104b025a082ca3f9ba0386252b6ed3fe7cc1d31a9c3d73fe7cc1d31a9c3d7bf9ba0386252b6ed3fd793bc63' +
        '2a37d93f8be6c9736169ed3f8be6c9736169edbfd793bc632a37d93fafa8ea5444e7e63f3d78f0251959e63f' +
        '3d78f0251959e6bfafa8ea5444e7e63f84c7defcd121893fdb929b1662ffef3fdb929b1662ffefbf84c7defc' +
        'd121893f928a8e85d8ffef3f710067fef021793f710067fef02179bf928a8e85d8ffef3f10af9184f77ce63f' +
        '7582c1730dc4e63f7582c1730dc4e6bf10af9184f77ce63ff9ecb8020b7ded3fb0a4c82ea5dad83fb0a4c82e' +
        'a5dad8bff9ecb8020b7ded3fc4aa4eb0e320d83f888966a983a3ed3f888966a983a3edbfc4aa4eb0e320d83f' +
        '849e78b1a258ef3f6643dcf2cbbdc93f6643dcf2cbbdc9bf849e78b1a258ef3fb8b9f2095a9de13fd4c01659' +
        '32b7ea3fd4c0165932b7eabfb8b9f2095a9de13f9de69f52587fea3f1b86bc8bf0f0e13f1b86bc8bf0f0e1bf' +
        '9de69f52587fea3fc6649ce86633c83fb7bbf57d3f6cef3fb7bbf57d3f6cefbfc6649ce86633c83f840b2214' +
        '79d3ef3f035c4924b7a7ba3f035c4924b7a7babf840b221479d3ef3fb16b8e17ff25e43fcc98163345dce83f' +
        'cc98163345dce8bfb16b8e17ff25e43fb071a93fde20ec3f1451f8eae083de3f1451f8eae083debfb071a93f' +
        'de20ec3f71bbc3abbb33d23f8ea8e7e8b2adee3f8ea8e7e8b2adeebf71bbc3abbb33d23ff2f71d368490ee3f' +
        '8703ecda22f4d23f8703ecda22f4d2bff2f71d368490ee3f58cc81148fd2dd3f07692b014250ec3f07692b01' +
        '4250ecbf58cc81148fd2dd3faad44d9a7e9ce83f4773981bb573e43f4773981bb573e4bfaad44d9a7e9ce83f' +
        '215b5d6a5887b73f56f4f19f53ddef3f56f4f19f53ddefbf215b5d6a5887b73f5c578d0f83f3ef3fe3d7c012' +
        '8d42ac3fe3d7c0128d42acbf5c578d0f83f3ef3f375197381058e53fb23dc36c83d7e73fb23dc36c83d7e7bf' +
        '375197381058e53ff6328b89d9d7ec3f01bd0423cfb7db3f01bd0423cfb7dbbff6328b89d9d7ec3f243caf80' +
        'd830d53f25ce70e8ea31ee3f25ce70e8ea31eebf243caf80d830d53fec950b0c22feee3ff9eddf1adcdccf3f' +
        'f9eddf1adcdccfbfec950b0c22feee3f1a22ae265648e03fe90475d2388ceb3fe90475d2388cebbf1a22ae26' +
        '5648e03f220dd82ecf95e93f578e0c0d4038e33f578e0c0d4038e3bf220dd82ecf95e93fcf7becd41601c23f' +
        'bbcf468e8eaeef3fbbcf468e8eaeefbfcf7becd41601c23fc8b2ad55ce9fef3f148dcdb0db8ec33f148dcdb0' +
        'db8ec3bfc8b2ad55ce9fef3f17eae8e380e7e23fd580eaf5b1d1e93fd580eaf5b1d1e9bf17eae8e380e7e23f' +
        '051492fe8958eb3fe1c51774909ee03fe1c51774909ee0bf051492fe8958eb3f1b1a101eca56ce3f5d20f753' +
        '8f16ef3f5d20f7538f16efbf1b1a101eca56ce3fac8029ca0c10ee3f93a69e3727eed53f93a69e3727eed5bf' +
        'ac8029ca0c10ee3f09407f6c0d02db3f92bdb2fed402ed3f92bdb2fed402edbf09407f6c0d02db3fe5554f57' +
        '0094e73f50725d2a8da2e53f50725d2a8da2e5bfe5554f570094e73f43cd90d200fca53fdf81dbda71f8ef3f' +
        'df81dbda71f8efbf43cd90d200fca53ff8d3f11d25fcef3f01cfd13137699f3f01cfd13137699fbff8d3f11d' +
        '25fcef3f7470839534ece53f8dd2a88d944fe73f8dd2a88d944fe7bf7470839534ece53f9fefe020b22ced3f' +
        'e5a1de27414bda3fe5a1de27414bdabf9fefe020b22ced3f177ec77d9daad63fda47def705eded3fda47def7' +
        '05ededbf177ec77d9daad63f9d9a08c9c92def3f86b212b38ccfcc3f86b212b38ccfccbf9d9a08c9c92def3f' +
        '7e8e2abb26f4e03fb4130047cd23eb3fb4130047cd23ebbf7e8e2abb26f4e03f37f9baea950cea3fa89c6227' +
        '0796e23fa89c62270796e2bf37f9baea950cea3ff2c59785df1bc53fdb41aeffd58fef3fdb41aeffd58fefbf' +
        'f2c59785df1bc53f8641e41716bcef3f1d83ba47a072c03f1d83ba47a072c0bf8641e41716bcef3f22ebdf85' +
        '4188e33fd76d8ee4ef58e93fd76d8ee4ef58e9bf22ebdf854188e33fea8093c4d7beeb3f1012e74bf6e2df3f' +
        '1012e74bf6e2dfbfea8093c4d7beeb3f90dbdbcfd9b0d03fbc9d5ae282e4ee3fbc9d5ae282e4eebf90dbdbcf' +
        'd9b0d03ffc9f72049f52ee3f541057a5b872d43f541057a5b872d4bffc9f72049f52ee3f0b0097497f6cdc3f' +
        '00b9a069c1abec3f00b9a069c1abecbf0b0097497f6cdc3fcc7ab5331b1ae83f9ba0599fc00ce53f9ba0599f' +
        'c00ce5bfcc7ab5331b1ae83fb309d7340144b13fc473b6ec58edef3fc473b6ec58edefbfb309d7340144b13f' +
        '40392eaff3e5ef3f962027791166b43f962027791166b4bf40392eaff3e5ef3f0400ec45a1c0e43fcc58e91a' +
        'c55be83fcc58e91ac55be8bf0400ec45a1c0e43ff33c23528e7eec3f5bdbe9e81620dd3f5bdbe9e81620ddbf' +
        'f33c23528e7eec3fb71404faceb3d33f44976adb2772ee3f44976adb2772eebfb71404faceb3d33f84bfc3d3' +
        'b2c9ee3f775176d7a072d13f775176d7a072d1bf84bfc3d3b2c9ee3f67d03f960534df3fdd7753e164f0eb3f' +
        'dd7753e164f0ebbf67d03f960534df3fa29dd46f161be93f4483c53882d7e33f4483c53882d7e3bfa29dd46f' +
        '161be93fc99faecb0ec7bd3f21b7fe6c64c8ef3f21b7fe6c64c8efbfc99faecb0ec7bd3f6e3de629a67eef3f' +
        'b24af60413a8c63fb24af60413a8c6bf6e3de629a67eef3f1fac98fbd543e23fc89a11c87846ea3fc89a11c8' +
        '7846eabf1fac98fbd543e23f74143cb404eeea3feb6c33af1549e13feb6c33af1549e1bf74143cb404eeea3f' +
        '22673def3247cb3fdd92ff85d043ef3fdd92ff85d043efbf22673def3247cb3f600241cbd7c8ed3ff618240f' +
        '3466d73ff618240f3466d7bf600241cbd7c8ed3fffbd41617193d93fb13ee9526f55ed3fb13ee9526f55edbf' +
        'ffbd41617193d93f7a6d17b3420ae73fe91b1ca30335e63fe91b1ca30335e6bf7a6d17b3420ae73ffd0ee3bb' +
        '36d9923fa1514bb49cfeef3fa1514bb49cfeefbffd0ee3bb36d9923fa1514bb49cfeef3ffd0ee3bb36d9923f' +
        'fd0ee3bb36d992bfa1514bb49cfeef3fe91b1ca30335e63f7a6d17b3420ae73f7a6d17b3420ae7bfe91b1ca3' +
        '0335e63fb13ee9526f55ed3fffbd41617193d93fffbd41617193d9bfb13ee9526f55ed3ff618240f3466d73f' +
        '600241cbd7c8ed3f600241cbd7c8edbff618240f3466d73fdd92ff85d043ef3f22673def3247cb3f22673def' +
        '3247cbbfdd92ff85d043ef3feb6c33af1549e13f74143cb404eeea3f74143cb404eeeabfeb6c33af1549e13f' +
        'c89a11c87846ea3f1fac98fbd543e23f1fac98fbd543e2bfc89a11c87846ea3fb24af60413a8c63f6e3de629' +
        'a67eef3f6e3de629a67eefbfb24af60413a8c63f21b7fe6c64c8ef3fc99faecb0ec7bd3fc99faecb0ec7bdbf' +
        '21b7fe6c64c8ef3f4483c53882d7e33fa29dd46f161be93fa29dd46f161be9bf4483c53882d7e33fdd7753e1' +
        '64f0eb3f67d03f960534df3f67d03f960534dfbfdd7753e164f0eb3f775176d7a072d13f84bfc3d3b2c9ee3f' +
        '84bfc3d3b2c9eebf775176d7a072d13f44976adb2772ee3fb71404faceb3d33fb71404faceb3d3bf44976adb' +
        '2772ee3f5bdbe9e81620dd3ff33c23528e7eec3ff33c23528e7eecbf5bdbe9e81620dd3fcc58e91ac55be83f' +
        '0400ec45a1c0e43f0400ec45a1c0e4bfcc58e91ac55be83f962027791166b43f40392eaff3e5ef3f40392eaf' +
        'f3e5efbf962027791166b43fc473b6ec58edef3fb309d7340144b13fb309d7340144b1bfc473b6ec58edef3f' +
        '9ba0599fc00ce53fcc7ab5331b1ae83fcc7ab5331b1ae8bf9ba0599fc00ce53f00b9a069c1abec3f0b009749' +
        '7f6cdc3f0b0097497f6cdcbf00b9a069c1abec3f541057a5b872d43ffc9f72049f52ee3ffc9f72049f52eebf' +
        '541057a5b872d43fbc9d5ae282e4ee3f90dbdbcfd9b0d03f90dbdbcfd9b0d0bfbc9d5ae282e4ee3f1012e74b' +
        'f6e2df3fea8093c4d7beeb3fea8093c4d7beebbf1012e74bf6e2df3fd76d8ee4ef58e93f22ebdf854188e33f' +
        '22ebdf854188e3bfd76d8ee4ef58e93f1d83ba47a072c03f8641e41716bcef3f8641e41716bcefbf1d83ba47' +
        'a072c03fdb41aeffd58fef3ff2c59785df1bc53ff2c59785df1bc5bfdb41aeffd58fef3fa89c62270796e23f' +
        '37f9baea950cea3f37f9baea950ceabfa89c62270796e23fb4130047cd23eb3f7e8e2abb26f4e03f7e8e2abb' +
        '26f4e0bfb4130047cd23eb3f86b212b38ccfcc3f9d9a08c9c92def3f9d9a08c9c92defbf86b212b38ccfcc3f' +
        'da47def705eded3f177ec77d9daad63f177ec77d9daad6bfda47def705eded3fe5a1de27414bda3f9fefe020' +
        'b22ced3f9fefe020b22cedbfe5a1de27414bda3f8dd2a88d944fe73f7470839534ece53f7470839534ece5bf' +
        '8dd2a88d944fe73f01cfd13137699f3ff8d3f11d25fcef3ff8d3f11d25fcefbf01cfd13137699f3fdf81dbda' +
        '71f8ef3f43cd90d200fca53f43cd90d200fca5bfdf81dbda71f8ef3f50725d2a8da2e53fe5554f570094e73f' +
        'e5554f570094e7bf50725d2a8da2e53f92bdb2fed402ed3f09407f6c0d02db3f09407f6c0d02dbbf92bdb2fe' +
        'd402ed3f93a69e3727eed53fac8029ca0c10ee3fac8029ca0c10eebf93a69e3727eed53f5d20f7538f16ef3f' +
        '1b1a101eca56ce3f1b1a101eca56cebf5d20f7538f16ef3fe1c51774909ee03f051492fe8958eb3f051492fe' +
        '8958ebbfe1c51774909ee03fd580eaf5b1d1e93f17eae8e380e7e23f17eae8e380e7e2bfd580eaf5b1d1e93f' +
        '148dcdb0db8ec33fc8b2ad55ce9fef3fc8b2ad55ce9fefbf148dcdb0db8ec33fbbcf468e8eaeef3fcf7becd4' +
        '1601c23fcf7becd41601c2bfbbcf468e8eaeef3f578e0c0d4038e33f220dd82ecf95e93f220dd82ecf95e9bf' +
        '578e0c0d4038e33fe90475d2388ceb3f1a22ae265648e03f1a22ae265648e0bfe90475d2388ceb3ff9eddf1a' +
        'dcdccf3fec950b0c22feee3fec950b0c22feeebff9eddf1adcdccf3f25ce70e8ea31ee3f243caf80d830d53f' +
        '243caf80d830d5bf25ce70e8ea31ee3f01bd0423cfb7db3ff6328b89d9d7ec3ff6328b89d9d7ecbf01bd0423' +
        'cfb7db3fb23dc36c83d7e73f375197381058e53f375197381058e5bfb23dc36c83d7e73fe3d7c0128d42ac3f' +
        '5c578d0f83f3ef3f5c578d0f83f3efbfe3d7c0128d42ac3f56f4f19f53ddef3f215b5d6a5887b73f215b5d6a' +
        '5887b7bf56f4f19f53ddef3f4773981bb573e43faad44d9a7e9ce83faad44d9a7e9ce8bf4773981bb573e43f' +
        '07692b014250ec3f58cc81148fd2dd3f58cc81148fd2ddbf07692b014250ec3f8703ecda22f4d23ff2f71d36' +
        '8490ee3ff2f71d368490eebf8703ecda22f4d23f8ea8e7e8b2adee3f71bbc3abbb33d23f71bbc3abbb33d2bf' +
        '8ea8e7e8b2adee3f1451f8eae083de3fb071a93fde20ec3fb071a93fde20ecbf1451f8eae083de3fcc981633' +
        '45dce83fb16b8e17ff25e43fb16b8e17ff25e4bfcc98163345dce83f035c4924b7a7ba3f840b221479d3ef3f' +
        '840b221479d3efbf035c4924b7a7ba3fb7bbf57d3f6cef3fc6649ce86633c83fc6649ce86633c8bfb7bbf57d' +
        '3f6cef3f1b86bc8bf0f0e13f9de69f52587fea3f9de69f52587feabf1b86bc8bf0f0e13fd4c0165932b7ea3f' +
        'b8b9f2095a9de13fb8b9f2095a9de1bfd4c0165932b7ea3f6643dcf2cbbdc93f849e78b1a258ef3f849e78b1' +
        'a258efbf6643dcf2cbbdc93f888966a983a3ed3fc4aa4eb0e320d83fc4aa4eb0e320d8bf888966a983a3ed3f' +
        'b0a4c82ea5dad83ff9ecb8020b7ded3ff9ecb8020b7dedbfb0a4c82ea5dad83f7582c1730dc4e63f10af9184' +
        'f77ce63f10af9184f77ce6bf7582c1730dc4e63f710067fef021793f928a8e85d8ffef3f928a8e85d8ffefbf' +
        '710067fef021793f021d6221f6ffef3fbaa4ccbef821693fbaa4ccbef82169bf021d6221f6ffef3f719ca1ea' +
        'd18ee63f9ce22fed5cb2e63f9ce22fed5cb2e6bf719ca1ead18ee63f4fa44584c486ed3f44edd5864bacd83f' +
        '44edd5864bacd8bf4fa44584c486ed3f3f90f3aa6a4fd83f463d8bdd009aed3f463d8bdd009aedbf3f90f3aa' +
        '6a4fd83f5d6843eda65def3ffa2ab6e9495bc93ffa2ab6e9495bc9bf5d6843eda65def3fbf73131750b2e13f' +
        '8eb92c7a54a9ea3f8eb92c7a54a9eabfbf73131750b2e13fd25a546e678dea3f7248dc641bdce13f7248dc64' +
        '1bdce1bfd25a546e678dea3f0418c4271796c83fee3c88567567ef3fee3c88567567efbf0418c4271796c83f' +
        '9e5ca72d0dd6ef3f5ca824ebb6dfb93f5ca824ebb6dfb9bf9e5ca72d0dd6ef3f80432a5b7f39e43f55461875' +
        '6acce83f554618756acce8bf80432a5b7f39e43ff1e33149d12cec3f25d83c6da857de3f25d83c6da857debf' +
        'f1e33149d12cec3fba545599e663d23f0058e69383a6ee3f0058e69383a6eebfba545599e663d23f306b0136' +
        'ec97ee3f2045954e1ac4d23f2045954e1ac4d2bf306b0136ec97ee3fde41a966fffedd3f04c041318344ec3f' +
        '04c041318344ecbfde41a966fffedd3f881dde1e87ace83fa2322b695a60e43fa2322b695a60e4bf881dde1e' +
        '87ace83fa130c112874fb83f8c531475fadaef3f8c531475fadaefbfa130c112874fb83fd3beb154dcf4ef3f' +
        '17835fbd01b1aa3f17835fbd01b1aabfd3beb154dcf4ef3f9f649751c36ae53f33d3e29cb8c6e73f33d3e29c' +
        'b8c6e7bf9f649751c36ae53f60a09927b3e2ec3f9356fd14788adb3f9356fd14788adbbf60a09927b3e2ec3f' +
        'b467f4124060d53f7a1939448f29ee3f7a1939448f29eebfb467f4124060d53f8c73cf145a04ef3f0238bd80' +
        '747bcf3f0238bd80747bcfbf8c73cf145a04ef3fb7b831ecf35de03fe992e786667feb3fe992e786667febbf' +
        'b7b831ecf35de03fb2062ba4dfa4e93f1fa649ec2124e33f1fa649ec2124e3bfb2062ba4dfa4e93f0934fd4d' +
        '9964c23fdcfd0ccbfbaaef3fdcfd0ccbfbaaefbf0934fd4d9964c23f91177aac9ba3ef3fa71645f97b2bc33f' +
        'a71645f97b2bc3bf91177aac9ba3ef3f1510444bc2fbe23fc275f010d1c2e93fc275f010d1c2e9bf1510444b' +
        'c2fbe23f47bcfd148f65eb3f8cb032201189e03f8cb032201189e0bf47bcfd148f65eb3f48e32d466bb8ce3f' +
        '5f8f89bc9010ef3f5f8f89bc9010efbf48e32d466bb8ce3fd966dc2fa018ee3fb6b39d8be7bed53fb6b39d8b' +
        'e7bed5bfd966dc2fa018ee3f7219b31d972fdb3f7b46cee830f8ec3f7b46cee830f8ecbf7219b31d972fdb3f' +
        'd297bf07f7a4e73fdf23f7d50190e53fdf23f7d50190e5bfd297bf07f7a4e73f864687a5ba8da73f64911bbb' +
        '53f7ef3f64911bbb53f7efbf864687a5ba8da73f79a6e29ce0fcef3f1d3be54c4f459c3f1d3be54c4f459cbf' +
        '79a6e29ce0fcef3f106ae5bd7cfee53f4299078e553ee73f4299078e553ee7bf106ae5bd7cfee53fdcfbcb7b' +
        'fc36ed3fc00ab543651dda3fc00ab543651ddabfdcfbcb7bfc36ed3fb60c8a6398d9d63f818d6d0f16e4ed3f' +
        '818d6d0f16e4edbfb60c8a6398d9d63ff0ae3a5a6833ef3fdd745d53906dcc3fdd745d53906dccbff0ae3a5a' +
        '6833ef3f57a9d0487209e13ff5a24c2a7416eb3ff5a24c2a7416ebbf57a9d0487209e13f5ea7c0d2261bea3f' +
        'ba3c4def8b81e23fba3c4def8b81e2bf5ea7c0d2261bea3fdecb5486007fc53f784bcb37a78bef3f784bcb37' +
        'a78befbfdecb5486007fc53f888d0a0f47bfef3f5bb86fade80ec03f5bb86fade80ec0bf888d0a0f47bfef3f' +
        '2930d6e3239ce33f6c4aace39049e93f6c4aace39049e9bf2930d6e3239ce33f27230dcb54cbeb3fded2245c' +
        '57b7df3fded2245c57b7dfbf27230dcb54cbeb3fce49174e5be1d03f5186076aebddee3f5186076aebddeebf' +
        'ce49174e5be1d03fd36704559d5aee3ff03689dc1043d43ff03689dc1043d4bfd36704559d5aee3f895386c3' +
        '7f99dc3f49c4b9198fa0ec3f49c4b9198fa0ecbf895386c37f99dc3fff45f5139c2ae83f86a4cc25ccf9e43f' +
        '86a4cc25ccf9e4bfff45f5139c2ae83f4d44ed74960cb23f0f4130259debef3f0f4130259debefbf4d44ed74' +
        '960cb23f602d4885eae7ef3f99a2c5129f9db33f99a2c5129f9db3bf602d4885eae7ef3f7f9f586dbcd3e43f' +
        'fa83af11714be83ffa83af11714be8bf7f9f586dbcd3e43f139c0287f589ec3f21cde1ae4bf3dc3f21cde1ae' +
        '4bf3dcbf139c0287f589ec3f71c26ee99be3d33fa7535dc5616aee3fa7535dc5616aeebf71c26ee99be3d33f' +
        '0990995e83d0ee3f7893c6ef3e42d13f7893c6ef3e42d1bf0990995e83d0ee3fa3cd56e6de5fdf3fc1541161' +
        '1be4eb3fc15411611be4ebbfa3cd56e6de5fdf3f15a8c51fa42ae93f18c58149c4c3e33f18c58149c4c3e3bf' +
        '15a8c51fa42ae93f3faae4fdb78ebe3ff69a7d3b6ec5ef3ff69a7d3b6ec5efbf3faae4fdb78ebe3f0cc6404a' +
        '0f83ef3f0d831d831a45c63f0d831d831a45c6bf0cc6404a0f83ef3f1071bb4c7358e23fc63b594a1838ea3f' +
        'c63b594a1838eabf1071bb4c7358e23fb6579fd88ffbea3f4f25eecfe933e13f4f25eecfe933e1bfb6579fd8' +
        '8ffbea3fad5df13463a9cb3f65bc1bbc6b3eef3f65bc1bbc6b3eefbfad5df13463a9cb3f5a918af3fed1ed3f' +
        '921026c96337d73f921026c96337d7bf5a918af3fed1ed3ff2f90d447dc1d93f2475181b5b4bed3f2475181b' +
        '5b4bedbff2f90d447dc1d93fbf410e96ac1be73fff22ec4fe422e63fff22ec4fe422e6bfbf410e96ac1be73f' +
        '26b2fa214dfd953f77cb70681cfeef3f77cb70681cfeefbf26b2fa214dfd953fd13bc54309ffef3fcb97b96a' +
        '296a8f3fcb97b96a296a8fbfd13bc54309ffef3f5b537f431547e63f755bc999caf8e63f755bc999caf8e6bf' +
        '5b537f431547e63f7f8a8872715fed3f8f94abb75565d93f8f94abb75565d9bf7f8a8872715fed3faedf13e6' +
        'f594d73f9a7595439ebfed3f9a7595439ebfedbfaedf13e6f594d73fb4abbc062249ef3fabb9f3d5f1e4ca3f' +
        'abb9f3d5f1e4cabfb4abbc062249ef3fbce2dbe4365ee13fefec45f368e0ea3fefec45f368e0eabfbce2dbe4' +
        '365ee13f23f59010c954ea3fe2132c662d2fe23fe2132c662d2fe2bf23f59010c954ea3fffc4088dfd0ac73f' +
        '2a321a9c297aef3f2a321a9c297aefbfffc4088dfd0ac73f5443910347cbef3fc17d303b53ffbc3fc17d303b' +
        '53ffbcbf5443910347cbef3f8006beea33ebe33ffe5e5743790be93ffe5e5743790be9bf8006beea33ebe33f' +
        '47b1a1259dfceb3ffef7bf061908df3ffef7bf061908dfbf47b1a1259dfceb3f43f2e8fbf7a2d13fb2f61a4b' +
        'cfc2ee3fb2f61a4bcfc2eebf43f2e8fbf7a2d13f5a16a529db79ee3fabb653e3f583d33fabb653e3f583d3bf' +
        '5a16a529db79ee3f9d60a82bd04cdd3fd7aa9e891573ec3fd7aa9e891573ecbf9d60a82bd04cdd3f95a19a1d' +
        '0a6ce83ff122675179ade43ff122675179ade4bf95a19a1d0a6ce83f0a4d4d4a772eb53f86d8e92be9e3ef3f' +
        '86d8e92be9e3efbf0a4d4d4a772eb53f9161820201efef3f6430464e617bb03f6430464e617bb0bf91618202' +
        '01efef3fa69ad91ca81fe53ffa526e758b09e83ffa526e758b09e8bfa69ad91ca81fe53f99da000ae2b6ec3f' +
        '293126476d3fdc3f293126476d3fdcbf99da000ae2b6ec3ff3821bd153a2d43f5ece81ff8d4aee3f5ece81ff' +
        '8d4aeebff3821bd153a2d43f44a5504c07ebee3f1e66eb054e80d03f1e66eb054e80d0bf44a5504c07ebee3f' +
        'e1822bc84007e03f0dc4b6a049b2eb3f0dc4b6a049b2ebbfe1822bc84007e03fe17fbd423f68e93f8d7f811b' +
        '5374e33f8d7f811b5374e3bfe17fbd423f68e93f8667b2bc4dd6c03fb7ad668dd1b8ef3fb7ad668dd1b8efbf' +
        '8667b2bc4dd6c03f08ac854ff193ef3f88fa797fb1b8c43f88fa797fb1b8c4bf08ac854ff193ef3f58eb7ae8' +
        '76aae23fde4931f1f4fde93fde4931f1f4fde9bf58eb7ae876aae23ff37bf3a51531eb3fb6c44bb8d0dee03f' +
        'b6c44bb8d0dee0bff37bf3a51531eb3feebd2c4d7731cd3fce0946fc1728ef3fce0946fc1728efbfeebd2c4d' +
        '7731cd3f9ca59b6ae3f5ed3fcb63ad9c947bd63fcb63ad9c947bd6bf9ca59b6ae3f5ed3f1bf3dbd30c79da3f' +
        'e1a4e5c65522ed3fe1a4e5c65522edbf1bf3dbd30c79da3f6447302cc560e73f5c343ee7ded9e53f5c343ee7' +
        'ded9e5bf6447302cc560e73f7fc142db8546a13faefd25e455fbef3faefd25e455fbefbf7fc142db8546a13f' +
        '14c008427cf9ef3f7961f86f396aa43f7961f86f396aa4bf14c008427cf9ef3f48744f260bb5e53f5bb3901b' +
        'fb82e73f5bb3901bfb82e7bf48744f260bb5e53fb9d2592f670ded3f09dc5c1273d4da3f09dc5c1273d4dabf' +
        'b9d2592f670ded3f02c2885c591dd63f540f28d96607ee3f540f28d96607eebf02c2885c591dd63f084728be' +
        '7a1cef3f9a09013f16f5cd3f9a09013f16f5cdbf084728be7a1cef3fec858f8705b4e03f2579de09744beb3f' +
        '2579de09744bebbfec858f8705b4e03f7224b4ed82e0e93fb89b4ed333d3e23fb89b4ed333d3e2bf7224b4ed' +
        '82e0e93f9348db572ff2c33f29defb7ced9bef3f29defb7ced9befbf9348db572ff2c33f4dd581c60db2ef3f' +
        'e724be40899dc13fe724be40899dc1bf4dd581c60db2ef3fe14dc152524ce33f947545f1ae86e93f947545f1' +
        'ae86e9bfe14dc152524ce33f5e15d91ffa98eb3f96bded55ae32e03f96bded55ae32e0bf5e15d91ffa98eb3f' +
        'd2fdb906181fd03fc0a31ce5d6f7ee3fc0a31ce5d6f7eebfd2fdb906181fd03f85ce75ec333aee3f487019dc' +
        '6301d53f487019dc6301d5bf85ce75ec333aee3fd9c0ff1715e5db3fa0dec220eeccec3fa0dec220eeccecbf' +
        'd9c0ff1715e5db3f8636b0873fe8e73ffc9d15f54f45e53ffc9d15f54f45e5bf8636b0873fe8e73fc98e80f9' +
        '06d4ad3fed31e11416f2ef3fed31e11416f2efbfc98e80f906d4ad3f0733f72299dfef3f29b1793e1bbfb63f' +
        '29b1793e1bbfb6bf0733f72299dfef3fff9160300387e43fa11b48e7668ce83fa11b48e7668ce8bfff916030' +
        '0387e43f5af8fe59ef5bec3fd910fa5c0ca6dd3fd910fa5c0ca6ddbf5af8fe59ef5bec3fafba38b61f24d33f' +
        '2560ad5b0989ee3f2560ad5b0989eebfafba38b61f24d33f11885b51cfb4ee3fbe27d7838503d23fbe27d783' +
        '8503d2bf11885b51cfb4ee3f2056f29506b0de3f575e46dcd914ec3f575e46dcd914ecbf2056f29506b0de3f' +
        '496c489b10ece83f8c103d667212e43f8c103d667212e4bf496c489b10ece83f4cf638eca66fbb3f8760d858' +
        'd1d0ef3f8760d858d1d0efbf4cf638eca66fbb3fb77e4b43f670ef3f1ccbd2bba7d0c73f1ccbd2bba7d0c7bf' +
        'b77e4b43f670ef3fd66075a1ba05e23ff5609dde3871ea3ff5609dde3871eabfd66075a1ba05e23fc8fa3ebd' +
        'ffc4ea3fe5463a1f5988e13fe5463a1f5988e1bfc8fa3ebdffc4ea3fda31181b3e20ca3f072daf1f8b53ef3f' +
        '072daf1f8b53efbfda31181b3e20ca3fb98ae62cf4aced3fe44173d34df2d73fe44173d34df2d7bfb98ae62c' +
        'f4aced3fd17bef81ef08d93fff0d8c503f73ed3fff0d8c503f73edbfd17bef81ef08d93fcdaf4aefafd5e63f' +
        '86b3523f0f6be63f86b3523f0f6be6bfcdaf4aefafd5e63f0397500e6bd9823f4f8c972ca7ffef3f4f8c972c' +
        'a7ffefbf0397500e6bd9823f4f8c972ca7ffef3f0397500e6bd9823f0397500e6bd982bf4f8c972ca7ffef3f' +
        '86b3523f0f6be63fcdaf4aefafd5e63fcdaf4aefafd5e6bf86b3523f0f6be63fff0d8c503f73ed3fd17bef81' +
        'ef08d93fd17bef81ef08d9bfff0d8c503f73ed3fe44173d34df2d73fb98ae62cf4aced3fb98ae62cf4acedbf' +
        'e44173d34df2d73f072daf1f8b53ef3fda31181b3e20ca3fda31181b3e20cabf072daf1f8b53ef3fe5463a1f' +
        '5988e13fc8fa3ebdffc4ea3fc8fa3ebdffc4eabfe5463a1f5988e13ff5609dde3871ea3fd66075a1ba05e23f' +
        'd66075a1ba05e2bff5609dde3871ea3f1ccbd2bba7d0c73fb77e4b43f670ef3fb77e4b43f670efbf1ccbd2bb' +
        'a7d0c73f8760d858d1d0ef3f4cf638eca66fbb3f4cf638eca66fbbbf8760d858d1d0ef3f8c103d667212e43f' +
        '496c489b10ece83f496c489b10ece8bf8c103d667212e43f575e46dcd914ec3f2056f29506b0de3f2056f295' +
        '06b0debf575e46dcd914ec3fbe27d7838503d23f11885b51cfb4ee3f11885b51cfb4eebfbe27d7838503d23f' +
        '2560ad5b0989ee3fafba38b61f24d33fafba38b61f24d3bf2560ad5b0989ee3fd910fa5c0ca6dd3f5af8fe59' +
        'ef5bec3f5af8fe59ef5becbfd910fa5c0ca6dd3fa11b48e7668ce83fff9160300387e43fff9160300387e4bf' +
        'a11b48e7668ce83f29b1793e1bbfb63f0733f72299dfef3f0733f72299dfefbf29b1793e1bbfb63fed31e114' +
        '16f2ef3fc98e80f906d4ad3fc98e80f906d4adbfed31e11416f2ef3ffc9d15f54f45e53f8636b0873fe8e73f' +
        '8636b0873fe8e7bffc9d15f54f45e53fa0dec220eeccec3fd9c0ff1715e5db3fd9c0ff1715e5dbbfa0dec220' +
        'eeccec3f487019dc6301d53f85ce75ec333aee3f85ce75ec333aeebf487019dc6301d53fc0a31ce5d6f7ee3f' +
        'd2fdb906181fd03fd2fdb906181fd0bfc0a31ce5d6f7ee3f96bded55ae32e03f5e15d91ffa98eb3f5e15d91f' +
        'fa98ebbf96bded55ae32e03f947545f1ae86e93fe14dc152524ce33fe14dc152524ce3bf947545f1ae86e93f' +
        'e724be40899dc13f4dd581c60db2ef3f4dd581c60db2efbfe724be40899dc13f29defb7ced9bef3f9348db57' +
        '2ff2c33f9348db572ff2c3bf29defb7ced9bef3fb89b4ed333d3e23f7224b4ed82e0e93f7224b4ed82e0e9bf' +
        'b89b4ed333d3e23f2579de09744beb3fec858f8705b4e03fec858f8705b4e0bf2579de09744beb3f9a09013f' +
        '16f5cd3f084728be7a1cef3f084728be7a1cefbf9a09013f16f5cd3f540f28d96607ee3f02c2885c591dd63f' +
        '02c2885c591dd6bf540f28d96607ee3f09dc5c1273d4da3fb9d2592f670ded3fb9d2592f670dedbf09dc5c12' +
        '73d4da3f5bb3901bfb82e73f48744f260bb5e53f48744f260bb5e5bf5bb3901bfb82e73f7961f86f396aa43f' +
        '14c008427cf9ef3f14c008427cf9efbf7961f86f396aa43faefd25e455fbef3f7fc142db8546a13f7fc142db' +
        '8546a1bfaefd25e455fbef3f5c343ee7ded9e53f6447302cc560e73f6447302cc560e7bf5c343ee7ded9e53f' +
        'e1a4e5c65522ed3f1bf3dbd30c79da3f1bf3dbd30c79dabfe1a4e5c65522ed3fcb63ad9c947bd63f9ca59b6a' +
        'e3f5ed3f9ca59b6ae3f5edbfcb63ad9c947bd63fce0946fc1728ef3feebd2c4d7731cd3feebd2c4d7731cdbf' +
        'ce0946fc1728ef3fb6c44bb8d0dee03ff37bf3a51531eb3ff37bf3a51531ebbfb6c44bb8d0dee03fde4931f1' +
        'f4fde93f58eb7ae876aae23f58eb7ae876aae2bfde4931f1f4fde93f88fa797fb1b8c43f08ac854ff193ef3f' +
        '08ac854ff193efbf88fa797fb1b8c43fb7ad668dd1b8ef3f8667b2bc4dd6c03f8667b2bc4dd6c0bfb7ad668d' +
        'd1b8ef3f8d7f811b5374e33fe17fbd423f68e93fe17fbd423f68e9bf8d7f811b5374e33f0dc4b6a049b2eb3f' +
        'e1822bc84007e03fe1822bc84007e0bf0dc4b6a049b2eb3f1e66eb054e80d03f44a5504c07ebee3f44a5504c' +
        '07ebeebf1e66eb054e80d03f5ece81ff8d4aee3ff3821bd153a2d43ff3821bd153a2d4bf5ece81ff8d4aee3f' +
        '293126476d3fdc3f99da000ae2b6ec3f99da000ae2b6ecbf293126476d3fdc3ffa526e758b09e83fa69ad91c' +
        'a81fe53fa69ad91ca81fe5bffa526e758b09e83f6430464e617bb03f9161820201efef3f9161820201efefbf' +
        '6430464e617bb03f86d8e92be9e3ef3f0a4d4d4a772eb53f0a4d4d4a772eb5bf86d8e92be9e3ef3ff1226751' +
        '79ade43f95a19a1d0a6ce83f95a19a1d0a6ce8bff122675179ade43fd7aa9e891573ec3f9d60a82bd04cdd3f' +
        '9d60a82bd04cddbfd7aa9e891573ec3fabb653e3f583d33f5a16a529db79ee3f5a16a529db79eebfabb653e3' +
        'f583d33fb2f61a4bcfc2ee3f43f2e8fbf7a2d13f43f2e8fbf7a2d1bfb2f61a4bcfc2ee3ffef7bf061908df3f' +
        '47b1a1259dfceb3f47b1a1259dfcebbffef7bf061908df3ffe5e5743790be93f8006beea33ebe33f8006beea' +
        '33ebe3bffe5e5743790be93fc17d303b53ffbc3f5443910347cbef3f5443910347cbefbfc17d303b53ffbc3f' +
        '2a321a9c297aef3fffc4088dfd0ac73fffc4088dfd0ac7bf2a321a9c297aef3fe2132c662d2fe23f23f59010' +
        'c954ea3f23f59010c954eabfe2132c662d2fe23fefec45f368e0ea3fbce2dbe4365ee13fbce2dbe4365ee1bf' +
        'efec45f368e0ea3fabb9f3d5f1e4ca3fb4abbc062249ef3fb4abbc062249efbfabb9f3d5f1e4ca3f9a759543' +
        '9ebfed3faedf13e6f594d73faedf13e6f594d7bf9a7595439ebfed3f8f94abb75565d93f7f8a8872715fed3f' +
        '7f8a8872715fedbf8f94abb75565d93f755bc999caf8e63f5b537f431547e63f5b537f431547e6bf755bc999' +
        'caf8e63fcb97b96a296a8f3fd13bc54309ffef3fd13bc54309ffefbfcb97b96a296a8f3f77cb70681cfeef3f' +
        '26b2fa214dfd953f26b2fa214dfd95bf77cb70681cfeef3fff22ec4fe422e63fbf410e96ac1be73fbf410e96' +
        'ac1be7bfff22ec4fe422e63f2475181b5b4bed3ff2f90d447dc1d93ff2f90d447dc1d9bf2475181b5b4bed3f' +
        '921026c96337d73f5a918af3fed1ed3f5a918af3fed1edbf921026c96337d73f65bc1bbc6b3eef3fad5df134' +
        '63a9cb3fad5df13463a9cbbf65bc1bbc6b3eef3f4f25eecfe933e13fb6579fd88ffbea3fb6579fd88ffbeabf' +
        '4f25eecfe933e13fc63b594a1838ea3f1071bb4c7358e23f1071bb4c7358e2bfc63b594a1838ea3f0d831d83' +
        '1a45c63f0cc6404a0f83ef3f0cc6404a0f83efbf0d831d831a45c63ff69a7d3b6ec5ef3f3faae4fdb78ebe3f' +
        '3faae4fdb78ebebff69a7d3b6ec5ef3f18c58149c4c3e33f15a8c51fa42ae93f15a8c51fa42ae9bf18c58149' +
        'c4c3e33fc15411611be4eb3fa3cd56e6de5fdf3fa3cd56e6de5fdfbfc15411611be4eb3f7893c6ef3e42d13f' +
        '0990995e83d0ee3f0990995e83d0eebf7893c6ef3e42d13fa7535dc5616aee3f71c26ee99be3d33f71c26ee9' +
        '9be3d3bfa7535dc5616aee3f21cde1ae4bf3dc3f139c0287f589ec3f139c0287f589ecbf21cde1ae4bf3dc3f' +
        'fa83af11714be83f7f9f586dbcd3e43f7f9f586dbcd3e4bffa83af11714be83f99a2c5129f9db33f602d4885' +
        'eae7ef3f602d4885eae7efbf99a2c5129f9db33f0f4130259debef3f4d44ed74960cb23f4d44ed74960cb2bf' +
        '0f4130259debef3f86a4cc25ccf9e43fff45f5139c2ae83fff45f5139c2ae8bf86a4cc25ccf9e43f49c4b919' +
        '8fa0ec3f895386c37f99dc3f895386c37f99dcbf49c4b9198fa0ec3ff03689dc1043d43fd36704559d5aee3f' +
        'd36704559d5aeebff03689dc1043d43f5186076aebddee3fce49174e5be1d03fce49174e5be1d0bf5186076a' +
        'ebddee3fded2245c57b7df3f27230dcb54cbeb3f27230dcb54cbebbfded2245c57b7df3f6c4aace39049e93f' +
        '2930d6e3239ce33f2930d6e3239ce3bf6c4aace39049e93f5bb86fade80ec03f888d0a0f47bfef3f888d0a0f' +
        '47bfefbf5bb86fade80ec03f784bcb37a78bef3fdecb5486007fc53fdecb5486007fc5bf784bcb37a78bef3f' +
        'ba3c4def8b81e23f5ea7c0d2261bea3f5ea7c0d2261beabfba3c4def8b81e23ff5a24c2a7416eb3f57a9d048' +
        '7209e13f57a9d0487209e1bff5a24c2a7416eb3fdd745d53906dcc3ff0ae3a5a6833ef3ff0ae3a5a6833efbf' +
        'dd745d53906dcc3f818d6d0f16e4ed3fb60c8a6398d9d63fb60c8a6398d9d6bf818d6d0f16e4ed3fc00ab543' +
        '651dda3fdcfbcb7bfc36ed3fdcfbcb7bfc36edbfc00ab543651dda3f4299078e553ee73f106ae5bd7cfee53f' +
        '106ae5bd7cfee5bf4299078e553ee73f1d3be54c4f459c3f79a6e29ce0fcef3f79a6e29ce0fcefbf1d3be54c' +
        '4f459c3f64911bbb53f7ef3f864687a5ba8da73f864687a5ba8da7bf64911bbb53f7ef3fdf23f7d50190e53f' +
        'd297bf07f7a4e73fd297bf07f7a4e7bfdf23f7d50190e53f7b46cee830f8ec3f7219b31d972fdb3f7219b31d' +
        '972fdbbf7b46cee830f8ec3fb6b39d8be7bed53fd966dc2fa018ee3fd966dc2fa018eebfb6b39d8be7bed53f' +
        '5f8f89bc9010ef3f48e32d466bb8ce3f48e32d466bb8cebf5f8f89bc9010ef3f8cb032201189e03f47bcfd14' +
        '8f65eb3f47bcfd148f65ebbf8cb032201189e03fc275f010d1c2e93f1510444bc2fbe23f1510444bc2fbe2bf' +
        'c275f010d1c2e93fa71645f97b2bc33f91177aac9ba3ef3f91177aac9ba3efbfa71645f97b2bc33fdcfd0ccb' +
        'fbaaef3f0934fd4d9964c23f0934fd4d9964c2bfdcfd0ccbfbaaef3f1fa649ec2124e33fb2062ba4dfa4e93f' +
        'b2062ba4dfa4e9bf1fa649ec2124e33fe992e786667feb3fb7b831ecf35de03fb7b831ecf35de0bfe992e786' +
        '667feb3f0238bd80747bcf3f8c73cf145a04ef3f8c73cf145a04efbf0238bd80747bcf3f7a1939448f29ee3f' +
        'b467f4124060d53fb467f4124060d5bf7a1939448f29ee3f9356fd14788adb3f60a09927b3e2ec3f60a09927' +
        'b3e2ecbf9356fd14788adb3f33d3e29cb8c6e73f9f649751c36ae53f9f649751c36ae5bf33d3e29cb8c6e73f' +
        '17835fbd01b1aa3fd3beb154dcf4ef3fd3beb154dcf4efbf17835fbd01b1aa3f8c531475fadaef3fa130c112' +
        '874fb83fa130c112874fb8bf8c531475fadaef3fa2322b695a60e43f881dde1e87ace83f881dde1e87ace8bf' +
        'a2322b695a60e43f04c041318344ec3fde41a966fffedd3fde41a966fffeddbf04c041318344ec3f2045954e' +
        '1ac4d23f306b0136ec97ee3f306b0136ec97eebf2045954e1ac4d23f0058e69383a6ee3fba545599e663d23f' +
        'ba545599e663d2bf0058e69383a6ee3f25d83c6da857de3ff1e33149d12cec3ff1e33149d12cecbf25d83c6d' +
        'a857de3f554618756acce83f80432a5b7f39e43f80432a5b7f39e4bf554618756acce83f5ca824ebb6dfb93f' +
        '9e5ca72d0dd6ef3f9e5ca72d0dd6efbf5ca824ebb6dfb93fee3c88567567ef3f0418c4271796c83f0418c427' +
        '1796c8bfee3c88567567ef3f7248dc641bdce13fd25a546e678dea3fd25a546e678deabf7248dc641bdce13f' +
        '8eb92c7a54a9ea3fbf73131750b2e13fbf73131750b2e1bf8eb92c7a54a9ea3ffa2ab6e9495bc93f5d6843ed' +
        'a65def3f5d6843eda65defbffa2ab6e9495bc93f463d8bdd009aed3f3f90f3aa6a4fd83f3f90f3aa6a4fd8bf' +
        '463d8bdd009aed3f44edd5864bacd83f4fa44584c486ed3f4fa44584c486edbf44edd5864bacd83f9ce22fed' +
        '5cb2e63f719ca1ead18ee63f719ca1ead18ee6bf9ce22fed5cb2e63fbaa4ccbef821693f021d6221f6ffef3f' +
        '021d6221f6ffefbfbaa4ccbef821693f'
    )
  );

  // Sanity check (shake256 because used already): catch byte-level corruption, endianness/layout
  // mistakes, or accidental regeneration through engine-dependent sin/cos results.
  const rootBytes = u8f(baswap64If(Float64Array.from(roots)));
  const s = new Int32Array(50);
  const t = new Int32Array(50);
  const b = new Uint8Array(136);
  const hash = new Uint8Array(32);
  keccakAbsorbBI(s, t, b, 136, 0x1f, rootBytes);
  keccakSqueezeBytesBI(s, t, 17, hash);
  if (bytesToHex(hash) !== 'f45a496cf56ccc6e3e3395a20209206d81d71a7905a661447bd5bc0e24e0af1e') {
    throw new Error('COMPLEX_ROOTS mismatch');
  }
  return roots;
})();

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
  const cmodQ = (x: number) => {
    const r = ((x % Q) + Q) % Q;
    return r > Qhalf ? r - Q : r;
  };
  const R = 65536 % Q;
  const f512 = 12265; // 512^-1 mod 12289
  const f1024 = 12277; // 1024^-1 mod 12289
  const z1f512 = (main.z1 * f512) % Q;
  const z1f1024 = (main.z1 * f1024) % Q;
  return {
    zetasMont: main.out,
    checkZetasMont: chk.out,
    f512Mont: cmodQ(f512 * R),
    z1f512Mont: cmodQ(z1f512 * R),
    f512R2Mont: cmodQ(f512 * R2),
    z1f512R2Mont: cmodQ(z1f512 * R2),
    f1024Mont: cmodQ(f1024 * R),
    z1f1024Mont: cmodQ(z1f1024 * R),
    f1024R2Mont: cmodQ(f1024 * R2),
    z1f1024R2Mont: cmodQ(z1f1024 * R2),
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
  const n = 1 << logn;
  const hn = n >> 1;
  let t = hn;
  for (let u = 1, m = 2; u < logn; u++, m <<= 1) {
    const ht = t >> 1;
    const hm = m >> 1;
    for (let i1 = 0, j1 = 0; i1 < hm; i1++, j1 += t) {
      const s = COMPLEX_ROOTS[(m + i1) << 1];
      const si = COMPLEX_ROOTS[((m + i1) << 1) + 1];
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
  const n = 1 << logn;
  const hn = n >> 1;
  let t = 1;
  let m = n;
  for (let u = logn; u > 1; u--) {
    const hm = m >> 1;
    const dt = t << 1;
    for (let i1 = 0, j1 = 0; j1 < hn; i1++, j1 += dt) {
      const s = COMPLEX_ROOTS[(hm + i1) << 1];
      const si = -COMPLEX_ROOTS[((hm + i1) << 1) + 1];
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
    const wRe = COMPLEX_ROOTS[rIdx];
    const wIm = -COMPLEX_ROOTS[rIdx + 1];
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
    f1[f1Off + i] = COMPLEX_ROOTS[rIdx] * dRe * 0.5;
    f1[f1Off + i + qn] = -COMPLEX_ROOTS[rIdx + 1] * dRe * 0.5;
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
  for (let i = 0; i < qn; i++) {
    const aRe = f0[f0Off + i];
    const aIm = f0[f0Off + i + qn];
    const bRe = f1[f1Off + i];
    const bIm = f1[f1Off + i + qn];
    const rIdx = (i + hn) << 1;
    const wRe = COMPLEX_ROOTS[rIdx];
    const wIm = COMPLEX_ROOTS[rIdx + 1];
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
  const invSig = INV_SIGMA[lognTop];
  const sigMin = SIGMA_MIN[lognTop];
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
    g00.fill(0);
    g01.fill(0);
    g11.fill(0);
    tmp.fill(0);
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

const NTRU_NTT = /* @__PURE__ */ (() => {
  const build = (p: number, g: number) => {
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
  return {
    t0: build(NTRU_P0, 17),
    t1: build(NTRU_P1, 3),
    p0InvP1: powModF64(NTRU_P0, NTRU_P1 - 2, NTRU_P1),
  };
})();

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
  let v = x0 + ntt26Mod(d * NTRU_NTT.p0InvP1, NTRU_P1, NTRU_INV_P1) * NTRU_P0;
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
      const { t0, t1 } = NTRU_NTT;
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
  const { N } = opts;
  const logn = Math.log2(N);
  const fMont = N === 512 ? NTT_TABLES.f512Mont : NTT_TABLES.f1024Mont;
  const z1fMont = N === 512 ? NTT_TABLES.z1f512Mont : NTT_TABLES.z1f1024Mont;
  const fR2Mont = N === 512 ? NTT_TABLES.f512R2Mont : NTT_TABLES.f1024R2Mont;
  const z1fR2Mont = N === 512 ? NTT_TABLES.z1f512R2Mont : NTT_TABLES.z1f1024R2Mont;
  // Kinda like FFT Sampler: single function, but a lot of private deps and internal rng stake
  class NTRU {
    private logn: number;
    private shake: Shake256BI;
    private rngBuf = new Uint8Array(256);
    private rngPos = 256;
    constructor(logn: number, seed: Uint8Array) {
      this.logn = logn;
      this.shake = new Shake256BI().update(seed);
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
        const { t0 } = NTRU_NTT;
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
            const { t0, t1 } = NTRU_NTT;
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
      fNtt.fill(0);
      invF.fill(0);
      h.fill(0);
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
      t1.fill(0);
      t2.fill(0);
      tt.fill(0);
      invF.fill(0);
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
    keccakAbsorbBI(s, t, block, 136, 0x1f, nonce, msg);
    const kQ = 5 * Q;
    let i = 0;
    let first = true;
    while (i < N) {
      if (!first) keccakP1600BI(s, t);
      first = false;
      squeezeRate136BI(block, s);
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
      this.sigMin = SIGMA_MIN[logn];
      this.tree = buildLDLTree(logn, b00, b01, b10, b11);
      this.scratch = new Float64Array((1 << logn) * 8);
      this.shake = new Shake256BI().update(seed);
      this.shakeBuf = new Uint8Array(56);
      this.seedWords = u32(this.shakeBuf.subarray(0, 48));
      this.ctrView = createView(this.shakeBuf.subarray(48, 56));
      this.buf = new Uint8Array(512);
      this.buf32 = u32(this.buf);
      this.pos = 512;
    }
    destroy() {
      this.shake.destroy();
      cleanBytes(this.shakeBuf, this.buf);
      this.tree.fill(0);
      this.scratch.fill(0);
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
          if (!(sqn <= L2BOUND[logn])) continue;
          const out = accept(s2);
          if (out !== null) return out;
        }
        throw new Error('Falcon signing retry limit exceeded');
      } finally {
        cleanBytes(s2);
        sampler?.destroy();
        z0.fill(0);
        z1.fill(0);
        t2.fill(0);
        t3.fill(0);
        t0t.fill(0);
        t0f.fill(0);
        t1f.fill(0);
        b00.fill(0);
        b01.fill(0);
        b10.fill(0);
        b11.fill(0);
        cleanBytes(G);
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
    return sq <= L2BOUND[logn];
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
    if (so.random !== undefined) return coinsFromRandom(so.random);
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
      const h = new Shake256BI()
        .update(SIGN_DERIVE_LABEL)
        .update(Uint8Array.of(logn, opts.maxS2Len >>> 8, opts.maxS2Len & 0xff))
        .update(sk)
        .update(Uint8Array.of(entropy === undefined ? 0 : 1));
      if (entropy !== undefined) h.update(entropy);
      const stream = h.update(msg).xof(NONCELEN + 48);
      h.destroy();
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
          ? (() => {
              const h = new Shake256BI()
                .update(INTERNAL_SIGN_DERIVE_LABEL)
                .update(ownedSk)
                .update(pkBodyCoder.encode(hm));
              try {
                return h.xof(48);
              } finally {
                h.destroy();
              }
            })()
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
    COMPLEX_ROOTS: COMPLEX_ROOTS.slice(),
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
