/**
 * Generates and verifies the compact Radix-4 NTT/INTT and unrolled FIPS 204 bit-packers
 * in src/ml-dsa.ts from compact, spec-derived schedules.
 *
 * Usage: node test/misc/unrolled-mldsa.js [--check|--write]
 */
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

const SRC_URL = new URL('../../src/ml-dsa.ts', import.meta.url);
const NTT_START = '// BEGIN generated ML-DSA NTT';
const NTT_END = '// END generated ML-DSA NTT';
const PACK_START = '// BEGIN generated ML-DSA bit-packers';
const PACK_END = '// END generated ML-DSA bit-packers';

// FIPS 204 Table 1 & §2.5 constants.
const N = 256;
const Q = 8380417;
const Q_HALF = (Q - 1) >> 1; // 4190208
const ROOT_OF_UNITY = 1753;
const F = 8347681; // 256^-1 mod q
const F_S = F - Q; // -32736

function bitRev8(n) {
  let r = 0;
  for (let i = 0; i < 8; i++, n >>= 1) r = (r << 1) | (n & 1);
  return r;
}

// Independently derive FIPS 204 Appendix B zetas via BigInt modular exponentiation.
function deriveZetas() {
  const qn = BigInt(Q);
  const zn = BigInt(ROOT_OF_UNITY);
  assert.equal((BigInt(N) * BigInt(F)) % qn, 1n, 'F must equal 256^-1 mod q');
  assert.equal(zn ** 256n % qn, qn - 1n, 'zeta^256 must equal -1 mod q');
  const zetas = new Int32Array(N);
  const zetasS = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const z = Number(zn ** BigInt(bitRev8(i)) % qn);
    zetas[i] = z;
    zetasS[i] = z > Q_HALF ? z - Q : z;
  }
  // Spot-check FIPS 204 Appendix B entries (zetas[1..3], zetas[255]) and Mont cross-check.
  assert.equal(zetas[0], 1);
  assert.equal(zetas[1], 4808194);
  assert.equal(zetas[2], 3765607);
  assert.equal(zetas[3], 3761513);
  assert.equal(zetas[255], 7648983);
  assert.equal((BigInt(zetas[1]) * (1n << 32n)) % qn, 25847n);
  const z1fRaw = Number((BigInt(zetas[1]) * BigInt(F)) % qn);
  const z1fS = z1fRaw > Q_HALF ? z1fRaw - Q : z1fRaw;
  return { zetas, zetasS, z1fS };
}

// Reference FIPS 204 Algorithm 41 (NTT) & Algorithm 42 (NTT^-1) for independent self-verification.
function refNTT(aIn, zetas) {
  const a = aIn.slice();
  const modQ = (x) => ((x % Q) + Q) % Q;
  let k = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += len << 1) {
      const z = zetas[++k];
      for (let j = start; j < start + len; j++) {
        const t = modQ(z * a[j + len]);
        const aj = a[j];
        a[j] = modQ(aj + t);
        a[j + len] = modQ(aj - t);
      }
    }
  }
  return a;
}

function refINTT(aIn, zetas) {
  const a = aIn.slice();
  const modQ = (x) => ((x % Q) + Q) % Q;
  let k = 256;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += len << 1) {
      const z = modQ(-zetas[--k]);
      for (let j = start; j < start + len; j++) {
        const aj = a[j];
        const bj = a[j + len];
        a[j] = modQ(aj + bj);
        a[j + len] = modQ(z * (aj - bj));
      }
    }
  }
  for (let i = 0; i < N; i++) a[i] = modQ(F * a[i]);
  return a;
}

// Emit the compact looped Radix-4 forward & inverse NTT and self-verify against FIPS 204 Alg 41 & 42.
function generateNTT() {
  const { zetas, zetasS, z1fS } = deriveZetas();

  const fwdLines = [
    '// prettier-ignore',
    'function nttForward(a: Int32Array, off: number): void {',
    '  const { zetasS, zetasF } = NTT_TABLES;',
    '  let k = 0;',
    '  for (let len = 128; len >= 2; len >>= 2) {',
    '    const half = len >> 1, step = len << 1;',
    '    for (let start = 0; start < N; start += step) {',
    '      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;',
    '      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];',
    '      for (let j = off + start, end = off + start + half; j < end; j++) {',
    '        const j1 = j + half, j2 = j + len, j3 = j2 + half;',
    '        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '        const t2 = (Math.imul(x2, z0) - Math.imul((x2 * z0F) | 0, Q)) | 0;',
    '        const t3 = (Math.imul(x3, z0) - Math.imul((x3 * z0F) | 0, Q)) | 0;',
    '        const y0 = (x0 + t2) | 0, y2 = (x0 - t2) | 0, y1 = (x1 + t3) | 0, y3 = (x1 - t3) | 0;',
    '        const u1 = (Math.imul(y1, z1) - Math.imul((y1 * z1F) | 0, Q)) | 0;',
    '        const u3 = (Math.imul(y3, z2) - Math.imul((y3 * z2F) | 0, Q)) | 0;',
    '        a[j] = (y0 + u1) | 0; a[j1] = (y0 - u1) | 0;',
    '        a[j2] = (y2 + u3) | 0; a[j3] = (y2 - u3) | 0;',
    '      }',
    '    }',
    '    k += N / len;',
    '  }',
    '}',
  ];

  const invLines = [
    '// prettier-ignore',
    'function nttInverse(a: Int32Array, off: number): void {',
    '  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES;',
    '  for (let len = 1; len < 64; len <<= 2) {',
    '    const dbl = len << 1, step = len << 2;',
    '    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {',
    '      const kR = kp << 1, kL = kR + 1;',
    '      const zL = zetasS[kL], zLF = zetasF[kL], zR = zetasS[kR], zRF = zetasF[kR];',
    '      const zP = zetasS[kp], zPF = zetasF[kp];',
    '      for (let j = off + start, end = off + start + len; j < end; j++) {',
    '        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;',
    '        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '        const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0;',
    '        const y1 = (Math.imul(d0, zL) - Math.imul((d0 * zLF) | 0, Q)) | 0;',
    '        const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0;',
    '        const y3 = (Math.imul(d1, zR) - Math.imul((d1 * zRF) | 0, Q)) | 0;',
    '        a[j] = (y0 + y2) | 0;',
    '        const d2 = (y2 - y0) | 0;',
    '        a[j2] = (Math.imul(d2, zP) - Math.imul((d2 * zPF) | 0, Q)) | 0;',
    '        a[j1] = (y1 + y3) | 0;',
    '        const d3 = (y3 - y1) | 0;',
    '        a[j3] = (Math.imul(d3, zP) - Math.imul((d3 * zPF) | 0, Q)) | 0;',
    '      }',
    '    }',
    '  }',
    '  // Final fused pair (len = 64, 128) with normalization factor F folded into outputs.',
    '  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];',
    '  for (let j = off, end = off + 64; j < end; j++) {',
    '    const j1 = j + 64, j2 = j + 128, j3 = j + 192;',
    '    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '    const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0;',
    '    const y1 = (Math.imul(d0, zL) - Math.imul((d0 * zLF) | 0, Q)) | 0;',
    '    const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0;',
    '    const y3 = (Math.imul(d1, zR) - Math.imul((d1 * zRF) | 0, Q)) | 0;',
    '    const s0 = (y0 + y2) | 0, d2 = (y2 - y0) | 0;',
    '    a[j] = (Math.imul(s0, F_S) - Math.imul((s0 * fF) | 0, Q)) | 0;',
    '    a[j2] = (Math.imul(d2, z1fS) - Math.imul((d2 * z1fF) | 0, Q)) | 0;',
    '    const s1 = (y1 + y3) | 0, d3 = (y3 - y1) | 0;',
    '    a[j1] = (Math.imul(s1, F_S) - Math.imul((s1 * fF) | 0, Q)) | 0;',
    '    a[j3] = (Math.imul(d3, z1fS) - Math.imul((d3 * z1fF) | 0, Q)) | 0;',
    '  }',
    '}',
  ];

  // Self-verify generated NTT & INTT against FIPS 204 Algorithm 41 & 42!
  const stripTypes = (s) =>
    s.replace(/\(a: Int32Array, off: number\): void/g, '(a, off)').replace(/^\/\/.*$/gm, '');
  const zetasF = Float64Array.from(zetasS, (z) => z / Q);
  const tables = { zetasS, zetasF, z1fS, z1fF: z1fS / Q, invQ: 1 / Q, fF: F_S / Q };
  const genFwd = new Function(
    'NTT_TABLES',
    'N',
    'Q',
    `${stripTypes(fwdLines.join('\n'))}\nreturn nttForward;`
  )(tables, N, Q);
  const genInv = new Function(
    'NTT_TABLES',
    'N',
    'Q',
    'F_S',
    `${stripTypes(invLines.join('\n'))}\nreturn nttInverse;`
  )(tables, N, Q, F_S);
  const modQ = (x) => ((x % Q) + Q) % Q;
  for (let t = 0; t < 32; t++) {
    const poly = new Int32Array(N);
    for (let i = 0; i < N; i++) {
      poly[i] = t === 0 ? Q - 1 : t === 1 ? -(Q - 1) : ((i * 104729 + t * 7919) % (2 * Q)) - Q;
    }
    const rFwd = refNTT(poly, zetas);
    const gFwd = poly.slice();
    genFwd(gFwd, 0);
    for (let i = 0; i < N; i++) assert.equal(modQ(gFwd[i]), rFwd[i], `fwd mismatch t=${t} i=${i}`);
    const rInv = refINTT(poly, zetas);
    const gInv = poly.slice();
    genInv(gInv, 0);
    for (let i = 0; i < N; i++) assert.equal(modQ(gInv[i]), rInv[i], `inv mismatch t=${t} i=${i}`);
  }

  // Interval contracts. Both kernels reduce lazily, and their callers in src/ml-dsa.ts are written
  // against the ranges the source comments promise: forward inputs `|a| < Q` stay within `9Q`;
  // inverse inputs `|a| <= Q` stay within `256Q < 2^31` and come out in `[-Q, Q]`. A caller that
  // assumes a tighter range than the kernel delivers is wrong only for a few coefficient values
  // out of q, which no random end-to-end test finds quickly, so prove the ranges here instead.
  //
  // instrument() rewrites a generated kernel so every arithmetic step goes through a hook:
  //   (Math.imul(x, z) - Math.imul((x * zF) | 0, Q)) | 0   ->   RED(x, z, zF)
  //   (a + b) | 0   and   (a - b) | 0                      ->   SUM(a, b)   and   SUM(a, -b)
  // The rewritten text then runs twice: on magnitude bounds (interval analysis over the real
  // control flow, covering every input) and on concrete worst-case and pseudo-random inputs
  // with every step checked (confirming the per-step facts the analysis relies on).
  const instrument = (lines) => {
    const src = stripTypes(lines.join('\n'))
      .replace(
        /\(Math\.imul\((\w+), (\w+)\) - Math\.imul\(\(\1 \* (\w+)\) \| 0, Q\)\) \| 0/g,
        'RED($1, $2, $3)'
      )
      .replace(/\((\w+) \+ (\w+)\) \| 0/g, 'SUM($1, $2)')
      .replace(/\((\w+) - (\w+)\) \| 0/g, 'SUM($1, -$2)');
    assert.ok(!/Math\.imul|\| 0/.test(src), 'instrumentation missed an arithmetic step');
    return src;
  };
  const build = (lines, name, RED, SUM) =>
    new Function(
      'NTT_TABLES',
      'N',
      'Q',
      'F_S',
      'RED',
      'SUM',
      `${instrument(lines)}\nreturn ${name};`
    )(tables, N, Q, F_S, RED, SUM);

  // Interval analysis: coefficients are replaced by upper bounds on their magnitude. A reduction
  // may return anything up to `redMax`; a sum or difference may reach the sum of both bounds.
  const analyze = (lines, name, inMax, redMax) => {
    let peak = inMax; // largest magnitude any lazy value can reach
    let redIn = 0; // largest magnitude ever fed into a reduction
    const fn = build(
      lines,
      name,
      (x) => {
        redIn = Math.max(redIn, x);
        return redMax;
      },
      (a, b) => {
        const s = Math.abs(a) + Math.abs(b);
        peak = Math.max(peak, s);
        return s;
      }
    );
    const a = new Float64Array(N).fill(inMax);
    fn(a, 0);
    return { peak, redIn, out: Math.max(...a) };
  };
  const INT32 = 2 ** 31;
  // A reduction's float quotient estimate `x * (z / Q)` has `|z / Q| <= 1/2`, and the estimate is
  // only accurate enough to keep the result within one multiple of Q while it fits in int32.
  const fwdBound = analyze(fwdLines, 'nttForward', Q - 1, Q);
  assert.equal(fwdBound.peak, 9 * Q - 1, 'nttForward: |a| < Q must stay within 9Q');
  assert.ok(fwdBound.redIn / 2 < INT32, 'nttForward: quotient estimate must fit int32');
  const invBound = analyze(invLines, 'nttInverse', Q, Q);
  assert.equal(invBound.peak, 256 * Q, 'nttInverse: |a| <= Q must stay within 256Q');
  assert.ok(invBound.peak < INT32, 'nttInverse: 256Q must fit int32');
  assert.ok(invBound.redIn / 2 < INT32, 'nttInverse: quotient estimate must fit int32');
  // Every output of the inverse is a reduction result, which is what bounds it by Q.
  assert.equal(invBound.out, Q, 'nttInverse: outputs must be reduction results');
  // Headroom: a reduction result that overshoots `[-Q, Q]` by a few units (float rounding at the
  // largest operands) must still not push any lazy sum past int32.
  assert.ok(analyze(invLines, 'nttInverse', Q + 4, Q + 4).peak < INT32, 'nttInverse: no headroom');

  // Checked execution: the per-step facts assumed above, on real coefficients.
  let peakSeen = 0;
  const checked = (lines, name, limit) =>
    build(
      lines,
      name,
      (x, z, zF) => {
        const q = x * zF;
        assert.ok(Math.abs(q) < INT32, `${name}: quotient estimate ${q} overflows int32`);
        const r = (Math.imul(x, z) - Math.imul(q | 0, Q)) | 0;
        // Both products wrap mod 2^32; their difference must be the true, small remainder.
        const exact = BigInt(x) * BigInt(z) - BigInt(q | 0) * BigInt(Q);
        assert.equal(BigInt(r), exact, `${name}: reduction of ${x} * ${z} wrapped`);
        assert.ok(Math.abs(r) <= Q, `${name}: reduction result ${r} outside [-Q, Q]`);
        return r;
      },
      (a, b) => {
        const s = a + b;
        peakSeen = Math.max(peakSeen, Math.abs(s));
        assert.ok(Math.abs(s) <= limit, `${name}: lazy value ${s} outside [-${limit}, ${limit}]`);
        return s | 0;
      }
    );
  const chkFwd = checked(fwdLines, 'nttForward', fwdBound.peak);
  const chkInv = checked(invLines, 'nttInverse', invBound.peak);
  let lcg = 0x9e3779b9;
  const rnd = () => (lcg = (Math.imul(lcg, 1664525) + 1013904223) >>> 0) / 2 ** 32;
  // Constant and alternating polynomials at full magnitude (the all-`max` one drives the first
  // coefficient of the inverse through an unreduced sum of all 256 inputs), then random signs at
  // full magnitude and uniform values.
  const contractPolys = (max) => {
    const out = [];
    for (const c of [max, -max]) {
      out.push(new Int32Array(N).fill(c));
      out.push(Int32Array.from({ length: N }, (_, i) => (i & 1 ? -c : c)));
    }
    for (let t = 0; t < 64; t++) {
      out.push(Int32Array.from({ length: N }, () => (rnd() < 0.5 ? max : -max)));
      out.push(Int32Array.from({ length: N }, () => Math.floor(rnd() * (2 * max + 1)) - max));
    }
    return out;
  };
  const runChecked = (chk, plain, ref, max, name) => {
    peakSeen = 0;
    for (const poly of contractPolys(max)) {
      const got = poly.slice();
      chk(got, 0);
      const want = poly.slice();
      plain(want, 0);
      assert.deepEqual(got, want, `${name}: instrumented kernel diverged from generated kernel`);
      const exact = ref(poly, zetas);
      for (let i = 0; i < N; i++) assert.equal(modQ(got[i]), exact[i], `${name} mismatch i=${i}`);
    }
    return peakSeen;
  };
  runChecked(chkFwd, genFwd, refNTT, Q - 1, 'nttForward');
  // The inverse bound is tight: the all-Q polynomial reaches exactly 256Q.
  assert.equal(runChecked(chkInv, genInv, refINTT, Q, 'nttInverse'), invBound.peak);

  return [
    NTT_START,
    '// Generated by test/misc/unrolled-mldsa.js from FIPS 204 Algorithms 41 & 42. Do not edit by hand.',
    ...fwdLines,
    '',
    ...invLines,
    NTT_END,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// FIPS 204 BitPack / SimpleBitPack Generator & Self-Verifier
// ---------------------------------------------------------------------------
function gcd(a, b) {
  while (b) [a, b] = [b, a % b];
  return a;
}

// Reference FIPS 204 bit-by-bit packer/unpacker for independent self-verification.
function refPackBits(poly, bits, bias) {
  const bytesLen = (N * bits) / 8;
  const out = new Uint8Array(bytesLen);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    const v = bias !== null ? bias - poly[i] : poly[i];
    for (let b = 0; b < bits; b++, bitPos++) {
      if ((v >>> b) & 1) out[bitPos >> 3] |= 1 << (bitPos & 7);
    }
  }
  return out;
}

function refUnpackBits(bytes, bits, bias) {
  const out = new Int32Array(N);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    let v = 0;
    for (let b = 0; b < bits; b++, bitPos++) {
      if ((bytes[bitPos >> 3] >>> (bitPos & 7)) & 1) v |= 1 << b;
    }
    out[i] = bias !== null ? bias - v : v;
  }
  return out;
}

/**
 * Derive exact unrolled little-endian bit-packing/unpacking expressions for width `bits`.
 * Each group processes `g = 8 / gcd(bits, 8)` coefficients <-> `b = (g * bits) / 8` bytes.
 */
function generatePackerPair(spec) {
  const { name, bits, biasExpr, biasVal, maxUnsigned, hasPackOff, hasUnpackOff, errMsg } = spec;
  const g = 8 / gcd(bits, 8);
  const bytes = (g * bits) / 8;
  const groups = N / g;
  const maskHex = `0x${((1 << bits) - 1).toString(16)}`;
  const shiftLog = Math.log2(g);
  assert.equal(1 << shiftLog, g, 'group size must be power of two');

  // Pack function
  const pSig = hasPackOff
    ? `function pack${name}(out: Uint8Array, outOff: number, p: Int32Array, pOff: number): void {`
    : `function pack${name}(out: Uint8Array, outOff: number, p: Int32Array): void {`;
  const packLines = ['// prettier-ignore', pSig, `  for (let i = 0; i < ${groups}; i++) {`];
  const jBase = hasPackOff ? `pOff + (i << ${shiftLog})` : `i << ${shiftLog}`;
  const oBase = bytes === 1 ? 'outOff + i' : `outOff + i * ${bytes}`;
  packLines.push(`    const j = ${jBase}, o = ${oBase};`);
  const coeffVars = [];
  for (let k = 0; k < g; k++) {
    const pRef = k === 0 ? 'p[j]' : `p[j + ${k}]`;
    const expr = biasExpr ? `${biasExpr} - ${pRef}` : pRef;
    coeffVars.push(`t${k} = ${expr}`);
  }
  packLines.push(`    const ${coeffVars.join(', ')};`);
  for (let byteIdx = 0; byteIdx < bytes; byteIdx++) {
    const loBit = byteIdx * 8;
    const hiBit = loBit + 8;
    const terms = [];
    for (let k = 0; k < g; k++) {
      const cLo = k * bits;
      const cHi = cLo + bits;
      const ovLo = Math.max(loBit, cLo);
      const ovHi = Math.min(hiBit, cHi);
      if (ovLo >= ovHi) continue;
      const srcShift = ovLo - cLo;
      const dstShift = ovLo - loBit;
      let term = srcShift === 0 ? `t${k}` : `(t${k} >> ${srcShift})`;
      if (dstShift > 0)
        term = srcShift === 0 ? `(${term} << ${dstShift})` : `(${term} << ${dstShift})`;
      // Simplify single-term plain byte store `t0` without extra parens.
      terms.push(term);
    }
    const lhs = byteIdx === 0 ? 'out[o]' : `out[o + ${byteIdx}]`;
    let rhs = terms.join(' | ');
    if (terms.length === 1 && rhs.startsWith('(') && rhs.endsWith(')')) rhs = rhs.slice(1, -1);
    packLines.push(`    ${lhs} = ${rhs};`);
  }
  packLines.push('  }', '}');

  // Unpack function
  const uSig = hasUnpackOff
    ? `function unpack${name}(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number): void {`
    : `function unpack${name}(out: Int32Array, src: Uint8Array, srcOff: number): void {`;
  const unpackLines = ['// prettier-ignore', uSig, `  for (let i = 0; i < ${groups}; i++) {`];
  const ujBase = hasUnpackOff ? `outOff + (i << ${shiftLog})` : `i << ${shiftLog}`;
  const uoBase = bytes === 1 ? 'srcOff + i' : `srcOff + i * ${bytes}`;
  unpackLines.push(`    const j = ${ujBase}, o = ${uoBase};`);
  const byteVars = [];
  for (let byteIdx = 0; byteIdx < bytes; byteIdx++) {
    const sRef = byteIdx === 0 ? 'src[o]' : `src[o + ${byteIdx}]`;
    byteVars.push(`b${byteIdx} = ${sRef}`);
  }
  unpackLines.push(`    const ${byteVars.join(', ')};`);

  const unpackExprs = [];
  for (let k = 0; k < g; k++) {
    const cLo = k * bits;
    const cHi = cLo + bits;
    const terms = [];
    for (let byteIdx = 0; byteIdx < bytes; byteIdx++) {
      const bLo = byteIdx * 8;
      const bHi = bLo + 8;
      const ovLo = Math.max(cLo, bLo);
      const ovHi = Math.min(cHi, bHi);
      if (ovLo >= ovHi) continue;
      const srcShift = ovLo - bLo;
      const dstShift = ovLo - cLo;
      const width = ovHi - ovLo;
      const needTopMask = ovHi === cHi && ovHi < bHi;
      let expr = `b${byteIdx}`;
      if (srcShift > 0) expr = `(${expr} >> ${srcShift})`;
      if (needTopMask && srcShift === 0) {
        expr = `(${expr} & 0x${((1 << width) - 1).toString(16)})`;
      }
      if (dstShift > 0) expr = `(${expr} << ${dstShift})`;
      terms.push(expr);
    }
    let val = terms.join(' | ');
    // If top byte wasn't masked before shifting and bits isn't full remaining width, apply mask.
    const lastByteIdx = Math.floor((cHi - 1) / 8);
    const lastByteTop = (lastByteIdx + 1) * 8;
    const lastByteLo = lastByteIdx * 8;
    const needOuterMask = cHi < lastByteTop && Math.max(cLo, lastByteLo) > lastByteLo;
    if (needOuterMask) val = `(${val}) & ${maskHex}`;
    else if (terms.length > 1) val = `(${val})`;
    else if (val.startsWith('(') && val.endsWith(')')) val = val.slice(1, -1);
    unpackExprs.push(val);
  }

  if (maxUnsigned !== null) {
    unpackLines.push(`    const ${unpackExprs.map((e, k) => `t${k} = ${e}`).join(', ')};`);
    const orAll = Array.from({ length: g }, (_, k) => `t${k}`).join(' | ');
    const anyCheck = Array.from({ length: g }, (_, k) => `t${k} > ${maxUnsigned}`).join(' || ');
    if (g > 2) {
      unpackLines.push(
        `    if ((${orAll}) > ${maxUnsigned} && (${anyCheck})) throw new Error('${errMsg}');`
      );
    } else {
      unpackLines.push(`    if (${anyCheck}) throw new Error('${errMsg}');`);
    }
    for (let k = 0; k < g; k++) {
      const dst = k === 0 ? 'out[j]' : `out[j + ${k}]`;
      unpackLines.push(`    ${dst} = ${biasExpr} - t${k};`);
    }
  } else {
    for (let k = 0; k < g; k++) {
      const dst = k === 0 ? 'out[j]' : `out[j + ${k}]`;
      const rhs = biasExpr ? `${biasExpr} - ${unpackExprs[k]}` : unpackExprs[k];
      unpackLines.push(`    ${dst} = ${rhs};`);
    }
  }
  unpackLines.push('  }', '}');

  // Self-verify generated pack/unpack pair against FIPS 204 bit-by-bit reference!
  const strip = (s) =>
    s.replace(/: (Uint8Array|Int32Array|number|void)/g, '').replace(/^\/\/.*$/gm, '');
  const envNames = ['T0_BIAS', 'GAMMA1_17', 'GAMMA1_19'];
  const envVals = [4096, 1 << 17, 1 << 19];
  const fnPack = new Function(...envNames, `${strip(packLines.join('\n'))}\nreturn pack${name};`)(
    ...envVals
  );
  const fnUnpack = new Function(
    ...envNames,
    `${strip(unpackLines.join('\n'))}\nreturn unpack${name};`
  )(...envVals);
  const polyBytes = (N * bits) / 8;
  const maxU = maxUnsigned !== null ? maxUnsigned : (1 << bits) - 1;
  for (let t = 0; t < 16; t++) {
    const p = new Int32Array(N);
    for (let i = 0; i < N; i++) {
      const u = t === 0 ? 0 : t === 1 ? maxU : (i * 2654435761 + t * 97) % (maxU + 1);
      p[i] = biasVal !== null ? biasVal - u : u;
    }
    const refB = refPackBits(p, bits, biasVal);
    const gotB = new Uint8Array(polyBytes);
    if (hasPackOff) fnPack(gotB, 0, p, 0);
    else fnPack(gotB, 0, p);
    assert.deepEqual(gotB, refB, `pack${name} mismatch on test ${t}`);
    const refP = refUnpackBits(refB, bits, biasVal);
    const gotP = new Int32Array(N);
    if (hasUnpackOff) fnUnpack(gotP, 0, refB, 0);
    else fnUnpack(gotP, refB, 0);
    assert.deepEqual(gotP, refP, `unpack${name} mismatch on test ${t}`);
  }
  if (maxUnsigned !== null) {
    // Verify out-of-range value triggers error.
    const bad = new Uint8Array(polyBytes);
    bad[0] = maxUnsigned + 1;
    assert.throws(() => fnUnpack(new Int32Array(N), 0, bad, 0), /malformed key/);
  }

  return [...packLines, '', ...unpackLines];
}

function generatePackers() {
  const specs = [
    {
      name: 'T1',
      bits: 10,
      biasExpr: null,
      biasVal: null,
      maxUnsigned: null,
      hasPackOff: false,
      hasUnpackOff: false,
    },
    {
      name: 'T0',
      bits: 13,
      biasExpr: 'T0_BIAS',
      biasVal: 4096,
      maxUnsigned: null,
      hasPackOff: false,
      hasUnpackOff: true,
    },
    {
      name: 'Eta2',
      bits: 3,
      biasExpr: '2',
      biasVal: 2,
      maxUnsigned: 4,
      hasPackOff: true,
      hasUnpackOff: true,
      errMsg: 'malformed key s1/s2 outside of ETA range [-2, 2]',
    },
    {
      name: 'Eta4',
      bits: 4,
      biasExpr: '4',
      biasVal: 4,
      maxUnsigned: 8,
      hasPackOff: true,
      hasUnpackOff: true,
      errMsg: 'malformed key s1/s2 outside of ETA range [-4, 4]',
    },
    {
      name: 'Z18',
      bits: 18,
      biasExpr: 'GAMMA1_17',
      biasVal: 1 << 17,
      maxUnsigned: null,
      hasPackOff: true,
      hasUnpackOff: true,
    },
    {
      name: 'Z20',
      bits: 20,
      biasExpr: 'GAMMA1_19',
      biasVal: 1 << 19,
      maxUnsigned: null,
      hasPackOff: true,
      hasUnpackOff: true,
    },
  ];
  const lines = [
    PACK_START,
    '// Generated by test/misc/unrolled-mldsa.js from FIPS 204 BitPack. Do not edit by hand.',
  ];
  for (let i = 0; i < specs.length; i++) {
    if (i > 0) lines.push('');
    lines.push(...generatePackerPair(specs[i]));
  }
  lines.push(PACK_END);
  return lines.join('\n');
}

const nttGen = generateNTT();
const packGen = generatePackers();

function replaceRegion(src, startMarker, endMarker, replacement) {
  const start = src.indexOf(startMarker);
  const end = src.indexOf(endMarker, start);
  assert.notEqual(start, -1, `missing source marker: ${startMarker}`);
  assert.notEqual(end, -1, `missing source marker: ${endMarker}`);
  return src.slice(0, start) + replacement + src.slice(end + endMarker.length);
}

function checkRegion(src, startMarker, endMarker, expected) {
  const start = src.indexOf(startMarker);
  const end = src.indexOf(endMarker, start);
  assert.notEqual(start, -1, `missing source marker: ${startMarker}`);
  assert.notEqual(end, -1, `missing source marker: ${endMarker}`);
  assert.equal(src.slice(start, end + endMarker.length), expected);
}

const arg = process.argv[2];
if (arg === '--check') {
  const src = readFileSync(SRC_URL, 'utf8');
  checkRegion(src, NTT_START, NTT_END, nttGen);
  checkRegion(src, PACK_START, PACK_END, packGen);
  console.log('src/ml-dsa.ts NTT and bit-packers match generator');
} else if (arg === '--write') {
  let src = readFileSync(SRC_URL, 'utf8');
  src = replaceRegion(src, NTT_START, NTT_END, nttGen);
  src = replaceRegion(src, PACK_START, PACK_END, packGen);
  writeFileSync(SRC_URL, src, 'utf8');
  console.log('updated src/ml-dsa.ts from generator');
} else if (process.argv.length === 2) {
  console.log(`${nttGen}\n\n${packGen}`);
} else {
  console.error('Usage: node test/misc/unrolled-mldsa.js [--check|--write]');
  process.exit(1);
}
