/**
 * Generates and verifies the compact Mont16 Radix-4+2 NTT/INTT and unrolled FIPS 203
 * bit-packers / fused compressors in src/ml-kem.ts from compact, spec-derived schedules.
 *
 * Usage: node test/misc/unrolled-mlkem.js [--check|--write]
 */
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

const SRC_URL = new URL('../../src/ml-kem.ts', import.meta.url);
const NTT_START = '// BEGIN generated ML-KEM NTT';
const NTT_END = '// END generated ML-KEM NTT';
const PACK_START = '// BEGIN generated ML-KEM bit-packers';
const PACK_END = '// END generated ML-KEM bit-packers';

// FIPS 203 §2.3 & §4.3 constants.
const N = 256;
const Q = 3329;
const Q_HALF = (Q - 1) >> 1; // 1664
const ROOT_OF_UNITY = 17;
const F = 3303; // 128^-1 mod q
const QINV = -3327; // q * QINV === 1 (mod 2^16)

function bitRev7(n) {
  let r = 0;
  for (let i = 0; i < 7; i++, n >>= 1) r = (r << 1) | (n & 1);
  return r;
}

function cmodQ(x) {
  const r = ((x % Q) + Q) % Q;
  return r > Q_HALF ? r - Q : r;
}

// Independently derive FIPS 203 Appendix A zetas via BigInt modular exponentiation.
function deriveZetas() {
  const qn = BigInt(Q);
  const zn = BigInt(ROOT_OF_UNITY);
  assert.equal((128n * BigInt(F)) % qn, 1n, 'F must equal 128^-1 mod q');
  assert.equal(zn ** 128n % qn, qn - 1n, 'zeta^128 must equal -1 mod q');
  assert.equal((BigInt(Q) * BigInt(QINV)) & 0xffffn, 1n, 'Q * QINV must equal 1 mod 2^16');
  const zetas = new Int32Array(128);
  const zetasMont = new Int16Array(128);
  for (let i = 0; i < 128; i++) {
    const z = Number(zn ** BigInt(bitRev7(i)) % qn);
    zetas[i] = z;
    zetasMont[i] = cmodQ(z * 65536);
  }
  // Spot-check FIPS 203 Appendix A entries (zetas[0..3], zetas[127]).
  assert.equal(zetas[0], 1);
  assert.equal(zetas[1], 1729);
  assert.equal(zetas[2], 2580);
  assert.equal(zetas[3], 3289);
  assert.equal(zetas[127], 2154);
  assert.equal((ROOT_OF_UNITY * zetas[127]) % Q, Q - 1);
  const fMont = cmodQ(F * 65536);
  assert.equal(fMont, 512, 'F * 2^16 mod+- Q must equal 512');
  const z1fMont = cmodQ(zetas[1] * F * 65536);
  return { zetas, zetasMont, fMont, z1fMont };
}

// Reference FIPS 203 Algorithm 9 (NTT) & Algorithm 10 (NTT^-1) for independent self-verification.
function refNTT(aIn, zetas) {
  const a = aIn.slice();
  const modQ = (x) => ((x % Q) + Q) % Q;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 1) {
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
  let k = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += len << 1) {
      const z = zetas[k--];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        a[j] = modQ(t + a[j + len]);
        a[j + len] = modQ(z * (a[j + len] - t));
      }
    }
  }
  for (let i = 0; i < N; i++) a[i] = modQ(F * a[i]);
  return a;
}

// Exhaustively verify branchless int32 Barrett canonicalizer & large Barrett reducer.
function verifyBarrettCanonicalizer() {
  const modQ = (x) => ((x % Q) + Q) % Q;
  for (let v = -50000; v <= 50000; v++) {
    const q = (Math.imul(v, 20159) + 33554432) >> 26;
    let r = (v - Math.imul(q, Q)) | 0;
    r = (r + ((r >> 31) & Q)) | 0;
    assert.equal(r, modQ(v), `Barrett canonicalizer mismatch at v=${v}`);
  }
  // Verify 2-step int32 Barrett for accumulated base-mul values |v| <= 600,000,000.
  const checkLarge = (v) => {
    const q1 = (Math.imul(v >> 14, 20159) + 2048) >> 12;
    const r1 = (v - Math.imul(q1, Q)) | 0;
    assert.ok(Math.abs(r1) <= 50000, `barrettLarge r1 out of range at v=${v}: ${r1}`);
    const q2 = (Math.imul(r1, 20159) + 33554432) >> 26;
    const r2 = (r1 - Math.imul(q2, Q)) | 0;
    assert.ok(Math.abs(r2) <= Q_HALF, `barrettLarge r2 out of range at v=${v}: ${r2}`);
    const canon = (r2 + ((r2 >> 31) & Q)) | 0;
    assert.equal(canon, modQ(v), `barrettLarge mismatch at v=${v}`);
  };
  for (let v = -600000000; v <= 600000000; v += 99991) checkLarge(v);
  for (let k = -180000; k <= 180000; k += 13) {
    checkLarge(k * Q - 1);
    checkLarge(k * Q);
    checkLarge(k * Q + 1);
  }
}

// Emit compact Mont16 Radix-4+2 forward & Radix-2+4 inverse NTT and self-verify against FIPS 203.
function generateNTT() {
  const { zetas, zetasMont, fMont, z1fMont } = deriveZetas();
  verifyBarrettCanonicalizer();

  const fwdLines = [
    '// prettier-ignore',
    'function nttForward(a: Int32Array, off: number): void {',
    '  const { zetasMont } = NTT_TABLES;',
    '  let k = 0;',
    '  for (let len = 128; len >= 8; len >>= 2) {',
    '    const half = len >> 1, step = len << 1;',
    '    for (let start = 0; start < N; start += step) {',
    '      const z0 = zetasMont[++k], k1 = k << 1;',
    '      const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];',
    '      for (let j = off + start, end = off + start + half; j < end; j++) {',
    '        const j1 = j + half, j2 = j + len, j3 = j2 + half;',
    '        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '        const p2 = Math.imul(x2, z0);',
    '        const t2 = (p2 - Math.imul((Math.imul(p2, QINV) << 16) >> 16, Q)) >> 16;',
    '        const p3 = Math.imul(x3, z0);',
    '        const t3 = (p3 - Math.imul((Math.imul(p3, QINV) << 16) >> 16, Q)) >> 16;',
    '        const y0 = (x0 + t2) | 0, y2 = (x0 - t2) | 0, y1 = (x1 + t3) | 0, y3 = (x1 - t3) | 0;',
    '        const q1 = Math.imul(y1, z1);',
    '        const u1 = (q1 - Math.imul((Math.imul(q1, QINV) << 16) >> 16, Q)) >> 16;',
    '        const q3 = Math.imul(y3, z2);',
    '        const u3 = (q3 - Math.imul((Math.imul(q3, QINV) << 16) >> 16, Q)) >> 16;',
    '        a[j] = (y0 + u1) | 0; a[j1] = (y0 - u1) | 0;',
    '        a[j2] = (y2 + u3) | 0; a[j3] = (y2 - u3) | 0;',
    '      }',
    '    }',
    '    k += N / len;',
    '  }',
    '  // Final Radix-2 stage (len = 2, k = 64..127).',
    '  for (let start = 0; start < N; start += 4) {',
    '    const z = zetasMont[++k], j = off + start;',
    '    const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);',
    '    const t0 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;',
    '    a[j] = (x0 + t0) | 0; a[j + 2] = (x0 - t0) | 0;',
    '    const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);',
    '    const t1 = (p1 - Math.imul((Math.imul(p1, QINV) << 16) >> 16, Q)) >> 16;',
    '    a[j + 1] = (x1 + t1) | 0; a[j + 3] = (x1 - t1) | 0;',
    '  }',
    '}',
  ];

  const invLines = [
    '// prettier-ignore',
    'function nttInverse(a: Int32Array, off: number): void {',
    '  const { zetasMont, z1fMont } = NTT_TABLES;',
    '  // First Radix-2 stage (len = 2, k = 127..64).',
    '  let k = 127;',
    '  for (let start = 0; start < N; start += 4) {',
    '    const z = zetasMont[k--], j = off + start;',
    '    const x0 = a[j], x2 = a[j + 2], d0 = (x2 - x0) | 0, p0 = Math.imul(d0, z);',
    '    a[j] = (x0 + x2) | 0;',
    '    a[j + 2] = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;',
    '    const x1 = a[j + 1], x3 = a[j + 3], d1 = (x3 - x1) | 0, p1 = Math.imul(d1, z);',
    '    a[j + 1] = (x1 + x3) | 0;',
    '    a[j + 3] = (p1 - Math.imul((Math.imul(p1, QINV) << 16) >> 16, Q)) >> 16;',
    '  }',
    '  // Middle Radix-4 pairs: (len = 4, 8) and (len = 16, 32).',
    '  for (let len = 4; len <= 16; len <<= 2) {',
    '    const dbl = len << 1, step = len << 2;',
    '    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {',
    '      const kR = kp << 1, kL = kR + 1;',
    '      const zL = zetasMont[kL], zR = zetasMont[kR], zP = zetasMont[kp];',
    '      for (let j = off + start, end = off + start + len; j < end; j++) {',
    '        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;',
    '        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '        const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0, p0 = Math.imul(d0, zL);',
    '        const y1 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;',
    '        const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0, p1 = Math.imul(d1, zR);',
    '        const y3 = (p1 - Math.imul((Math.imul(p1, QINV) << 16) >> 16, Q)) >> 16;',
    '        a[j] = (y0 + y2) | 0;',
    '        const d2 = (y2 - y0) | 0, p2 = Math.imul(d2, zP);',
    '        a[j2] = (p2 - Math.imul((Math.imul(p2, QINV) << 16) >> 16, Q)) >> 16;',
    '        a[j1] = (y1 + y3) | 0;',
    '        const d3 = (y3 - y1) | 0, p3 = Math.imul(d3, zP);',
    '        a[j3] = (p3 - Math.imul((Math.imul(p3, QINV) << 16) >> 16, Q)) >> 16;',
    '      }',
    '    }',
    '  }',
    '  // Final fused pair (len = 64, 128) with normalization factor F_MONT = 512 folded in.',
    '  const zL = zetasMont[3], zR = zetasMont[2];',
    '  for (let j = off, end = off + 64; j < end; j++) {',
    '    const j1 = j + 64, j2 = j + 128, j3 = j + 192;',
    '    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '    const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0, p0 = Math.imul(d0, zL);',
    '    const y1 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;',
    '    const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0, p1 = Math.imul(d1, zR);',
    '    const y3 = (p1 - Math.imul((Math.imul(p1, QINV) << 16) >> 16, Q)) >> 16;',
    '    const s0 = (y0 + y2) | 0, pS0 = Math.imul(s0, F_MONT);',
    '    a[j] = (pS0 - Math.imul((Math.imul(pS0, QINV) << 16) >> 16, Q)) >> 16;',
    '    const d2 = (y2 - y0) | 0, pD2 = Math.imul(d2, z1fMont);',
    '    a[j2] = (pD2 - Math.imul((Math.imul(pD2, QINV) << 16) >> 16, Q)) >> 16;',
    '    const s1 = (y1 + y3) | 0, pS1 = Math.imul(s1, F_MONT);',
    '    a[j1] = (pS1 - Math.imul((Math.imul(pS1, QINV) << 16) >> 16, Q)) >> 16;',
    '    const d3 = (y3 - y1) | 0, pD3 = Math.imul(d3, z1fMont);',
    '    a[j3] = (pD3 - Math.imul((Math.imul(pD3, QINV) << 16) >> 16, Q)) >> 16;',
    '  }',
    '}',
  ];

  // Self-verify generated NTT & INTT against FIPS 203 Algorithms 9 & 10!
  const stripTypes = (s) =>
    s.replace(/\(a: Int32Array, off: number\): void/g, '(a, off)').replace(/^\/\/.*$/gm, '');
  const tables = { zetasMont, z1fMont, invQ: 1 / Q };
  const genFwd = new Function(
    'NTT_TABLES',
    'N',
    'Q',
    'QINV',
    `${stripTypes(fwdLines.join('\n'))}\nreturn nttForward;`
  )(tables, N, Q, QINV);
  const genInv = new Function(
    'NTT_TABLES',
    'N',
    'Q',
    'QINV',
    'F_MONT',
    `${stripTypes(invLines.join('\n'))}\nreturn nttInverse;`
  )(tables, N, Q, QINV, fMont);
  const modQ = (x) => ((x % Q) + Q) % Q;
  let maxFwd = 0;
  let maxInv = 0;
  for (let t = 0; t < 32; t++) {
    const poly = new Int32Array(N);
    for (let i = 0; i < N; i++) {
      poly[i] =
        t === 0
          ? Q - 1
          : t === 1
            ? -(Q - 1)
            : t === 2
              ? (i & 1 ? 1 : -1) * (Q - 1)
              : t === 3
                ? (i % 7) - 3
                : ((i * 104729 + t * 7919) % (2 * Q - 1)) - (Q - 1);
    }
    const rFwd = refNTT(poly, zetas);
    const gFwd = poly.slice();
    genFwd(gFwd, 0);
    for (let i = 0; i < N; i++) {
      assert.equal(modQ(gFwd[i]), rFwd[i], `fwd mismatch t=${t} i=${i}`);
      maxFwd = Math.max(maxFwd, Math.abs(gFwd[i]));
    }
    const rInv = refINTT(poly, zetas);
    const gInv = poly.slice();
    genInv(gInv, 0);
    for (let i = 0; i < N; i++) {
      assert.equal(modQ(gInv[i]), rInv[i], `inv mismatch t=${t} i=${i}`);
      maxInv = Math.max(maxInv, Math.abs(gInv[i]));
    }
  }
  assert.ok(maxFwd < 21000, `nttForward bound exceeded: ${maxFwd}`);
  assert.ok(maxInv < 16000, `nttInverse bound exceeded: ${maxInv}`);

  // Interval contracts. Both kernels reduce lazily with 16-bit Montgomery reduction, and their
  // callers in src/ml-kem.ts rely on the resulting ranges staying inside int32 and Barrett bounds:
  // forward inputs `|a| < Q` stay within 5Q (~16,545), CBD noise `|a| <= 3` stays within ~12,582,
  // and inverse inputs `|a| <= Q_HALF` stay within 128*Q_HALF = 212,992 and come out in [-Q+1, Q-1].
  //
  // instrument() routes every arithmetic step of the generated template through a hook:
  //   (p - Math.imul((Math.imul(p, QINV) << 16) >> 16, Q)) >> 16   ->   MONT(p)
  //   Math.imul(x, z)                                              ->   MUL(x, z)
  //   (a + b) | 0   and   (a - b) | 0                              ->   SUM(a, b) / SUM(a, -b)
  // Then the kernel runs on magnitude bounds (interval analysis over all inputs) and on concrete
  // worst-case / pseudo-random polynomials with every step checked for int32 wrap-around and range.
  const instrument = (lines) => {
    const src = stripTypes(lines.join('\n'))
      .replace(
        /\((\w+) - Math\.imul\(\(Math\.imul\(\1, QINV\) << 16\) >> 16, Q\)\) >> 16/g,
        'MONT($1)'
      )
      .replace(/Math\.imul\((\w+), (\w+)\)/g, 'MUL($1, $2)')
      .replace(/\((\w+) \+ (\w+)\) \| 0/g, 'SUM($1, $2)')
      .replace(/\((\w+) - (\w+)\) \| 0/g, 'SUM($1, -$2)');
    assert.ok(!/Math\.imul|\| 0|>> 16/.test(src), 'instrumentation missed an arithmetic step');
    return src;
  };
  const build = (lines, name, MUL, MONT, SUM) =>
    new Function(
      'NTT_TABLES',
      'N',
      'Q',
      'QINV',
      'F_MONT',
      'MUL',
      'MONT',
      'SUM',
      `${instrument(lines)}\nreturn ${name};`
    )(tables, N, Q, QINV, fMont, MUL, MONT, SUM);

  const INT32 = 2 ** 31;
  // Interval analysis: coefficients are replaced by upper bounds on their magnitude.
  // For `p = x * z` with `|m| <= 32768`, `|(p - m * Q) / 65536| <= floor((|p| + 32768 * Q) / 65536)`.
  const analyze = (lines, name, inMax) => {
    let peakSum = inMax;
    let peakProd = 0;
    let peakSub = 0;
    const fn = build(
      lines,
      name,
      (x, z) => {
        const p = Math.abs(x) * Math.abs(z);
        peakProd = Math.max(peakProd, p);
        return p;
      },
      (p) => {
        const sub = p + 32768 * Q;
        peakSub = Math.max(peakSub, sub);
        return Math.floor(sub / 65536);
      },
      (a, b) => {
        const s = Math.abs(a) + Math.abs(b);
        peakSum = Math.max(peakSum, s);
        return s;
      }
    );
    const a = new Float64Array(N).fill(inMax);
    fn(a, 0);
    return { peakSum, peakProd, peakSub, out: Math.max(...a) };
  };

  const fwdU = analyze(fwdLines, 'nttForward', Q - 1);
  assert.ok(fwdU.peakProd < INT32, `nttForward: product ${fwdU.peakProd} overflows int32`);
  assert.ok(fwdU.peakSub < INT32, `nttForward: mont sub ${fwdU.peakSub} overflows int32`);
  assert.ok(fwdU.out < 17000, `nttForward(|in| < Q) output bound ${fwdU.out} >= 17000`);
  const fwdCbd = analyze(fwdLines, 'nttForward', 3);
  assert.ok(fwdCbd.out < 13000, `nttForward(|in| <= 3) output bound ${fwdCbd.out} >= 13000`);

  const invHalf = analyze(invLines, 'nttInverse', Q_HALF);
  assert.equal(
    invHalf.peakSum,
    128 * Q_HALF,
    'nttInverse(|in| <= Q/2) sum bound must be 128*(Q-1)/2'
  );
  assert.ok(invHalf.peakProd < INT32, `nttInverse: product ${invHalf.peakProd} overflows int32`);
  assert.ok(invHalf.peakSub < INT32, `nttInverse: mont sub ${invHalf.peakSub} overflows int32`);
  assert.ok(invHalf.out <= Q - 1, `nttInverse(|in| <= Q/2) output bound ${invHalf.out} > Q - 1`);

  // Headroom: __tests.NTT_inv feeds unsigned [0, Q - 1] inputs into nttInverse + barrettCanon.
  const invFull = analyze(invLines, 'nttInverse', Q - 1);
  assert.ok(
    invFull.peakProd < INT32 && invFull.peakSub < INT32,
    'nttInverse(|in| < Q) overflows int32'
  );
  assert.ok(invFull.out < 6000, `nttInverse(|in| < Q) output bound ${invFull.out} >= 6000`);

  // Checked execution: verify every MUL, MONT, and SUM step on concrete worst-case & random polys.
  let peakSeen = 0;
  const checked = (lines, name, sumLimit) =>
    build(
      lines,
      name,
      (x, z) => {
        const p = Math.imul(x, z);
        assert.equal(BigInt(p), BigInt(x) * BigInt(z), `${name}: MUL(${x}, ${z}) wrapped int32`);
        return p;
      },
      (p) => {
        const m = (Math.imul(p, QINV) << 16) >> 16;
        const diff = (p - Math.imul(m, Q)) | 0;
        const exact = BigInt(p) - BigInt(m) * BigInt(Q);
        assert.equal(BigInt(diff), exact, `${name}: MONT(${p}) subtraction wrapped int32`);
        assert.equal(exact & 0xffffn, 0n, `${name}: MONT(${p}) not divisible by 2^16`);
        const r = diff >> 16;
        assert.equal(BigInt(r), exact >> 16n, `${name}: MONT shift mismatch`);
        return r;
      },
      (a, b) => {
        const s = a + b;
        peakSeen = Math.max(peakSeen, Math.abs(s));
        assert.ok(
          Math.abs(s) <= sumLimit,
          `${name}: lazy sum ${s} outside [-${sumLimit}, ${sumLimit}]`
        );
        return s | 0;
      }
    );
  const chkFwd = checked(fwdLines, 'nttForward', fwdU.peakSum);
  const chkInv = checked(invLines, 'nttInverse', invHalf.peakSum);
  let lcg = 0x9e3779b9;
  const rnd = () => (lcg = (Math.imul(lcg, 1664525) + 1013904223) >>> 0) / 2 ** 32;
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
  assert.equal(runChecked(chkInv, genInv, refINTT, Q_HALF, 'nttInverse'), invHalf.peakSum);

  return [
    NTT_START,
    '// Generated by test/misc/unrolled-mlkem.js from FIPS 203 Algorithms 9 & 10. Do not edit by hand.',
    ...fwdLines,
    '',
    ...invLines,
    NTT_END,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// FIPS 203 ByteEncode / ByteDecode & Fused Compress / Decompress Generator
// ---------------------------------------------------------------------------
function gcd(a, b) {
  while (b) [a, b] = [b, a % b];
  return a;
}

// Exact BigInt FIPS 203 Definition 4.7 Compress_d & Definition 4.8 Decompress_d.
function refCompress(x, d) {
  const twoD = 1n << BigInt(d);
  const qn = BigInt(Q);
  return Number(((BigInt(x) * twoD * 2n + qn) / (2n * qn)) & (twoD - 1n));
}

function refDecompress(y, d) {
  const twoD = 1n << BigInt(d);
  const qn = BigInt(Q);
  return Number((BigInt(y) * qn * 2n + twoD) / (2n * twoD));
}

function refByteEncode(vals, d) {
  const out = new Uint8Array((N * d) / 8);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    const v = vals[i];
    for (let b = 0; b < d; b++, bitPos++) {
      if ((v >>> b) & 1) out[bitPos >> 3] |= 1 << (bitPos & 7);
    }
  }
  return out;
}

function refByteDecode(bytes, d) {
  const out = new Int32Array(N);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    let v = 0;
    for (let b = 0; b < d; b++, bitPos++) {
      if ((bytes[bitPos >> 3] >>> (bitPos & 7)) & 1) v |= 1 << b;
    }
    out[i] = d === 12 && v >= Q ? v - Q : v;
  }
  return out;
}

// Exhaustively verify pure-int32 Compress_d / Decompress_d formulas for all d in {1, 4, 5, 10, 11}.
function verifyCompressFormulas() {
  for (let x = 0; x < Q; x++) {
    const c1 = ((x - 833) ^ (x - 2497)) >>> 31;
    assert.equal(c1, refCompress(x, 1), `Compress_1 mismatch at x=${x}`);
    const c4 = ((Math.imul(x, 1260) + 131068) >>> 18) & 0xf;
    assert.equal(c4, refCompress(x, 4), `Compress_4 mismatch at x=${x}`);
    const c5 = ((Math.imul(x, 2520) + 131068) >>> 18) & 0x1f;
    assert.equal(c5, refCompress(x, 5), `Compress_5 mismatch at x=${x}`);
    const u10 = (x << 10) + Q_HALF;
    const q10 = Math.imul(u10 >> 7, 20158) >> 19;
    const c10 = (q10 + ((3328 - (u10 - Math.imul(q10, Q))) >>> 31)) & 0x3ff;
    assert.equal(c10, refCompress(x, 10), `Compress_10 mismatch at x=${x}`);
    const u11 = (x << 11) + Q_HALF;
    const q11 = Math.imul(u11 >> 8, 20158) >> 18;
    const c11 = (q11 + ((3328 - (u11 - Math.imul(q11, Q))) >>> 31)) & 0x7ff;
    assert.equal(c11, refCompress(x, 11), `Compress_11 mismatch at x=${x}`);
  }
  assert.equal(-0 & 1665, refDecompress(0, 1));
  assert.equal(-1 & 1665, refDecompress(1, 1));
  for (const d of [4, 5, 10, 11]) {
    const mask = (1 << d) - 1;
    const half = 1 << (d - 1);
    for (let y = 0; y <= mask; y++) {
      const got = (Math.imul(y, Q) + half) >>> d;
      assert.equal(got, refDecompress(y, d), `Decompress_${d} mismatch at y=${y}`);
    }
  }
}

/**
 * Derive exact unrolled little-endian bit-packing/unpacking expressions for width `d`.
 * Handles both raw d=12 (with checked/unchecked decode) and fused compress/decompress d in {1,4,5,10,11}.
 */
function buildPackBody(d, g, bytes, pOffExpr, coeffExpr) {
  const groups = N / g;
  const shiftLog = Math.log2(g);
  assert.equal(1 << shiftLog, g, 'group size must be power of two');
  const lines = [`  for (let i = 0; i < ${groups}; i++) {`];
  const jBase = pOffExpr ? `${pOffExpr} + (i << ${shiftLog})` : `i << ${shiftLog}`;
  const oBase = bytes === 1 ? 'outOff + i' : `outOff + i * ${bytes}`;
  lines.push(`    const j = ${jBase}, o = ${oBase};`);
  const coeffVars = [];
  for (let k = 0; k < g; k++) {
    const pRef = k === 0 ? 'p[j]' : `p[j + ${k}]`;
    coeffVars.push(`t${k} = ${coeffExpr(pRef)}`);
  }
  lines.push(`    const ${coeffVars.join(', ')};`);
  for (let byteIdx = 0; byteIdx < bytes; byteIdx++) {
    const loBit = byteIdx * 8;
    const hiBit = loBit + 8;
    const terms = [];
    for (let k = 0; k < g; k++) {
      const cLo = k * d;
      const cHi = cLo + d;
      const ovLo = Math.max(loBit, cLo);
      const ovHi = Math.min(hiBit, cHi);
      if (ovLo >= ovHi) continue;
      const srcShift = ovLo - cLo;
      const dstShift = ovLo - loBit;
      let term = srcShift === 0 ? `t${k}` : `(t${k} >> ${srcShift})`;
      if (dstShift > 0) term = `(${term} << ${dstShift})`;
      terms.push(term);
    }
    const lhs = byteIdx === 0 ? 'out[o]' : `out[o + ${byteIdx}]`;
    let rhs = terms.join(' | ');
    if (terms.length === 1 && rhs.startsWith('(') && rhs.endsWith(')')) rhs = rhs.slice(1, -1);
    lines.push(`    ${lhs} = ${rhs};`);
  }
  lines.push('  }');
  return lines;
}

function buildUnpackExprs(d, g, bytes) {
  const maskHex = `0x${((1 << d) - 1).toString(16)}`;
  const exprs = [];
  for (let k = 0; k < g; k++) {
    const cLo = k * d;
    const cHi = cLo + d;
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
    const lastByteIdx = Math.floor((cHi - 1) / 8);
    const lastByteTop = (lastByteIdx + 1) * 8;
    const lastByteLo = lastByteIdx * 8;
    const needOuterMask = cHi < lastByteTop && Math.max(cLo, lastByteLo) > lastByteLo;
    if (needOuterMask) val = `(${val}) & ${maskHex}`;
    else if (terms.length > 1) val = `(${val})`;
    else if (val.startsWith('(') && val.endsWith(')')) val = val.slice(1, -1);
    exprs.push(val);
  }
  return exprs;
}

function generatePack12() {
  const d = 12;
  const g = 8 / gcd(d, 8); // 2
  const bytes = (g * d) / 8; // 3
  const groups = N / g; // 128
  const shiftLog = Math.log2(g);

  const packLines = [
    '// prettier-ignore',
    'function pack12(out: Uint8Array, outOff: number, p: Int32Array, pOff: number): void {',
    ...buildPackBody(d, g, bytes, 'pOff', (pRef) => pRef),
    '}',
  ];

  const uExprs = buildUnpackExprs(d, g, bytes);
  const unpackLines = [
    '// prettier-ignore',
    'function unpack12(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number): void {',
    `  for (let i = 0; i < ${groups}; i++) {`,
    `    const j = outOff + (i << ${shiftLog}), o = srcOff + i * ${bytes};`,
    '    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];',
    `    const d0 = (${uExprs[0]}) - Q, d1 = (${uExprs[1]}) - Q;`,
    '    out[j] = d0 + ((d0 >> 31) & Q);',
    '    out[j + 1] = d1 + ((d1 >> 31) & Q);',
    '  }',
    '}',
  ];

  const unpackCheckedLines = [
    '// prettier-ignore',
    'function unpack12Checked(out: Int32Array, outOff: number, src: Uint8Array, srcOff: number, fn: string): void {',
    `  for (let i = 0; i < ${groups}; i++) {`,
    `    const j = outOff + (i << ${shiftLog}), o = srcOff + i * ${bytes};`,
    '    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];',
    `    const t0 = ${uExprs[0]}, t1 = ${uExprs[1]};`,
    '    if (t0 >= Q || t1 >= Q) throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);',
    '    out[j] = t0;',
    '    out[j + 1] = t1;',
    '  }',
    '}',
  ];

  // Self-verify pack12 / unpack12 / unpack12Checked against FIPS 203 ByteEncode_12 / ByteDecode_12.
  const strip = (s) =>
    s.replace(/: (Uint8Array|Int32Array|number|string|void)/g, '').replace(/^\/\/.*$/gm, '');
  const fnPack = new Function(`${strip(packLines.join('\n'))}\nreturn pack12;`)();
  const fnUnpack = new Function('Q', `${strip(unpackLines.join('\n'))}\nreturn unpack12;`)(Q);
  const fnChecked = new Function(
    'Q',
    `${strip(unpackCheckedLines.join('\n'))}\nreturn unpack12Checked;`
  )(Q);
  for (let t = 0; t < 16; t++) {
    const p = new Int32Array(N);
    for (let i = 0; i < N; i++) {
      p[i] = t === 0 ? 0 : t === 1 ? Q - 1 : (i * 2654435761 + t * 97) % Q;
    }
    const refB = refByteEncode(p, 12);
    const gotB = new Uint8Array(384);
    fnPack(gotB, 0, p, 0);
    assert.deepEqual(gotB, refB, `pack12 mismatch t=${t}`);
    const gotP = new Int32Array(N);
    fnUnpack(gotP, 0, refB, 0);
    assert.deepEqual(gotP, p, `unpack12 mismatch t=${t}`);
    const gotC = new Int32Array(N);
    fnChecked(gotC, 0, refB, 0, 'encapsulate');
    assert.deepEqual(gotC, p, `unpack12Checked mismatch t=${t}`);
  }
  // Verify out-of-range (>= Q) reduces in unpack12 and throws in unpack12Checked.
  const bad = new Uint8Array(384);
  bad[0] = Q & 0xff;
  bad[1] = (Q >> 8) & 0x0f; // t0 = Q = 3329
  const gotUnchecked = new Int32Array(N);
  fnUnpack(gotUnchecked, 0, bad, 0);
  assert.deepEqual(gotUnchecked, refByteDecode(bad, 12));
  assert.throws(
    () => fnChecked(new Int32Array(N), 0, bad, 0, 'prepare'),
    /ML-KEM\.prepare: wrong publicKey modulus/
  );

  return [...packLines, '', ...unpackLines, '', ...unpackCheckedLines];
}

function generateCompressPacker(d) {
  const g = 8 / gcd(d, 8);
  const bytes = (g * d) / 8;
  const groups = N / g;
  const shiftLog = Math.log2(g);
  const half = 1 << (d - 1);

  const helperLines = [];
  let coeffExpr;
  if (d === 1) {
    coeffExpr = (pRef) => `(((${pRef} - 833) ^ (${pRef} - 2497)) >>> 31)`;
  } else if (d === 4) {
    coeffExpr = (pRef) => `(((Math.imul(${pRef}, 1260) + 131068) >>> 18) & 0xf)`;
  } else if (d === 5) {
    coeffExpr = (pRef) => `(((Math.imul(${pRef}, 2520) + 131068) >>> 18) & 0x1f)`;
  } else if (d === 10) {
    helperLines.push(
      '// prettier-ignore',
      'function compress10(x: number): number {',
      '  const u = (x << 10) + 1664, q = Math.imul(u >> 7, 20158) >> 19;',
      '  return (q + ((3328 - (u - Math.imul(q, Q))) >>> 31)) & 0x3ff;',
      '}'
    );
    coeffExpr = (pRef) => `compress10(${pRef})`;
  } else if (d === 11) {
    helperLines.push(
      '// prettier-ignore',
      'function compress11(x: number): number {',
      '  const u = (x << 11) + 1664, q = Math.imul(u >> 8, 20158) >> 18;',
      '  return (q + ((3328 - (u - Math.imul(q, Q))) >>> 31)) & 0x7ff;',
      '}'
    );
    coeffExpr = (pRef) => `compress11(${pRef})`;
  } else {
    throw new Error(`unsupported d=${d}`);
  }

  const packLines = [
    ...helperLines,
    ...(helperLines.length ? [''] : []),
    '// prettier-ignore',
    `function compressPack${d}(out: Uint8Array, outOff: number, p: Int32Array): void {`,
    ...buildPackBody(d, g, bytes, null, coeffExpr),
    '}',
  ];

  const uExprs = buildUnpackExprs(d, g, bytes);
  const byteVars = [];
  for (let byteIdx = 0; byteIdx < bytes; byteIdx++) {
    byteVars.push(`b${byteIdx} = ${byteIdx === 0 ? 'src[o]' : `src[o + ${byteIdx}]`}`);
  }
  const unpackLines = [
    '// prettier-ignore',
    `function unpackDecompress${d}(out: Int32Array, src: Uint8Array, srcOff: number): void {`,
    `  for (let i = 0; i < ${groups}; i++) {`,
    `    const j = i << ${shiftLog}, o = ${bytes === 1 ? 'srcOff + i' : `srcOff + i * ${bytes}`};`,
    `    const ${byteVars.join(', ')};`,
  ];
  for (let k = 0; k < g; k++) {
    const dst = k === 0 ? 'out[j]' : `out[j + ${k}]`;
    const rhs =
      d === 1 ? `-(${uExprs[k]}) & 1665` : `(Math.imul(${uExprs[k]}, Q) + ${half}) >>> ${d}`;
    unpackLines.push(`    ${dst} = ${rhs};`);
  }
  unpackLines.push('  }', '}');

  // Self-verify generated compressPack{d} & unpackDecompress{d} against FIPS 203 reference!
  const strip = (s) =>
    s.replace(/: (Uint8Array|Int32Array|number|void)/g, '').replace(/^\/\/.*$/gm, '');
  const fnPack = new Function('Q', `${strip(packLines.join('\n'))}\nreturn compressPack${d};`)(Q);
  const fnUnpack = new Function(
    'Q',
    `${strip(unpackLines.join('\n'))}\nreturn unpackDecompress${d};`
  )(Q);
  const polyBytes = (N * d) / 8;
  for (let t = 0; t < 16; t++) {
    const p = new Int32Array(N);
    const refComp = new Int32Array(N);
    for (let i = 0; i < N; i++) {
      p[i] = t === 0 ? 0 : t === 1 ? Q - 1 : (i * 2654435761 + t * 97) % Q;
      refComp[i] = refCompress(p[i], d);
    }
    const refB = refByteEncode(refComp, d);
    const gotB = new Uint8Array(polyBytes);
    fnPack(gotB, 0, p);
    assert.deepEqual(gotB, refB, `compressPack${d} mismatch t=${t}`);

    const refDecoded = refByteDecode(refB, d);
    const refDecomp = new Int32Array(N);
    for (let i = 0; i < N; i++) refDecomp[i] = refDecompress(refDecoded[i], d);
    const gotP = new Int32Array(N);
    fnUnpack(gotP, refB, 0);
    assert.deepEqual(gotP, refDecomp, `unpackDecompress${d} mismatch t=${t}`);
  }

  return [...packLines, '', ...unpackLines];
}

function generatePackers() {
  verifyCompressFormulas();
  const lines = [
    PACK_START,
    '// Generated by test/misc/unrolled-mlkem.js from FIPS 203 ByteEncode/Compress. Do not edit.',
    ...generatePack12(),
  ];
  for (const d of [1, 4, 5, 10, 11]) {
    lines.push('');
    lines.push(...generateCompressPacker(d));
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
  console.log('src/ml-kem.ts NTT and bit-packers match generator');
} else if (arg === '--write') {
  let src = readFileSync(SRC_URL, 'utf8');
  src = replaceRegion(src, NTT_START, NTT_END, nttGen);
  src = replaceRegion(src, PACK_START, PACK_END, packGen);
  writeFileSync(SRC_URL, src, 'utf8');
  console.log('updated src/ml-kem.ts from generator');
} else if (process.argv.length === 2) {
  console.log(`${nttGen}\n\n${packGen}`);
} else {
  console.error('Usage: node test/misc/unrolled-mlkem.js [--check|--write]');
  process.exit(1);
}
