/**
 * Generates and verifies the compact Mont16 Radix-4(+2) NTT/INTT (q = 12289) and
 * NTRU basis-check NTT (q = 18433) in src/falcon.ts from spec-derived schedules.
 *
 * Usage: node test/misc/unrolled-falcon.js [--check|--write]
 */
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

const SRC_URL = new URL('../../src/falcon.ts', import.meta.url);
const NTT_START = '// BEGIN generated Falcon NTT';
const NTT_END = '// END generated Falcon NTT';

// Falcon public/verification NTT modulus q = 12289 = 12 * 1024 + 1.
const Q = 12289;
const Q_HALF = (Q - 1) >> 1; // 6144
const ROOT = 7; // primitive 2048th root of unity mod 12289
const QINV = -12287; // q * QINV === 1 (mod 2^16)
const BARRETT_Q = 5461; // round(2^26 / 12289)
// Largest |v| for which the Barrett reducer returns the exactly centered residue in
// [-Q_HALF, Q_HALF]. Beyond it the result is only congruent (and within Q_HALF + 32), which is
// fine for lazy NTT lanes but not for the verification norm in verifyRaw().
const BARRETT_Q_EXACT = 30721;

// Falcon NTRU basis-check modulus q_chk = 18433 = 9 * 2048 + 1.
const CHECK_Q = 18433;
const CHECK_Q_HALF = (CHECK_Q - 1) >> 1; // 9216
const CHECK_ROOT = 19; // primitive 2048th root of unity mod 18433
const CHECK_QINV = -18431; // CHECK_Q * CHECK_QINV === 1 (mod 2^16)
const BARRETT_CHECK = 3641; // round(2^26 / 18433)

function bitRev10(n) {
  let r = 0;
  for (let i = 0; i < 10; i++, n >>= 1) r = (r << 1) | (n & 1);
  return r;
}

function cmod(x, q) {
  const half = (q - 1) >> 1;
  const r = ((x % q) + q) % q;
  return r > half ? r - q : r;
}

function deriveTables(q, root, qinv) {
  const qn = BigInt(q);
  const rn = BigInt(root);
  assert.equal(rn ** 1024n % qn, qn - 1n, `root^1024 must equal -1 mod ${q}`);
  assert.equal((BigInt(q) * BigInt(qinv)) & 0xffffn, 1n, `q * qinv must equal 1 mod 2^16`);
  const zetas = new Int32Array(1024);
  const zetasMont = new Int16Array(1024);
  for (let i = 0; i < 1024; i++) {
    const z = Number(rn ** BigInt(bitRev10(i)) % qn);
    zetas[i] = z;
    zetasMont[i] = cmod(z * 65536, q);
  }
  assert.equal(zetas[0], 1);
  // Check N=512 prefix property: bitRev10(i) = 2 * bitRev9(i) for i < 512.
  const root512 = (rn * rn) % qn;
  assert.equal(root512 ** 512n % qn, qn - 1n, `root^2 must be primitive 1024th root mod ${q}`);
  for (let i = 0; i < 512; i++) {
    let brv9 = 0;
    for (let b = 0, x = i; b < 9; b++, x >>= 1) brv9 = (brv9 << 1) | (x & 1);
    assert.equal(zetas[i], Number(root512 ** BigInt(brv9) % qn));
  }
  return { zetas, zetasMont };
}

function refNTT(aIn, n, q, zetas) {
  const a = aIn.slice();
  const mod = (x) => ((x % q) + q) % q;
  let k = 0;
  for (let len = n >> 1; len >= 1; len >>= 1) {
    for (let start = 0; start < n; start += len << 1) {
      const z = zetas[++k];
      for (let j = start; j < start + len; j++) {
        const t = mod(z * a[j + len]);
        const aj = a[j];
        a[j] = mod(aj + t);
        a[j + len] = mod(aj - t);
      }
    }
  }
  return a;
}

function refINTT(aIn, n, q, zetas, scale) {
  const a = aIn.slice();
  const mod = (x) => ((x % q) + q) % q;
  let k = n - 1;
  for (let len = 1; len < n; len <<= 1) {
    for (let start = 0; start < n; start += len << 1) {
      const z = zetas[k--];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        a[j] = mod(t + a[j + len]);
        a[j + len] = mod(z * (a[j + len] - t));
      }
    }
  }
  for (let i = 0; i < n; i++) a[i] = mod(scale * a[i]);
  return a;
}

function verifyBarrett() {
  const modQ = (x) => ((x % Q) + Q) % Q;
  let firstInexact = Infinity;
  for (let v = -300000; v <= 300000; v++) {
    const q = (Math.imul(v, BARRETT_Q) + 33554432) >> 26;
    const r = (v - Math.imul(q, Q)) | 0;
    assert.ok(Math.abs(r) <= Q_HALF + 32, `Barrett Q range failed at v=${v}: r=${r}`);
    if (r !== cmod(v, Q)) firstInexact = Math.min(firstInexact, Math.abs(v));
    assert.equal(modQ(r), modQ(v), `Barrett Q mod failed at v=${v}`);
    // Canonicalizer into [0, Q)
    let c = r + ((r >> 31) & Q);
    c -= Q & ~((c - Q) >> 31);
    assert.equal(c, modQ(v), `Canonicalizer Q failed at v=${v}: c=${c}`);
  }
  assert.equal(firstInexact - 1, BARRETT_Q_EXACT, 'Barrett Q exact-centering range changed');
  const modC = (x) => ((x % CHECK_Q) + CHECK_Q) % CHECK_Q;
  for (let v = -250000; v <= 250000; v++) {
    const q = (Math.imul(v, BARRETT_CHECK) + 33554432) >> 26;
    const r = (v - Math.imul(q, CHECK_Q)) | 0;
    assert.ok(Math.abs(r) <= CHECK_Q_HALF + 32, `Barrett CHECK_Q range failed at v=${v}: r=${r}`);
    assert.equal(modC(r), modC(v), `Barrett CHECK_Q mod failed at v=${v}`);
  }
}

function generateNTT() {
  verifyBarrett();
  const mainT = deriveTables(Q, ROOT, QINV);
  const chkT = deriveTables(CHECK_Q, CHECK_ROOT, CHECK_QINV);

  const fwdLines = [
    '// prettier-ignore',
    'function nttForward(a: Int32Array, n: number): void {',
    '  const zetas = NTT_TABLES.zetasMont;',
    '  let k = 0;',
    '  let len = n >> 1;',
    '  for (; len >= 2; len >>= 2) {',
    '    const half = len >> 1, step = len << 1;',
    '    for (let start = 0; start < n; start += step) {',
    '      const z0 = zetas[++k], k1 = k << 1;',
    '      const z1 = zetas[k1], z2 = zetas[k1 + 1];',
    '      for (let j = start, end = start + half; j < end; j++) {',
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
    '    k += n / len;',
    '  }',
    '  if (len === 1) {',
    '    for (let start = 0; start < n; start += 2) {',
    '      const z = zetas[++k];',
    '      const x0 = a[start], x1 = a[start + 1], p0 = Math.imul(x1, z);',
    '      const t0 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;',
    '      a[start] = (x0 + t0) | 0; a[start + 1] = (x0 - t0) | 0;',
    '    }',
    '  }',
    '}',
  ];

  const invLines = [
    '// prettier-ignore',
    'function nttInverse(a: Int32Array, n: number, scaleMont: number, z1ScaleMont: number): void {',
    '  const zetas = NTT_TABLES.zetasMont;',
    '  let len = 1;',
    '  if (n === 512) {',
    '    let k = 511;',
    '    for (let start = 0; start < 512; start += 2) {',
    '      const z = zetas[k--];',
    '      const x0 = a[start], x1 = a[start + 1], d0 = (x1 - x0) | 0, p0 = Math.imul(d0, z);',
    '      a[start] = (x0 + x1) | 0;',
    '      a[start + 1] = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;',
    '    }',
    '    len = 2;',
    '  }',
    '  const qtr = n >> 2;',
    '  for (; len < qtr; len <<= 2) {',
    '    const dbl = len << 1, step = len << 2;',
    '    for (let start = 0, kp = (n / dbl) - 1; start < n; start += step, kp--) {',
    '      const kR = kp << 1, kL = kR + 1;',
    '      const zL = zetas[kL], zR = zetas[kR], zP = zetas[kp];',
    '      for (let j = start, end = start + len; j < end; j++) {',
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
    '    for (let i = 0; i < n; i++) {',
    '      const v = a[i];',
    '      a[i] = (v - Math.imul((Math.imul(v, BARRETT_Q) + 33554432) >> 26, Q)) | 0;',
    '    }',
    '  }',
    '  const half = n >> 1, zL = zetas[3], zR = zetas[2];',
    '  for (let j = 0; j < qtr; j++) {',
    '    const j1 = j + qtr, j2 = j + half, j3 = j2 + qtr;',
    '    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '    const y0 = (x0 + x1) | 0, d0 = (x1 - x0) | 0, p0 = Math.imul(d0, zL);',
    '    const y1 = (p0 - Math.imul((Math.imul(p0, QINV) << 16) >> 16, Q)) >> 16;',
    '    const y2 = (x2 + x3) | 0, d1 = (x3 - x2) | 0, p1 = Math.imul(d1, zR);',
    '    const y3 = (p1 - Math.imul((Math.imul(p1, QINV) << 16) >> 16, Q)) >> 16;',
    '    const s0 = (y0 + y2) | 0, pS0 = Math.imul(s0, scaleMont);',
    '    a[j] = (pS0 - Math.imul((Math.imul(pS0, QINV) << 16) >> 16, Q)) >> 16;',
    '    const d2 = (y2 - y0) | 0, pD2 = Math.imul(d2, z1ScaleMont);',
    '    a[j2] = (pD2 - Math.imul((Math.imul(pD2, QINV) << 16) >> 16, Q)) >> 16;',
    '    const s1 = (y1 + y3) | 0, pS1 = Math.imul(s1, scaleMont);',
    '    a[j1] = (pS1 - Math.imul((Math.imul(pS1, QINV) << 16) >> 16, Q)) >> 16;',
    '    const d3 = (y3 - y1) | 0, pD3 = Math.imul(d3, z1ScaleMont);',
    '    a[j3] = (pD3 - Math.imul((Math.imul(pD3, QINV) << 16) >> 16, Q)) >> 16;',
    '  }',
    '}',
  ];

  const chkLines = [
    '// prettier-ignore',
    'function checkNTTForward(a: Int32Array, n: number): void {',
    '  const zetas = NTT_TABLES.checkZetasMont;',
    '  let k = 0;',
    '  let len = n >> 1;',
    '  for (; len >= 2; len >>= 2) {',
    '    const half = len >> 1, step = len << 1;',
    '    for (let start = 0; start < n; start += step) {',
    '      const z0 = zetas[++k], k1 = k << 1;',
    '      const z1 = zetas[k1], z2 = zetas[k1 + 1];',
    '      for (let j = start, end = start + half; j < end; j++) {',
    '        const j1 = j + half, j2 = j + len, j3 = j2 + half;',
    '        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];',
    '        const p2 = Math.imul(x2, z0);',
    '        const t2 = (p2 - Math.imul((Math.imul(p2, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;',
    '        const p3 = Math.imul(x3, z0);',
    '        const t3 = (p3 - Math.imul((Math.imul(p3, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;',
    '        const y0 = (x0 + t2) | 0, y2 = (x0 - t2) | 0, y1 = (x1 + t3) | 0, y3 = (x1 - t3) | 0;',
    '        const q1 = Math.imul(y1, z1);',
    '        const u1 = (q1 - Math.imul((Math.imul(q1, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;',
    '        const q3 = Math.imul(y3, z2);',
    '        const u3 = (q3 - Math.imul((Math.imul(q3, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;',
    '        a[j] = (y0 + u1) | 0; a[j1] = (y0 - u1) | 0;',
    '        a[j2] = (y2 + u3) | 0; a[j3] = (y2 - u3) | 0;',
    '      }',
    '    }',
    '    k += n / len;',
    '    // Mid-pass Barrett for N=1024 only (N=512 visits 256, 64, 16, 4, 1 and stays within bounds).',
    '    if (len === 32) {',
    '      for (let i = 0; i < n; i++) {',
    '        const v = a[i];',
    '        a[i] = (v - Math.imul((Math.imul(v, BARRETT_CHECK) + 33554432) >> 26, CHECK_Q)) | 0;',
    '      }',
    '    }',
    '  }',
    '  if (len === 1) {',
    '    for (let start = 0; start < n; start += 2) {',
    '      const z = zetas[++k];',
    '      const x0 = a[start], x1 = a[start + 1], p0 = Math.imul(x1, z);',
    '      const t0 = (p0 - Math.imul((Math.imul(p0, CHECK_QINV) << 16) >> 16, CHECK_Q)) >> 16;',
    '      a[start] = (x0 + t0) | 0; a[start + 1] = (x0 - t0) | 0;',
    '    }',
    '  }',
    '  for (let i = 0; i < n; i++) {',
    '    const v = a[i];',
    '    a[i] = (v - Math.imul((Math.imul(v, BARRETT_CHECK) + 33554432) >> 26, CHECK_Q)) | 0;',
    '  }',
    '}',
  ];

  // Self-verify generated kernels against textbook reference NTT/INTT for both N=512 and N=1024!
  const stripTypes = (s) =>
    s
      .replace(/\(a: Int32Array, n: number\): void/g, '(a, n)')
      .replace(
        /\(a: Int32Array, n: number, scaleMont: number, z1ScaleMont: number\): void/g,
        '(a, n, scaleMont, z1ScaleMont)'
      )
      .replace(/^\/\/.*$/gm, '');
  const tables = { zetasMont: mainT.zetasMont, checkZetasMont: chkT.zetasMont };
  const genFwd = new Function(
    'NTT_TABLES',
    'Q',
    'QINV',
    `${stripTypes(fwdLines.join('\n'))}\nreturn nttForward;`
  )(tables, Q, QINV);
  const genInv = new Function(
    'NTT_TABLES',
    'Q',
    'QINV',
    'BARRETT_Q',
    `${stripTypes(invLines.join('\n'))}\nreturn nttInverse;`
  )(tables, Q, QINV, BARRETT_Q);
  const genChk = new Function(
    'NTT_TABLES',
    'CHECK_Q',
    'CHECK_QINV',
    'BARRETT_CHECK',
    `${stripTypes(chkLines.join('\n'))}\nreturn checkNTTForward;`
  )(tables, CHECK_Q, CHECK_QINV, BARRETT_CHECK);

  const modQ = (x) => ((x % Q) + Q) % Q;
  const modC = (x) => ((x % CHECK_Q) + CHECK_Q) % CHECK_Q;

  for (const n of [512, 1024]) {
    const F = Number(BigInt(n) ** BigInt(Q - 2) % BigInt(Q));
    const R = 65536 % Q;
    for (const [scaleLabel, mult] of [
      ['normal (F)', F],
      ['R-cancel (F*R)', (F * R) % Q],
    ]) {
      const scaleMont = cmod(mult * 65536, Q);
      const z1ScaleMont = cmod(mainT.zetas[1] * mult * 65536, Q);
      for (let t = 0; t < 16; t++) {
        const poly = new Int32Array(n);
        for (let i = 0; i < n; i++) {
          poly[i] =
            t === 0
              ? Q - 1
              : t === 1
                ? -(Q - 1)
                : t === 2
                  ? (i & 1 ? 1 : -1) * (Q - 1)
                  : ((i * 104729 + t * 7919) % (2 * Q - 1)) - (Q - 1);
        }
        if (scaleLabel === 'normal (F)') {
          const rFwd = refNTT(poly, n, Q, mainT.zetas);
          const gFwd = poly.slice();
          genFwd(gFwd, n);
          for (let i = 0; i < n; i++) {
            assert.equal(modQ(gFwd[i]), rFwd[i], `fwd mismatch n=${n} t=${t} i=${i}`);
          }
          // Check small-poly checkNTT
          const small = Int32Array.from(poly, (v) => (((v % 255) + 255) % 255) - 127);
          const rChk = refNTT(small, n, CHECK_Q, chkT.zetas);
          const gChk = small.slice();
          genChk(gChk, n);
          for (let i = 0; i < n; i++) {
            assert.equal(modC(gChk[i]), rChk[i], `chk mismatch n=${n} t=${t} i=${i}`);
            assert.ok(Math.abs(gChk[i]) <= CHECK_Q_HALF + 32, `chk range exceeded: ${gChk[i]}`);
          }
        }
        const rInv = refINTT(poly, n, Q, mainT.zetas, mult);
        const gInv = poly.slice();
        genInv(gInv, n, scaleMont, z1ScaleMont);
        for (let i = 0; i < n; i++) {
          assert.equal(modQ(gInv[i]), rInv[i], `inv (${scaleLabel}) mismatch n=${n} t=${t} i=${i}`);
        }
      }
    }
  }

  // Static interval analysis + concrete int32 wrap-around verification.
  const instrument = (lines, qName, qinvName, barrettName) => {
    const montRe = new RegExp(
      `\\((\\w+) - Math\\.imul\\(\\(Math\\.imul\\(\\1, ${qinvName}\\) << 16\\) >> 16, ${qName}\\)\\) >> 16`,
      'g'
    );
    const barrRe = new RegExp(
      `\\((\\w+) - Math\\.imul\\(\\(Math\\.imul\\(\\1, ${barrettName}\\) \\+ 33554432\\) >> 26, ${qName}\\)\\) \\| 0`,
      'g'
    );
    const src = stripTypes(lines.join('\n'))
      .replace(montRe, 'MONT($1)')
      .replace(barrRe, 'BARR($1)')
      .replace(/Math\.imul\((\w+), (\w+)\)/g, 'MUL($1, $2)')
      .replace(/\((\w+) \+ (\w+)\) \| 0/g, 'SUM($1, $2)')
      .replace(/\((\w+) - (\w+)\) \| 0/g, 'SUM($1, -$2)');
    assert.ok(!/Math\.imul|\| 0|>> 16|>> 26/.test(src), `instrumentation missed an op in:\n${src}`);
    return src;
  };

  const INT32 = 2 ** 31;
  const analyze = (lines, name, q, qName, qinvName, barrettName, n, inMax, extraArgs = []) => {
    const qHalf = (q - 1) >> 1;
    let peakSum = inMax;
    let peakProd = 0;
    let peakSub = 0;
    let peakBarrIn = 0;
    const fn = new Function(
      'NTT_TABLES',
      qName,
      qinvName,
      barrettName,
      'MUL',
      'MONT',
      'BARR',
      'SUM',
      `${instrument(lines, qName, qinvName, barrettName)}\nreturn ${name};`
    )(
      tables,
      q,
      q === Q ? QINV : CHECK_QINV,
      q === Q ? BARRETT_Q : BARRETT_CHECK,
      (x, z) => {
        const p = Math.abs(x) * Math.abs(z);
        peakProd = Math.max(peakProd, p);
        return p;
      },
      (p) => {
        const sub = p + 32768 * q;
        peakSub = Math.max(peakSub, sub);
        return Math.floor(sub / 65536);
      },
      (v) => {
        const av = Math.abs(v);
        peakBarrIn = Math.max(peakBarrIn, av);
        assert.ok(
          av <= (q === Q ? 300000 : 250000),
          `${name}: Barrett input ${av} exceeds proven range`
        );
        return qHalf + 32;
      },
      (a, b) => {
        const s = Math.abs(a) + Math.abs(b);
        peakSum = Math.max(peakSum, s);
        return s;
      }
    );
    const a = new Float64Array(n).fill(inMax);
    fn(a, n, ...extraArgs);
    return { peakSum, peakProd, peakSub, peakBarrIn, out: Math.max(...a) };
  };

  for (const n of [512, 1024]) {
    const fwd = analyze(fwdLines, 'nttForward', Q, 'Q', 'QINV', 'BARRETT_Q', n, Q - 1);
    assert.ok(fwd.peakSum < INT32, `nttForward(${n}): sum ${fwd.peakSum} >= 2^31`);
    assert.ok(fwd.peakProd < INT32, `nttForward(${n}): product ${fwd.peakProd} >= 2^31`);
    assert.ok(fwd.peakSub < INT32, `nttForward(${n}): mont sub ${fwd.peakSub} >= 2^31`);
    assert.ok(fwd.out < 130000, `nttForward(${n}): output ${fwd.out} >= 130000`);

    // Prove nttInverse for inputs up to |a| <= 20000 (covers Mont16 mul outputs and [0, Q) inputs)
    // and worst-case |scaleMont|, |z1ScaleMont| <= Q_HALF.
    const inv = analyze(invLines, 'nttInverse', Q, 'Q', 'QINV', 'BARRETT_Q', n, 20000, [
      Q_HALF,
      Q_HALF,
    ]);
    assert.ok(inv.peakSum < INT32, `nttInverse(${n}): sum ${inv.peakSum} >= 2^31`);
    assert.ok(inv.peakProd < INT32, `nttInverse(${n}): product ${inv.peakProd} >= 2^31`);
    assert.ok(inv.peakSub < INT32, `nttInverse(${n}): mont sub ${inv.peakSub} >= 2^31`);
    assert.ok(inv.out < 12000, `nttInverse(${n}): output ${inv.out} >= 12000`);

    // verifyRaw(): s1 = nttInverse(mont16Q(nttForward(s2) * barrettQ(nttForward(h)))), then the
    // norm uses barrettQ(s1[i] - c[i]) with c[i] in [0, Q). Prove the pointwise product fits
    // int32, its Montgomery reduction is a covered nttInverse input, and the final Barrett input
    // stays inside the exact-centering range, so the norm sees residues in [-Q_HALF, Q_HALF].
    const mulMax = fwd.out * (Q_HALF + 32);
    assert.ok(mulMax < INT32, `verifyRaw(${n}): pointwise product ${mulMax} >= 2^31`);
    const invIn = Math.floor((mulMax + 32768 * Q) / 65536);
    assert.ok(invIn <= 20000, `verifyRaw(${n}): nttInverse input ${invIn} > 20000`);
    assert.ok(
      inv.out + Q - 1 <= BARRETT_Q_EXACT,
      `verifyRaw(${n}): Barrett input ${inv.out + Q - 1} leaves the exact-centering range`
    );

    // Prove checkNTTForward for SPoly inputs |a| <= 127.
    const chk = analyze(
      chkLines,
      'checkNTTForward',
      CHECK_Q,
      'CHECK_Q',
      'CHECK_QINV',
      'BARRETT_CHECK',
      n,
      127
    );
    assert.ok(chk.peakSum < INT32, `checkNTTForward(${n}): sum ${chk.peakSum} >= 2^31`);
    assert.ok(chk.peakProd < INT32, `checkNTTForward(${n}): product ${chk.peakProd} >= 2^31`);
    assert.ok(chk.peakSub < INT32, `checkNTTForward(${n}): mont sub ${chk.peakSub} >= 2^31`);
    assert.ok(
      chk.out <= CHECK_Q_HALF + 32,
      `checkNTTForward(${n}): output ${chk.out} > ${CHECK_Q_HALF + 32}`
    );
  }

  return [
    NTT_START,
    '// Generated by test/misc/unrolled-falcon.js from Falcon NTT schedules. Do not edit by hand.',
    ...fwdLines,
    '',
    ...invLines,
    '',
    ...chkLines,
    NTT_END,
  ].join('\n');
}

function replaceBlock(src, startMarker, endMarker, replacement) {
  const s = src.indexOf(startMarker);
  const e = src.indexOf(endMarker);
  if (s === -1 || e === -1 || e < s) throw new Error(`Missing markers: ${startMarker}`);
  return src.slice(0, s) + replacement + src.slice(e + endMarker.length);
}

const block = generateNTT();
const mode = process.argv[2];
if (mode === '--write') {
  const src = readFileSync(SRC_URL, 'utf8');
  const next = replaceBlock(src, NTT_START, NTT_END, block);
  writeFileSync(SRC_URL, next, 'utf8');
  console.log('Wrote Falcon NTT block to src/falcon.ts');
} else if (mode === '--check') {
  const src = readFileSync(SRC_URL, 'utf8');
  const expected = replaceBlock(src, NTT_START, NTT_END, block);
  assert.equal(src, expected, 'src/falcon.ts generated NTT block is out of sync; run --write');
  console.log('Falcon NTT generator check passed.');
} else {
  console.log('Falcon NTT self-verification and interval proofs passed!');
}
