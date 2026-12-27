// Constructed edge and rare test vectors from
// https://github.com/anthropics/crypto-notes/tree/main/notes/000003-fast-mlkem-mldsa/vectors
import { hexToBytes } from '@noble/hashes/utils.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '../src/ml-dsa.ts';
import { ml_kem1024, ml_kem512, ml_kem768 } from '../src/ml-kem.ts';

const DIR = join(dirname(fileURLToPath(import.meta.url)), 'vectors', 'edge');
const KEMS = { '512': ml_kem512, '768': ml_kem768, '1024': ml_kem1024 } as const;
const DSAS = { '44': ml_dsa44, '65': ml_dsa65, '87': ml_dsa87 } as const;

const parseHex = (s: string) => (s === '-' ? new Uint8Array(0) : hexToBytes(s));
const readCases = (name: string) =>
  readFileSync(join(DIR, name), 'utf8')
    .trim()
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => line.split(' '));

describe('edge vectors', () => {
  it('ML-KEM edge vectors', () => {
    const cases = readCases('edge_kem.txt');
    eql(cases.length > 0, true);
    for (const f of cases) {
      const [op, set, okStr] = f;
      const kem = KEMS[set as keyof typeof KEMS];
      const ok = okStr === '1';
      if (op === 'kem-decaps') {
        const [, , , dk, ct, K] = f;
        eql(ok, true);
        eql(kem.decapsulate(parseHex(ct), parseHex(dk)), parseHex(K));
      } else if (op === 'kem-check-ek') {
        const ek = parseHex(f[3]);
        if (ok) {
          kem.encapsulate(ek);
        } else {
          throws(() => kem.encapsulate(ek));
        }
      } else if (op === 'kem-check-dk') {
        const dk = parseHex(f[3]);
        eql(ok, false);
        const ct = new Uint8Array(kem.lengths.cipherText);
        throws(() => kem.decapsulate(ct, dk));
      } else {
        throw new Error(`unknown edge_kem op: ${op}`);
      }
    }
  });

  it('ML-DSA edge vectors', () => {
    const cases = readCases('edge_dsa.txt');
    eql(cases.length > 0, true);
    for (const f of cases) {
      const [op, set, okStr] = f;
      const dsa = DSAS[set as keyof typeof DSAS];
      const ok = okStr === '1';
      if (op === 'dsa-verify') {
        const [, , , pk, form, msg, ctx, sig] = f;
        const pkB = parseHex(pk);
        const msgB = parseHex(msg);
        const ctxB = parseHex(ctx);
        const sigB = parseHex(sig);
        const res =
          form === 'pure'
            ? dsa.verify(sigB, msgB, pkB, { context: ctxB })
            : form === 'inner'
              ? dsa.internal.verify(sigB, msgB, pkB)
              : dsa.internal.verify(sigB, msgB, pkB, { externalMu: true });
        eql(res, ok, `dsa-verify ${set} ${form}`);
      } else if (op === 'dsa-sign') {
        const [, , , mode, key, , form, msg, ctx, rnd] = f;
        eql(ok, false);
        const sk = mode === 'seed' ? dsa.keygen(parseHex(key)).secretKey : parseHex(key);
        const msgB = parseHex(msg);
        const ctxB = parseHex(ctx);
        const rndB = parseHex(rnd);
        const sign = () =>
          form === 'pure'
            ? dsa.sign(msgB, sk, { context: ctxB, extraEntropy: rndB })
            : form === 'inner'
              ? dsa.internal.sign(msgB, sk, { extraEntropy: rndB })
              : dsa.internal.sign(msgB, sk, { externalMu: true, extraEntropy: rndB });
        throws(sign, `dsa-sign ${set} ${form} should throw`);
      } else {
        throw new Error(`unknown edge_dsa op: ${op}`);
      }
    }
  });

  it('ML-DSA rare vectors (3rd SHAKE256 block & exact omega/omega+1 hints)', () => {
    const cases = readCases('rare_dsa.txt');
    eql(cases.length > 0, true);
    for (const f of cases) {
      const [op, set] = f;
      const dsa = DSAS[set as keyof typeof DSAS];
      if (op === 'dsa-keygen') {
        const [, , seed, pk, sk] = f;
        const keys = dsa.keygen(parseHex(seed));
        eql(keys.publicKey, parseHex(pk), `dsa-keygen ${set} pk`);
        eql(keys.secretKey, parseHex(sk), `dsa-keygen ${set} sk`);
      } else if (op === 'dsa-sign') {
        const [, , okStr, mode, key, , form, msg, ctx, rnd, sig] = f;
        eql(okStr, '1');
        const sk = mode === 'seed' ? dsa.keygen(parseHex(key)).secretKey : parseHex(key);
        const msgB = parseHex(msg);
        const ctxB = parseHex(ctx);
        const rndB = parseHex(rnd);
        const got =
          form === 'pure'
            ? dsa.sign(msgB, sk, { context: ctxB, extraEntropy: rndB })
            : form === 'inner'
              ? dsa.internal.sign(msgB, sk, { extraEntropy: rndB })
              : dsa.internal.sign(msgB, sk, { externalMu: true, extraEntropy: rndB });
        eql(got, parseHex(sig), `dsa-sign ${set} ${form}`);
      } else {
        throw new Error(`unknown rare_dsa op: ${op}`);
      }
    }
  });
});

should.runWhen(import.meta.url);
