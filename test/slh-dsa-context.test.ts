/**
 * SLH-DSA context string boundary tests.
 *
 * test/vectors/slh-dsa-context.json holds pure SLH-DSA signatures made by OpenSSL 3.5 (deterministic
 * signing) over one message with context strings of 0, 1, 32 and 255 bytes, for SLH-DSA-SHA2-128s
 * and SLH-DSA-SHAKE-128s. test/misc/slh-dsa-context-openssl.js regenerates the file and fails if
 * noble and OpenSSL ever disagree on a signature byte.
 *
 * FIPS 205 Algorithm 22 signs M' = 0x00 || len(ctx) || ctx || M. These tests check that
 * - noble signs the same bytes as OpenSSL and verifies them;
 * - every way of moving bytes between ctx and M, or of changing the length byte, is rejected;
 * - a 255 byte context is accepted and a 256 byte context throws.
 */
import { bytesToHex, concatBytes, hexToBytes as hexx } from '@noble/hashes/utils.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { readFileSync } from 'node:fs';
import { slh_dsa_sha2_128s, slh_dsa_shake_128s } from '../src/slh-dsa.ts';

const ALGS = {
  'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s,
  'SLH-DSA-SHAKE-128s': slh_dsa_shake_128s,
} as const;

type Vector = {
  params: keyof typeof ALGS;
  ctxLen: number;
  publicKey: string;
  secretKey: string;
  context: string;
  message: string;
  signature: string;
};
const file = JSON.parse(
  readFileSync(new URL('./vectors/slh-dsa-context.json', import.meta.url), 'utf8')
) as { vectors: Vector[] };
if (file.vectors.length !== 8) throw new Error('slh-dsa-context.json: expected 8 vectors');

describe('SLH-DSA context boundaries', () => {
  for (const v of file.vectors) {
    const alg = ALGS[v.params];
    const pk = hexx(v.publicKey);
    const sk = hexx(v.secretKey);
    const ctx = hexx(v.context);
    const msg = hexx(v.message);
    const sig = hexx(v.signature);
    const name = v.params + ' ctx ' + v.ctxLen;
    should(name + ': OpenSSL signature is reproduced and verifies', () => {
      eql(ctx.length, v.ctxLen);
      eql(alg.getPublicKey(sk), pk);
      eql(alg.sign(msg, sk, { context: ctx, extraEntropy: false }), sig);
      eql(alg.verify(sig, msg, pk, { context: ctx }), true);
    });
    should(name + ': moving bytes between ctx and message is rejected', () => {
      const bad: [string, Uint8Array, Uint8Array][] = [
        // 0x00 || len || ctx || M stays the same only if len(ctx) is unchanged
        [
          'length byte as the first message byte',
          concatBytes(Uint8Array.of(v.ctxLen), ctx, msg),
          new Uint8Array(),
        ],
        ['zero byte as the first message byte', concatBytes(Uint8Array.of(0), msg), ctx],
        [
          'message flipped',
          Uint8Array.from(msg, (b, i) => (i === msg.length - 1 ? b ^ 1 : b)),
          ctx,
        ],
      ];
      if (v.ctxLen > 0) {
        bad.push(
          ['context stripped', msg, new Uint8Array()],
          ['context moved into the message', concatBytes(ctx, msg), new Uint8Array()],
          ['context truncated', msg, ctx.subarray(0, -1)],
          [
            'last context byte moved to the message',
            concatBytes(ctx.subarray(-1), msg),
            ctx.subarray(0, -1),
          ],
          [
            'first context byte flipped',
            msg,
            Uint8Array.from(ctx, (b, i) => (i === 0 ? b ^ 1 : b)),
          ],
          [
            'last context byte flipped',
            msg,
            Uint8Array.from(ctx, (b, i) => (i === ctx.length - 1 ? b ^ 1 : b)),
          ]
        );
      }
      if (v.ctxLen < 255) {
        bad.push(
          ['context extended with a zero byte', msg, concatBytes(ctx, Uint8Array.of(0))],
          [
            'first message byte moved to the context',
            msg.subarray(1),
            concatBytes(ctx, msg.subarray(0, 1)),
          ]
        );
      }
      for (const [what, m, c] of bad) {
        eql(alg.verify(sig, m, pk, { context: c }), false, name + ': ' + what + ' must not verify');
      }
    });
    should(name + ': wrong key and flipped signature bits are rejected', () => {
      const other = alg.keygen(new Uint8Array(48).fill(9)).publicKey;
      eql(alg.verify(sig, msg, other, { context: ctx }), false);
      for (const at of [0, 16, sig.length - 1]) {
        const bad = sig.slice();
        bad[at] ^= 1;
        eql(alg.verify(bad, msg, pk, { context: ctx }), false, 'bit flip at ' + at);
      }
    });
  }
  for (const [params, alg] of Object.entries(ALGS)) {
    const v = file.vectors.find((x) => x.params === params && x.ctxLen === 255)!;
    const sk = hexx(v.secretKey);
    const pk = hexx(v.publicKey);
    should(params + ': a 256 byte context throws in sign and verify, 255 does not', () => {
      const tooLong = new Uint8Array(256);
      const msg = hexx(v.message);
      throws(() => alg.sign(msg, sk, { context: tooLong }), /context/);
      throws(() => alg.verify(hexx(v.signature), msg, pk, { context: tooLong }), /context/);
      eql(alg.verify(hexx(v.signature), msg, pk, { context: hexx(v.context) }), true);
    });
  }
});

should.runWhen(import.meta.url);
