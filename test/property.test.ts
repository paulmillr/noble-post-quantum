import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { shake256, shake256_64 } from '@noble/hashes/sha3.js';
import * as fc from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepStrictEqual as notEql, ok, throws } from 'node:assert';
import { Buffer } from 'node:buffer';
import * as nodeCrypto from 'node:crypto';
import { falcon1024, falcon1024padded, falcon512, falcon512padded } from '../src/falcon.ts';
import { hqc1, hqc3, hqc5 } from '../src/hqc.ts';
import {
  combineSigners,
  ecSigner,
  expandSeedXof,
  KitchenSink_ml_kem768_x25519,
  ml_kem1024_p384,
  ml_kem768_p256,
  ml_kem768_x25519,
  QSF_ml_kem1024_p384,
  QSF_ml_kem768_p256,
} from '../src/hybrid.ts';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '../src/ml-dsa.ts';
import { ml_kem1024, ml_kem512, ml_kem768 } from '../src/ml-kem.ts';
import { slh_dsa_sha2_128f, slh_dsa_shake_128f } from '../src/slh-dsa.ts';
import * as wc from '../src/webcrypto.ts';

const CANARY_BEFORE = 0xa5;
const CANARY_AFTER = 0x5a;
const NON_CANONICAL_Q = [3329, 3330, 3331, 4095];
const ALGORAND_DET_MAGIC = new TextEncoder().encode('FALCON_DET');

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function damagedMessage(msg: Uint8Array): Uint8Array {
  if (msg.length === 0) return Uint8Array.of(1);
  const out = msg.slice();
  out[0] ^= 1;
  return out;
}

type WrappedBytes = {
  view: Uint8Array;
  backing: Uint8Array;
  start: number;
  snapshot: Uint8Array;
};

function wrapBytes(bytes: Uint8Array, offset: number, asBuffer: boolean): WrappedBytes {
  const padBefore = 8 + (offset & 3);
  const backing = new Uint8Array(padBefore + bytes.length + 8);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.set(bytes, padBefore);
  backing.fill(CANARY_AFTER, padBefore + bytes.length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, bytes.length)
    : backing.subarray(padBefore, padBefore + bytes.length);
  return { view, backing, start: padBefore, snapshot: bytes.slice() };
}

function assertUnmodified(w: WrappedBytes, label: string) {
  for (let i = 0; i < w.start; i++) eql(w.backing[i], CANARY_BEFORE, `${label}: leading canary`);
  for (let i = 0; i < w.snapshot.length; i++)
    eql(w.backing[w.start + i], w.snapshot[i], `${label}: input mutated`);
  for (let i = w.start + w.snapshot.length; i < w.backing.length; i++)
    eql(w.backing[i], CANARY_AFTER, `${label}: trailing canary`);
}

function assertOwnedOutput(out: Uint8Array, inputs: WrappedBytes[], label: string) {
  ok(out instanceof Uint8Array, `${label}: expected Uint8Array`);
  eql(out.byteOffset, 0, `${label}: non-zero byteOffset`);
  eql(out.buffer.byteLength, out.byteLength, `${label}: oversized backing buffer`);
  for (const inp of inputs) ok(out.buffer !== inp.backing.buffer, `${label}: aliases input`);
}

function attempt<T>(fn: () => T): { ok: true; value: T } | { ok: false } {
  try {
    return { ok: true, value: fn() };
  } catch {
    return { ok: false };
  }
}

// withContext: also require sign() context support (Bun 1.4 has ML-DSA but rejects context).
function supportsNativeAkp(
  alg: string,
  seedLen: number,
  keygen: (s: Uint8Array) => any,
  withContext = false
): boolean {
  const nc = nodeCrypto as any;
  if (typeof nc.createPrivateKey !== 'function') return false;
  if (
    alg.startsWith('ML-KEM') &&
    (typeof nc.encapsulate !== 'function' || typeof nc.decapsulate !== 'function')
  )
    return false;
  try {
    const seed = new Uint8Array(seedLen).fill(7);
    const keys = keygen(seed);
    const priv = alg.startsWith('SLH-DSA') ? keys.secretKey : seed;
    const key = nc.createPrivateKey({
      format: 'jwk',
      key: { kty: 'AKP', alg, pub: b64(keys.publicKey), priv: b64(priv) },
    });
    if (withContext) nc.sign(null, Uint8Array.of(1), { key, context: Uint8Array.of(2) });
    return true;
  } catch {
    return false;
  }
}

function nativePrivate(alg: string, pub: Uint8Array, priv: Uint8Array) {
  return (nodeCrypto as any).createPrivateKey({
    format: 'jwk',
    key: { kty: 'AKP', alg, pub: b64(pub), priv: b64(priv) },
  });
}

function nativePublic(alg: string, pub: Uint8Array) {
  return (nodeCrypto as any).createPublicKey({
    format: 'jwk',
    key: { kty: 'AKP', alg, pub: b64(pub) },
  });
}

function writeMlKemCoeffPair(out: Uint8Array, offset: number, c0: number, c1: number) {
  out[offset] = c0 & 0xff;
  out[offset + 1] = ((c0 >>> 8) & 0x0f) | ((c1 & 0x0f) << 4);
  out[offset + 2] = (c1 >>> 4) & 0xff;
}

describe('property', () => {
  it('ML-KEM: node:crypto differential, implicit rejection, prepare(), and raw modulus/sk corruption', () => {
    const specs = [
      { name: 'ML-KEM-512', impl: ml_kem512 },
      { name: 'ML-KEM-768', impl: ml_kem768 },
      { name: 'ML-KEM-1024', impl: ml_kem1024 },
    ] as const;
    const hasNative = supportsNativeAkp('ML-KEM-512', 64, (s) => ml_kem512.keygen(s));
    const nc = nodeCrypto as any;

    fc.assert(
      fc.property(
        fc.constantFrom(...specs),
        fc.bytes({ minLength: 64, maxLength: 64 }),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.constantFrom(...NON_CANONICAL_Q),
        fc.int({ min: 0, max: 2 }),
        fc.int({ min: 0, max: 3 }),
        fc.constantFrom(false, true),
        (spec, seed, coins, badQ, whichCoeff, offset, asBuffer) => {
          const seedW = wrapBytes(seed, offset, asBuffer);
          const coinsW = wrapBytes(coins, (offset + 1) & 3, !asBuffer);
          const keys = spec.impl.keygen(seedW.view);
          eql(spec.impl.getPublicKey(keys.secretKey), keys.publicKey, `${spec.name}: getPublicKey`);

          const enc = spec.impl.encapsulate(keys.publicKey, coinsW.view);
          const ss = spec.impl.decapsulate(enc.cipherText, keys.secretKey);
          eql(ss, enc.sharedSecret, `${spec.name}: round-trip`);
          assertOwnedOutput(enc.cipherText, [seedW, coinsW], `${spec.name}:ct`);
          assertOwnedOutput(enc.sharedSecret, [seedW, coinsW], `${spec.name}:ss`);
          assertOwnedOutput(ss, [seedW, coinsW], `${spec.name}:dec`);

          // Implicit rejection on damaged ciphertext
          const damagedCt = enc.cipherText.slice();
          damagedCt[0] ^= 1;
          const rej = spec.impl.decapsulate(damagedCt, keys.secretKey);
          notEql(rej, enc.sharedSecret, `${spec.name}: implicit rejection differs`);
          assertOwnedOutput(rej, [seedW, coinsW], `${spec.name}:rej`);

          // prepare() parity & clean() rejection
          const prep = spec.impl.prepare(keys.publicKey);
          eql(prep.publicKey, keys.publicKey);
          const pEnc = prep.encapsulate(coinsW.view);
          eql(pEnc.cipherText, enc.cipherText);
          eql(pEnc.sharedSecret, enc.sharedSecret);
          eql(prep.decapsulate(enc.cipherText, keys.secretKey), enc.sharedSecret);
          eql(prep.decapsulate(damagedCt, keys.secretKey), rej);
          prep.clean();
          throws(() => prep.encapsulate(coins));
          throws(() => prep.decapsulate(enc.cipherText, keys.secretKey));

          // Structure-aware non-canonical 12-bit coefficient >= 3329 in publicKey must be rejected
          const badPk = keys.publicKey.slice();
          const pairCount = Math.floor((badPk.length - 32) / 3);
          const pairOff = (coins[0] % pairCount) * 3;
          const c0 = badPk[pairOff] | ((badPk[pairOff + 1] & 0x0f) << 8);
          const c1 = (badPk[pairOff + 1] >>> 4) | (badPk[pairOff + 2] << 4);
          writeMlKemCoeffPair(
            badPk,
            pairOff,
            whichCoeff !== 1 ? badQ : c0,
            whichCoeff !== 0 ? badQ : c1
          );
          const nobleBadPk = attempt(() => spec.impl.encapsulate(badPk, coins));
          ok(!nobleBadPk.ok, `${spec.name}: non-canonical q=${badQ} must reject`);

          // Corrupted H(ek) inside secretKey must be rejected; corrupted z changes implicit rejection
          const badSkHash = keys.secretKey.slice();
          badSkHash[badSkHash.length - 64 + (coins[1] & 31)] ^= 1;
          throws(() => spec.impl.decapsulate(enc.cipherText, badSkHash), `${spec.name}: bad H(ek)`);
          const badSkZ = keys.secretKey.slice();
          badSkZ[badSkZ.length - 32 + (coins[2] & 31)] ^= 1;
          eql(spec.impl.decapsulate(enc.cipherText, badSkZ), enc.sharedSecret);
          notEql(spec.impl.decapsulate(damagedCt, badSkZ), rej);

          // Node 24+ native ML-KEM differential oracle
          if (hasNative) {
            const nKey = nativePrivate(spec.name, keys.publicKey, seed);
            eql(Uint8Array.from(nc.decapsulate(nKey, enc.cipherText)), enc.sharedSecret);
            eql(Uint8Array.from(nc.decapsulate(nKey, damagedCt)), rej);
            const nEnc = nc.encapsulate(nKey);
            eql(
              spec.impl.decapsulate(Uint8Array.from(nEnc.ciphertext), keys.secretKey),
              Uint8Array.from(nEnc.sharedKey)
            );
            const nodeBadPk = attempt(() => nc.encapsulate(nativePublic(spec.name, badPk)));
            eql(nobleBadPk.ok, nodeBadPk.ok, `${spec.name}: bad pk parity vs node:crypto`);
          }

          assertUnmodified(seedW, `${spec.name}:seed`);
          assertUnmodified(coinsW, `${spec.name}:coins`);
        }
      ),
      { numRuns: 15 }
    );
  });

  it('HQC: round-trip, implicit rejection, input immutability, and owned outputs', () => {
    const specs = [
      { name: 'HQC-1', impl: hqc1 },
      { name: 'HQC-3', impl: hqc3 },
      { name: 'HQC-5', impl: hqc5 },
    ] as const;

    fc.assert(
      fc.property(
        fc.constantFrom(...specs),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 48, maxLength: 48 }),
        fc.int({ min: 0, max: 3 }),
        fc.constantFrom(false, true),
        (spec, seed, coinsSrc, offset, asBuffer) => {
          const coins = coinsSrc.subarray(0, spec.impl.lengths.msgRand!);
          const seedW = wrapBytes(seed, offset, asBuffer);
          const coinsW = wrapBytes(coins, (offset + 1) & 3, !asBuffer);
          const keys = spec.impl.keygen(seedW.view);
          assertOwnedOutput(keys.publicKey, [seedW, coinsW], `${spec.name}:pk`);
          assertOwnedOutput(keys.secretKey, [seedW, coinsW], `${spec.name}:sk`);
          eql(spec.impl.getPublicKey(keys.secretKey), keys.publicKey, `${spec.name}: getPublicKey`);

          const enc = spec.impl.encapsulate(keys.publicKey, coinsW.view);
          const ss = spec.impl.decapsulate(enc.cipherText, keys.secretKey);
          eql(ss, enc.sharedSecret, `${spec.name}: round-trip`);
          assertOwnedOutput(enc.cipherText, [seedW, coinsW], `${spec.name}:ct`);
          assertOwnedOutput(enc.sharedSecret, [seedW, coinsW], `${spec.name}:ss`);
          assertOwnedOutput(ss, [seedW, coinsW], `${spec.name}:dec`);

          const damagedCt = enc.cipherText.slice();
          damagedCt[coins[0] % damagedCt.length] ^= 1 << (coins[1] & 7);
          const rej = spec.impl.decapsulate(damagedCt, keys.secretKey);
          notEql(rej, enc.sharedSecret, `${spec.name}: implicit rejection differs`);
          eql(spec.impl.decapsulate(damagedCt, keys.secretKey), rej, `${spec.name}: rej det`);
          assertOwnedOutput(rej, [seedW, coinsW], `${spec.name}:rej`);

          assertUnmodified(seedW, `${spec.name}:seed`);
          assertUnmodified(coinsW, `${spec.name}:coins`);
        }
      ),
      { numRuns: 9 }
    );
  });

  it('ML-DSA: node:crypto differential, externalMu, prehash separation, and structure-aware sig corruption', () => {
    const specs = [
      { name: 'ML-DSA-44', impl: ml_dsa44, cTilde: 32, k: 4, omega: 80 },
      { name: 'ML-DSA-65', impl: ml_dsa65, cTilde: 48, k: 6, omega: 55 },
      { name: 'ML-DSA-87', impl: ml_dsa87, cTilde: 64, k: 8, omega: 75 },
    ] as const;
    const hasNative = supportsNativeAkp('ML-DSA-44', 32, (s) => ml_dsa44.keygen(s));
    const hasNativeCtx = supportsNativeAkp('ML-DSA-44', 32, (s) => ml_dsa44.keygen(s), true);

    fc.assert(
      fc.property(
        fc.constantFrom(...specs),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 0, maxLength: 96 }),
        fc.bytes({ minLength: 0, maxLength: 64 }),
        fc.int({ min: 0, max: 5 }),
        fc.int({ min: 0, max: 3 }),
        (spec, seed, entropy, msg, context, mutMode, offset) => {
          const seedW = wrapBytes(seed, offset, false);
          const msgW = wrapBytes(msg, (offset + 1) & 3, true);
          const ctxW = wrapBytes(context, (offset + 2) & 3, false);
          const keys = spec.impl.keygen(seedW.view);
          eql(spec.impl.getPublicKey(keys.secretKey), keys.publicKey);

          // Deterministic reproducibility + verify
          const sigDet = spec.impl.sign(msgW.view, keys.secretKey, {
            context: ctxW.view,
            extraEntropy: false,
          });
          eql(
            spec.impl.sign(msgW.view, keys.secretKey, { context: ctxW.view, extraEntropy: false }),
            sigDet
          );
          ok(spec.impl.verify(sigDet, msgW.view, keys.publicKey, { context: ctxW.view }));
          ok(
            !spec.impl.verify(sigDet, damagedMessage(msg), keys.publicKey, { context: ctxW.view })
          );
          assertOwnedOutput(sigDet, [seedW, msgW, ctxW], `${spec.name}:sig`);

          // externalMu exact signature parity with standard sign()
          const tr = nodeCrypto
            .createHash('shake256', { outputLength: 64 })
            .update(keys.publicKey)
            .digest();
          const mu = Uint8Array.from(
            nodeCrypto
              .createHash('shake256', { outputLength: 64 })
              .update(tr)
              .update(Uint8Array.of(0, context.length))
              .update(context)
              .update(msg)
              .digest()
          );
          const sigMu = spec.impl.internal.sign(mu, keys.secretKey, {
            externalMu: true,
            extraEntropy: false,
          });
          eql(sigMu, sigDet, `${spec.name}: externalMu parity`);
          ok(spec.impl.internal.verify(sigMu, mu, keys.publicKey, { externalMu: true }));
          ok(
            !spec.impl.internal.verify(sigMu, damagedMessage(mu), keys.publicKey, {
              externalMu: true,
            })
          );

          // Prehash (HashML-DSA) domain separation
          const ph = spec.impl.prehash(sha512);
          const phSig = ph.sign(msg, keys.secretKey, { context, extraEntropy: entropy });
          ok(ph.verify(phSig, msg, keys.publicKey, { context }));
          ok(
            !spec.impl.verify(phSig, msg, keys.publicKey, { context }),
            `${spec.name}: prehash separation`
          );

          // Structure-aware raw signature corruption targeting cTilde, z norm boundary, and hint encoding h
          const badSig = sigDet.slice();
          const hStart = badSig.length - (spec.omega + spec.k);
          if (mutMode === 0) badSig[entropy[0] % spec.cTilde] ^= 1;
          else if (mutMode === 1)
            badSig[spec.cTilde + (entropy[1] % (hStart - spec.cTilde))] ^= 0x80;
          else if (mutMode === 2) {
            const pos = spec.cTilde + (entropy[2] % (hStart - spec.cTilde - 4));
            badSig.fill(0x7f, pos, pos + 4); // push z near gamma1 - beta
          } else if (mutMode === 3) {
            badSig[hStart + spec.omega] = 2;
            badSig[hStart + spec.omega + 1] = 1; // non-monotonic cumulative hint count
          } else if (mutMode === 4) {
            badSig[hStart] = 5;
            badSig[hStart + 1] = 5;
            if (badSig[hStart + spec.omega] < 2) badSig[hStart + spec.omega] = 2; // duplicate hint index
          } else {
            badSig[hStart + spec.omega - 1] ^= 1; // nonzero trailing hint padding
          }
          const nobleBad = spec.impl.verify(badSig, msg, keys.publicKey, { context });
          if (mutMode >= 3) eql(nobleBad, false, `${spec.name}: malformed hint encoding must fail`);

          // Node 24+ native ML-DSA differential oracle
          if (hasNative && (context.length === 0 || hasNativeCtx)) {
            const nKey = nativePrivate(spec.name, keys.publicKey, seed);
            const nPub = nativePublic(spec.name, keys.publicKey);
            const nOpts = context.length > 0 ? { key: nPub, context } : nPub;
            const nSignOpts = context.length > 0 ? { key: nKey, context } : nKey;
            ok(nodeCrypto.verify(null, msg, nOpts as any, sigDet), `${spec.name}: node verify`);
            const nSig = Uint8Array.from(nodeCrypto.sign(null, msg, nSignOpts as any));
            ok(
              spec.impl.verify(nSig, msg, keys.publicKey, { context }),
              `${spec.name}: noble verify node`
            );
            eql(
              nobleBad,
              nodeCrypto.verify(null, msg, nOpts as any, badSig),
              `${spec.name}: mutated sig parity vs node:crypto`
            );
          }

          assertUnmodified(seedW, `${spec.name}:seed`);
          assertUnmodified(msgW, `${spec.name}:msg`);
          assertUnmodified(ctxW, `${spec.name}:ctx`);
        }
      ),
      { numRuns: 10 }
    );
  });

  it('SLH-DSA: node:crypto differential, prehash separation, and R/FORS/HT signature corruption', () => {
    const specs = [
      { name: 'SLH-DSA-SHA2-128f', impl: slh_dsa_sha2_128f, n: 16 },
      { name: 'SLH-DSA-SHAKE-128f', impl: slh_dsa_shake_128f, n: 16 },
    ] as const;
    const hasNative = supportsNativeAkp('SLH-DSA-SHA2-128f', 48, (s) =>
      slh_dsa_sha2_128f.keygen(s)
    );
    const hasNativeCtx = supportsNativeAkp(
      'SLH-DSA-SHA2-128f',
      48,
      (s) => slh_dsa_sha2_128f.keygen(s),
      true
    );

    // Exercise the maximum context length in both directions for each hash family.
    if (hasNativeCtx) {
      const context = Uint8Array.from({ length: 255 }, (_, i) => i);
      const msg = Uint8Array.of(255);
      for (const { name, impl } of specs) {
        const { publicKey, secretKey } = impl.keygen(new Uint8Array(48));
        const priv = nativePrivate(name, publicKey, secretKey);
        const pub = nativePublic(name, publicKey);
        const sig = impl.sign(msg, secretKey, { context, extraEntropy: false });
        ok(nodeCrypto.verify(null, msg, { key: pub, context }, sig), `${name}: node verify`);
        const nSig = nodeCrypto.sign(null, msg, { key: priv, context });
        ok(impl.verify(nSig, msg, publicKey, { context }), `${name}: noble verify node`);
      }
    }

    fc.assert(
      fc.property(
        fc.constantFrom(...specs),
        fc.bytes({ minLength: 48, maxLength: 48 }),
        fc.bytes({ minLength: 0, maxLength: 48 }),
        fc.bytes({ minLength: 0, maxLength: 255 }),
        fc.int({ min: 0, max: 2 }),
        (spec, seed, msg, context, region) => {
          const keys = spec.impl.keygen(seed);
          eql(spec.impl.getPublicKey(keys.secretKey), keys.publicKey);
          const sig = spec.impl.sign(msg, keys.secretKey, { context, extraEntropy: false });
          ok(spec.impl.verify(sig, msg, keys.publicKey, { context }));
          ok(!spec.impl.verify(sig, damagedMessage(msg), keys.publicKey, { context }));

          // Prehash domain separation
          const ph = spec.impl.prehash(shake256_64);
          const phSig = ph.sign(msg, keys.secretKey, { context, extraEntropy: false });
          ok(ph.verify(phSig, msg, keys.publicKey, { context }));
          ok(!spec.impl.verify(phSig, msg, keys.publicKey, { context }));

          // Structure-aware R / FORS / Hypertree corruption
          const badSig = sig.slice();
          const forsEnd = spec.n + Math.floor(badSig.length / 3);
          if (region === 0)
            badSig[0] ^= 1; // R
          else if (region === 1)
            badSig[spec.n + 1] ^= 1; // FORS
          else badSig[forsEnd + 1] ^= 1; // Hypertree
          const nobleBad = spec.impl.verify(badSig, msg, keys.publicKey, { context });
          eql(nobleBad, false);

          if (hasNative && (context.length === 0 || hasNativeCtx)) {
            const nKey = nativePrivate(spec.name, keys.publicKey, keys.secretKey);
            const nPub = nativePublic(spec.name, keys.publicKey);
            const nOpts = context.length > 0 ? { key: nPub, context } : nPub;
            const nSignOpts = context.length > 0 ? { key: nKey, context } : nKey;
            ok(nodeCrypto.verify(null, msg, nOpts as any, sig), `${spec.name}: node verify`);
            const nSig = Uint8Array.from(nodeCrypto.sign(null, msg, nSignOpts as any));
            ok(
              spec.impl.verify(nSig, msg, keys.publicKey, { context }),
              `${spec.name}: noble verify node`
            );
            eql(nobleBad, nodeCrypto.verify(null, msg, nOpts as any, badSig));
          }
        }
      ),
      { numRuns: 4 }
    );
  });

  it('Falcon: deterministic/hedged reproducibility, raw wire corruption, and 5-site attached.open tampering', () => {
    const specs = [
      { name: 'falcon512', impl: falcon512, logn: 9, padded: false },
      { name: 'falcon512padded', impl: falcon512padded, logn: 9, padded: true },
      { name: 'falcon1024', impl: falcon1024, logn: 10, padded: false },
      { name: 'falcon1024padded', impl: falcon1024padded, logn: 10, padded: true },
    ] as const;

    fc.assert(
      fc.property(
        fc.constantFrom(...specs),
        fc.bytes({ minLength: 48, maxLength: 48 }),
        fc.bytes({ minLength: 48, maxLength: 48 }),
        fc.bytes({ minLength: 1, maxLength: 64 }),
        fc.int({ min: 0, max: 3 }),
        (spec, seed, extraEntropy, msg, mutMode) => {
          const keys = spec.impl.keygen(seed);
          eql(spec.impl.getPublicKey(keys.secretKey), keys.publicKey);

          // Deterministic reproducibility + Algorand deterministic salt header on unpadded Falcon
          const det1 = spec.impl.sign(msg, keys.secretKey, { extraEntropy: false });
          const det2 = spec.impl.sign(msg, keys.secretKey, { extraEntropy: false });
          eql(det1, det2, `${spec.name}: deterministic reproducibility`);
          ok(spec.impl.verify(det1, msg, keys.publicKey));
          if (!spec.padded) {
            const expectedSalt = new Uint8Array(40);
            expectedSalt[0] = 0;
            expectedSalt[1] = spec.logn;
            expectedSalt.set(ALGORAND_DET_MAGIC, 2);
            eql(det1.subarray(1, 41), expectedSalt, `${spec.name}: Algorand det salt header`);
          }

          // Hedged reproducibility + Buffer extraEntropy immutability
          const entW = wrapBytes(extraEntropy, 1, true);
          const hed1 = spec.impl.sign(msg, keys.secretKey, { extraEntropy: entW.view });
          const hed2 = spec.impl.sign(msg, keys.secretKey, { extraEntropy: entW.view });
          eql(hed1, hed2, `${spec.name}: hedged reproducibility`);
          ok(spec.impl.verify(hed1, msg, keys.publicKey));
          assertUnmodified(entW, `${spec.name}: extraEntropy Buffer immutability`);

          // Structure-aware raw publicKey (>=12289 14-bit coeff / header) & signature corruption
          const badPk = keys.publicKey.slice();
          if (mutMode === 0)
            badPk[0] = 0x00; // bad header
          else {
            badPk[1] = 0xff;
            badPk[2] = 0xff; // 14-bit coeff >= 12289
          }
          eql(spec.impl.verify(det1, msg, badPk), false, `${spec.name}: bad pk rejected`);

          const badSig = det1.slice();
          if (mutMode === 0)
            badSig[0] = 0x30 + (spec.logn ^ 1); // wrong logn/flags header
          else if (mutMode === 1)
            badSig[2] ^= 1; // 40-byte nonce
          else if (mutMode === 2)
            badSig[badSig.length - 1] ^= 1; // trailing padding / s2 tail
          else badSig[41] ^= 0x80; // compressed s2
          eql(
            spec.impl.verify(badSig, msg, keys.publicKey),
            false,
            `${spec.name}: bad sig rejected`
          );

          // 5-site attached.seal / attached.open tampering
          const sealed = spec.impl.attached.seal(msg, keys.secretKey, { extraEntropy: false });
          const opened = spec.impl.attached.open(sealed, keys.publicKey);
          eql(opened, msg, `${spec.name}: attached open round-trip`);
          assertOwnedOutput(opened, [], `${spec.name}: attached open owned`);
          for (const idx of [0, 2, 42, 42 + msg.length, sealed.length - 1]) {
            const tampered = sealed.slice();
            tampered[idx] ^= 1;
            throws(
              () => spec.impl.attached.open(tampered, keys.publicKey),
              `${spec.name}: attached tamper @${idx}`
            );
          }
        }
      ),
      { numRuns: 6 }
    );
  });

  it('Hybrid KEMs & Combined ML-DSA-44 + Ed25519: round-trip, tail corruption, and split native verify', () => {
    const hybridKems = [
      { name: 'ml_kem768_x25519', impl: ml_kem768_x25519 },
      { name: 'ml_kem768_p256', impl: ml_kem768_p256 },
      { name: 'ml_kem1024_p384', impl: ml_kem1024_p384 },
      { name: 'KitchenSink_ml_kem768_x25519', impl: KitchenSink_ml_kem768_x25519 },
      { name: 'QSF_ml_kem768_p256', impl: QSF_ml_kem768_p256 },
      { name: 'QSF_ml_kem1024_p384', impl: QSF_ml_kem1024_p384 },
    ] as const;

    fc.assert(
      fc.property(
        fc.constantFrom(...hybridKems),
        fc.bytes({ minLength: 96, maxLength: 96 }),
        fc.int({ min: 0, max: 2 }),
        (entry, seedSrc, tailMode) => {
          const seed = seedSrc.subarray(0, entry.impl.lengths.seed);
          const keys = entry.impl.keygen(seed);
          eql(entry.impl.getPublicKey(keys.secretKey), keys.publicKey);
          const enc = entry.impl.encapsulate(keys.publicKey);
          const dec = entry.impl.decapsulate(enc.cipherText, keys.secretKey);
          eql(dec, enc.sharedSecret, `${entry.name}: round-trip`);

          // Corrupt PQ prefix vs classical tail
          const badCt = enc.cipherText.slice();
          const tailStart = Math.max(0, badCt.length - 64);
          if (tailMode === 0)
            badCt[0] ^= 1; // PQ prefix
          else if (tailMode === 1)
            badCt[badCt.length - 1] ^= 1; // classical tail
          else badCt.fill(0xff, tailStart); // degenerate classical tail
          const res = attempt(() => entry.impl.decapsulate(badCt, keys.secretKey));
          if (res.ok)
            notEql(res.value, enc.sharedSecret, `${entry.name}: tampered ct must not match`);
        }
      ),
      { numRuns: 10 }
    );

    // Combined ML-DSA-44 + Ed25519 signer
    const combined = combineSigners(32, expandSeedXof(shake256), ml_dsa44, ecSigner(ed25519));
    const hasNativeDsa = supportsNativeAkp('ML-DSA-44', 32, (s) => ml_dsa44.keygen(s));
    fc.assert(
      fc.property(
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 0, maxLength: 64 }),
        (seed, msg) => {
          const keys = combined.keygen(seed);
          eql(combined.getPublicKey(keys.secretKey), keys.publicKey);
          const sig = combined.sign(msg, keys.secretKey);
          ok(combined.verify(sig, msg, keys.publicKey));
          ok(!combined.verify(sig, damagedMessage(msg), keys.publicKey));
          // Corrupt PQ prefix and classical Ed25519 tail independently
          const badPq = sig.slice();
          badPq[0] ^= 1;
          ok(!combined.verify(badPq, msg, keys.publicKey));
          const badEd = sig.slice();
          badEd[badEd.length - 1] ^= 1;
          ok(!combined.verify(badEd, msg, keys.publicKey));

          if (hasNativeDsa) {
            const dsaPkLen = ml_dsa44.lengths.publicKey;
            const dsaSigLen = ml_dsa44.lengths.signature;
            const dsaPub = nativePublic('ML-DSA-44', keys.publicKey.subarray(0, dsaPkLen));
            const edPub = nodeCrypto.createPublicKey({
              format: 'jwk',
              key: { kty: 'OKP', crv: 'Ed25519', x: b64(keys.publicKey.subarray(dsaPkLen)) },
            });
            ok(nodeCrypto.verify(null, msg, dsaPub, sig.subarray(0, dsaSigLen)));
            ok(nodeCrypto.verify(null, msg, edPub, sig.subarray(dsaSigLen)));
          }
        }
      ),
      { numRuns: 6 }
    );
  });

  it('WebCrypto KEM interop (when supported by runtime)', async () => {
    const entries = [
      { name: 'ml_kem512', pure: ml_kem512, web: wc.ml_kem512 },
      { name: 'ml_kem768', pure: ml_kem768, web: wc.ml_kem768 },
      { name: 'ml_kem1024', pure: ml_kem1024, web: wc.ml_kem1024 },
      { name: 'ml_kem768_x25519', pure: ml_kem768_x25519, web: wc.ml_kem768_x25519 },
    ];
    const supported = [];
    for (const e of entries) {
      if (await e.web.isSupported()) supported.push(e);
    }
    if (supported.length === 0) return;

    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom(...supported),
        fc.bytes({ minLength: 64, maxLength: 64 }),
        async (entry, seedSrc) => {
          const seed = seedSrc.subarray(0, entry.pure.lengths.seed);
          const keys = entry.pure.keygen(seed);
          const wcKeys = await entry.web.keygen(seed);
          eql(wcKeys.publicKey, keys.publicKey);
          eql(await entry.web.getPublicKey(wcKeys.secretKey), keys.publicKey);
          const jsEnc = entry.pure.encapsulate(keys.publicKey);
          eql(await entry.web.decapsulate(jsEnc.cipherText, wcKeys.secretKey), jsEnc.sharedSecret);
          const wcEnc = await entry.web.encapsulate(keys.publicKey);
          eql(entry.pure.decapsulate(wcEnc.cipherText, keys.secretKey), wcEnc.sharedSecret);
        }
      ),
      { numRuns: 6 }
    );
  });
});

should.runWhen(import.meta.url);
