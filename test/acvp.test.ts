import { concatBytes, hexToBytes as hexx } from '@noble/hashes/utils.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, ok, throws } from 'node:assert';
import { ml_kem768_x25519 as xwing } from '../src/hybrid.ts';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '../src/ml-dsa.ts';
import { ml_kem1024, ml_kem512, ml_kem768 } from '../src/ml-kem.ts';
import {
  experimental,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
} from '../src/slh-dsa.ts';
import { equalBytes } from '../src/utils.ts';

import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import {
  sha3_224,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128_32,
  shake256_64,
} from '@noble/hashes/sha3.js';
import { jsonGZ, jsonGZGroups } from './util.ts';

const ignoreSlowTests = !['1', 'true'].includes(process.env.SLOW_TESTS);
const runDraftGeneration = ['1', 'true'].includes(process.env.SP800_230_TESTS);

function checkStrength(hash) {
  return (hash.outputLen * 8) / 2;
}

const HASHES = {
  'SHA2-256': sha256,
  'SHA2-384': sha384,
  'SHA2-512': sha512,
  'SHA2-224': sha224,
  'SHA2-512/224': sha512_224,
  'SHA2-512/256': sha512_256,
  'SHA3-224': sha3_224,
  'SHA3-256': sha3_256,
  'SHA3-384': sha3_384,
  'SHA3-512': sha3_512,
  'SHAKE-128': shake128_32,
  'SHAKE-256': shake256_64,
};

// TODO: use in other libraries? seems useful
// These tests are from 'https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files'
// We can generate even more tests from server, but it is already super slow.
const acvpFile = (name, fname, gzipped = true) => {
  // This upstream directory uses a capital I; preserve the mirrored filename.
  if (name === 'SLH-DSA-keyGen-FIPS205-tr1' && fname === 'internalProjection')
    fname = 'InternalProjection';
  return `vectors/acvp-vectors/acvp/${name}/${fname}.json${gzipped ? '.gz' : ''}`;
};
const jsonACVP = (name, fname, gzipped = true) => jsonGZ(acvpFile(name, fname, gzipped));
const includeACVPTest = (is205, tid) => !(is205 && tid > 0 && ignoreSlowTests);
const caseKey = (gid, tid) => `${gid}:${tid}`;

function* groupTests(pTests, erTests, ipTests, is205) {
  for (let tid = 0; tid < pTests.length; tid++) {
    if (!includeACVPTest(is205, tid)) continue;
    yield { tid, p: pTests[tid], er: erTests[tid], ip: ipTests[tid] };
  }
}

async function* loadACVP(name, gzipped = true) {
  const promptGroups = jsonGZGroups(acvpFile(name, 'prompt', gzipped))[Symbol.asyncIterator]();
  const resultGroups = jsonGZGroups(acvpFile(name, 'expectedResults', gzipped))[
    Symbol.asyncIterator
  ]();
  const projectionGroups = jsonGZGroups(acvpFile(name, 'internalProjection', gzipped))[
    Symbol.asyncIterator
  ]();
  const is205 = name.includes('FIPS205');
  let gid = 0;
  try {
    while (true) {
      const prompt = await promptGroups.next();
      const expectedResult = await resultGroups.next();
      const internalProjection = await projectionGroups.next();
      eql(prompt.done, expectedResult.done);
      eql(prompt.done, internalProjection.done);
      if (prompt.done) {
        ok(gid > 0, `empty ACVP dataset: ${name}`);
        return;
      }
      const { tests: pTests, ...pInfo } = prompt.value;
      const { tests: erTests, ...erInfo } = expectedResult.value;
      const { tests: ipTests, ...ipInfo } = internalProjection.value;
      eql(pInfo.tgId, erInfo.tgId);
      eql(pInfo.tgId, ipInfo.tgId);
      eql(pTests.length, erTests.length);
      eql(pTests.length, ipTests.length);
      for (let tid = 0; tid < pTests.length; tid++) {
        eql(pTests[tid].tcId, erTests[tid].tcId);
        eql(pTests[tid].tcId, ipTests[tid].tcId);
      }
      // Draft verification is cheap enough to run every case, including negative vectors.
      const draftVerify = name.startsWith('SLH-DSA-sigVer-') && pInfo.parameterSet.endsWith('-24');
      yield {
        gid,
        info: { p: pInfo, er: erInfo, ip: ipInfo },
        tests: groupTests(pTests, erTests, ipTests, is205 && !draftVerify),
      };
      gid++;
    }
  } finally {
    await promptGroups.return?.();
    await resultGroups.return?.();
    await projectionGroups.return?.();
  }
}

function loadACVPPlan(name, includeGroup = (_group) => true) {
  const prompt = jsonACVP(name, 'prompt');
  const is205 = name.includes('FIPS205');
  const plan = [];
  for (let gid = 0; gid < prompt.testGroups.length; gid++) {
    if (!includeGroup(prompt.testGroups[gid])) continue;
    const tests = prompt.testGroups[gid].tests;
    for (let tid = 0; tid < tests.length; tid++) {
      if (!includeACVPTest(is205, tid)) continue;
      plan.push({ gid, tid });
    }
  }
  ok(plan.length > 0, `empty ACVP plan: ${name}`);
  return plan;
}

async function loadACVPCases(name, plan) {
  const needed = new Set(plan.map(({ gid, tid }) => caseKey(gid, tid)));
  const cases = new Map();
  for await (const g of loadACVP(name)) {
    for (const t of g.tests) {
      const key = caseKey(g.gid, t.tid);
      if (needed.has(key)) cases.set(key, { info: g.info, t });
    }
  }
  return cases;
}

describe('ACVP', () => {
  describe('ML-KEM', () => {
    const NAMES = { 'ML-KEM-512': ml_kem512, 'ML-KEM-768': ml_kem768, 'ML-KEM-1024': ml_kem1024 };
    it('keyGen', async () => {
      for await (const g of loadACVP('ML-KEM-keyGen-FIPS203')) {
        const mlkem = NAMES[g.info.p.parameterSet];
        for (const t of g.tests) {
          const { publicKey, secretKey } = mlkem.keygen(concatBytes(hexx(t.p.d), hexx(t.p.z)));
          eql(publicKey, hexx(t.er.ek));
          eql(secretKey, hexx(t.er.dk));
          eql(mlkem.getPublicKey(secretKey), publicKey);
        }
      }
    });
    for (const revision of ['FIPS203', 'FIPS203-tr1']) {
      it(`encapDecap ${revision}`, async () => {
        for await (const g of loadACVP(`ML-KEM-encapDecap-${revision}`)) {
          const mlkem = NAMES[g.info.p.parameterSet];
          for (const t of g.tests) {
            if (g.info.p.function === 'encapsulation') {
              const { cipherText, sharedSecret } = mlkem.encapsulate(hexx(t.p.ek), hexx(t.p.m));
              eql(cipherText, hexx(t.er.c));
              eql(sharedSecret, hexx(t.er.k));
            } else if (g.info.p.function === 'decapsulation') {
              const dk =
                g.info.p.keyFormat === 'seed'
                  ? mlkem.keygen(concatBytes(hexx(t.p.d), hexx(t.p.z))).secretKey
                  : hexx(t.p.dk);
              eql(dk, hexx(t.ip.dk));
              const c = hexx(t.p.c);
              const sharedSecret = mlkem.decapsulate(c, dk);
              eql(sharedSecret, hexx(t.er.k));
            } else if (g.info.p.function === 'encapsulationKeyCheck') {
              // NOTE: spec doesn't provide any functions for these check and explicitly returns pseudo-random if key is not valid/cipherText broken
              // so we try to emulate key checks using these functions.
              let passed;
              try {
                mlkem.encapsulate(hexx(t.p.ek), new Uint8Array(32));
                passed = true;
              } catch {
                passed = false;
              }
              eql(passed, t.er.testPassed);
            } else if (g.info.p.function === 'decapsulationKeyCheck') {
              const dk = hexx(t.ip.dk);
              const ek = hexx(t.ip.ek);
              eql(mlkem.getPublicKey(dk), ek);
              const c = mlkem.encapsulate(ek, new Uint8Array(32));
              let passed;
              try {
                const shared = mlkem.decapsulate(c.cipherText, dk); // mlkem returns pseudo-random garbage if not valid
                passed = equalBytes(shared, c.sharedSecret);
              } catch (e) {
                passed = false;
              }
              eql(passed, t.er.testPassed);
            } else throw new Error(`unknown ML-KEM function: ${g.info.p.function}`);
          }
        }
      });
    }
  });
  describe('ML-DSA', () => {
    const NAMES = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
    it('keyGen', async () => {
      for await (const g of loadACVP('ML-DSA-keyGen-FIPS204')) {
        const mldsa = NAMES[g.info.p.parameterSet];
        for (const t of g.tests) {
          const { publicKey, secretKey } = mldsa.keygen(hexx(t.p.seed));
          eql(publicKey, hexx(t.er.pk));
          eql(secretKey, hexx(t.er.sk));
          eql(mldsa.getPublicKey(secretKey), publicKey);
        }
      }
    });
    for (const revision of ['FIPS204', 'FIPS204-tr1']) {
      it(`sigGen ${revision}`, async () => {
        for await (const g of loadACVP(`ML-DSA-sigGen-${revision}`)) {
          const mldsa = NAMES[g.info.p.parameterSet];
          for (const t of g.tests) {
            const sk =
              g.info.p.keyFormat === 'seed' ? mldsa.keygen(hexx(t.p.seed)).secretKey : hexx(t.p.sk);
            eql(sk, hexx(t.ip.sk));
            const rnd = t.p.rnd ? hexx(t.p.rnd) : false;
            const opts = { extraEntropy: rnd, externalMu: g.info.p.externalMu };
            let sig;
            if (g.info.p.signatureInterface === 'internal') {
              if (g.info.p.externalMu) sig = mldsa.internal.sign(hexx(t.p.mu), sk, opts);
              else sig = mldsa.internal.sign(hexx(t.p.message), sk, opts);
            } else if (g.info.p.signatureInterface === 'external') {
              const ctx = t.p.context ? hexx(t.p.context) : undefined;
              const optsCtx = { ...opts, context: ctx };
              if (g.info.p.preHash === 'preHash') {
                const hash = HASHES[t.p.hashAlg];
                if (checkStrength(hash) < mldsa.securityLevel) {
                  throws(() => mldsa.prehash(hash));
                  continue;
                }
                sig = mldsa.prehash(hash).sign(hexx(t.p.message), sk, optsCtx);
              } else {
                sig = mldsa.sign(hexx(t.p.message), sk, optsCtx);
              }
            } else throw new Error('unknown signature interface');
            eql(sig, hexx(t.er.signature));
          }
        }
      });
    }
    it('sigVer', async () => {
      for await (const g of loadACVP('ML-DSA-sigVer-FIPS204')) {
        const mldsa = NAMES[g.info.p.parameterSet];
        for (const t of g.tests) {
          let valid;
          if (g.info.p.signatureInterface === 'internal') {
            if (g.info.p.externalMu) {
              valid = mldsa.internal.verify(hexx(t.p.signature), hexx(t.p.mu), hexx(t.p.pk), {
                externalMu: true,
              });
            } else {
              valid = mldsa.internal.verify(hexx(t.p.signature), hexx(t.p.message), hexx(t.p.pk));
            }
          } else if (g.info.p.signatureInterface === 'external') {
            const ctx = t.p.context ? hexx(t.p.context) : undefined;
            if (g.info.p.preHash === 'preHash') {
              const hash = HASHES[t.p.hashAlg];
              if (checkStrength(hash) < mldsa.securityLevel) {
                throws(() => mldsa.prehash(hash));
                continue;
              }
              valid = mldsa
                .prehash(hash)
                .verify(hexx(t.p.signature), hexx(t.p.message), hexx(t.p.pk), { context: ctx });
            } else {
              valid = mldsa.verify(hexx(t.p.signature), hexx(t.p.message), hexx(t.p.pk), {
                context: ctx,
              });
            }
          } else throw new Error('unknown signature interface');
          eql(valid, t.er.testPassed);
        }
      }
    });
  });
  describe('SLH-DSA', () => {
    const NAMES = {
      'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s,
      'SLH-DSA-SHA2-128f': slh_dsa_sha2_128f,
      'SLH-DSA-SHA2-192s': slh_dsa_sha2_192s,
      'SLH-DSA-SHA2-192f': slh_dsa_sha2_192f,
      'SLH-DSA-SHA2-256s': slh_dsa_sha2_256s,
      'SLH-DSA-SHA2-256f': slh_dsa_sha2_256f,
      'SLH-DSA-SHAKE-128s': slh_dsa_shake_128s,
      'SLH-DSA-SHAKE-128f': slh_dsa_shake_128f,
      'SLH-DSA-SHAKE-192s': slh_dsa_shake_192s,
      'SLH-DSA-SHAKE-192f': slh_dsa_shake_192f,
      'SLH-DSA-SHAKE-256s': slh_dsa_shake_256s,
      'SLH-DSA-SHAKE-256f': slh_dsa_shake_256f,
      'SLH-DSA-SHA2-128-24': experimental.slh_dsa_sha2_128_24,
      'SLH-DSA-SHA2-192-24': experimental.slh_dsa_sha2_192_24,
      'SLH-DSA-SHA2-256-24': experimental.slh_dsa_sha2_256_24,
      'SLH-DSA-SHAKE-128-24': experimental.slh_dsa_shake_128_24,
      'SLH-DSA-SHAKE-192-24': experimental.slh_dsa_shake_192_24,
      'SLH-DSA-SHAKE-256-24': experimental.slh_dsa_shake_256_24,
    };
    // A single SP 800-230 keyGen or sigGen case can take minutes, even in the fast suite.
    const includeGeneration = (group) => {
      ok(NAMES[group.parameterSet], `unknown SLH-DSA parameter set: ${group.parameterSet}`);
      return runDraftGeneration || !group.parameterSet.endsWith('-24');
    };
    for (const revision of ['FIPS205', 'FIPS205-tr1']) {
      describe(revision, () => {
        describe('keyGen', () => {
          const name = `SLH-DSA-keyGen-${revision}`;
          const plan = loadACVPPlan(name, includeGeneration);
          let cases;
          const getCases = () => (cases ||= loadACVPCases(name, plan));
          for (let i = 0; i < plan.length; i++) {
            const { gid, tid } = plan[i];
            it(`vector ${i + 1} of ${plan.length}`, async () => {
              const c = (await getCases()).get(caseKey(gid, tid));
              if (!c) throw new Error(`missing ${name} vector ${gid}:${tid}`);
              const { info, t } = c;
              const slhdsa = NAMES[info.p.parameterSet];
              const { publicKey, secretKey } = slhdsa.keygen(
                concatBytes(hexx(t.p.skSeed), hexx(t.p.skPrf), hexx(t.p.pkSeed))
              );
              eql(publicKey, hexx(t.er.pk));
              eql(secretKey, hexx(t.er.sk));
              eql(slhdsa.getPublicKey(secretKey), publicKey);
            });
          }
        });
        it('sigVer', async () => {
          for await (const g of loadACVP(`SLH-DSA-sigVer-${revision}`)) {
            const slhdsa = NAMES[g.info.p.parameterSet];
            ok(slhdsa, `unknown SLH-DSA parameter set: ${g.info.p.parameterSet}`);
            for (const t of g.tests) {
              if (g.info.p.signatureInterface === 'external' && g.info.p.preHash === 'preHash') {
                const hash = HASHES[t.p.hashAlg];
                if (checkStrength(hash) < slhdsa.securityLevel) {
                  throws(() => slhdsa.prehash(hash));
                  continue;
                }
              }
              let valid;
              // Wrong-length signatures throw. Other errors should fail the test.
              try {
                if (g.info.p.signatureInterface === 'internal') {
                  valid = slhdsa.internal.verify(
                    hexx(t.p.signature),
                    hexx(t.p.message),
                    hexx(t.p.pk)
                  );
                } else if (g.info.p.signatureInterface === 'external') {
                  const ctx = t.p.context ? hexx(t.p.context) : undefined;
                  if (g.info.p.preHash === 'preHash') {
                    const hash = HASHES[t.p.hashAlg];
                    valid = slhdsa
                      .prehash(hash)
                      .verify(hexx(t.p.signature), hexx(t.p.message), hexx(t.p.pk), {
                        context: ctx,
                      });
                  } else {
                    valid = slhdsa.verify(hexx(t.p.signature), hexx(t.p.message), hexx(t.p.pk), {
                      context: ctx,
                    });
                  }
                } else throw new Error('unknown signature interface');
              } catch (e) {
                if (
                  !(e instanceof RangeError) ||
                  t.p.signature.length === 2 * slhdsa.lengths.signature ||
                  !e.message.includes('"signature"')
                )
                  throw e;
                valid = false;
              }
              eql(valid, t.er.testPassed);
            }
          }
        });
        describe('sigGen', () => {
          const name = `SLH-DSA-sigGen-${revision}`;
          const plan = loadACVPPlan(name, includeGeneration);
          let cases;
          const getCases = () => (cases ||= loadACVPCases(name, plan));
          for (let i = 0; i < plan.length; i++) {
            const { gid, tid } = plan[i];
            it(`vector ${i + 1} of ${plan.length}`, async () => {
              const c = (await getCases()).get(caseKey(gid, tid));
              if (!c) throw new Error(`missing ${name} vector ${gid}:${tid}`);
              const { info, t } = c;
              const slhdsa = NAMES[info.p.parameterSet];
              const rnd = t.p.additionalRandomness ? hexx(t.p.additionalRandomness) : false;
              let sig;
              if (info.p.signatureInterface === 'internal') {
                sig = slhdsa.internal.sign(hexx(t.p.message), hexx(t.p.sk), { extraEntropy: rnd });
              } else if (info.p.signatureInterface === 'external') {
                const hash = HASHES[t.p.hashAlg];
                const ctx = t.p.context ? hexx(t.p.context) : undefined;
                const opts = { context: ctx, extraEntropy: rnd };
                if (info.p.preHash === 'preHash') {
                  if (checkStrength(hash) < slhdsa.securityLevel) {
                    throws(() => slhdsa.prehash(hash));
                  } else {
                    sig = slhdsa.prehash(hash).sign(hexx(t.p.message), hexx(t.p.sk), opts);
                  }
                } else {
                  sig = slhdsa.sign(hexx(t.p.message), hexx(t.p.sk), opts);
                }
              } else throw new Error('unknown signature interface');
              if (sig !== undefined) eql(sig, hexx(t.er.signature));
            });
          }
        });
      });
    }
  });
  describe('X-Wing', () => {
    it('keyGen', async () => {
      for await (const g of loadACVP('X-WING-keyGen-1.0')) {
        for (const t of g.tests) {
          const { publicKey, secretKey } = xwing.keygen(hexx(t.p.seed));
          eql(publicKey, hexx(t.er.pk));
          eql(secretKey, hexx(t.er.dk));
          eql(xwing.getPublicKey(secretKey), publicKey);
        }
      }
    });
    // At ACVP-Server 3adf0837732e, all 25 encapsulation cases and 10 of 15
    // decapsulation cases disagree with this implementation. Keep the inputs unchanged; the
    // independent X-Wing KATs in hybrid.test.ts remain enabled.
    it.skip('encapDecap (vector interoperability mismatch)', async () => {
      for await (const g of loadACVP('X-WING-encapDecap-1.0')) {
        for (const t of g.tests) {
          if (g.info.p.function === 'encapsulation') {
            const { cipherText, sharedSecret } = xwing.encapsulate(hexx(t.p.pk), hexx(t.p.eseed));
            eql(cipherText, hexx(t.er.ct));
            eql(sharedSecret, hexx(t.er.ss));
          } else if (g.info.p.function === 'decapsulation') {
            eql(xwing.decapsulate(hexx(t.p.ct), hexx(t.p.dk)), hexx(t.er.ss));
          } else throw new Error(`unknown X-Wing function: ${g.info.p.function}`);
        }
      }
    });
  });
});

it.runWhen(import.meta.url);
