/**
 * Compares the synchronous implementations with the async WebCrypto wrappers on the current
 * runtime. Wrappers whose algorithm the runtime does not implement are skipped.
 *
 * Usage:
 *   node benchmark/webcrypto.ts
 *   bun benchmark/webcrypto.ts
 *   deno --allow-env --allow-read benchmark/webcrypto.ts
 */
import bench, { section } from '@paulmillr/jsbt/benchmark.js';
import { ml_kem768_x25519 } from '../src/hybrid.ts';
import { ml_dsa65 } from '../src/ml-dsa.ts';
import { ml_kem768 } from '../src/ml-kem.ts';
import * as web from '../src/webcrypto.ts';

const msg = new TextEncoder().encode('noble-post-quantum webcrypto benchmark');

async function kem(title: string, noble: typeof ml_kem768, wrapper: typeof web.ml_kem768) {
  section(`${title} (noble)`);
  const n = noble.keygen();
  const nEnc = noble.encapsulate(n.publicKey);
  await bench('keygen', () => noble.keygen());
  await bench('encapsulate', () => noble.encapsulate(n.publicKey));
  await bench('decapsulate', () => noble.decapsulate(nEnc.cipherText, n.secretKey));
  if (!(await wrapper.isSupported())) {
    console.log(`${title} (webcrypto): not supported on this runtime, skipped`);
    return;
  }
  section(`${title} (webcrypto)`);
  const w = await wrapper.keygen();
  const wEnc = await wrapper.encapsulate(w.publicKey);
  await bench('keygen', () => wrapper.keygen());
  await bench('encapsulate', () => wrapper.encapsulate(w.publicKey));
  await bench('decapsulate', () => wrapper.decapsulate(wEnc.cipherText, w.secretKey));
}

async function signer(title: string, noble: typeof ml_dsa65, wrapper: typeof web.ml_dsa65) {
  section(`${title} (noble)`);
  const n = noble.keygen();
  const nSig = noble.sign(msg, n.secretKey);
  await bench('keygen', () => noble.keygen());
  await bench('sign', () => noble.sign(msg, n.secretKey));
  await bench('verify', () => noble.verify(nSig, msg, n.publicKey));
  if (!(await wrapper.isSupported())) {
    console.log(`${title} (webcrypto): not supported on this runtime, skipped`);
    return;
  }
  section(`${title} (webcrypto)`);
  const w = await wrapper.keygen();
  const wSig = await wrapper.sign(msg, w.secretKey);
  await bench('keygen', () => wrapper.keygen());
  await bench('sign', () => wrapper.sign(msg, w.secretKey));
  await bench('verify', () => wrapper.verify(wSig, msg, w.publicKey));
}

(async () => {
  await kem('ML-KEM-768', ml_kem768, web.ml_kem768);
  await kem('ML-KEM-768 + X25519', ml_kem768_x25519, web.ml_kem768_x25519);
  await signer('ML-DSA-65', ml_dsa65, web.ml_dsa65);
})();
