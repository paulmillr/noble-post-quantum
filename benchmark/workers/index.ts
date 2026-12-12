/**
 * Benchmarks the synchronous implementations and the WebCrypto wrappers inside the Cloudflare
 * Workers runtime (workerd). Nothing here is part of the package; wrangler is not a dependency.
 *
 * Usage (from the repository root, no build step needed; wrangler bundles the TypeScript sources):
 *   npx wrangler dev -c benchmark/workers/wrangler.jsonc
 *   curl 'http://localhost:8787/?group=all'      # also: group=noble, group=webcrypto
 *
 * `wrangler dev` runs workerd on the local machine, so absolute numbers reflect local hardware;
 * `npx wrangler deploy -c benchmark/workers/wrangler.jsonc` measures real edge hardware instead.
 */
import { ml_kem768 } from '../../src/ml-kem.ts';
import { ml_dsa65 } from '../../src/ml-dsa.ts';
import { slh_dsa_sha2_128f } from '../../src/slh-dsa.ts';
import { falcon512 } from '../../src/falcon.ts';
import { ml_kem768_x25519 } from '../../src/hybrid.ts';
import * as web from '../../src/webcrypto.ts';

// Workers freeze Date.now()/performance.now() during CPU work (Spectre mitigation); the clock
// only advances across I/O. So: run a batch, yield to the scheduler, then read the clock.
const tick = () => (globalThis as any).scheduler?.wait?.(0) ?? new Promise((r) => setTimeout(r, 0));
const now = () => performance.now();

type Row = { name: string; iters: number; us: number };
async function measure(
  name: string,
  fn: () => unknown | Promise<unknown>,
  budgetMs = 250
): Promise<Row> {
  await fn();
  await tick(); // warm-up
  // Workers clocks are ms-granular: calibrate with doubling batches until a batch spans >= 40 ms.
  let n = 1,
    t0 = now(),
    elapsed = 0;
  for (;;) {
    for (let i = 0; i < n; i++) await fn();
    await tick();
    elapsed = now() - t0;
    if (elapsed >= 40 || n >= 20000) break;
    n *= 2;
    t0 = now();
  }
  const iters = Math.min(20000, Math.max(5, Math.round((budgetMs / Math.max(elapsed, 1)) * n)));
  t0 = now();
  for (let i = 0; i < iters; i++) await fn();
  await tick();
  const total = now() - t0;
  return { name, iters, us: (total / iters) * 1000 };
}

export async function run(group: string): Promise<Row[]> {
  const rows: Row[] = [];
  const msg = new Uint8Array(32).fill(7);
  if (group === 'noble' || group === 'all') {
    const kem = ml_kem768.keygen();
    const enc = ml_kem768.encapsulate(kem.publicKey);
    rows.push(await measure('noble ML-KEM-768 keygen', () => ml_kem768.keygen()));
    rows.push(
      await measure('noble ML-KEM-768 encapsulate', () => ml_kem768.encapsulate(kem.publicKey))
    );
    rows.push(
      await measure('noble ML-KEM-768 decapsulate', () =>
        ml_kem768.decapsulate(enc.cipherText, kem.secretKey)
      )
    );
    const xw = ml_kem768_x25519.keygen();
    const xenc = ml_kem768_x25519.encapsulate(xw.publicKey);
    rows.push(await measure('noble X-Wing keygen', () => ml_kem768_x25519.keygen()));
    rows.push(
      await measure('noble X-Wing encapsulate', () => ml_kem768_x25519.encapsulate(xw.publicKey))
    );
    rows.push(
      await measure('noble X-Wing decapsulate', () =>
        ml_kem768_x25519.decapsulate(xenc.cipherText, xw.secretKey)
      )
    );
    const dsa = ml_dsa65.keygen(new Uint8Array(32).fill(1));
    const sig = ml_dsa65.sign(msg, dsa.secretKey);
    rows.push(await measure('noble ML-DSA-65 keygen', () => ml_dsa65.keygen()));
    rows.push(await measure('noble ML-DSA-65 sign', () => ml_dsa65.sign(msg, dsa.secretKey)));
    rows.push(
      await measure('noble ML-DSA-65 verify', () => ml_dsa65.verify(sig, msg, dsa.publicKey))
    );
    const slh = slh_dsa_sha2_128f.keygen();
    const ssig = slh_dsa_sha2_128f.sign(msg, slh.secretKey);
    rows.push(
      await measure(
        'noble SLH-DSA-SHA2-128f sign',
        () => slh_dsa_sha2_128f.sign(msg, slh.secretKey),
        400
      )
    );
    rows.push(
      await measure('noble SLH-DSA-SHA2-128f verify', () =>
        slh_dsa_sha2_128f.verify(ssig, msg, slh.publicKey)
      )
    );
    const fal = falcon512.keygen();
    const fsig = falcon512.sign(msg, fal.secretKey);
    rows.push(await measure('noble Falcon-512 sign', () => falcon512.sign(msg, fal.secretKey)));
    rows.push(
      await measure('noble Falcon-512 verify', () => falcon512.verify(fsig, msg, fal.publicKey))
    );
  }
  if (group === 'webcrypto' || group === 'all') {
    if (await web.ml_kem768.isSupported()) {
      const k = await web.ml_kem768.keygen();
      const e = await web.ml_kem768.encapsulate(k.publicKey);
      rows.push(await measure('webcrypto ML-KEM-768 keygen', () => web.ml_kem768.keygen()));
      rows.push(
        await measure('webcrypto ML-KEM-768 encapsulate', () =>
          web.ml_kem768.encapsulate(k.publicKey)
        )
      );
      rows.push(
        await measure('webcrypto ML-KEM-768 decapsulate', () =>
          web.ml_kem768.decapsulate(e.cipherText, k.secretKey)
        )
      );
    } else rows.push({ name: 'webcrypto ML-KEM-768: unsupported', iters: 0, us: 0 });
    if (await web.ml_dsa65.isSupported()) {
      const k = await web.ml_dsa65.keygen();
      const s = await web.ml_dsa65.sign(msg, k.secretKey);
      rows.push(await measure('webcrypto ML-DSA-65 keygen', () => web.ml_dsa65.keygen()));
      rows.push(
        await measure('webcrypto ML-DSA-65 sign', () => web.ml_dsa65.sign(msg, k.secretKey))
      );
      rows.push(
        await measure('webcrypto ML-DSA-65 verify', () => web.ml_dsa65.verify(s, msg, k.publicKey))
      );
    } else rows.push({ name: 'webcrypto ML-DSA-65: unsupported', iters: 0, us: 0 });
    if (await web.ml_kem768_x25519.isSupported()) {
      const k = await web.ml_kem768_x25519.keygen();
      const e = await web.ml_kem768_x25519.encapsulate(k.publicKey);
      rows.push(await measure('webcrypto X-Wing keygen', () => web.ml_kem768_x25519.keygen()));
      rows.push(
        await measure('webcrypto X-Wing encapsulate', () =>
          web.ml_kem768_x25519.encapsulate(k.publicKey)
        )
      );
      rows.push(
        await measure('webcrypto X-Wing decapsulate', () =>
          web.ml_kem768_x25519.decapsulate(e.cipherText, k.secretKey)
        )
      );
    } else rows.push({ name: 'webcrypto X-Wing: unsupported', iters: 0, us: 0 });
  }
  return rows;
}

export default {
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const group = url.searchParams.get('group') ?? 'all';
    const t0 = Date.now();
    const rows = await run(group);
    await tick();
    const wall = Date.now() - t0;
    const text = rows
      .map((r) =>
        r.iters
          ? `${r.name.padEnd(36)} ${r.us.toFixed(1).padStart(9)} us/op  (${r.iters} iters)`
          : r.name
      )
      .join('\n');
    const nav = (globalThis as any).navigator?.userAgent ?? 'unknown';
    return new Response(`runtime: ${nav}\nwall: ${wall} ms\n\n${text}\n`, {
      headers: { 'content-type': 'text/plain' },
    });
  },
};
