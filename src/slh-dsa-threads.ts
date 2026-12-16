/**
 * Multi-threaded (`wasm_threads`) SLH-DSA signers backed by `@awasm/noble/workers.js`.
 *
 * Shares the global `WP` worker pool with `@awasm/noble/wasm_threads.js`. Call
 * `await init()` before timing hot runs so both SLH-DSA WASM modules are installed
 * into the worker pool and online. Call `WP.stop()` when shutting down in Node.js if
 * you want the event loop to exit immediately; note that `WP.stop()` is terminal for
 * the lifetime of the process (workers cannot be restarted afterwards).
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { WP } from '@awasm/noble/workers.js';
import { _createSlhSigners, type SphincsSigner } from './slh-dsa.ts';
import slhSha2Threads from './targets/wasm_threads/slh-sha2.ts';
import slhShakeThreads from './targets/wasm_threads/slh-shake.ts';

export { WP };

const getSha2 = () => slhSha2Threads({}, WP);
const getShake = () => slhShakeThreads({}, WP);

/**
 * Instantiates both threaded SLH-DSA WASM modules into the shared `WP` worker pool
 * and waits for all workers to finish installing them.
 * Rejects if workers do not come online within `timeoutMs` (for example, if `WP.stop()`
 * was already called).
 * @param timeoutMs - Maximum milliseconds to wait for workers to come online (default `10000`).
 * @returns Resolves once all worker threads have installed both SLH-DSA modules.
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Initialize workers before running threaded SLH-DSA operations.
 * ```ts
 * import { init, slh_dsa_sha2_128f, WP } from '@noble/post-quantum/slh-dsa-threads.js';
 * await init();
 * const { publicKey } = slh_dsa_sha2_128f.keygen();
 * WP.stop();
 * ```
 */
export async function init(timeoutMs: number = 10000): Promise<void> {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0)
    throw new RangeError('timeoutMs must be a positive finite number');
  getSha2();
  getShake();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      WP.waitOnline(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () =>
            reject(
              new Error(
                'slh-dsa-threads: worker pool did not come online in time (was WP.stop() called?)'
              )
            ),
          timeoutMs
        );
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

const suite = /* @__PURE__ */ (() => _createSlhSigners(getSha2, getShake))();

/** Multi-threaded SLH-DSA-SHAKE-128f signer. */
export const slh_dsa_shake_128f: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_shake_128f)();
/** Multi-threaded SLH-DSA-SHAKE-128s signer. */
export const slh_dsa_shake_128s: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_shake_128s)();
/** Multi-threaded SLH-DSA-SHAKE-192f signer. */
export const slh_dsa_shake_192f: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_shake_192f)();
/** Multi-threaded SLH-DSA-SHAKE-192s signer. */
export const slh_dsa_shake_192s: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_shake_192s)();
/** Multi-threaded SLH-DSA-SHAKE-256f signer. */
export const slh_dsa_shake_256f: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_shake_256f)();
/** Multi-threaded SLH-DSA-SHAKE-256s signer. */
export const slh_dsa_shake_256s: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_shake_256s)();
/** Multi-threaded SLH-DSA-SHA2-128f signer. */
export const slh_dsa_sha2_128f: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_sha2_128f)();
/** Multi-threaded SLH-DSA-SHA2-128s signer. */
export const slh_dsa_sha2_128s: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_sha2_128s)();
/** Multi-threaded SLH-DSA-SHA2-192f signer. */
export const slh_dsa_sha2_192f: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_sha2_192f)();
/** Multi-threaded SLH-DSA-SHA2-192s signer. */
export const slh_dsa_sha2_192s: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_sha2_192s)();
/** Multi-threaded SLH-DSA-SHA2-256f signer. */
export const slh_dsa_sha2_256f: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_sha2_256f)();
/** Multi-threaded SLH-DSA-SHA2-256s signer. */
export const slh_dsa_sha2_256s: SphincsSigner = /* @__PURE__ */ (() => suite.slh_dsa_sha2_256s)();
