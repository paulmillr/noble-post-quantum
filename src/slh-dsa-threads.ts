/**
 * Multi-threaded (`wasm_threads`) SLH-DSA signers backed by `@awasm/noble/workers.js`.
 *
 * Shares the global `WP` worker pool with `@awasm/noble/wasm_threads.js`. Call
 * `await WP.waitOnline()` before timing hot runs so workers are ready, and `WP.stop()`
 * when shutting down in Node.js if you want the event loop to exit immediately.
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { WP } from '@awasm/noble/workers.js';
import { _createSlhSigners, type SphincsSigner } from './slh-dsa.ts';
import slhSha2Threads from './targets/wasm_threads/slh-sha2.ts';
import slhShakeThreads from './targets/wasm_threads/slh-shake.ts';

export { WP };

const suite = /* @__PURE__ */ (() =>
  _createSlhSigners(
    () => slhSha2Threads({}, WP),
    () => slhShakeThreads({}, WP)
  ))();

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
