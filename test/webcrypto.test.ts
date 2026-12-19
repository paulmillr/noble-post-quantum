import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, rejects } from 'node:assert';
import {
  ml_kem1024 as noble1024,
  ml_kem512 as noble512,
  ml_kem768 as noble768,
} from '../src/ml-kem.ts';
import { ml_kem768_x25519 as nobleX25519 } from '../src/hybrid.ts';
import {
  ml_dsa44 as nobleDsa44,
  ml_dsa65 as nobleDsa65,
  ml_dsa87 as nobleDsa87,
} from '../src/ml-dsa.ts';
import {
  ml_dsa44 as webDsa44,
  ml_dsa65 as webDsa65,
  ml_dsa87 as webDsa87,
  ml_kem1024 as web1024,
  ml_kem512 as web512,
  ml_kem768 as web768,
  ml_kem768_x25519 as webX25519,
} from '../src/webcrypto.ts';

const KEMS = [
  { name: 'ML-KEM-512', noble: noble512, web: web512 },
  { name: 'ML-KEM-768', noble: noble768, web: web768 },
  { name: 'ML-KEM-1024', noble: noble1024, web: web1024 },
  { name: 'MLKEM768-X25519', noble: nobleX25519, web: webX25519 },
];
const SIGNERS = [
  { name: 'ML-DSA-44', noble: nobleDsa44, web: webDsa44 },
  { name: 'ML-DSA-65', noble: nobleDsa65, web: webDsa65 },
  { name: 'ML-DSA-87', noble: nobleDsa87, web: webDsa87 },
];
// `it()` registration is synchronous, so support has to be probed up front. The wrappers memoize,
// so the tests below re-use these results instead of paying for a second round-trip.
const supported = await Promise.all(KEMS.map(({ web }) => web.isSupported()));
const supportedSigners = await Promise.all(SIGNERS.map(({ web }) => web.isSupported()));

async function withSubtle<T>(subtle: any, run: () => Promise<T>): Promise<T> {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true,
    value: { subtle },
  });
  try {
    return await run();
  } finally {
    if (previous === undefined) delete (globalThis as any).crypto;
    else Object.defineProperty(globalThis, 'crypto', previous);
  }
}

async function withPoison<T>(key: PropertyKey, value: unknown, run: () => Promise<T>): Promise<T> {
  const previous = Object.getOwnPropertyDescriptor(Object.prototype, key);
  Object.defineProperty(Object.prototype, key, {
    configurable: true,
    enumerable: true,
    writable: true,
    value,
  });
  try {
    return await run();
  } finally {
    if (previous === undefined) delete (Object.prototype as any)[key];
    else Object.defineProperty(Object.prototype, key, previous);
  }
}

// TypeScript preserves dynamic import paths verbatim, so select the source or compiled extension
// from the current test module before adding a cache-busting query.
function importFreshWebCrypto(cacheKey: string) {
  const extension = import.meta.url.endsWith('.ts') ? 'ts' : 'js';
  return import(`../src/webcrypto.${extension}?${cacheKey}`);
}

describe('WebCrypto', () => {
  it('lengths match the synchronous implementations', () => {
    for (const { name, noble, web } of KEMS) {
      eql(web.webCryptoName, name);
      // `secretKey` is deliberately excluded: the wrappers report the seed length, while ML-KEM's
      // synchronous `lengths.secretKey` is the much larger expanded decapsulation key.
      eql(web.lengths.seed, noble.lengths.seed);
      eql(web.lengths.publicKey, noble.lengths.publicKey);
      eql(web.lengths.cipherText, noble.lengths.cipherText);
    }
    for (const { name, noble, web } of SIGNERS) {
      eql(web.webCryptoName, name);
      eql(web.lengths.seed, noble.lengths.seed);
      eql(web.lengths.secretKey, noble.lengths.seed);
      eql(web.lengths.publicKey, noble.lengths.publicKey);
      eql(web.lengths.signature, noble.lengths.signature);
    }
  });

  it('rejects malformed provider signature and verification outputs', async () => {
    let signature: unknown = new ArrayBuffer(webDsa44.lengths.signature);
    let verified: unknown = true;
    let calls = 0;
    const subtle = {
      importKey: async () => {
        calls++;
        return {};
      },
      sign: async () => {
        calls++;
        return signature;
      },
      verify: async () => {
        calls++;
        return verified;
      },
    };
    await withSubtle(subtle, async () => {
      const msg = Uint8Array.of(1, 2, 3);
      const secretKey = new Uint8Array(webDsa44.lengths.secretKey);
      const publicKey = new Uint8Array(webDsa44.lengths.publicKey);
      for (const length of [0, webDsa44.lengths.signature - 1, webDsa44.lengths.signature + 1]) {
        signature = new ArrayBuffer(length);
        await rejects(webDsa44.sign(msg, secretKey), /signature/);
      }
      for (const malformed of [
        webDsa44.lengths.signature,
        { length: webDsa44.lengths.signature },
      ]) {
        signature = malformed;
        await rejects(webDsa44.sign(msg, secretKey), /signature.*ArrayBuffer/);
      }
      const sig = new Uint8Array(webDsa44.lengths.signature);
      for (const malformed of [1, 'true', undefined]) {
        verified = malformed;
        await rejects(webDsa44.verify(sig, msg, publicKey), /boolean/);
      }
      // Wrong-length inputs and unknown, malformed, or oversized options are rejected before any
      // provider call, matching the synchronous API.
      const callsBeforeInvalid = calls;
      await rejects(webDsa44.verify(sig.subarray(1), msg, publicKey), /signature/);
      await rejects(webDsa44.sign(msg, secretKey.subarray(1)), /secretKey/);
      await rejects(webDsa44.verify(sig, msg, publicKey.subarray(1)), /publicKey/);
      await rejects(webDsa44.sign(msg, secretKey, { ctx: msg } as any), /unexpected option/);
      await rejects(webDsa44.verify(sig, msg, publicKey, { ctx: msg } as any), /unexpected option/);
      await rejects(webDsa44.sign(msg, secretKey, { extraEntropy: false } as any), /unexpected/);
      await rejects(
        webDsa44.sign(msg, secretKey, { extraEntropy: new Uint8Array(32) } as any),
        /unexpected/
      );
      await rejects(webDsa44.sign(msg, secretKey, null as any), /opts/);
      await rejects(webDsa44.verify(sig, msg, publicKey, false as any), /opts/);
      await rejects(webDsa44.sign(msg, secretKey, { context: 'bad' as any }), /opts\.context/);
      await rejects(webDsa44.sign(msg, secretKey, { context: new Uint8Array(256) }), /255/);
      await rejects(webDsa44.verify(sig, msg, publicKey, { context: new Uint8Array(256) }), /255/);
      eql(calls, callsBeforeInvalid);
    });
  });

  it('normalizes empty context and snapshots signer and KEM inputs before provider reads', async () => {
    const seenParams: any[] = [];
    const seenImportedKeys: Uint8Array[] = [];
    let inputs: Uint8Array[] = [];
    let contents: Uint8Array[] = [];
    let fail = false;
    const capture = (params: any, ...bytes: Uint8Array[]) => {
      seenParams.push(params);
      inputs = params.context ? [...bytes, params.context] : bytes;
      contents = inputs.map((b) => b.slice());
      if (fail) throw new Error('provider failed');
    };
    const checkWiped = (...expected: Uint8Array[]) => {
      eql(contents, expected);
      eql(
        inputs,
        expected.map((b) => new Uint8Array(b.length))
      );
    };
    const subtle = {
      importKey: async (_format: string, keyData: Uint8Array) => {
        seenImportedKeys.push(keyData);
        // Yield once so caller mutations after calling sign/verify run before subtle.sign/verify.
        await Promise.resolve();
        return {};
      },
      sign: async (params: any, _key: any, data: Uint8Array) => {
        capture(params, data);
        return new ArrayBuffer(webDsa44.lengths.signature);
      },
      verify: async (params: any, _key: any, signature: Uint8Array, data: Uint8Array) => {
        capture(params, signature, data);
        return true;
      },
      encapsulateBits: async () => ({
        ciphertext: new ArrayBuffer(web512.lengths.cipherText),
        sharedKey: new ArrayBuffer(32),
      }),
    };
    await withSubtle(subtle, async () => {
      const msg = Uint8Array.of(1, 2, 3);
      const secretKey = new Uint8Array(webDsa44.lengths.secretKey).fill(0x11);
      const publicKey = new Uint8Array(webDsa44.lengths.publicKey).fill(0x22);
      const sig = new Uint8Array(webDsa44.lengths.signature).fill(0x33);

      // Omitted, undefined, and empty context all omit `context` from the WebCrypto algorithm dict.
      for (const opts of [undefined, { context: undefined }, { context: new Uint8Array(0) }]) {
        await webDsa44.sign(msg, secretKey, opts);
        checkWiped(msg);
        await webDsa44.verify(sig, msg, publicKey, opts);
        checkWiped(sig, msg);
      }
      for (const params of seenParams) {
        eql('context' in params, false);
        eql(params.name, 'ML-DSA-44');
      }

      // Max-length (255-byte) context is accepted, and inputs are snapshotted before any await.
      const maxCtx = new Uint8Array(255).fill(0x44);
      const mutMsg = Uint8Array.of(9, 8, 7);
      const mutCtx = maxCtx.slice();
      const pendingSign = webDsa44.sign(mutMsg, secretKey, { context: mutCtx });
      mutMsg.fill(0);
      mutCtx.fill(0);
      await pendingSign;
      checkWiped(Uint8Array.of(9, 8, 7), maxCtx);

      const mutSig = sig.slice();
      const mutVerifyMsg = Uint8Array.of(6, 5, 4);
      const mutVerifyCtx = Uint8Array.of(0xaa, 0xbb);
      const pendingVerify = webDsa44.verify(mutSig, mutVerifyMsg, publicKey, {
        context: mutVerifyCtx,
      });
      mutSig.fill(0);
      mutVerifyMsg.fill(0);
      mutVerifyCtx.fill(0);
      eql(await pendingVerify, true);
      checkWiped(sig, Uint8Array.of(6, 5, 4), Uint8Array.of(0xaa, 0xbb));

      fail = true;
      await rejects(webDsa44.sign(msg, secretKey, { context: maxCtx }), /provider failed/);
      checkWiped(msg, maxCtx);
      await rejects(webDsa44.verify(sig, msg, publicKey, { context: maxCtx }), /provider failed/);
      checkWiped(sig, msg, maxCtx);
      fail = false;

      // SharedArrayBuffer-backed public keys are copied to ArrayBuffer-backed views before import.
      if (typeof SharedArrayBuffer === 'function') {
        seenImportedKeys.length = 0;
        const dsaSab = new Uint8Array(new SharedArrayBuffer(webDsa44.lengths.publicKey));
        dsaSab.set(publicKey);
        eql(await webDsa44.verify(sig, msg, dsaSab), true);
        eql(seenImportedKeys[0].buffer instanceof ArrayBuffer, true);
        eql(seenImportedKeys[0], publicKey);

        const kemSab = new Uint8Array(new SharedArrayBuffer(web512.lengths.publicKey)).fill(0x55);
        await web512.encapsulate(kemSab);
        eql(seenImportedKeys[1].buffer instanceof ArrayBuffer, true);
        eql(seenImportedKeys[1], new Uint8Array(web512.lengths.publicKey).fill(0x55));
      }
    });
  });

  it('rejects and wipes malformed provider encapsulation outputs', async () => {
    let ciphertext: unknown = new ArrayBuffer(web512.lengths.cipherText);
    let sharedKey: unknown = new ArrayBuffer(32);
    const subtle = {
      importKey: async () => ({}),
      encapsulateBits: async () => ({ ciphertext, sharedKey }),
    };
    await withSubtle(subtle, async () => {
      const publicKey = new Uint8Array(web512.lengths.publicKey);
      for (const length of [0, web512.lengths.cipherText - 1, web512.lengths.cipherText + 1]) {
        ciphertext = new ArrayBuffer(length);
        sharedKey = new ArrayBuffer(32);
        const secretView = new Uint8Array(sharedKey).fill(0xa5);
        await rejects(web512.encapsulate(publicKey), /cipherText/);
        eql(secretView, new Uint8Array(32));
      }
      for (const malformed of [web512.lengths.cipherText, { length: web512.lengths.cipherText }]) {
        ciphertext = malformed;
        sharedKey = new ArrayBuffer(32);
        const secretView = new Uint8Array(sharedKey).fill(0xa5);
        await rejects(web512.encapsulate(publicKey), /ciphertext.*ArrayBuffer/);
        eql(secretView, new Uint8Array(32));
      }
      for (const length of [0, 31, 33]) {
        ciphertext = new ArrayBuffer(web512.lengths.cipherText);
        sharedKey = new ArrayBuffer(length);
        const secretView = new Uint8Array(sharedKey).fill(0xa5);
        await rejects(web512.encapsulate(publicKey), /sharedSecret/);
        eql(secretView, new Uint8Array(length));
      }
      for (const malformed of [32, { length: 32 }]) {
        ciphertext = new ArrayBuffer(web512.lengths.cipherText);
        sharedKey = malformed;
        await rejects(web512.encapsulate(publicKey), /sharedKey.*ArrayBuffer/);
      }
    });
  });

  it('rejects and wipes malformed provider decapsulation outputs', async () => {
    let sharedKey: unknown = new ArrayBuffer(32);
    const subtle = {
      importKey: async () => ({}),
      decapsulateBits: async () => sharedKey,
    };
    await withSubtle(subtle, async () => {
      const cipherText = new Uint8Array(web512.lengths.cipherText);
      const secretKey = new Uint8Array(web512.lengths.secretKey);
      for (const length of [0, 31, 33]) {
        sharedKey = new ArrayBuffer(length);
        const secretView = new Uint8Array(sharedKey).fill(0xa5);
        await rejects(web512.decapsulate(cipherText, secretKey), /sharedSecret/);
        eql(secretView, new Uint8Array(length));
      }
      for (const malformed of [32, { length: 32 }]) {
        sharedKey = malformed;
        await rejects(web512.decapsulate(cipherText, secretKey), /sharedKey.*ArrayBuffer/);
      }
    });
  });

  it('rejects malformed provider key exports', async () => {
    let exported: (length: number) => unknown = (length) => new ArrayBuffer(length);
    const subtle = {
      generateKey: async () => ({ privateKey: {}, publicKey: {} }),
      importKey: async () => ({}),
      getPublicKey: async () => ({}),
      exportKey: async (format: string) =>
        exported(format === 'raw-seed' ? web512.lengths.secretKey : web512.lengths.publicKey),
    };
    await withSubtle(subtle, async () => {
      const secretKey = new Uint8Array(web512.lengths.secretKey);
      for (const length of [0, web512.lengths.publicKey - 1, web512.lengths.publicKey + 1]) {
        exported = () => new ArrayBuffer(length);
        await rejects(web512.getPublicKey(secretKey), /publicKey/);
      }
      // Numbers, array-likes and typed arrays would be turned into fresh all-zero keys by the
      // `Uint8Array` constructor instead of being rejected.
      const malformedExports: ((length: number) => unknown)[] = [
        (length) => length,
        (length) => ({ length }),
        (length) => new Uint16Array(length),
      ];
      for (const malformed of malformedExports) {
        exported = malformed;
        await rejects(web512.keygen(), /raw-seed.*ArrayBuffer/);
        await rejects(web512.getPublicKey(secretKey), /raw-public.*ArrayBuffer/);
      }
      // Wrong-length raw-seed exports are wiped before throwing.
      const oversizedSeed = new Uint8Array(webDsa44.lengths.secretKey + 1).fill(0x5a);
      exported = () => oversizedSeed.buffer;
      await rejects(webDsa44.keygen(), /secretKey/);
      eql(oversizedSeed, new Uint8Array(webDsa44.lengths.secretKey + 1));

      // If raw-public export rejects before raw-seed resolves, the settled seed is still wiped.
      let delayedSeed: Uint8Array | undefined;
      const racingSubtle = {
        generateKey: async () => ({ privateKey: {}, publicKey: {} }),
        exportKey: async (format: string) => {
          if (format === 'raw-public') throw new Error('public export failed');
          await Promise.resolve();
          delayedSeed = new Uint8Array(webDsa44.lengths.secretKey).fill(0x5a);
          return delayedSeed.buffer;
        },
      };
      await withSubtle(racingSubtle, async () => {
        await rejects(webDsa44.keygen(), /public export failed/);
        if (delayedSeed === undefined) throw new Error('expected delayed seed export');
        eql(delayedSeed, new Uint8Array(webDsa44.lengths.secretKey));
      });
    });
  });

  for (const expected of [true, false]) {
    it(`support probe shares and caches a ${expected} result and wipes its secrets`, async () => {
      const secretLength = expected ? 32 : 31;
      let keygens = 0;
      let calls = 0;
      let exportedSeed: Uint8Array | undefined;
      let providerSecret: Uint8Array | undefined;
      const subtle = {
        generateKey: async () => {
          calls++;
          keygens++;
          return { privateKey: {}, publicKey: {} };
        },
        exportKey: async (format: string) => {
          calls++;
          const bytes = new Uint8Array(format === 'raw-seed' ? 64 : 800).fill(0x5a);
          if (format === 'raw-seed') exportedSeed = bytes;
          return bytes.buffer;
        },
        importKey: async () => {
          calls++;
          return {};
        },
        getPublicKey: async () => {
          calls++;
          return {};
        },
        encapsulateBits: async () => {
          calls++;
          providerSecret = new Uint8Array(secretLength).fill(0xa5);
          return {
            ciphertext: new ArrayBuffer(768),
            sharedKey: providerSecret.buffer,
          };
        },
        decapsulateBits: async () => {
          calls++;
          return new Uint8Array(secretLength).fill(0xa5).buffer;
        },
      };
      await withSubtle(subtle, async () => {
        // A cache-busted module has a fresh per-wrapper support memo, independent of the real-runtime
        // probes performed at module initialization above.
        const { ml_kem512 } = await importFreshWebCrypto(`shared-probe-${expected}`);
        eql(await Promise.all([ml_kem512.isSupported(), ml_kem512.isSupported()]), [
          expected,
          expected,
        ]);
        eql(keygens, 1);
        if (exportedSeed === undefined || providerSecret === undefined)
          throw new Error('expected provider outputs');
        eql(exportedSeed, new Uint8Array(64));
        eql(providerSecret, new Uint8Array(secretLength));
        const callsAfterProbe = calls;
        eql(await ml_kem512.isSupported(), expected);
        eql(calls, callsAfterProbe);
      });
    });
  }

  it('support probe cleans accepted secrets after decapsulation rejection', async () => {
    let exportedSeed: Uint8Array | undefined;
    let encapsulatedSecret: Uint8Array | undefined;
    let decapsulatedSecret: Uint8Array | undefined;
    let decapsulateCalls = 0;
    const subtle = {
      generateKey: async () => ({ privateKey: {}, publicKey: {} }),
      exportKey: async (format: string) => {
        const bytes = new Uint8Array(format === 'raw-seed' ? 64 : 800).fill(0x5a);
        if (format === 'raw-seed') exportedSeed = bytes;
        return bytes.buffer;
      },
      importKey: async () => ({}),
      getPublicKey: async () => ({}),
      encapsulateBits: async () => {
        encapsulatedSecret = new Uint8Array(32).fill(0xa5);
        return {
          ciphertext: new ArrayBuffer(768),
          sharedKey: encapsulatedSecret.buffer,
        };
      },
      decapsulateBits: async () => {
        decapsulateCalls++;
        decapsulatedSecret = new Uint8Array(31).fill(0xa5);
        return decapsulatedSecret.buffer;
      },
    };
    await withSubtle(subtle, async () => {
      const fresh = await importFreshWebCrypto('malformed-decapsulation-probe');
      eql(await fresh.ml_kem512.isSupported(), false);
      eql(decapsulateCalls, 1);
      if (
        exportedSeed === undefined ||
        encapsulatedSecret === undefined ||
        decapsulatedSecret === undefined
      )
        throw new Error('expected provider secret outputs');
      eql(exportedSeed, new Uint8Array(64));
      eql(encapsulatedSecret, new Uint8Array(32));
      eql(decapsulatedSecret, new Uint8Array(31));
    });
  });

  for (const expected of [true, false]) {
    it(`signer support probe shares and caches a ${expected} result and wipes its secrets`, async () => {
      const sigLength = expected ? webDsa44.lengths.signature : webDsa44.lengths.signature - 1;
      let keygens = 0;
      let calls = 0;
      let exportedSeed: Uint8Array | undefined;
      const validSig = new Uint8Array(sigLength).fill(0xa5);
      const subtle = {
        generateKey: async () => {
          calls++;
          keygens++;
          return { privateKey: {}, publicKey: {} };
        },
        exportKey: async (format: string) => {
          calls++;
          const len =
            format === 'raw-seed' ? webDsa44.lengths.secretKey : webDsa44.lengths.publicKey;
          const bytes = new Uint8Array(len).fill(0x5a);
          if (format === 'raw-seed') exportedSeed = bytes;
          return bytes.buffer;
        },
        importKey: async () => {
          calls++;
          return {};
        },
        getPublicKey: async () => {
          calls++;
          return {};
        },
        sign: async () => {
          calls++;
          return validSig.slice().buffer;
        },
        verify: async (_alg: any, _key: any, signature: Uint8Array) => {
          calls++;
          return signature[0] === validSig[0];
        },
      };
      await withSubtle(subtle, async () => {
        const { ml_dsa44 } = await importFreshWebCrypto(`shared-signer-probe-${expected}`);
        eql(await Promise.all([ml_dsa44.isSupported(), ml_dsa44.isSupported()]), [
          expected,
          expected,
        ]);
        eql(keygens, 1);
        if (exportedSeed === undefined) throw new Error('expected exported seed');
        eql(exportedSeed, new Uint8Array(webDsa44.lengths.secretKey));
        const callsAfterProbe = calls;
        eql(await ml_dsa44.isSupported(), expected);
        eql(calls, callsAfterProbe);
      });
    });
  }

  it('signer support probe rejects an always-true verify stub and wipes its secret', async () => {
    let exportedSeed: Uint8Array | undefined;
    let verifyCalls = 0;
    const subtle = {
      generateKey: async () => ({ privateKey: {}, publicKey: {} }),
      exportKey: async (format: string) => {
        const len = format === 'raw-seed' ? webDsa44.lengths.secretKey : webDsa44.lengths.publicKey;
        const bytes = new Uint8Array(len).fill(0x5a);
        if (format === 'raw-seed') exportedSeed = bytes;
        return bytes.buffer;
      },
      importKey: async () => ({}),
      getPublicKey: async () => ({}),
      sign: async () => new Uint8Array(webDsa44.lengths.signature).fill(0xa5).buffer,
      verify: async () => {
        verifyCalls++;
        return true;
      },
    };
    await withSubtle(subtle, async () => {
      const { ml_dsa44 } = await importFreshWebCrypto('always-true-verify-probe');
      eql(await ml_dsa44.isSupported(), false);
      eql(verifyCalls, 2);
      if (exportedSeed === undefined) throw new Error('expected exported seed');
      eql(exportedSeed, new Uint8Array(webDsa44.lengths.secretKey));
    });
  });

  it('ignores Object.prototype pollution in algorithm, JWK, and provider outputs', async () => {
    const seenAlgs: any[] = [];
    const seenContexts: (Uint8Array | undefined)[] = [];
    const seenJwks: any[] = [];
    let keyPairResult: unknown = { privateKey: {}, publicKey: {} };
    let exportCalls = 0;
    let jwkExport: unknown = {};
    let encapResult: unknown = {};
    const subtle = {
      generateKey: async (alg: any) => {
        seenAlgs.push(alg);
        return keyPairResult;
      },
      importKey: async (format: string, keyData: any, alg: any) => {
        seenAlgs.push(alg);
        if (format === 'jwk') seenJwks.push(keyData);
        return {};
      },
      getPublicKey: async () => ({}),
      exportKey: async () => {
        exportCalls++;
        return jwkExport;
      },
      sign: async (alg: any) => {
        seenAlgs.push(alg);
        seenContexts.push(alg.context ? alg.context.slice() : undefined);
        return new ArrayBuffer(webDsa44.lengths.signature);
      },
      verify: async (alg: any) => {
        seenAlgs.push(alg);
        seenContexts.push(alg.context ? alg.context.slice() : undefined);
        return true;
      },
      encapsulateBits: async (alg: any) => {
        seenAlgs.push(alg);
        return encapResult;
      },
    };
    const msg = Uint8Array.of(1, 2, 3);
    const dsaSk = new Uint8Array(webDsa44.lengths.secretKey);
    const dsaPk = new Uint8Array(webDsa44.lengths.publicKey);
    const dsaSig = new Uint8Array(webDsa44.lengths.signature);
    const xPk = new Uint8Array(webX25519.lengths.publicKey);
    const xSk = new Uint8Array(webX25519.lengths.secretKey);
    const kemPk = new Uint8Array(web512.lengths.publicKey);

    await withSubtle(subtle, async () => {
      await withPoison('context', Uint8Array.of(9), async () => {
        await webDsa44.sign(msg, dsaSk);
        await webDsa44.verify(dsaSig, msg, dsaPk);
        eql(seenAlgs.length, 4);
        for (const alg of seenAlgs) {
          eql(Object.getPrototypeOf(alg), null);
          eql('context' in alg, false);
        }
        eql(seenContexts, [undefined, undefined]);
        seenAlgs.length = 0;
        seenContexts.length = 0;
        await webDsa44.sign(msg, dsaSk, { context: Uint8Array.of(1, 2) });
        const signAlg = seenAlgs[seenAlgs.length - 1];
        eql(Object.getPrototypeOf(signAlg), null);
        eql(seenContexts, [Uint8Array.of(1, 2)]);
        eql(signAlg.context, new Uint8Array(2));
      });

      await withPoison('privateKey', {}, async () => {
        await withPoison('publicKey', {}, async () => {
          const exportsBefore = exportCalls;
          for (const malformed of [null, {}, { privateKey: {} }, { publicKey: {} }]) {
            keyPairResult = malformed;
            await rejects(webDsa44.keygen(), /generateKey.*key pair/);
          }
          eql(exportCalls, exportsBefore);
          keyPairResult = { privateKey: {}, publicKey: {} };
        });
      });

      await withPoison('use', 'sig', async () => {
        await withPoison('priv', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', async () => {
          encapResult = {
            ciphertext: new ArrayBuffer(webX25519.lengths.cipherText),
            sharedKey: new ArrayBuffer(32),
          };
          await webX25519.encapsulate(xPk);
          eql(seenJwks.length, 1);
          eql(Object.getPrototypeOf(seenJwks[0]), null);
          eql('use' in seenJwks[0], false);
          eql('priv' in seenJwks[0], false);

          // Missing own `priv`/`pub` on exported JWK must not fall back to Object.prototype.
          for (const malformed of [null, {}]) {
            jwkExport = malformed;
            await rejects(webX25519.keygen(), /missing priv/);
          }
        });
      });

      await withPoison('pub', 'AAAA', async () => {
        for (const malformed of [null, {}]) {
          jwkExport = malformed;
          await rejects(webX25519.getPublicKey(xSk), /missing pub/);
        }
      });

      await withPoison('sharedKey', new ArrayBuffer(32), async () => {
        await withPoison('ciphertext', new ArrayBuffer(web512.lengths.cipherText), async () => {
          for (const malformed of [null, {}]) {
            encapResult = malformed;
            await rejects(web512.encapsulate(kemPk), /sharedKey.*ArrayBuffer/);
          }

          const leakedSecret = new Uint8Array(32).fill(0xa5);
          encapResult = { sharedKey: leakedSecret.buffer };
          await rejects(web512.encapsulate(kemPk), /ciphertext.*ArrayBuffer/);
          eql(leakedSecret, new Uint8Array(32));
        });
      });
    });

    // Live runtime check: Object.prototype pollution must not alter ML-DSA context or X-Wing JWK.
    if (supportedSigners[0]) {
      const seed = new Uint8Array(webDsa44.lengths.seed).fill(7);
      const { secretKey, publicKey } = await webDsa44.keygen(seed);
      const cleanSig = await webDsa44.sign(msg, secretKey);
      const poisonCtx = Uint8Array.of(9, 9, 9);
      await withPoison('context', poisonCtx, async () => {
        const sig = await webDsa44.sign(msg, secretKey);
        eql(nobleDsa44.verify(sig, msg, publicKey), true);
        eql(nobleDsa44.verify(sig, msg, publicKey, { context: poisonCtx }), false);
        eql(await webDsa44.verify(cleanSig, msg, publicKey), true);
      });
    }
    if (supported[3]) {
      const { secretKey, publicKey } = await webX25519.keygen();
      await withPoison('use', 'sig', async () => {
        await withPoison('priv', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', async () => {
          const { cipherText, sharedSecret } = await webX25519.encapsulate(publicKey);
          eql(await webX25519.decapsulate(cipherText, secretKey), sharedSecret);
        });
      });
    }
  });

  SIGNERS.forEach(({ name, noble, web }, i) => {
    (supportedSigners[i] ? it : it.skip)(name, async () => {
      const msg = new TextEncoder().encode('hello noble');
      const context = Uint8Array.of(1, 2, 3);
      const generated = await web.keygen();
      eql(generated.secretKey.length, web.lengths.secretKey);
      eql(generated.publicKey.length, web.lengths.publicKey);
      eql(await web.getPublicKey(generated.secretKey), generated.publicKey);
      const nobleKeys = noble.keygen(generated.secretKey);
      eql(nobleKeys.publicKey, generated.publicKey);
      const seed = new Uint8Array(web.lengths.seed).fill(0x42);
      eql((await web.keygen(seed)).publicKey, noble.keygen(seed).publicKey);
      // Cross-verification with the synchronous implementation, with and without context.
      const sig = await web.sign(msg, generated.secretKey);
      eql(sig.length, web.lengths.signature);
      eql(noble.verify(sig, msg, nobleKeys.publicKey), true);
      eql(await web.verify(sig, msg, generated.publicKey), true);
      eql(await web.verify(noble.sign(msg, nobleKeys.secretKey), msg, generated.publicKey), true);
      // Empty context is equivalent to omitted context on every runtime.
      const sigEmptyCtx = await web.sign(msg, generated.secretKey, { context: new Uint8Array(0) });
      eql(noble.verify(sigEmptyCtx, msg, nobleKeys.publicKey), true);
      eql(
        await web.verify(sigEmptyCtx, msg, generated.publicKey, { context: new Uint8Array(0) }),
        true
      );
      eql(await web.verify(sig, msg, generated.publicKey, { context: new Uint8Array(0) }), true);
      // Some runtimes (Deno) implement ML-DSA but reject a non-empty context.
      let sigCtx: Uint8Array | undefined;
      try {
        sigCtx = await web.sign(msg, generated.secretKey, { context });
      } catch (error) {
        if (!(error instanceof Error && error.name === 'NotSupportedError')) throw error;
      }
      if (sigCtx !== undefined) {
        eql(noble.verify(sigCtx, msg, nobleKeys.publicKey, { context }), true);
        eql(await web.verify(sigCtx, msg, generated.publicKey, { context }), true);
        eql(await web.verify(sigCtx, msg, generated.publicKey), false);
        eql(await web.verify(sig, msg, generated.publicKey, { context }), false);
        const nobleCtx = noble.sign(msg, nobleKeys.secretKey, { context });
        eql(await web.verify(nobleCtx, msg, generated.publicKey, { context }), true);
        const mutCtx = context.slice();
        const pendingCtx = web.sign(msg, generated.secretKey, { context: mutCtx });
        mutCtx.fill(0);
        eql(noble.verify(await pendingCtx, msg, nobleKeys.publicKey, { context }), true);
      }
      // Tampered signature and message.
      const tampered = sig.slice();
      tampered[0] ^= 1;
      eql(await web.verify(tampered, msg, generated.publicKey), false);
      eql(await web.verify(sig, Uint8Array.of(...msg, 0), generated.publicKey), false);
      // Inputs are snapshotted before the provider reads them.
      const mutable = msg.slice();
      const pending = web.sign(mutable, generated.secretKey);
      mutable.fill(0);
      eql(noble.verify(await pending, msg, nobleKeys.publicKey), true);
      const mutableSig = sig.slice();
      const mutableVerifyMsg = msg.slice();
      const pendingVerify = web.verify(mutableSig, mutableVerifyMsg, generated.publicKey);
      mutableSig.fill(0);
      mutableVerifyMsg.fill(0);
      eql(await pendingVerify, true);
      if (typeof SharedArrayBuffer === 'function') {
        const sabPub = new Uint8Array(new SharedArrayBuffer(generated.publicKey.length));
        sabPub.set(generated.publicKey);
        eql(await web.verify(sig, msg, sabPub), true);
      }
    });
  });

  KEMS.forEach(({ name, noble, web }, i) => {
    (supported[i] ? it : it.skip)(name, async () => {
      const generated = await web.keygen();
      eql(generated.secretKey.length, web.lengths.secretKey);
      eql(generated.publicKey.length, web.lengths.publicKey);
      eql(await web.getPublicKey(generated.secretKey), generated.publicKey);
      eql(noble.keygen(generated.secretKey).publicKey, generated.publicKey);
      const encapsulated = await web.encapsulate(generated.publicKey);
      eql(encapsulated.cipherText.length, web.lengths.cipherText);
      eql(encapsulated.sharedSecret.length, 32);
      eql(
        await web.decapsulate(encapsulated.cipherText, generated.secretKey),
        encapsulated.sharedSecret
      );

      const seed = Uint8Array.from({ length: web.lengths.seed }, (_, i) => i + 1);
      const webKeys = await web.keygen(seed);
      const nobleKeys = noble.keygen(seed);
      eql(webKeys.secretKey, seed);
      eql(webKeys.publicKey, nobleKeys.publicKey);
      eql(await web.getPublicKey(webKeys.secretKey), nobleKeys.publicKey);

      const webEncapsulated = await web.encapsulate(webKeys.publicKey);
      eql(
        noble.decapsulate(webEncapsulated.cipherText, nobleKeys.secretKey),
        webEncapsulated.sharedSecret
      );
      if (typeof SharedArrayBuffer === 'function') {
        const sabPub = new Uint8Array(new SharedArrayBuffer(webKeys.publicKey.length));
        sabPub.set(webKeys.publicKey);
        const sabEnc = await web.encapsulate(sabPub);
        eql(noble.decapsulate(sabEnc.cipherText, nobleKeys.secretKey), sabEnc.sharedSecret);
      }
      const nobleEncapsulated = noble.encapsulate(
        nobleKeys.publicKey,
        new Uint8Array(noble.lengths.msgRand).fill(7)
      );
      eql(
        await web.decapsulate(nobleEncapsulated.cipherText, webKeys.secretKey),
        nobleEncapsulated.sharedSecret
      );
    });
  });
});

it.runWhen(import.meta.url);
