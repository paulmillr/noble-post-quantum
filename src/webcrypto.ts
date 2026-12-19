/**
 * Friendly async wrappers over ML-KEM, ML-KEM-768 + X25519 and ML-DSA from built-in WebCrypto.
 * Private keys use the same raw seed accepted by the synchronous implementations' `keygen(seed)`;
 * they are not expanded decapsulation or signing keys.
 *
 * # WebCrypto quirks
 *
 * - The algorithms are experimental: a runtime can expose `encapsulateBits` and friends while
 *   implementing none of them, so support is probed with a full round-trip in `isSupported()`.
 * - For ML-DSA, `isSupported()` probes without `context`: some runtimes (such as Deno) implement
 *   ML-DSA but throw `NotSupportedError` when a non-empty `context` is supplied.
 * - `MLKEM768-X25519` accepts `raw-seed` on import, but has no `raw-seed` / `raw-public` export.
 *   Its key bytes are read out of the JWK `priv` / `pub` members instead.
 * - base64url is hand-rolled: scure-base's `base64urlnopad` would do, but this module must not add
 *   dependencies, and importing the synchronous implementations for their byte lengths would pull
 *   the whole lattice math into a WebCrypto-only entrypoint.
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { abytes, cleanBytes, copyBytes, equalBytes, validateVerOpts } from './utils.ts';

function _subtle(): any {
  const cr = typeof globalThis === 'object' ? (globalThis as any).crypto : null;
  const sb = cr?.subtle;
  if (typeof sb === 'object' && sb != null) return sb;
  throw new Error('crypto.subtle must be defined');
}

type MLKEMName = 'ML-KEM-512' | 'ML-KEM-768' | 'ML-KEM-1024';
type MLDSAName = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

/** WebCrypto key usages of one algorithm family, split by key half. */
type KeyUsages = { readonly secret: string[]; readonly public: string[] };
const KEM_USAGES: KeyUsages = { secret: ['decapsulateBits'], public: ['encapsulateBits'] };
const SIGN_USAGES: KeyUsages = { secret: ['sign'], public: ['verify'] };
const SHARED_SECRET_LENGTH = 32;
const arrayBufferByteLength = Object.getOwnPropertyDescriptor(
  ArrayBuffer.prototype,
  'byteLength'
)?.get;

const ownProp = (obj: unknown, key: string): unknown =>
  obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key)
    ? (obj as Record<string, unknown>)[key]
    : undefined;
// Build WebCrypto algorithm and JWK dictionaries with a null prototype so Object.prototype
// pollution (e.g. `context`, `use`, `priv`) cannot leak into WebIDL dictionary reads.
const dict = <T extends Record<string, unknown>>(props: T): Readonly<T> =>
  Object.freeze(Object.assign(Object.create(null), props));

// Typed-array constructors also accept numbers and array-like objects, which would turn malformed
// provider results into newly allocated all-zero buffers. Use the intrinsic getter as a cross-realm
// ArrayBuffer brand check before constructing a view.
function providerBytes(value: unknown, title: string): Uint8Array<ArrayBuffer> {
  try {
    if (arrayBufferByteLength === undefined) throw new TypeError('missing ArrayBuffer getter');
    arrayBufferByteLength.call(value);
  } catch {
    throw new TypeError(`WebCrypto "${title}" expected ArrayBuffer`);
  }
  return new Uint8Array(value as ArrayBuffer);
}

/** Byte lengths shared by every WebCrypto wrapper's serialized keys. */
type KeyLengths = {
  /** Deterministic key-generation seed length. */
  seed: number;
  /**
   * Raw seed private-key length. Note this is the *seed*, not the expanded key: the synchronous
   * `lengths.secretKey` is much larger (1632 / 2400 / 3168 bytes for ML-KEM; 2560 / 4032 / 4896
   * bytes for ML-DSA), so these private keys only fit the synchronous `keygen(seed)`, never its
   * `decapsulate(ct, sk)` or `sign(...)`.
   */
  secretKey: number;
  /** Serialized public-key length. */
  publicKey: number;
};

/** Byte lengths for a WebCrypto KEM wrapper's serialized keys and ciphertexts. */
type KEMLengths = KeyLengths & {
  /** Encapsulated ciphertext length. */
  cipherText: number;
};

/** Byte lengths for a WebCrypto signer wrapper's serialized keys and signatures. */
type SignerLengths = KeyLengths & {
  /** Signature length. */
  signature: number;
};

/** Strategy for serializing keys, which differs between the raw and JWK-only algorithms. */
type KeyCodec = {
  importPublic(subtle: any, algorithm: any, publicKey: Uint8Array, usages: string[]): Promise<any>;
  exportPublic(subtle: any, key: any, length: number): Promise<Uint8Array<ArrayBuffer>>;
  exportPrivate(subtle: any, key: any, length: number): Promise<Uint8Array<ArrayBuffer>>;
};

/** Async KEM interface backed by the current runtime's WebCrypto implementation. */
export type WebCryptoKEM = {
  /** WebCrypto algorithm name passed to `crypto.subtle`. */
  webCryptoName: string;
  /** Byte lengths for this WebCrypto wrapper's serialized keys and ciphertexts. */
  lengths: KEMLengths;
  /**
   * Checks whether the runtime implements the complete WebCrypto surface used by this wrapper.
   * Concurrent calls share one key generation and encapsulation round-trip per wrapper.
   * The wrapper caches both successful and unsuccessful results.
   * @returns Whether key generation, serialization, encapsulation, and decapsulation are supported.
   */
  isSupported(): Promise<boolean>;
  /**
   * Generates a KEM key pair.
   * @param seed - Optional raw seed for deterministic key generation.
   * @returns Raw seed private key and serialized public key.
   */
  keygen(
    seed?: Uint8Array
  ): Promise<{ secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> }>;
  /**
   * Derives a serialized public key from a raw seed private key.
   * @param secretKey - Raw seed private key.
   * @returns Serialized public key.
   */
  getPublicKey(secretKey: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
  /**
   * Encapsulates a new random shared secret to a serialized public key.
   * @param publicKey - Recipient public key.
   * @returns Ciphertext and 32-byte shared secret.
   */
  encapsulate(
    publicKey: Uint8Array
  ): Promise<{ cipherText: Uint8Array<ArrayBuffer>; sharedSecret: Uint8Array<ArrayBuffer> }>;
  /**
   * Decapsulates a ciphertext with a raw seed private key.
   * @param cipherText - Encapsulated ciphertext bytes.
   * @param secretKey - Private key in WebCrypto `raw-seed` format.
   * @returns Decapsulated 32-byte shared secret.
   */
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
};

/** Async ML-KEM interface backed by the current runtime's WebCrypto implementation. */
export type WebCryptoMLKEM = WebCryptoKEM & { webCryptoName: MLKEMName };

/** Signing and verification options accepted by the WebCrypto signer wrappers. */
export type WebCryptoSignOpts = {
  /**
   * Domain-separation context, up to 255 bytes. Must match between `sign` and `verify`.
   * Some runtimes reject a non-empty context and throw `NotSupportedError`.
   */
  context?: Uint8Array;
};

/** Async signer interface backed by the current runtime's WebCrypto implementation. */
export type WebCryptoSigner = {
  /** WebCrypto algorithm name passed to `crypto.subtle`. */
  webCryptoName: string;
  /** Byte lengths for this WebCrypto wrapper's serialized keys and signatures. */
  lengths: SignerLengths;
  /**
   * Checks whether the runtime implements key generation, serialization, signing, and verification
   * for this wrapper. Probes without `context`, so runtimes that reject a non-empty `context`
   * (such as Deno) still return `true`.
   * Concurrent calls share one key generation and sign / verify round-trip per wrapper.
   * The wrapper caches both successful and unsuccessful results.
   * @returns Whether key generation, serialization, signing, and verification are supported.
   */
  isSupported(): Promise<boolean>;
  /**
   * Generates a signing key pair.
   * @param seed - Optional raw seed for deterministic key generation.
   * @returns Raw seed private key and serialized public key.
   */
  keygen(
    seed?: Uint8Array
  ): Promise<{ secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> }>;
  /**
   * Derives a serialized public key from a raw seed private key.
   * @param secretKey - Raw seed private key.
   * @returns Serialized public key.
   */
  getPublicKey(secretKey: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
  /**
   * Signs a message with a raw seed private key. Signing randomness comes from the runtime.
   * @param msg - Message bytes to sign.
   * @param secretKey - Private key in WebCrypto `raw-seed` format.
   * @param opts - Optional `context` ({@link WebCryptoSignOpts}); unknown option keys are rejected.
   * @returns Signature bytes.
   */
  sign(
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts?: WebCryptoSignOpts
  ): Promise<Uint8Array<ArrayBuffer>>;
  /**
   * Verifies a signature over a message with a serialized public key.
   * @param sig - Signature bytes; a wrong length throws instead of returning `false`.
   * @param msg - Signed message bytes.
   * @param publicKey - Serialized public key.
   * @param opts - Optional `context` ({@link WebCryptoSignOpts}); unknown option keys are rejected.
   * @returns `true` when the signature is valid.
   */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array,
    opts?: WebCryptoSignOpts
  ): Promise<boolean>;
};

/** Async ML-DSA interface backed by the current runtime's WebCrypto implementation. */
export type WebCryptoMLDSA = WebCryptoSigner & { webCryptoName: MLDSAName };

function base64url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return globalThis.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function debase64url(value: unknown, title: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string') throw new Error(`WebCrypto JWK is missing ${title}`);
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const padding = base64.length % 4;
  const binary = globalThis.atob(base64 + (padding ? '='.repeat(4 - padding) : ''));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Keys serialized through the `raw-seed` / `raw-public` WebCrypto formats. */
const rawCodec: KeyCodec = {
  importPublic: (subtle, algorithm, publicKey, usages) =>
    subtle.importKey('raw-public', publicKey, algorithm, false, usages),
  exportPublic: async (subtle, key, length) =>
    abytes(
      providerBytes(await subtle.exportKey('raw-public', key), 'raw-public'),
      length,
      'publicKey'
    ),
  exportPrivate: async (subtle, key, length) => {
    const secret = providerBytes(await subtle.exportKey('raw-seed', key), 'raw-seed');
    try {
      return abytes(secret, length, 'secretKey');
    } catch (error) {
      cleanBytes(secret);
      throw error;
    }
  },
};

/** Keys serialized through the JWK `pub` / `priv` members, for algorithms without raw export. */
function jwkCodec(webCryptoName: string): KeyCodec {
  const exportMember = async (subtle: any, key: any, member: 'priv' | 'pub', length: number) => {
    const jwk = await subtle.exportKey('jwk', key);
    const bytes = debase64url(ownProp(jwk, member), member);
    try {
      return abytes(bytes, length, member) as Uint8Array<ArrayBuffer>;
    } catch (error) {
      if (member === 'priv') cleanBytes(bytes);
      throw error;
    }
  };
  return {
    importPublic: (subtle, algorithm, publicKey, usages) =>
      subtle.importKey(
        'jwk',
        dict({
          kty: 'AKP',
          alg: webCryptoName,
          key_ops: usages,
          ext: true,
          pub: base64url(publicKey),
        }),
        algorithm,
        true,
        usages
      ),
    exportPublic: (subtle, key, length) => exportMember(subtle, key, 'pub', length),
    exportPrivate: (subtle, key, length) => exportMember(subtle, key, 'priv', length),
  };
}

/** Key generation, raw-seed import and public-key derivation shared by the KEM and signer wrappers. */
function createKeyOps<L extends KeyLengths>(
  webCryptoName: string,
  lengths: L,
  codec: KeyCodec,
  usages: KeyUsages
) {
  const algorithm = dict({ name: webCryptoName });
  const frozen = Object.freeze(lengths);

  // Imports a raw seed, wiping the detached copy as soon as WebCrypto has consumed it.
  const importSecret = async (subtle: any, secretKey: Uint8Array) => {
    const secret = copyBytes(abytes(secretKey, frozen.secretKey, 'secretKey'));
    try {
      return await subtle.importKey('raw-seed', secret, algorithm, false, usages.secret);
    } finally {
      cleanBytes(secret);
    }
  };

  const getPublicKey = async (secretKey: Uint8Array): Promise<Uint8Array<ArrayBuffer>> => {
    const subtle = _subtle();
    const privateKey = await importSecret(subtle, secretKey);
    const publicKey = await subtle.getPublicKey(privateKey, usages.public);
    return codec.exportPublic(subtle, publicKey, frozen.publicKey);
  };

  const keygen = async (seed?: Uint8Array) => {
    if (seed !== undefined) {
      const secretKey = copyBytes(abytes(seed, frozen.seed, 'seed'));
      try {
        const publicKey = await getPublicKey(secretKey);
        return { secretKey: secretKey, publicKey };
      } catch (error) {
        cleanBytes(secretKey);
        throw error;
      }
    }
    const subtle = _subtle();
    const keys = await subtle.generateKey(algorithm, true, usages.secret.concat(usages.public));
    const privateKey = ownProp(keys, 'privateKey');
    const publicKey = ownProp(keys, 'publicKey');
    if (privateKey === undefined || publicKey === undefined)
      throw new TypeError('WebCrypto "generateKey" expected key pair');
    const [privRes, pubRes] = await Promise.allSettled([
      codec.exportPrivate(subtle, privateKey, frozen.secretKey),
      codec.exportPublic(subtle, publicKey, frozen.publicKey),
    ]);
    if (privRes.status === 'fulfilled' && pubRes.status === 'fulfilled')
      return { secretKey: privRes.value, publicKey: pubRes.value };
    if (privRes.status === 'fulfilled') cleanBytes(privRes.value);
    throw privRes.status === 'rejected' ? privRes.reason : (pubRes as PromiseRejectedResult).reason;
  };

  return { algorithm, lengths: frozen, importSecret, getPublicKey, keygen };
}

function createWebCryptoKEM(
  webCryptoName: string,
  lengths: KEMLengths,
  codec: KeyCodec
): WebCryptoKEM {
  const PROBED_METHODS = ['encapsulateBits', 'decapsulateBits', 'getPublicKey'];
  const {
    algorithm,
    lengths: frozen,
    importSecret,
    getPublicKey,
    keygen,
  } = createKeyOps(webCryptoName, lengths, codec, KEM_USAGES);

  const encapsulate = async (publicKey: Uint8Array) => {
    abytes(publicKey, frozen.publicKey, 'publicKey');
    const subtle = _subtle();
    // Copy to a detached ArrayBuffer-backed view so SharedArrayBuffer views work with WebCrypto.
    const key = await codec.importPublic(
      subtle,
      algorithm,
      copyBytes(publicKey),
      KEM_USAGES.public
    );
    const encapsulated = await subtle.encapsulateBits(algorithm, key);
    // Provider outputs cross a trust boundary: some runtimes expose experimental methods with
    // incomplete implementations. Materialize the secret first so every later rejection can wipe
    // it, including a malformed ciphertext result.
    const sharedSecret = providerBytes(ownProp(encapsulated, 'sharedKey'), 'sharedKey');
    try {
      const cipherText = abytes(
        providerBytes(ownProp(encapsulated, 'ciphertext'), 'ciphertext'),
        frozen.cipherText,
        'cipherText'
      ) as Uint8Array<ArrayBuffer>;
      abytes(sharedSecret, SHARED_SECRET_LENGTH, 'sharedSecret');
      return { cipherText, sharedSecret: sharedSecret };
    } catch (error) {
      cleanBytes(sharedSecret);
      throw error;
    }
  };

  const decapsulate = async (
    cipherText: Uint8Array,
    secretKey: Uint8Array
  ): Promise<Uint8Array<ArrayBuffer>> => {
    // Snapshot the ciphertext: the key import below awaits before WebCrypto reads these bytes.
    const cipher = copyBytes(abytes(cipherText, frozen.cipherText, 'cipherText'));
    const subtle = _subtle();
    const key = await importSecret(subtle, secretKey);
    const sharedSecret = providerBytes(
      await subtle.decapsulateBits(algorithm, key, cipher),
      'sharedKey'
    );
    try {
      return abytes(sharedSecret, SHARED_SECRET_LENGTH, 'sharedSecret');
    } catch (error) {
      cleanBytes(sharedSecret);
      throw error;
    }
  };

  const probeSupport = async (): Promise<boolean> => {
    let secretKey: Uint8Array | undefined;
    let encapsulatedSecret: Uint8Array | undefined;
    let decapsulatedSecret: Uint8Array | undefined;
    try {
      const subtle = _subtle();
      for (const method of PROBED_METHODS) if (typeof subtle[method] !== 'function') return false;
      const generated = await keygen();
      secretKey = generated.secretKey;
      const { publicKey } = generated;
      const encapsulated = await encapsulate(publicKey);
      encapsulatedSecret = encapsulated.sharedSecret;
      decapsulatedSecret = await decapsulate(encapsulated.cipherText, secretKey);
      return (
        equalBytes(await getPublicKey(secretKey), publicKey) &&
        equalBytes(encapsulatedSecret, decapsulatedSecret)
      );
    } catch {
      return false;
    } finally {
      // A failed provider can throw at any point after producing secret material. Never let the
      // support probe retain a generated seed or shared-secret output that it received.
      if (secretKey !== undefined) cleanBytes(secretKey);
      if (encapsulatedSecret !== undefined) cleanBytes(encapsulatedSecret);
      if (decapsulatedSecret !== undefined) cleanBytes(decapsulatedSecret);
    }
  };
  let supportProbe: Promise<boolean> | undefined;
  return Object.freeze({
    webCryptoName,
    lengths: frozen,
    // Publish the pending promise before invoking provider code, which can reenter this wrapper.
    async isSupported() {
      return (supportProbe ??= Promise.resolve().then(probeSupport));
    },
    keygen,
    getPublicKey,
    encapsulate,
    decapsulate,
  });
}

function createWebCryptoSigner(
  webCryptoName: string,
  lengths: SignerLengths,
  codec: KeyCodec
): WebCryptoSigner {
  const PROBED_METHODS = ['sign', 'verify', 'getPublicKey'];
  const {
    algorithm,
    lengths: frozen,
    importSecret,
    getPublicKey,
    keygen,
  } = createKeyOps(webCryptoName, lengths, codec, SIGN_USAGES);

  const validateInput = (msg: Uint8Array, opts: WebCryptoSignOpts = {}) => {
    const { context } = validateVerOpts(opts);
    abytes(msg, undefined, 'msg');
    if (context !== undefined && context.length > 255)
      throw new RangeError('context should be 255 bytes or less');
    return context;
  };

  // Snapshots the message and optional context after validation: the key import below awaits
  // before WebCrypto reads them. Empty context is normalized to omitted context per FIPS 204.
  const withInput = async <T>(
    msg: Uint8Array,
    context: Uint8Array | undefined,
    use: (message: Uint8Array<ArrayBuffer>, params: typeof algorithm) => Promise<T>
  ): Promise<T> => {
    const message = copyBytes(msg);
    let ctx: Uint8Array<ArrayBuffer> | undefined;
    try {
      if (context?.length) {
        ctx = copyBytes(context);
        if (ctx.length > 255) throw new RangeError('context should be 255 bytes or less');
      }
      const params = ctx ? dict({ name: webCryptoName, context: ctx }) : algorithm;
      return await use(message, params);
    } finally {
      cleanBytes(message);
      if (ctx) cleanBytes(ctx);
    }
  };

  const sign = async (
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts?: WebCryptoSignOpts
  ): Promise<Uint8Array<ArrayBuffer>> => {
    const context = validateInput(msg, opts);
    abytes(secretKey, frozen.secretKey, 'secretKey');
    const subtle = _subtle();
    return withInput(msg, context, async (message, params) => {
      const key = await importSecret(subtle, secretKey);
      const signature = providerBytes(await subtle.sign(params, key, message), 'signature');
      return abytes(signature, frozen.signature, 'signature');
    });
  };

  const verify = async (
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array,
    opts?: WebCryptoSignOpts
  ): Promise<boolean> => {
    abytes(sig, frozen.signature, 'signature');
    const context = validateInput(msg, opts);
    abytes(publicKey, frozen.publicKey, 'publicKey');
    const subtle = _subtle();
    return withInput(msg, context, async (message, params) => {
      const signature = copyBytes(sig);
      try {
        const key = await codec.importPublic(
          subtle,
          algorithm,
          copyBytes(publicKey),
          SIGN_USAGES.public
        );
        const result = await subtle.verify(params, key, signature, message);
        if (typeof result !== 'boolean') throw new TypeError('WebCrypto "verify" expected boolean');
        return result;
      } finally {
        cleanBytes(signature);
      }
    });
  };

  const probeSupport = async (): Promise<boolean> => {
    let secretKey: Uint8Array | undefined;
    try {
      const subtle = _subtle();
      for (const method of PROBED_METHODS) if (typeof subtle[method] !== 'function') return false;
      const generated = await keygen();
      secretKey = generated.secretKey;
      const { publicKey } = generated;
      const message = Uint8Array.of(1, 2, 3);
      const signature = await sign(message, secretKey);
      const tampered = signature.slice();
      tampered[0] ^= 1;
      return (
        equalBytes(await getPublicKey(secretKey), publicKey) &&
        (await verify(signature, message, publicKey)) &&
        !(await verify(tampered, message, publicKey))
      );
    } catch {
      return false;
    } finally {
      if (secretKey !== undefined) cleanBytes(secretKey);
    }
  };
  let supportProbe: Promise<boolean> | undefined;
  return Object.freeze({
    webCryptoName,
    lengths: frozen,
    // Publish the pending promise before invoking provider code, which can reenter this wrapper.
    async isSupported() {
      return (supportProbe ??= Promise.resolve().then(probeSupport));
    },
    keygen,
    getPublicKey,
    sign,
    verify,
  });
}

const mlKem = (name: MLKEMName, publicKey: number, cipherText: number) =>
  createWebCryptoKEM(
    name,
    { seed: 64, secretKey: 64, publicKey, cipherText },
    rawCodec
  ) as WebCryptoMLKEM;

/** WebCrypto ML-KEM-512 wrapper. */
export const ml_kem512: WebCryptoMLKEM = /* @__PURE__ */ mlKem('ML-KEM-512', 800, 768);
/** WebCrypto ML-KEM-768 wrapper. */
export const ml_kem768: WebCryptoMLKEM = /* @__PURE__ */ mlKem('ML-KEM-768', 1184, 1088);
/** WebCrypto ML-KEM-1024 wrapper. */
export const ml_kem1024: WebCryptoMLKEM = /* @__PURE__ */ mlKem('ML-KEM-1024', 1568, 1568);

/** WebCrypto ML-KEM-768 + X25519 (X-Wing) wrapper. */
export const ml_kem768_x25519: WebCryptoKEM = /* @__PURE__ */ createWebCryptoKEM(
  'MLKEM768-X25519',
  { seed: 32, secretKey: 32, publicKey: 1216, cipherText: 1120 },
  /* @__PURE__ */ jwkCodec('MLKEM768-X25519')
);

const mlDsa = (name: MLDSAName, publicKey: number, signature: number) =>
  createWebCryptoSigner(
    name,
    { seed: 32, secretKey: 32, publicKey, signature },
    rawCodec
  ) as WebCryptoMLDSA;

/** WebCrypto ML-DSA-44 wrapper. */
export const ml_dsa44: WebCryptoMLDSA = /* @__PURE__ */ mlDsa('ML-DSA-44', 1312, 2420);
/** WebCrypto ML-DSA-65 wrapper. */
export const ml_dsa65: WebCryptoMLDSA = /* @__PURE__ */ mlDsa('ML-DSA-65', 1952, 3309);
/** WebCrypto ML-DSA-87 wrapper. */
export const ml_dsa87: WebCryptoMLDSA = /* @__PURE__ */ mlDsa('ML-DSA-87', 2592, 4627);
