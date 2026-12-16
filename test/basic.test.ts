import {
  sha256 as awasmSha256,
  sha3_256 as awasmSha3_256,
  shake128_32 as awasmShake128_32,
  shake256 as awasmShake256,
} from '@awasm/noble';
import {
  keccak_512,
  sha3_224,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake128_32,
  shake256,
} from '@noble/hashes/sha3.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { deepStrictEqual as eql, notDeepStrictEqual, throws } from 'node:assert';
import { runInNewContext } from 'node:vm';
import { falcon512 } from '../src/falcon.ts';
import { ecSigner, expandSeedXof } from '../src/hybrid.ts';
import { genCrystals, XOF128, XOF256 } from '../src/_crystals.ts';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '../src/ml-dsa.ts';
import mlDsaWasm from '../src/targets/wasm/ml-dsa.ts';
import { ml_kem1024, ml_kem512, ml_kem768 } from '../src/ml-kem.ts';
import { slh_dsa_sha2_128f, slh_dsa_shake_128f } from '../src/slh-dsa.ts';
import {
  abytes,
  copyBytes,
  getMask,
  getMessage,
  getMessagePrehash,
  randomBytes,
  SIG_OPT_KEYS,
  splitCoder,
  validateOpts,
  validateSigOpts,
  validateVerOpts,
  VER_OPT_KEYS,
  vecCoder,
} from '../src/utils.ts';

// A caller-owned view that detects decoding through the original input. Use a valid value so
// these checks exercise the normal verification and decapsulation paths without timing a race.
function sharedInput(bytes: Uint8Array): Uint8Array {
  // Some runtimes (e.g. browsers without cross-origin isolation) do not expose SharedArrayBuffer;
  // the overridden subarray below still detects decoding through the caller-owned view.
  const buffer =
    typeof SharedArrayBuffer !== 'undefined'
      ? new SharedArrayBuffer(bytes.length + 2)
      : new ArrayBuffer(bytes.length + 2);
  const view = new Uint8Array(buffer, 1, bytes.length);
  view.set(bytes);
  Object.defineProperty(view, 'subarray', {
    value() {
      throw new Error('decoded caller-owned input');
    },
  });
  return view;
}

describe('Basic', () => {
  it('utils validator constructors', () => {
    throws(() => validateOpts(new Uint8Array([1]) as any), TypeError);
    throws(() => validateVerOpts(new Uint8Array([1]) as any), TypeError);
    throws(() => validateSigOpts(new Uint8Array([1]) as any), TypeError);
    throws(() => validateOpts([] as any), TypeError);
    throws(() => validateVerOpts([] as any), TypeError);
    throws(() => validateSigOpts([] as any), TypeError);
    throws(() => copyBytes('ab' as any), TypeError);
    throws(() => copyBytes([257, -1, 2.9] as any), TypeError);
    throws(() => copyBytes(new Uint16Array([0x0102, 0x0304]) as any), TypeError);
    throws(() => copyBytes(new DataView(new ArrayBuffer(4)) as any), TypeError);
    const c = vecCoder(
      {
        bytesLen: 1,
        encode: (n: number) => Uint8Array.of(n),
        decode: (b: Uint8Array) => b[0] || 0,
      },
      2
    );
    throws(() => c.encode([1]), RangeError);
    throws(() => getMessage(new Uint8Array([1]), new Uint8Array(256)), RangeError);
    throws(() => getMessagePrehash(sha3_256, new Uint8Array([1]), new Uint8Array(256)), RangeError);
  });
  it('length/count arguments require non-negative safe integers', () => {
    const byte = {
      bytesLen: 1,
      encode: (n: number) => Uint8Array.of(n),
      decode: (b: Uint8Array) => b[0] || 0,
    };
    for (const [bad, cls] of [
      ['2', TypeError],
      [null, TypeError],
      [2n, TypeError],
      [NaN, RangeError],
      [1.5, RangeError],
      [-1, RangeError],
      [2 ** 53, RangeError],
    ] as const) {
      throws(() => randomBytes(bad as any), cls);
      throws(() => vecCoder(byte, bad as any), cls);
      throws(() => vecCoder({ ...byte, bytesLen: bad as any }, 2), cls);
      throws(() => splitCoder('x', 1, bad as any), cls);
      throws(() => splitCoder('x', { ...byte, bytesLen: bad as any }), cls);
      throws(() => XOF128(new Uint8Array(32), bad as any), cls);
      throws(() => XOF256(new Uint8Array(32), bad as any), cls);
    }
    throws(() => XOF128(new Uint8Array(32), 0), RangeError);
    eql(splitCoder('x', 1, 0, 2).bytesLen, 3);
    eql(vecCoder(byte, 0).bytesLen, 0);
    eql(XOF128(new Uint8Array(32), 168).get(0, 0)().length, 168);
  });
  it('XOF getBatch matches scalar get including extra-block fallback', () => {
    const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const coords: [number, number][] = [
      [0, 0],
      [1, 2],
      [3, 4],
    ];
    for (const mkXof of [XOF128, XOF256]) {
      const scalar = mkXof(seed);
      const batched = mkXof(seed);
      const batch = batched.getBatch(coords, 1);
      try {
        for (let i = 0; i < coords.length; i++) {
          const [x, y] = coords[i];
          const readScalar = scalar.get(x, y);
          const readBatch = batch.readers[i];
          // Read 3 blocks per lane: block 0 comes from parallel precompute, blocks 1-2 from fallback.
          for (let b = 0; b < 3; b++) eql(readBatch(), readScalar());
        }
      } finally {
        batch.clean();
        scalar.clean();
        batched.clean();
      }
    }
  });
  it('accepts @awasm/noble hashes in prehash and hybrid helpers', () => {
    const msg = Uint8Array.from([1, 2, 3]);
    eql(getMessagePrehash(awasmSha3_256, msg), getMessagePrehash(sha3_256, msg));
    eql(getMessagePrehash(awasmShake128_32, msg), getMessagePrehash(shake128_32, msg));
    const dsaKeys = ml_dsa44.keygen(new Uint8Array(32));
    const dsaPre = ml_dsa44.prehash(awasmSha256);
    const dsaSig = dsaPre.sign(msg, dsaKeys.secretKey, { extraEntropy: false });
    eql(dsaPre.verify(dsaSig, msg, dsaKeys.publicKey), true);
    const slhKeys = slh_dsa_sha2_128f.keygen(new Uint8Array(48));
    const slhPre = slh_dsa_sha2_128f.prehash(awasmSha256);
    const slhSig = slhPre.sign(msg, slhKeys.secretKey, { extraEntropy: false });
    eql(slhPre.verify(slhSig, msg, slhKeys.publicKey), true);
    eql(expandSeedXof(awasmShake256)(msg, 48), expandSeedXof(shake256)(msg, 48));
  });
  it('SLH-DSA verify accepts unaligned byte views', () => {
    const seed = Uint8Array.from({ length: slh_dsa_sha2_128f.lengths.seed! }, (_, i) => i);
    const msg = Uint8Array.from([1, 2, 3]);
    const rand = Uint8Array.from(
      { length: slh_dsa_sha2_128f.lengths.signRand! },
      (_, i) => 255 - i
    );
    const keys = slh_dsa_sha2_128f.keygen(seed);
    const sig = slh_dsa_sha2_128f.sign(msg, keys.secretKey, { extraEntropy: rand });
    const unaligned = (buf: Uint8Array) => {
      const out = new Uint8Array(buf.length + 1);
      out.set(buf, 1);
      return out.subarray(1);
    };
    eql(slh_dsa_sha2_128f.verify(unaligned(sig), unaligned(msg), unaligned(keys.publicKey)), true);
  });
  it('options bags reject null and non-boolean flags', () => {
    const msg = Uint8Array.of(1, 2, 3);
    const keys = ml_dsa44.keygen(new Uint8Array(32));
    const sig = ml_dsa44.sign(msg, keys.secretKey);
    const slhKeys = slh_dsa_shake_128f.keygen(new Uint8Array(48));
    const slhSig = slh_dsa_shake_128f.sign(msg, slhKeys.secretKey);
    for (const [signer, k, s] of [
      [ml_dsa44, keys, sig],
      [ml_dsa44.prehash(sha3_256), keys, ml_dsa44.prehash(sha3_256).sign(msg, keys.secretKey)],
      [ml_dsa44.internal, keys, ml_dsa44.internal.sign(msg, keys.secretKey)],
      [slh_dsa_shake_128f, slhKeys, slhSig],
      [
        slh_dsa_shake_128f.internal,
        slhKeys,
        slh_dsa_shake_128f.internal.sign(msg, slhKeys.secretKey),
      ],
    ] as const) {
      // `undefined` means defaults; `null` is never an options bag.
      eql(signer.verify(s, msg, k.publicKey, undefined), true);
      throws(() => signer.sign(msg, k.secretKey, null as any), TypeError);
      throws(() => signer.verify(s, msg, k.publicKey, null as any), TypeError);
      throws(() => signer.sign(msg, k.secretKey, 1 as any), TypeError);
      throws(() => signer.verify(s, msg, k.publicKey, 'x' as any), TypeError);
      throws(() => signer.sign(msg, k.secretKey, { extraEntropy: null } as any), TypeError);
      throws(() => signer.sign(msg, k.secretKey, { extraEntropy: true } as any), TypeError);
    }
    for (const signer of [ml_dsa44, ml_dsa44.prehash(sha3_256), slh_dsa_shake_128f]) {
      const s = signer === slh_dsa_shake_128f ? slhSig : sig;
      const k = signer === slh_dsa_shake_128f ? slhKeys : keys;
      throws(() => signer.sign(msg, k.secretKey, { context: null } as any), TypeError);
      throws(() => signer.verify(s, msg, k.publicKey, { context: null } as any), TypeError);
    }
    const mu = new Uint8Array(64);
    for (const externalMu of [null, 0, 1, 'true', {}]) {
      throws(() => ml_dsa44.internal.sign(mu, keys.secretKey, { externalMu } as any), TypeError);
      throws(
        () => ml_dsa44.internal.verify(sig, mu, keys.publicKey, { externalMu } as any),
        TypeError
      );
    }
  });
  it('getMask wide 32-bit edges', () => {
    eql(getMask(31), 0x7fffffff);
    eql(getMask(32), 0xffffffff);
    const crystals = genCrystals({
      newPoly: (n: number) => new Uint32Array(n),
      N: 256,
      Q: 3329,
      F: 3303,
      ROOT_OF_UNITY: 17,
      brvBits: 7,
      isKyber: true,
    });
    throws(
      () =>
        crystals.bitsCoder(27, {
          encode: (value: number) => value,
          decode: (value: number) => value,
        }),
      /expected <= 32/
    );
  });
  describe('Immutability', () => {
    it('ML-KEM', () => {
      // keygen
      const seed = randomBytes(64);
      const seedCopy = Uint8Array.from(seed);
      const keys = ml_kem512.keygen(seed);
      eql(seed, seedCopy);
      const secretCopy = Uint8Array.from(keys.secretKey);
      eql(ml_kem512.getPublicKey(keys.secretKey), keys.publicKey);
      eql(keys.secretKey, secretCopy);

      // encapsulate
      const publicKey = Uint8Array.from(keys.publicKey);
      const msg = randomBytes(32);
      const msgCopy = Uint8Array.from(msg);
      const enc = ml_kem512.encapsulate(publicKey, msg);
      eql(publicKey, keys.publicKey);
      eql(msg, msgCopy);
      // decapsulate
      const cipherText = Uint8Array.from(enc.cipherText);
      const secretKey = Uint8Array.from(keys.secretKey);
      const dec = ml_kem512.decapsulate(cipherText, secretKey);
      eql(cipherText, enc.cipherText);
      eql(secretKey, keys.secretKey);
    });
    it('ML-KEM wipes generated randomness when encapsulation throws', () => {
      const crypto = globalThis.crypto as any;
      const getRandomValues = crypto.getRandomValues;
      let generated: Uint8Array | undefined;
      crypto.getRandomValues = (buf: Uint8Array) => {
        generated = buf;
        buf.fill(7);
        return buf;
      };
      try {
        // The public key fails validation after encapsulate() has allocated its own random m.
        throws(() => ml_kem512.encapsulate(new Uint8Array()));
      } finally {
        crypto.getRandomValues = getRandomValues;
      }
      eql(generated, new Uint8Array(32));
    });
    it('ML-DSA', () => {
      // keygen
      const seed = randomBytes(32);
      const seedCopy = Uint8Array.from(seed);
      const keys = ml_dsa44.keygen(seed);
      eql(seed, seedCopy);
      const secretCopy = Uint8Array.from(keys.secretKey);
      eql(ml_dsa44.getPublicKey(keys.secretKey), keys.publicKey);
      eql(keys.secretKey, secretCopy);
      // sign
      const secretKey = Uint8Array.from(keys.secretKey);
      const msg = randomBytes(32);
      const msgCopy = Uint8Array.from(msg);
      const random = randomBytes(32);
      const randomCopy = Uint8Array.from(random);
      const sig = ml_dsa44.sign(msg, secretKey, { extraEntropy: random });
      eql(secretKey, keys.secretKey);
      eql(msg, msgCopy);
      eql(random, randomCopy);
      // verify
      const sigCopy = Uint8Array.from(sig);
      const publicKey = Uint8Array.from(keys.publicKey);
      ml_dsa44.verify(sig, msg, publicKey);
      eql(sig, sigCopy);
      eql(publicKey, keys.publicKey);
      eql(msg, msgCopy);
    });
    it('ML-DSA internal externalMu', () => {
      const cases = { ml_dsa44, ml_dsa65, ml_dsa87 };
      for (const mldsa of Object.values(cases)) {
        const keys = mldsa.keygen();
        const secretKey = Uint8Array.from(keys.secretKey);
        const secretCopy = Uint8Array.from(secretKey);
        const publicKey = Uint8Array.from(keys.publicKey);
        const publicCopy = Uint8Array.from(publicKey);
        const mu = Uint8Array.from({ length: 64 }, (_, i) => i + 1);
        const muCopy = Uint8Array.from(mu);
        const random = randomBytes(mldsa.lengths.signRand);
        const randomCopy = Uint8Array.from(random);
        const sig = mldsa.internal.sign(mu, secretKey, {
          externalMu: true,
          extraEntropy: random,
        });
        eql(secretKey, secretCopy);
        eql(mu, muCopy);
        eql(random, randomCopy);
        const sigCopy = Uint8Array.from(sig);
        eql(mldsa.internal.verify(sig, mu, publicKey, { externalMu: true }), true);
        eql(sig, sigCopy);
        eql(mu, muCopy);
        eql(publicKey, publicCopy);
      }
    });
    it('SLH-DSA', () => {
      // keygen
      const seed = randomBytes(48);
      const seedCopy = Uint8Array.from(seed);
      const keys = slh_dsa_sha2_128f.keygen(seed);
      eql(seed, seedCopy);
      const secretCopy = Uint8Array.from(keys.secretKey);
      eql(slh_dsa_sha2_128f.getPublicKey(keys.secretKey), keys.publicKey);
      eql(keys.secretKey, secretCopy);

      // sign
      const secretKey = Uint8Array.from(keys.secretKey);
      const msg = randomBytes(32);
      const msgCopy = Uint8Array.from(msg);
      const random = randomBytes(slh_dsa_sha2_128f.lengths.signRand);
      const randomCopy = Uint8Array.from(random);
      const sig = slh_dsa_sha2_128f.sign(msg, secretKey, { extraEntropy: random });
      eql(secretKey, keys.secretKey);
      eql(msg, msgCopy);
      eql(random, randomCopy);
      // verify
      const sigCopy = Uint8Array.from(sig);
      const publicKey = Uint8Array.from(keys.publicKey);
      slh_dsa_sha2_128f.verify(sig, msg, publicKey);
      eql(publicKey, keys.publicKey);
      eql(sig, sigCopy);
      eql(msg, msgCopy);
    });
  });
  it('ML-KEM rejects public keys with coeffs above q - 1', () => {
    const msg = randomBytes(32);
    const cases = [
      ['ml_kem512', ml_kem512, 64],
      ['ml_kem768', ml_kem768, 64],
      ['ml_kem1024', ml_kem1024, 64],
    ] as const;
    for (const [_name, kem, seedLen] of cases) {
      const seed = Uint8Array.from({ length: seedLen }, (_, i) => i + 1);
      const { publicKey } = kem.keygen(seed);
      const bad = Uint8Array.from(publicKey);
      bad[0] = 0xff;
      bad[1] = (bad[1] & 0xf0) | 0x0f;
      throws(() => kem.encapsulate(bad, msg), /wrong publicKey modulus/);
    }
  });
  it('ML-KEM modulus check boundary: q-1 valid, q invalid', () => {
    const msg = randomBytes(32);
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const { publicKey } = kem.keygen();
      // First 12-bit little-endian coefficient := q (3329 = 0xd01), smallest invalid value
      const bad = Uint8Array.from(publicKey);
      bad[0] = 0x01;
      bad[1] = (bad[1] & 0xf0) | 0x0d;
      throws(() => kem.encapsulate(bad, msg), /wrong publicKey modulus/);
      // First coefficient := q-1 (3328 = 0xd00), largest valid value: must be accepted
      const ok = Uint8Array.from(publicKey);
      ok[0] = 0x00;
      ok[1] = (ok[1] & 0xf0) | 0x0d;
      kem.encapsulate(ok, msg);
    }
  });
  it('ML-KEM decapsulate validates secretKey hash, ignores z corruption', () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const { publicKey, secretKey } = kem.keygen();
      const { cipherText, sharedSecret } = kem.encapsulate(publicKey);
      // Corrupt stored H(ek) at dk[768k+32 .. 768k+64]: input check must fail
      const badH = Uint8Array.from(secretKey);
      badH[secretKey.length - 96 + 32] ^= 1;
      throws(() => kem.decapsulate(cipherText, badH), /hash check failed/);
      // Corrupting z (last 32 bytes) must not affect valid decapsulation:
      // z is only used on the implicit-rejection path
      const badZ = Uint8Array.from(secretKey);
      badZ[secretKey.length - 1] ^= 1;
      eql(kem.decapsulate(cipherText, badZ), sharedSecret);
    }
  });
  it('ML-KEM prepared public key matches one-shot API', () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const { publicKey, secretKey } = kem.keygen();
      const prepared = kem.prepare(publicKey);
      eql(prepared.publicKey, publicKey);
      // encapsulate: same ciphertext + shared secret for the same msg
      const msg = randomBytes(32);
      const a = kem.encapsulate(publicKey, msg);
      const b = prepared.encapsulate(msg);
      eql(b.cipherText, a.cipherText);
      eql(b.sharedSecret, a.sharedSecret);
      // decapsulate: valid and implicit-rejection paths agree with the one-shot API
      eql(prepared.decapsulate(a.cipherText, secretKey), a.sharedSecret);
      const bad = Uint8Array.from(a.cipherText);
      bad[0] ^= 1;
      eql(prepared.decapsulate(bad, secretKey), kem.decapsulate(bad, secretKey));
      // secretKey from a different keypair is rejected
      const other = kem.keygen();
      throws(() => prepared.decapsulate(a.cipherText, other.secretKey), /does not match/);
      // malformed publicKey is rejected at prepare() time
      const badPk = Uint8Array.from(publicKey);
      badPk[0] = 0xff;
      badPk[1] |= 0x0f;
      throws(() => kem.prepare(badPk), /wrong publicKey modulus/);
      // prepared key is detached: mutating the source publicKey has no effect
      const pkCopy = Uint8Array.from(publicKey);
      publicKey.fill(0);
      eql(prepared.encapsulate(msg).cipherText, a.cipherText);
      publicKey.set(pkCopy);
    }
  });
  it('ML-KEM prepared public key throws after clean()', () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const { publicKey, secretKey } = kem.keygen();
      const prepared = kem.prepare(publicKey);
      const { cipherText } = prepared.encapsulate();
      prepared.clean();
      throws(() => prepared.encapsulate(), /used after clean/);
      throws(() => prepared.decapsulate(cipherText, secretKey), /used after clean/);
      prepared.clean(); // idempotent
    }
  });
  it('ML-KEM snapshots public keys and ciphertexts in the one-shot and prepared APIs', () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const { publicKey, secretKey } = kem.keygen(new Uint8Array(64));
      const msg = new Uint8Array(32);
      const expected = kem.encapsulate(publicKey, msg);
      const sharedKey = sharedInput(publicKey);
      eql(kem.encapsulate(sharedKey, msg), expected);
      const prepared = kem.prepare(sharedKey);
      try {
        eql(prepared.encapsulate(msg), expected);
        const shared = sharedInput(expected.cipherText);
        eql(kem.decapsulate(shared, secretKey), expected.sharedSecret);
        eql(prepared.decapsulate(shared, secretKey), expected.sharedSecret);
      } finally {
        prepared.clean();
      }
    }
  });
  it('ML-KEM returns an exact-size shared-secret buffer on every path', () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const { publicKey, secretKey } = kem.keygen(new Uint8Array(64));
      const prepared = kem.prepare(publicKey);
      try {
        const msg = new Uint8Array(32);
        const { cipherText, sharedSecret } = kem.encapsulate(publicKey, msg);
        const bad = cipherText.slice();
        bad[0] ^= 1;
        for (const secret of [
          sharedSecret,
          prepared.encapsulate(msg).sharedSecret,
          kem.decapsulate(cipherText, secretKey),
          prepared.decapsulate(cipherText, secretKey),
          kem.decapsulate(bad, secretKey),
          prepared.decapsulate(bad, secretKey),
        ]) {
          eql(secret.byteLength, 32);
          eql(secret.buffer.byteLength, 32);
          eql(secret.byteOffset, 0);
        }
      } finally {
        prepared.clean();
      }
    }
  });
  it('ML-KEM implicit rejection returns J(z || cipherText)', () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const seed = randomBytes(64);
      const { publicKey, secretKey } = kem.keygen(seed);
      const { cipherText, sharedSecret } = kem.encapsulate(publicKey);
      eql(kem.decapsulate(cipherText, secretKey), sharedSecret);
      // Tampered ciphertext: no throw, and K̄ = J(z ‖ c) = SHAKE256(z || c, 32), z = seed[32:64]
      const bad = Uint8Array.from(cipherText);
      bad[0] ^= 1;
      const rejected = kem.decapsulate(bad, secretKey);
      notDeepStrictEqual(rejected, sharedSecret);
      const expected = shake256
        .create({ dkLen: 32 })
        .update(seed.subarray(32))
        .update(bad)
        .digest();
      eql(rejected, expected);
      // Implicit rejection is deterministic
      eql(kem.decapsulate(bad, secretKey), rejected);
    }
  });
  it('ML-DSA decodes an owned signature during verification', () => {
    const msg = Uint8Array.of(1, 2, 3);
    for (const dsa of [ml_dsa44, ml_dsa65, ml_dsa87]) {
      const { publicKey, secretKey } = dsa.keygen(new Uint8Array(32));
      for (const signer of [dsa, dsa.internal, dsa.prehash(sha3_512)]) {
        const sig = sharedInput(signer.sign(msg, secretKey, { extraEntropy: false }));
        eql(signer.verify(sig, msg, publicKey), true);
        eql(signer.verify(sig, Uint8Array.of(4), publicKey), false);
      }
    }
  });
  it('ML-DSA externalMu requires 64-byte mu', () => {
    const { publicKey, secretKey } = ml_dsa65.keygen();
    const mu = Uint8Array.from({ length: 64 }, (_, i) => i);
    const sig = ml_dsa65.internal.sign(mu, secretKey, { externalMu: true, extraEntropy: false });
    eql(ml_dsa65.internal.verify(sig, mu, publicKey, { externalMu: true }), true);
    for (const bad of [new Uint8Array(0), new Uint8Array(63), new Uint8Array(65)]) {
      throws(() =>
        ml_dsa65.internal.sign(bad, secretKey, { externalMu: true, extraEntropy: false })
      );
      throws(() => ml_dsa65.internal.verify(sig, bad, publicKey, { externalMu: true }));
    }
  });
  it('ML-DSA prepares and cleans entropy before secret expansion', () => {
    let calls = 0;
    let generated: Uint8Array | undefined;
    const getRandomValues = globalThis.crypto.getRandomValues;
    globalThis.crypto.getRandomValues = ((bytes: Uint8Array) => {
      calls++;
      generated = bytes;
      return bytes.fill(0xa5);
    }) as typeof globalThis.crypto.getRandomValues;
    try {
      throws(() => ml_dsa44.internal.sign(Uint8Array.of(1), new Uint8Array()), /secretKey/);
      // RNG must run before secret decoding, but its output must not survive a decode failure.
      eql({ calls, generated }, { calls: 1, generated: new Uint8Array(32) });
      const badKey = new Uint8Array(ml_dsa44.lengths.secretKey);
      // First packed eta coefficient: 7 decodes outside ML-DSA-44's [-2, 2] range.
      badKey[32 + 32 + 64] = 7;
      throws(() => ml_dsa44.internal.sign(Uint8Array.of(1), badKey), /malformed key/);
      eql({ calls, generated }, { calls: 2, generated: new Uint8Array(32) });
      const callerEntropy = new Uint8Array(32).fill(0x5a);
      throws(
        () =>
          ml_dsa44.internal.sign(Uint8Array.of(1), badKey, {
            extraEntropy: callerEntropy,
          }),
        /malformed key/
      );
      eql({ calls, callerEntropy }, { calls: 2, callerEntropy: new Uint8Array(32).fill(0x5a) });
      globalThis.crypto.getRandomValues = (() => {
        throw new Error('rng failed');
      }) as typeof globalThis.crypto.getRandomValues;
      // An RNG failure must win before malformed secret material is decoded or expanded.
      throws(() => ml_dsa44.internal.sign(Uint8Array.of(1), new Uint8Array()), /rng failed/);
      throws(
        () =>
          ml_dsa44.internal.sign(Uint8Array.of(1), new Uint8Array(), {
            extraEntropy: new Uint8Array(),
          }),
        /extraEntropy/
      );
    } finally {
      globalThis.crypto.getRandomValues = getRandomValues;
    }
  });
  it('ML-DSA verify returns false on malformed hint encoding', () => {
    // [signer, OMEGA, K] per FIPS 204 Table 1; hint block is the trailing OMEGA+K bytes.
    const cases = [
      [ml_dsa44, 80, 4],
      [ml_dsa65, 55, 6],
      [ml_dsa87, 75, 8],
    ] as const;
    const msg = new Uint8Array([1, 2, 3]);
    for (const [dsa, OMEGA, K] of cases) {
      const { publicKey, secretKey } = dsa.keygen();
      const sig = dsa.sign(msg, secretKey, { extraEntropy: false });
      eql(dsa.verify(sig, msg, publicKey), true);
      // Hint counter above OMEGA: sigDecode must return ⊥ → false, not throw
      const badCounter = Uint8Array.from(sig);
      badCounter[badCounter.length - 1] = OMEGA + 1;
      eql(dsa.verify(badCounter, msg, publicKey), false);
      // Non-zero hint padding byte (if padding exists for this signature): non-canonical → false
      const hintStart = sig.length - (OMEGA + K);
      const totalHints = sig[sig.length - 1];
      if (totalHints < OMEGA) {
        const badPad = Uint8Array.from(sig);
        badPad[hintStart + OMEGA - 1] = 1; // padding region [totalHints, OMEGA) must be zero
        eql(dsa.verify(badPad, msg, publicKey), false);
      }
      // Wrong length is misuse: RangeError, not false. Wrong type stays TypeError.
      throws(() => dsa.verify(sig.subarray(0, sig.length - 1), msg, publicKey), RangeError);
      throws(() => dsa.internal.verify(new Uint8Array(sig.length + 1), msg, publicKey), RangeError);
      throws(() => dsa.verify(sig, msg, publicKey.subarray(1)), RangeError);
      throws(() => dsa.internal.verify(new Uint16Array(1) as any, msg, publicKey), TypeError);
    }
  });
  it('SLH-DSA binds the context length to the signature', () => {
    const data = Uint8Array.from({ length: 256 }, (_, i) => i);
    const splits = [0, 1, 32, 254, 255];
    for (const slh of [slh_dsa_sha2_128f, slh_dsa_shake_128f]) {
      const { publicKey, secretKey } = slh.keygen(new Uint8Array(48));
      for (const n of splits) {
        const context = data.subarray(0, n);
        const msg = data.subarray(n);
        const sig = slh.sign(msg, secretKey, { context, extraEntropy: false });
        // Construct FIPS 205 Algorithm 22's M' independently of getMessage().
        eql(slh.internal.verify(sig, Uint8Array.of(0, n, ...data), publicKey), true);
        // Keep ctx || msg identical. Only the length byte changes.
        for (const i of splits) {
          const opts = { context: data.subarray(0, i) };
          eql(slh.verify(sig, data.subarray(i), publicKey, opts), i === n, `split ${n} -> ${i}`);
        }
        if (n > 0) {
          const bad = context.slice();
          bad[n - 1] ^= 1;
          eql(slh.verify(sig, msg, publicKey, { context: bad }), false);
        }
        if (n === 255) {
          throws(() => slh.sign(msg, secretKey, { context: data }), RangeError);
          throws(() => slh.verify(sig, msg, publicKey, { context: data }), RangeError);
        }
      }
    }
  });
  it('SLH-DSA verify throws on wrong-length signature', () => {
    // Like ml-dsa: a wrong signature/publicKey *length* is misuse (RangeError), while a
    // correctly-sized signature that fails verification returns false.
    for (const slh of [slh_dsa_sha2_128f, slh_dsa_shake_128f]) {
      const { publicKey, secretKey } = slh.keygen();
      const msg = new Uint8Array([1, 2, 3]);
      const sig = slh.sign(msg, secretKey);
      eql(slh.verify(sig, msg, publicKey), true);
      const bad = sig.slice();
      bad[0] ^= 1;
      eql(slh.verify(bad, msg, publicKey), false);
      throws(() => slh.verify(sig.subarray(0, sig.length - 1), msg, publicKey), RangeError);
      const longer = new Uint8Array(sig.length + 1);
      longer.set(sig);
      throws(() => slh.verify(longer, msg, publicKey), RangeError);
      throws(() => slh.verify(new Uint8Array(0), msg, publicKey), RangeError);
      throws(() => slh.internal.verify(new Uint8Array(0), msg, publicKey), RangeError);
      throws(() => slh.verify(sig, msg, publicKey.subarray(1)), RangeError);
      throws(() => slh.verify(new Uint16Array() as any, msg, publicKey), TypeError);
      throws(() => slh.internal.verify(new Uint16Array() as any, msg, publicKey), TypeError);
    }
  });
  it('Hash compatibility', () => {
    const keys44 = ml_dsa44.keygen();
    const keys65 = ml_dsa65.keygen();
    const keys87 = ml_dsa87.keygen();
    const msg = new Uint8Array([1, 2, 3, 4]);
    throws(() => ml_dsa44.prehash(sha3_224).sign(msg, keys44.secretKey));
    ml_dsa44.prehash(sha3_256).sign(msg, keys44.secretKey);
    ml_dsa44.prehash(shake128_32).sign(msg, keys44.secretKey);
    throws(() => ml_dsa44.prehash(shake128).sign(msg, keys44.secretKey)); // small output
    throws(() => ml_dsa44.prehash(keccak_512).sign(msg, keys44.secretKey)); // non nist hash
    throws(() => ml_dsa65.prehash(sha3_256).sign(msg, keys65.secretKey));
    ml_dsa65.prehash(sha3_384).sign(msg, keys65.secretKey);
    throws(() => ml_dsa87.prehash(sha3_384).sign(msg, keys87.secretKey));
    ml_dsa87.prehash(sha3_512).sign(msg, keys87.secretKey);
  });
  describe('sign/ver opts', () => {
    for (const [k, v] of Object.entries({
      ml_dsa65,
      slh_dsa_sha2_128f,
      ml_dsa65_sha3_384: ml_dsa65.prehash(sha3_384),
      slh_dsa_sha2_128f_sha3_384: slh_dsa_sha2_128f.prehash(sha3_384),
    })) {
      it(k, () => {
        const keys = v.keygen();
        const msg = new Uint8Array();
        const context = new Uint8Array([1, 2, 3]);
        // no opts
        const sig = v.sign(msg, keys.secretKey);
        eql(v.verify(sig, msg, keys.publicKey), true);
        // Context
        const sig2 = v.sign(msg, keys.secretKey, { context });
        eql(v.verify(sig2, msg, keys.publicKey, { context }), true);
        // Check that context separation actually works
        eql(v.verify(sig2, msg, keys.publicKey), false);
        eql(v.verify(sig, msg, keys.publicKey, { context }), false);
        // Type check
        throws(() => v.sign(msg, keys.secretKey, new Uint8Array(v.length.signRandBytes)));
        throws(() => v.sign(msg, keys.secretKey, context));
        throws(() => v.sign(msg, keys.secretKey, false));
        throws(() => v.verify(sig, msg, keys.publicKey, false));
        throws(() => v.verify(sig, msg, keys.publicKey, context));
        throws(() => v.sign(msg, keys.secretKey, { extraEntropy: true }));
        // A misspelled option must not be silently dropped. Ignoring it made
        // `{ ctx }` sign with no domain separation, succeed, and verify for anyone
        // who also supplied none: a security parameter lost with no signal.
        throws(() => v.sign(msg, keys.secretKey, { ctx: context }));
        throws(() => v.verify(sig, msg, keys.publicKey, { ctx: context }));
        throws(() => v.sign(msg, keys.secretKey, { context, extraEntopy: false }));
        // `undefined` means unset everywhere else in these validators, and building
        // an options bag by spread is a normal way to reach them, so a present-but
        // -undefined key must stay equivalent to omitting it.
        eql(
          v.verify(v.sign(msg, keys.secretKey, { context: undefined }), msg, keys.publicKey),
          true
        );
      });
    }

    it('pre-hash XOFs must produce the length their OID denotes', () => {
      // getMessagePrehash embeds hash.oid beside hash(msg). RFC 8702 and FIPS 204
      // §5.4.1 fix id-shake128 to 256-bit output and id-shake256 to 512-bit, so a
      // bare noble-hashes default, which is half of each, signs an M' claiming a
      // length it does not have. Only noble would verify it.
      throws(() => ml_dsa44.prehash(shake256));
      throws(() => ml_dsa44.prehash(shake128));
      throws(() => slh_dsa_sha2_128f.prehash(shake256));
      // Correct lengths still work.
      const wide = (h: any, len: number) => {
        const f: any = (m: Uint8Array) => h.create({ dkLen: len }).update(m).digest();
        f.outputLen = len;
        f.blockLen = h.blockLen;
        f.create = () => h.create({ dkLen: len });
        f.oid = h.oid;
        return f;
      };
      const keys = ml_dsa44.keygen();
      const msg = new Uint8Array([1, 2, 3]);
      const signer = ml_dsa44.prehash(wide(shake256, 64));
      eql(signer.verify(signer.sign(msg, keys.secretKey), msg, keys.publicKey), true);
      // The strength bound still applies on its own: SHAKE128 at its OID length is
      // 128-bit collision strength, which is not enough for ML-DSA-87.
      throws(() => ml_dsa87.prehash(wide(shake128, 32)));
    });

    it('pre-hash rejects an OID outside the NIST hash arc', () => {
      // A strong digest with an OID FIPS 204/205 does not define must still be refused: the OID
      // is signed into M', so a non-NIST one yields signatures no conformant verifier accepts.
      // sha512 is used so the strength and XOF-length checks cannot be what rejects it.
      const oid = Uint8Array.from(sha512.oid!);
      oid[2] ^= 1; // leave the DER length intact, move off 2.16.840.1.101.3.4.2
      const foreign = Object.assign((m: Uint8Array) => sha512(m), sha512, { oid });
      for (const algorithm of [ml_dsa44, slh_dsa_sha2_128f])
        throws(() => algorithm.prehash(foreign), /expected NIST hash/);
      // Control: the genuine sha512 descriptor is accepted.
      for (const algorithm of [ml_dsa44, slh_dsa_sha2_128f]) algorithm.prehash(sha512);
    });

    it('prehash checks the actual digest length before signing or verifying', () => {
      const msg = Uint8Array.of(1, 2, 3);
      const hash = Object.assign((m: Uint8Array) => shake256(m), shake256, { outputLen: 64 });
      throws(() => getMessagePrehash(hash, msg), /hash\(msg\).*length 64/);
      for (const algorithm of [ml_dsa87, slh_dsa_sha2_128f]) {
        const signer = algorithm.prehash(hash);
        const { publicKey, secretKey } = signer.keygen();
        throws(() => signer.sign(msg, secretKey), /hash\(msg\).*length 64/);
        throws(() => signer.verify(new Uint8Array(0), msg, publicKey), /hash\(msg\).*length 64/);
      }
    });

    it('externalMu is internal-only, and says so instead of being ignored', () => {
      const keys = ml_dsa65.keygen();
      const mu = new Uint8Array(64).fill(7);
      // The public wrappers cannot honour it: sign wraps the message before the
      // 64-byte check, and verify never forwarded opts at all, so it returned false
      // for a perfectly valid external-mu signature. Rejecting is the honest answer.
      throws(() => ml_dsa65.sign(mu, keys.secretKey, { externalMu: true }));
      throws(() => ml_dsa65.verify(new Uint8Array(3309), mu, keys.publicKey, { externalMu: true }));
      // The internal surface still accepts it.
      const sig = ml_dsa65.internal.sign(mu, keys.secretKey, { externalMu: true });
      eql(ml_dsa65.internal.verify(sig, mu, keys.publicKey, { externalMu: true }), true);
    });

    it('the internal surface rejects keys it does not read', () => {
      // The public wrappers consume `context` when they format M', so it must not travel
      // down with the rest of the bag: accepting a key and then not acting on it is the
      // same silent downgrade a misspelling causes. `extraEntropy` is signing-only.
      const keys = ml_dsa65.keygen();
      const mu = new Uint8Array(64).fill(7);
      const context = new Uint8Array([1, 2, 3]);
      const sig = ml_dsa65.internal.sign(mu, keys.secretKey, { externalMu: true });
      throws(() =>
        ml_dsa65.internal.sign(mu, keys.secretKey, { externalMu: true, context } as any)
      );
      throws(() =>
        ml_dsa65.internal.verify(sig, mu, keys.publicKey, { externalMu: true, context } as any)
      );
      throws(() =>
        ml_dsa65.internal.verify(sig, mu, keys.publicKey, {
          externalMu: true,
          extraEntropy: false,
        } as any)
      );
      // The public wrappers keep working, which is what forwards the stripped bag.
      const msg = new Uint8Array([9, 9]);
      const pubSig = ml_dsa65.sign(msg, keys.secretKey, { context });
      eql(ml_dsa65.verify(pubSig, msg, keys.publicKey, { context }), true);
      eql(ml_dsa65.verify(pubSig, msg, keys.publicKey), false);
    });

    it('reads known options as own properties', () => {
      const keys = ml_dsa44.keygen(new Uint8Array(32));
      const msg = new Uint8Array([1, 2, 3]);
      // Known options inherited from a non-Object.prototype prototype (here a class getter) are
      // rejected: silently ignoring them is unsafe, while consuming them would make shared-prototype
      // pollution a cryptographic control surface.
      class DeterministicOpts {
        get extraEntropy() {
          return false as const;
        }
      }
      const inherited = new DeterministicOpts();
      throws(() => ml_dsa44.sign(msg, keys.secretKey, inherited));

      // Own known options are honoured even when non-enumerable.
      const hidden = {};
      Object.defineProperty(hidden, 'extraEntropy', { value: false });
      eql(validateSigOpts(hidden).extraEntropy, false);

      // Null-prototype bags and their enumerable own values remain supported.
      const nullProto = Object.create(null);
      nullProto.extraEntropy = false;
      eql(
        ml_dsa44.sign(msg, keys.secretKey, nullProto),
        ml_dsa44.sign(msg, keys.secretKey, nullProto)
      );

      // An own accessor is read exactly once before later validation/use.
      let getterCalls = 0;
      const accessor = {};
      Object.defineProperty(accessor, 'extraEntropy', {
        enumerable: true,
        get() {
          getterCalls++;
          return false;
        },
      });
      eql(validateSigOpts(accessor).extraEntropy, false);
      eql(getterCalls, 1);

      // Unknown keys are only checked as enumerable own properties; inherited unknown keys are not
      // read at all. Unknown keys this call site does not accept never enter the snapshot.
      const inheritedTypo = Object.create({ ctx: new Uint8Array([1]) });
      eql(ml_dsa44.sign(msg, keys.secretKey, inheritedTypo).length, ml_dsa44.lengths.signature);
      throws(() => ml_dsa44.sign(msg, keys.secretKey, { ctx: new Uint8Array([1]) } as any));
      const inheritedNullProto = Object.create(null);
      inheritedNullProto.context = new Uint8Array([1]);
      throws(
        () => ml_dsa44.sign(msg, keys.secretKey, Object.create(inheritedNullProto)),
        TypeError
      );
      const hiddenExternalMu = {};
      Object.defineProperty(hiddenExternalMu, 'externalMu', { value: true });
      eql((validateSigOpts(hiddenExternalMu) as any).externalMu, undefined);
      // internal.sign does not know `context`, so an inherited one is never read; an inherited
      // known key (externalMu) still throws.
      const inheritedContext = Object.create({ context: new Uint8Array([1]) });
      eql(
        ml_dsa44.internal.sign(msg, keys.secretKey, inheritedContext).length,
        ml_dsa44.lengths.signature
      );
      const inheritedMu = Object.create({ externalMu: false });
      throws(() => ml_dsa44.internal.sign(msg, keys.secretKey, inheritedMu), TypeError);
    });

    it('ignores Object.prototype pollution in signing options and internals', () => {
      const withPoison = (key: PropertyKey, value: unknown, run: () => void) => {
        const previous = Object.getOwnPropertyDescriptor(Object.prototype, key);
        Object.defineProperty(Object.prototype, key, {
          configurable: true,
          enumerable: true,
          writable: true,
          value,
        });
        try {
          run();
        } finally {
          if (previous === undefined) delete (Object.prototype as any)[key];
          else Object.defineProperty(Object.prototype, key, previous);
        }
      };

      // The validators return detached option records; omitted keys cannot fall through.
      withPoison('extraEntropy', false, () => {
        const normalized = validateSigOpts({});
        eql(Object.getPrototypeOf(normalized), null);
        eql(normalized.extraEntropy, undefined);
      });

      const seed = new Uint8Array(32);
      const keys = ml_dsa44.keygen(seed);
      const msg = new Uint8Array([1, 2, 3]);
      const expected = ml_dsa44.sign(msg, keys.secretKey, { extraEntropy: false });
      const prehash = ml_dsa44.prehash(sha3_256);
      const expectedPrehash = prehash.sign(msg, keys.secretKey, { extraEntropy: false });

      withPoison('context', new Uint8Array([9]), () => {
        eql(ml_dsa44.sign(msg, keys.secretKey, { extraEntropy: false }), expected);
        eql(ml_dsa44.verify(expected, msg, keys.publicKey), true);
        eql(prehash.sign(msg, keys.secretKey, { extraEntropy: false }), expectedPrehash);
        eql(prehash.verify(expectedPrehash, msg, keys.publicKey), true);
      });

      const M = getMessage(msg);
      const expectedInternal = ml_dsa44.internal.sign(M, keys.secretKey, { extraEntropy: false });
      withPoison('externalMu', true, () => {
        eql(ml_dsa44.sign(msg, keys.secretKey, { extraEntropy: false }), expected);
        eql(ml_dsa44.verify(expected, msg, keys.publicKey), true);
        eql(ml_dsa44.internal.sign(M, keys.secretKey, { extraEntropy: false }), expectedInternal);
        eql(ml_dsa44.internal.verify(expectedInternal, M, keys.publicKey), true);
      });

      // Internal address options are also immune to inherited fields.
      const slh = slh_dsa_shake_128f;
      const slhKeys = slh.keygen(new Uint8Array(slh.lengths.seed!));
      const expectedSlh = slh.sign(msg, slhKeys.secretKey, { extraEntropy: false });
      withPoison('layer', 1, () => {
        eql(slh.sign(msg, slhKeys.secretKey, { extraEntropy: false }), expectedSlh);
        eql(slh.verify(expectedSlh, msg, slhKeys.publicKey), true);
      });
    });

    it('the SLH-DSA internal surface rejects keys it does not read', () => {
      // SLH-DSA has no externalMu; its internal surface reads only `extraEntropy`. `context`
      // is consumed by the public wrappers when they format M', so forwarding it down would
      // be the same silent accept-and-ignore downgrade the ML-DSA fix removes.
      const slh = slh_dsa_sha2_128f;
      const keys = slh.keygen();
      const msg = new Uint8Array([9, 9]);
      const context = new Uint8Array([1, 2, 3]);
      const M = getMessage(msg);
      const isig = slh.internal.sign(M, keys.secretKey);
      throws(() => slh.internal.sign(M, keys.secretKey, { context } as any));
      throws(() => slh.internal.sign(M, keys.secretKey, { ctx: context } as any));
      throws(() => slh.internal.verify(isig, M, keys.publicKey, { context } as any));
      // The public wrappers keep working (they strip `context` before forwarding), and
      // context separation is real.
      const sig = slh.sign(msg, keys.secretKey, { context });
      eql(slh.verify(sig, msg, keys.publicKey, { context }), true);
      eql(slh.verify(sig, msg, keys.publicKey), false);
    });

    it('the accepted-key lists cannot be widened at runtime', () => {
      // They are exported, so leaving them mutable would let anything in the process push
      // a key onto the accepted set and re-open the hole this validation closes.
      eql(Object.isFrozen(SIG_OPT_KEYS), true);
      eql(Object.isFrozen(VER_OPT_KEYS), true);
      throws(() => (SIG_OPT_KEYS as unknown as string[]).push('ctx'));
      throws(() => (VER_OPT_KEYS as unknown as string[]).push('ctx'));
    });
  });

  describe('Options bags: own-property rule', () => {
    const withPoison = (key: string, value: unknown, run: () => void) => {
      const previous = Object.getOwnPropertyDescriptor(Object.prototype, key);
      Object.defineProperty(Object.prototype, key, {
        configurable: true,
        enumerable: true,
        writable: true,
        value,
      });
      try {
        run();
      } finally {
        if (previous === undefined) delete (Object.prototype as any)[key];
        else Object.defineProperty(Object.prototype, key, previous);
      }
    };
    const nullProto = (o: Record<string, unknown>) => Object.assign(Object.create(null), o);
    const msg = new Uint8Array([1, 2, 3]);
    const ctx = new Uint8Array([5]);

    it('validateOpts accepts any ordinary object, rejects arrays, views and exotic built-ins', () => {
      class Opts {}
      validateOpts(new Opts());
      validateOpts(Object.create(null));
      validateOpts(Object.create({}));
      validateOpts(runInNewContext('({})'));
      validateOpts(new Proxy({}, {}));
      for (const o of [
        new Date(),
        new Map(),
        new Set(),
        /x/,
        new Error('x'),
        Promise.resolve(),
        Object(1),
        Object('s'),
        new ArrayBuffer(1),
        (function () {
          return arguments;
        })(),
        runInNewContext('new Map()'),
      ])
        throws(() => validateOpts(o as any), TypeError);
      throws(() => validateOpts(null as any), TypeError);
      throws(() => validateOpts([] as any), TypeError);
      throws(() => validateOpts(new Uint8Array(1) as any), TypeError);
      throws(() => validateOpts(new Uint16Array(1) as any), TypeError);
      throws(() => validateOpts(new DataView(new ArrayBuffer(1)) as any), TypeError);
      throws(() => validateOpts(runInNewContext('new Uint8Array(1)')), TypeError);
    });

    it('ML-DSA sign/verify (context, extraEntropy)', () => {
      const keys = ml_dsa44.keygen(new Uint8Array(32));
      const def = ml_dsa44.sign(msg, keys.secretKey, { extraEntropy: false });
      const withCtx = ml_dsa44.sign(msg, keys.secretKey, { extraEntropy: false, context: ctx });
      // (a) pollution is ignored on both sign and verify
      withPoison('context', ctx, () => {
        eql(ml_dsa44.sign(msg, keys.secretKey, { extraEntropy: false }), def);
        eql(ml_dsa44.verify(def, msg, keys.publicKey), true);
        eql(ml_dsa44.verify(def, msg, keys.publicKey, {}), true);
      });
      withPoison('extraEntropy', new Uint8Array(32).fill(1), () => {
        eql(ml_dsa44.sign(msg, keys.secretKey, { extraEntropy: false }), def);
      });
      // (b) known key inherited from a custom prototype throws
      throws(() => ml_dsa44.sign(msg, keys.secretKey, Object.create({ context: ctx })), TypeError);
      throws(
        () => ml_dsa44.verify(def, msg, keys.publicKey, Object.create({ context: ctx })),
        TypeError
      );
      throws(
        () => ml_dsa44.sign(msg, keys.secretKey, Object.create({ extraEntropy: false })),
        TypeError
      );
      // (c) class instance with own fields is honoured
      class Opts {
        extraEntropy = false as const;
        context = ctx;
      }
      eql(ml_dsa44.sign(msg, keys.secretKey, new Opts()), withCtx);
      class VerOpts {
        context = ctx;
      }
      eql(ml_dsa44.verify(withCtx, msg, keys.publicKey, new VerOpts()), true);
      // (d) cross-realm object
      const vmOpts = runInNewContext('({ extraEntropy: false, context: new Uint8Array([5]) })');
      // A foreign-realm Uint8Array is still bytes to abytes (checked via ArrayBuffer.isView).
      eql(ml_dsa44.sign(msg, keys.secretKey, vmOpts), withCtx);
      eql(ml_dsa44.verify(withCtx, msg, keys.publicKey, runInNewContext('({})')), false);
      // (e) null-prototype object
      eql(
        ml_dsa44.sign(msg, keys.secretKey, nullProto({ extraEntropy: false, context: ctx })),
        withCtx
      );
      eql(ml_dsa44.verify(withCtx, msg, keys.publicKey, nullProto({ context: ctx })), true);
    });

    it('ML-DSA internal (externalMu)', () => {
      const keys = ml_dsa44.keygen(new Uint8Array(32));
      const M = getMessage(msg);
      const def = ml_dsa44.internal.sign(M, keys.secretKey, { extraEntropy: false });
      withPoison('externalMu', true, () => {
        eql(ml_dsa44.internal.sign(M, keys.secretKey, { extraEntropy: false }), def);
        eql(ml_dsa44.internal.verify(def, M, keys.publicKey, {}), true);
      });
      throws(
        () => ml_dsa44.internal.verify(def, M, keys.publicKey, Object.create({ externalMu: true })),
        TypeError
      );
      class Opts {
        externalMu = false;
      }
      eql(ml_dsa44.internal.verify(def, M, keys.publicKey, new Opts()), true);
      eql(
        ml_dsa44.internal.verify(
          def,
          M,
          keys.publicKey,
          runInNewContext('({ externalMu: false })')
        ),
        true
      );
      eql(ml_dsa44.internal.verify(def, M, keys.publicKey, nullProto({ externalMu: false })), true);
    });

    it('SLH-DSA sign/verify (context, extraEntropy)', () => {
      const slh = slh_dsa_sha2_128f;
      const keys = slh.keygen(new Uint8Array(slh.lengths.seed!));
      const def = slh.sign(msg, keys.secretKey, { extraEntropy: false });
      const withCtx = slh.sign(msg, keys.secretKey, { extraEntropy: false, context: ctx });
      withPoison('context', ctx, () => {
        eql(slh.sign(msg, keys.secretKey, { extraEntropy: false }), def);
        eql(slh.verify(def, msg, keys.publicKey), true);
      });
      throws(
        () => slh.sign(msg, keys.secretKey, Object.create({ extraEntropy: false })),
        TypeError
      );
      class Opts {
        extraEntropy = false as const;
        context = ctx;
      }
      eql(slh.sign(msg, keys.secretKey, new Opts()), withCtx);
      eql(
        slh.verify(
          withCtx,
          msg,
          keys.publicKey,
          runInNewContext('({ context: new Uint8Array([5]) })')
        ),
        true
      );
      eql(slh.verify(withCtx, msg, keys.publicKey, nullProto({ context: ctx })), true);
    });

    it('Falcon sign (random, extraEntropy)', () => {
      const keys = falcon512.keygen(new Uint8Array(48).fill(3));
      const rnd = (len = 0) => new Uint8Array(len).fill(7);
      const fixed = falcon512.sign(msg, keys.secretKey, { random: rnd });
      const det = falcon512.sign(msg, keys.secretKey, { extraEntropy: false });
      withPoison('random', rnd, () => {
        eql(falcon512.sign(msg, keys.secretKey, { extraEntropy: false }), det);
      });
      throws(() => falcon512.sign(msg, keys.secretKey, Object.create({ random: rnd })), TypeError);
      class Opts {
        random = rnd;
      }
      eql(falcon512.sign(msg, keys.secretKey, new Opts()), fixed);
      eql(falcon512.sign(msg, keys.secretKey, runInNewContext('({ extraEntropy: false })')), det);
      eql(falcon512.sign(msg, keys.secretKey, nullProto({ random: rnd })), fixed);
      eql(falcon512.verify(det, msg, keys.publicKey, nullProto({})), true);
    });

    it('hybrid ecSigner (context, extraEntropy)', () => {
      const signer = ecSigner(ed25519);
      const keys = signer.keygen(new Uint8Array(32).fill(1));
      const def = signer.sign(msg, keys.secretKey);
      // Pollute `extraEntropy`, not `context`: the installed @noble/curves ed25519.sign reads its
      // own options bag and is outside this wrapper's control.
      withPoison('extraEntropy', ctx, () => {
        eql(signer.sign(msg, keys.secretKey, {}), def);
        eql(signer.verify(def, msg, keys.publicKey, {}), true);
      });
      throws(() => signer.sign(msg, keys.secretKey, Object.create({ context: ctx })), TypeError);
      // Own unsupported option is honoured (and therefore rejected) whatever the bag's prototype.
      class Opts {
        context = ctx;
      }
      throws(() => signer.sign(msg, keys.secretKey, new Opts()), /context/);
      eql(signer.sign(msg, keys.secretKey, runInNewContext('({})')), def);
      eql(signer.verify(def, msg, keys.publicKey, nullProto({})), true);
    });
  });

  describe('WASM security regressions', () => {
    it('rejects Proxy and forged .length Uint8Array inputs across schemes', () => {
      const makeForgedLen = (realLen: number, fakeLen: number) => {
        const b = new Uint8Array(realLen);
        Object.defineProperty(b, 'length', { value: fakeLen });
        return b;
      };
      // abytes itself
      throws(() => abytes(new Proxy(new Uint8Array(32), {}), 32), TypeError);
      throws(() => abytes(makeForgedLen(1, 32), 32), RangeError);

      // ML-KEM
      const kemKeys = ml_kem512.keygen(new Uint8Array(64).fill(1));
      throws(() => ml_kem512.keygen(new Proxy(new Uint8Array(64), {})), TypeError);
      throws(() => ml_kem512.keygen(makeForgedLen(1, 64)), RangeError);
      throws(() => ml_kem512.encapsulate(new Proxy(kemKeys.publicKey, {})), TypeError);
      throws(
        () => ml_kem512.encapsulate(makeForgedLen(1, ml_kem512.lengths.publicKey)),
        RangeError
      );

      // ML-DSA
      const dsaKeys = ml_dsa44.keygen(new Uint8Array(32).fill(2));
      const dsaSig = ml_dsa44.sign(new Uint8Array([1, 2, 3]), dsaKeys.secretKey, {
        extraEntropy: false,
      });
      throws(() => ml_dsa44.keygen(new Proxy(new Uint8Array(32), {})), TypeError);
      throws(() => ml_dsa44.sign(new Proxy(new Uint8Array(4), {}), dsaKeys.secretKey), TypeError);
      throws(
        () => ml_dsa44.verify(new Proxy(dsaSig, {}), new Uint8Array([1, 2, 3]), dsaKeys.publicKey),
        TypeError
      );
      throws(
        () =>
          ml_dsa44.sign(new Uint8Array([1, 2, 3]), makeForgedLen(1, ml_dsa44.lengths.secretKey)),
        RangeError
      );

      // SLH-DSA
      const slhKeys = slh_dsa_sha2_128f.keygen(
        new Uint8Array(slh_dsa_sha2_128f.lengths.seed!).fill(3)
      );
      throws(
        () => slh_dsa_sha2_128f.sign(new Proxy(new Uint8Array(4), {}), slhKeys.secretKey),
        TypeError
      );
      throws(
        () =>
          slh_dsa_sha2_128f.sign(
            new Uint8Array([1]),
            makeForgedLen(1, slh_dsa_sha2_128f.lengths.secretKey)
          ),
        RangeError
      );

      // Falcon
      const fKeys = falcon512.keygen(new Uint8Array(48).fill(4));
      const fSig = falcon512.sign(new Uint8Array([1, 2, 3]), fKeys.secretKey, {
        extraEntropy: false,
      });
      throws(() => falcon512.keygen(new Proxy(new Uint8Array(48), {})), TypeError);
      throws(() => falcon512.sign(new Proxy(new Uint8Array(4), {}), fKeys.secretKey), TypeError);
      throws(() => falcon512.verify(fSig, makeForgedLen(4, 10000), fKeys.publicKey), RangeError);
      throws(
        () => falcon512.verify(fSig, new Proxy(new Uint8Array(4), {}), fKeys.publicKey),
        TypeError
      );
    });

    it('blocks reentrant WASM singleton calls and recovers cleanly', () => {
      const keys = ml_dsa44.keygen(new Uint8Array(32).fill(5));
      // Long message (> 4096 B) invokes shake256.chunks([tr, msg]) while ML-DSA WASM lock is held.
      // Return the real length on every read, but attempt a reentrant ml_dsa44.keygen() once inside
      // shake256.chunks (after abytes() has already validated length twice).
      let reads = 0;
      const msg = new Uint8Array(5000).fill(0x42);
      Object.defineProperty(msg, 'length', {
        get() {
          reads++;
          if (reads === 3) ml_dsa44.keygen(new Uint8Array(32).fill(6));
          return 5000;
        },
      });
      throws(
        () => ml_dsa44.internal.sign(msg, keys.secretKey, { extraEntropy: false }),
        /reentrant WASM call/
      );
      // Lock must have been released in finally so subsequent calls succeed.
      const sig = ml_dsa44.sign(new Uint8Array([9, 8, 7]), keys.secretKey, { extraEntropy: false });
      eql(ml_dsa44.verify(sig, new Uint8Array([9, 8, 7]), keys.publicKey), true);
    });

    it('ML-DSA caps rejection sampling at kappa < 65536 and returns error code 2', () => {
      // Directly exercise the WASM sign() rejection-loop bound (kappa + L <= 65536) using a valid
      // ML-DSA-44 key with omega = 0 and maximal t0 so every iteration fails hint count deterministically.
      const sk = new Uint8Array(ml_dsa44.lengths.secretKey);
      sk.fill(0x22, 128, 128 + 768); // s1 = 0, s2 = 0 (all coeffs 0 for ETA = 2)
      sk.fill(0x00, 896); // t0 = +4096 (all coeffs maximal)
      const w = mlDsaWasm();
      try {
        w.segments.sk.set(sk);
        w.segments.rnd.fill(0);
        w.segments.msg.set([1, 2, 3], 0);
        const rc = w.sign(4, 4, 2, 131072, 95232, 39, 0, 32, 0, 3);
        eql(rc, 2);
      } finally {
        w.wipe();
      }
    });

    it('splitCoder.decode wipes previously decoded sub-coder buffers on error', () => {
      let leaked: Uint8Array | undefined;
      const first = {
        bytesLen: 4,
        encode: (b: Uint8Array) => b.slice(),
        decode: (b: Uint8Array) => {
          leaked = b.slice();
          return leaked;
        },
      };
      const second = {
        bytesLen: 4,
        encode: (b: Uint8Array) => b.slice(),
        decode: () => {
          throw new Error('boom');
        },
      };
      const coder = splitCoder('test', first, second);
      const input = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
      throws(() => coder.decode(input), /boom/);
      eql(leaked, new Uint8Array(4));
      // Caller input must remain untouched
      eql(input, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
    });
  });
});

it.runWhen(import.meta.url);
