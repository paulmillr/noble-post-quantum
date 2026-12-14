/**
 * Generates test/vectors/slh-dsa-context.json: pure SLH-DSA signatures with context strings of
 * 0, 1, 32 and 255 bytes, produced by OpenSSL 3.5+ (deterministic signing) and checked against
 * noble in both directions. Keys are derived from fixed seeds with noble's keygen; OpenSSL only
 * signs and verifies.
 *
 * Usage: node test/misc/slh-dsa-context-openssl.js
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { slh_dsa_sha2_128s, slh_dsa_shake_128s } from '../../src/slh-dsa.ts';

const OUT = new URL('../vectors/slh-dsa-context.json', import.meta.url);
// FIPS 205 Table 2 object identifiers, 2.16.840.1.101.3.4.3.N
const SETS = [
  { name: 'SLH-DSA-SHA2-128s', alg: slh_dsa_sha2_128s, oid: 20 },
  { name: 'SLH-DSA-SHAKE-128s', alg: slh_dsa_shake_128s, oid: 26 },
];
const CTX_LENGTHS = [0, 1, 32, 255];
const der = (tag, body) => {
  const len =
    body.length < 128
      ? [body.length]
      : body.length < 256
        ? [0x81, body.length]
        : [0x82, body.length >> 8, body.length & 255];
  return Uint8Array.from([tag, ...len, ...body]);
};
const cat = (...a) => Uint8Array.from(a.flatMap((x) => [...x]));
const algId = (oid) => der(0x30, [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid]);
const spki = (oid, pk) => der(0x30, cat(algId(oid), der(0x03, cat([0], pk))));
const pkcs8 = (oid, sk) => der(0x30, cat([0x02, 0x01, 0x00], algId(oid), der(0x04, sk)));
const pattern = (len, mul) => Uint8Array.from({ length: len }, (_, i) => (i * mul + 7) & 255);

const dir = mkdtempSync(join(tmpdir(), 'slh-ctx-'));
const openssl = (...args) =>
  execFileSync('openssl', args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
const write = (name, bytes) => writeFileSync(join(dir, name), bytes);

const vectors = [];
for (const [si, { name, alg, oid }] of SETS.entries()) {
  // keygen seed is SK.seed || SK.prf || PK.seed, 3 * 16 bytes for the 128-bit sets
  const { secretKey, publicKey } = alg.keygen(pattern(48, 3 + si));
  write('sk.der', pkcs8(oid, secretKey));
  write('pk.der', spki(oid, publicKey));
  const msg = new TextEncoder().encode('noble SLH-DSA context boundary vector');
  write('msg.bin', msg);
  for (const ctxLen of CTX_LENGTHS) {
    const context = pattern(ctxLen, 5 + ctxLen);
    const nobleSig = alg.sign(msg, secretKey, { context, extraEntropy: false });
    const ctxArgs = ctxLen ? ['-pkeyopt', 'hexcontext-string:' + bytesToHex(context)] : [];
    openssl(
      'pkeyutl',
      '-sign',
      '-keyform',
      'DER',
      '-inkey',
      'sk.der',
      '-rawin',
      '-in',
      'msg.bin',
      '-out',
      'sig.bin',
      '-pkeyopt',
      'deterministic:1',
      ...ctxArgs
    );
    const osslSig = new Uint8Array(readFileSync(join(dir, 'sig.bin')));
    if (bytesToHex(osslSig) !== bytesToHex(nobleSig))
      throw new Error(name + ' ctx ' + ctxLen + ': noble and OpenSSL signatures differ');
    openssl(
      'pkeyutl',
      '-verify',
      '-pubin',
      '-keyform',
      'DER',
      '-inkey',
      'pk.der',
      '-rawin',
      '-in',
      'msg.bin',
      '-sigfile',
      'sig.bin',
      ...ctxArgs
    );
    vectors.push({
      params: name,
      ctxLen,
      publicKey: bytesToHex(publicKey),
      secretKey: bytesToHex(secretKey),
      context: bytesToHex(context),
      message: bytesToHex(msg),
      signature: bytesToHex(osslSig),
    });
  }
}
const json =
  JSON.stringify(
    {
      generator: 'test/misc/slh-dsa-context-openssl.js',
      openssl: execFileSync('openssl', ['version'])
        .toString()
        .trim()
        .split(' ')
        .slice(0, 2)
        .join(' '),
      vectors,
    },
    null,
    1
  ) + '\n';
writeFileSync(OUT, json);
console.log('vectors', vectors.length);
