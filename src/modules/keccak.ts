import type { Scope, Val } from '@awasm/compiler/module.js';

const _0n = BigInt(0);
const _1n = BigInt(1);
const _2n = BigInt(2);
const _7n = BigInt(7);
const _256n = BigInt(256);
const _0x71n = BigInt(0x71);

export const KECCAK_RC: bigint[] = (() => {
  const out: bigint[] = [];
  for (let round = 0, R = _1n; round < 24; round++) {
    let t = _0n;
    for (let j = 0; j < 7; j++) {
      R = ((R << _1n) ^ ((R >> _7n) * _0x71n)) % _256n;
      if (R & _2n) t ^= _1n << ((_1n << BigInt(j)) - _1n);
    }
    out.push(t);
  }
  return out;
})();

const SHA3_PI2: number[] = (() => {
  const out: number[] = [];
  for (let round = 0, x = 1, y = 0; round < 24; round++) {
    [x, y] = [y, (2 * x + 3 * y) % 5];
    out.push(5 * y + x);
  }
  return out;
})();

const SHA3_ROTL: number[] = (() => {
  const out: number[] = [];
  for (let round = 0; round < 24; round++) out.push((((round + 1) * (round + 2)) / 2) % 64);
  return out;
})();

const KECCAK_PI_SRC = (() => {
  const src = new Uint8Array(25);
  let cur = 1;
  for (let k = 0; k < 24; k++) {
    const dst = SHA3_PI2[k];
    src[dst] = cur;
    cur = dst;
  }
  return src;
})();

const KECCAK_PI_ROT = (() => {
  const rot = new Uint8Array(25);
  for (let k = 0; k < 24; k++) rot[SHA3_PI2[k]] = SHA3_ROTL[k];
  return rot;
})();

const KECCAK_COMP_LANES = [1, 7, 8, 14, 17, 22] as const;

export function initKeccakRC(
  f: Pick<Scope<any, any>, 'types' | 'flags' | 'ifElse' | 'forLoop'>,
  rcMem: any,
  stateMem: any
): void {
  const { u32, u64 } = f.types;
  if (f.flags.threads) {
    // 3-state atomic init: 0 = uninit, 1 = initializing, 2 = ready
    const st = stateMem[0].atomics.load();
    f.ifElse(u32.ne(st, u32.const(2)), [], () => {
      const prev = stateMem[0].atomics.compareExchange(u32.const(0), u32.const(1));
      f.ifElse(
        u32.eqz(prev),
        [],
        () => {
          for (let i = 0; i < 24; i++) rcMem[i].set(u64.const(KECCAK_RC[i]));
          stateMem[0].atomics.store(u32.const(2));
        },
        () => {
          f.forLoop(
            [],
            () => u32.ne(stateMem[0].atomics.load(), u32.const(2)),
            () => [],
            () => []
          );
        }
      );
    });
  } else {
    f.ifElse(u32.eqz(stateMem[0].get()), [], () => {
      for (let i = 0; i < 24; i++) rcMem[i].set(u64.const(KECCAK_RC[i]));
      stateMem[0].set(u32.const(2));
    });
  }
}

/** 1-lane u64 Keccak-f[1600] using XKCP 6-complemented lanes. */
export function keccakF1(
  f: Pick<Scope<any, any>, 'types' | 'doN1'>,
  S: Val<'u64'>[],
  rcMem: any
): Val<'u64'>[] {
  const { u32, u64: T } = f.types;
  const A = [...S];
  for (const idx of KECCAK_COMP_LANES) A[idx] = T.not(A[idx]);
  const C0 = [0, 1, 2, 3, 4].map((x) => T.xor(A[x], A[x + 5], A[x + 10], A[x + 15], A[x + 20]));
  const oneRound = (
    st: Val<'u64'>[],
    C: Val<'u64'>[],
    rc: Val<'u64'>
  ): [Val<'u64'>[], Val<'u64'>[]] => {
    const D = [0, 1, 2, 3, 4].map((x) => T.xor(C[(x + 4) % 5], T.rotl(C[(x + 1) % 5], 1)));
    const lane = (dst: number) => {
      const src = KECCAK_PI_SRC[dst];
      const rot = KECCAK_PI_ROT[dst];
      const v = T.xor(st[src], D[src % 5]);
      return rot ? T.rotl(v, rot) : v;
    };
    const N = new Array<Val<'u64'>>(25);
    const nextC = new Array<Val<'u64'>>(5);
    // Plane 0
    {
      const e0 = lane(0),
        e1 = lane(1),
        e2 = lane(2),
        e3 = lane(3),
        e4 = lane(4);
      const ne2 = T.not(e2);
      N[0] = T.xor(e0, T.and(e1, e2), rc);
      N[1] = T.xor(e1, T.and(ne2, e3));
      N[2] = T.xor(ne2, T.or(e3, e4));
      N[3] = T.xor(e3, T.and(e4, e0));
      N[4] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = N[x];
    }
    // Plane 1
    {
      const e0 = lane(5),
        e1 = lane(6),
        e2 = lane(7),
        e3 = lane(8),
        e4 = lane(9);
      N[5] = T.xor(e0, T.and(e1, e2));
      N[6] = T.xor(e1, T.or(e2, e3));
      N[7] = T.xor(e2, T.or(T.not(e3), e4));
      N[8] = T.xor(e3, T.and(e4, e0));
      N[9] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[5 + x]);
    }
    // Plane 2
    {
      const e0 = lane(10),
        e1 = lane(11),
        e2 = lane(12),
        e3 = lane(13),
        e4 = lane(14);
      N[10] = T.xor(e0, T.and(e1, e2));
      N[11] = T.xor(e1, T.or(e2, e3));
      N[12] = T.xor(e2, T.and(e3, e4));
      N[13] = T.xor(e3, T.or(e4, T.not(e0)));
      N[14] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[10 + x]);
    }
    // Plane 3
    {
      const e0 = lane(15),
        e1 = lane(16),
        e2 = lane(17),
        e3 = lane(18),
        e4 = lane(19);
      N[15] = T.xor(e0, T.or(e1, e2));
      N[16] = T.xor(e1, T.and(e2, T.not(e3)));
      N[17] = T.xor(e2, T.and(e3, e4));
      N[18] = T.xor(e3, T.or(e4, e0));
      N[19] = T.xor(e4, T.and(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[15 + x]);
    }
    // Plane 4
    {
      const e0 = lane(20),
        e1 = lane(21),
        e2 = lane(22),
        e3 = lane(23),
        e4 = lane(24);
      N[20] = T.xor(e0, T.and(e1, e2));
      N[21] = T.xor(e1, T.or(e2, T.not(e3)));
      N[22] = T.xor(e2, T.or(e3, e4));
      N[23] = T.xor(e3, T.and(e4, e0));
      N[24] = T.xor(e4, T.or(e0, e1));
      for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[20 + x]);
    }
    return [N, nextC];
  };
  const [out] = f.doN1([A, C0], u32.const(24), (r, st, C) => oneRound(st, C, rcMem[r].get()));
  for (const idx of KECCAK_COMP_LANES) out[idx] = T.not(out[idx]);
  return out;
}

/** 2-lane u64x2 SIMD Keccak-f[1600] using native v128.andnot. */
export function keccakF2(
  f: Pick<Scope<any, any>, 'types' | 'doN1'>,
  S: Val<'u64x2'>[],
  rcMem: any
): Val<'u64x2'>[] {
  const { u32, u64x2: T } = f.types;
  const C0 = [0, 1, 2, 3, 4].map((x) => T.xor(S[x], S[x + 5], S[x + 10], S[x + 15], S[x + 20]));
  const oneRound = (
    st: Val<'u64x2'>[],
    C: Val<'u64x2'>[],
    rc: Val<'u64x2'>
  ): [Val<'u64x2'>[], Val<'u64x2'>[]] => {
    const D = [0, 1, 2, 3, 4].map((x) => T.xor(C[(x + 4) % 5], T.rotl(C[(x + 1) % 5], 1)));
    const lane = (dst: number) => {
      const src = KECCAK_PI_SRC[dst];
      const rot = KECCAK_PI_ROT[dst];
      const v = T.xor(st[src], D[src % 5]);
      return rot ? T.rotl(v, rot) : v;
    };
    const N = new Array<Val<'u64x2'>>(25);
    const nextC = new Array<Val<'u64x2'>>(5);
    for (let y = 0; y < 5; y++) {
      const base = y * 5;
      const e0 = lane(base),
        e1 = lane(base + 1),
        e2 = lane(base + 2),
        e3 = lane(base + 3),
        e4 = lane(base + 4);
      N[base] = y === 0 ? T.xor(e0, T.andnot(e2, e1), rc) : T.xor(e0, T.andnot(e2, e1));
      N[base + 1] = T.xor(e1, T.andnot(e3, e2));
      N[base + 2] = T.xor(e2, T.andnot(e4, e3));
      N[base + 3] = T.xor(e3, T.andnot(e0, e4));
      N[base + 4] = T.xor(e4, T.andnot(e1, e0));
      if (y === 0) for (let x = 0; x < 5; x++) nextC[x] = N[x];
      else for (let x = 0; x < 5; x++) nextC[x] = T.xor(nextC[x], N[base + x]);
    }
    return [N, nextC];
  };
  const [out] = f.doN1([S, C0], u32.const(24), (r, st, C) =>
    oneRound(st, C, T.splat(rcMem[r].get()))
  );
  return out;
}
