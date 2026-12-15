import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import { fromHex } from '../../src/pq/bytes.js';
import {
  DEFAULT_PQ_VERIFIER_FLAGS,
  defaultPrecompileCalldata,
  legacyLocalPqVerifier,
  precompilePqVerifier,
  selectPqVerifier,
  type PqVerifyInput,
} from '../../src/pq/index.js';

const kp = ml_dsa44.keygen(new Uint8Array(32).fill(3));
const message = new TextEncoder().encode('ephemeral sweep 1');
const good: PqVerifyInput = { scheme: 'ML-DSA-44', publicKey: kp.publicKey, message, signature: ml_dsa44.sign(message, kp.secretKey) };
const bad: PqVerifyInput = { ...good, message: new TextEncoder().encode('ephemeral sweep 2') };
const ADDR = '0x0000000000000000000000000000000000000012';
const word = (v: number): string => '0x' + v.toString(16).padStart(64, '0');

function provider(answer: (data: string) => unknown, code = '0x') {
  const calls: string[] = [];

  return {
    calls,
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      calls.push(method);
      if (method === 'eth_getCode') return code;
      const out = answer((params[0] as { data: string }).data);

      if (out instanceof Error) throw out;

      return out;
    },
  };
}

describe('PQ verifier abstraction (EIP-8288 / leanPCS ready), ML-DSA-44 with the allowBelow160 opt-in', () => {
  it('local path verifies ML-DSA-44 and SLH-DSA-SHA2-128s, false on bad input', async () => {
    expect(await legacyLocalPqVerifier.verify(good)).toEqual({ valid: true, path: 'local' });
    expect((await legacyLocalPqVerifier.verify(bad)).valid).toBe(false);
    expect((await legacyLocalPqVerifier.verify({ ...good, signature: new Uint8Array(10) })).valid).toBe(false);

    const s = slh_dsa_sha2_128s.keygen(new Uint8Array(48).fill(5));
    const sig = slh_dsa_sha2_128s.sign(message, s.secretKey);

    expect((await legacyLocalPqVerifier.verify({ scheme: 'SLH-DSA-SHA2-128s', publicKey: s.publicKey, message, signature: sig })).valid).toBe(true);
  }, 60_000);

  it('flag off by default: precompile never called, local answers', async () => {
    const p = provider(() => word(1));
    const v = precompilePqVerifier({ provider: p, address: ADDR, schemes: ['ML-DSA-44'] }, { allowBelow160: true });

    expect(DEFAULT_PQ_VERIFIER_FLAGS.eip8288Precompile).toBe(false);
    expect(await v.verify(good)).toEqual({ valid: true, path: 'local', fallbackReason: 'flag-off' });
    expect(p.calls).toEqual([]);
    expect(selectPqVerifier({ allowBelow160: true, precompile: { provider: p, address: ADDR, schemes: ['ML-DSA-44'] } })).toBe(legacyLocalPqVerifier);
  });

  it('flag on: precompile answers, cross-checked against local', async () => {
    const p = provider((data) => word(data === defaultPrecompileCalldata(good) ? 1 : 0));
    const v = selectPqVerifier({ allowBelow160: true, flags: { eip8288Precompile: true }, precompile: { provider: p, address: ADDR, schemes: ['ML-DSA-44'] } });

    expect(await v.verify(good)).toEqual({ valid: true, path: 'precompile' });
    expect(await v.verify(bad)).toEqual({ valid: false, path: 'precompile' });
  });

  it.each([
    ['revert', () => new Error('execution reverted'), 'call-failed'],
    ['empty output', () => '0x', 'bad-output'],
    ['two words', () => word(1) + '00'.repeat(32), 'bad-output'],
    ['word 2', () => word(2), 'bad-output'],
  ] as const)('falls back on %s', async (_, answer, reason) => {
    const v = precompilePqVerifier({ provider: provider(answer), address: ADDR, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true }, allowBelow160: true });

    expect(await v.verify(good)).toEqual({ valid: true, path: 'local', fallbackReason: reason });
  });

  it('falls back when a system verifier address has no code, or the scheme is not served', async () => {
    const system = '0x00000000000000000000000000000000000Ab0de';
    const v = precompilePqVerifier({ provider: provider(() => word(1)), address: system, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true }, allowBelow160: true });

    expect((await v.verify(good)).fallbackReason).toBe('no-code');

    const w = precompilePqVerifier({ provider: provider(() => word(1), '0x6000'), address: system, schemes: ['SLH-DSA-SHA2-128s'] }, { flags: { eip8288Precompile: true }, allowBelow160: true });

    expect((await w.verify(good)).fallbackReason).toBe('unsupported-scheme');
  });

  it('a precompile that disagrees with the local check throws (cross-check on by default)', async () => {
    const lying = precompilePqVerifier({ provider: provider(() => word(1)), address: ADDR, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true }, allowBelow160: true });

    await expect(lying.verify(bad)).rejects.toThrow(/disagreement/);

    const trusting = precompilePqVerifier(
      { provider: provider(() => word(1)), address: ADDR, schemes: ['ML-DSA-44'] },
      { flags: { eip8288Precompile: true }, crossCheck: false, allowBelow160: true },
    );

    expect((await trusting.verify(bad)).valid).toBe(true); // why cross-check stays on until the fork is final
  });

  it('placeholder calldata layout: scheme byte then abi.encode(bytes, bytes, bytes)', () => {
    const data = fromHex(defaultPrecompileCalldata(good));

    expect(data[0]).toBe(0xd1);
    expect(Number(new DataView(data.buffer, data.byteOffset + 1).getBigUint64(24))).toBe(96);
    expect((data.length - 1) % 32).toBe(0);
  });
});

describe('scheme names are untrusted: no prototype lookup (0.5.1 returned valid for them)', () => {
  const names = ['__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'toLocaleString', 'propertyIsEnumerable'];

  it.each(names)('local verifier rejects scheme %s and does not support it', async (name) => {
    const input = { ...good, scheme: name as unknown as PqVerifyInput['scheme'] };
    const result = await legacyLocalPqVerifier.verify(input);

    expect(result).toEqual({ valid: false, path: 'local' });
    expect(result.valid).toBe(false);
    expect(legacyLocalPqVerifier.supports(name as unknown as PqVerifyInput['scheme'])).toBe(false);
  });

  it('real schemes still verify, and non string schemes are rejected', async () => {
    expect((await legacyLocalPqVerifier.verify(good)).valid).toBe(true);
    expect(legacyLocalPqVerifier.supports('ML-DSA-44')).toBe(true);
    expect(legacyLocalPqVerifier.supports('SLH-DSA-SHA2-128s')).toBe(true);

    for (const odd of [undefined, null, 1, {}, ['ML-DSA-44']]) {
      expect((await legacyLocalPqVerifier.verify({ ...good, scheme: odd as never })).valid).toBe(false);
    }
  });

  it.each(names)('precompile verifier (flag on) falls back and answers false for scheme %s', async (name) => {
    const p = provider(() => word(1));
    const v = precompilePqVerifier({ provider: p, address: ADDR, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true }, allowBelow160: true });
    const result = await v.verify({ ...good, scheme: name as unknown as PqVerifyInput['scheme'] });

    expect(result).toEqual({ valid: false, path: 'local', fallbackReason: 'unsupported-scheme' });
    expect(p.calls).toEqual([]);
    expect(v.supports(name as unknown as PqVerifyInput['scheme'])).toBe(false);
  });

  it.each(names)('a config that lists %s cannot build calldata or turn a lookup into valid', async (name) => {
    const bogus = { ...good, scheme: name as unknown as PqVerifyInput['scheme'] };

    expect(() => defaultPrecompileCalldata(bogus)).toThrow(/unknown PQ signature scheme/);

    const v = precompilePqVerifier(
      { provider: provider(() => word(1)), address: ADDR, schemes: [name as unknown as PqVerifyInput['scheme']] },
      { flags: { eip8288Precompile: true }, allowBelow160: true },
    );

    expect((await v.verify(bogus)).valid).toBe(false);
  });

  it('only a real true counts: a fallback that answers a truthy non boolean is read as false', async () => {
    const sloppy = {
      id: 'sloppy',
      supports: () => true,
      verify: async () => ({ valid: 'yes' as unknown as boolean, path: 'local' as const }),
    };
    const v = precompilePqVerifier({ provider: provider(() => word(1)), address: ADDR, schemes: ['ML-DSA-44'] }, { fallback: sloppy, allowBelow160: true });

    expect((await v.verify(good)).valid).toBe(false);
  });
});
