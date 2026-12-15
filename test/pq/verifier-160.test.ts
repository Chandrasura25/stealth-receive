import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_192s } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import { toHex } from '../../src/pq/bytes.js';
import {
  createLocalPqVerifier,
  DEFAULT_PQ_SCHEMES,
  defaultPrecompileCalldata,
  legacyLocalPqVerifier,
  localPqVerifier,
  PQ_SCHEME_SECURITY,
  PqBelow160Error,
  precompilePqVerifier,
  selectPqVerifier,
  type PqVerifyInput,
} from '../../src/pq/index.js';

const message = new TextEncoder().encode('ephemeral sweep 160');
const k65 = ml_dsa65.keygen(new Uint8Array(32).fill(7));
const good65: PqVerifyInput = { scheme: 'ML-DSA-65', publicKey: k65.publicKey, message, signature: ml_dsa65.sign(message, k65.secretKey) };
const k44 = ml_dsa44.keygen(new Uint8Array(32).fill(3));
const good44: PqVerifyInput = { scheme: 'ML-DSA-44', publicKey: k44.publicKey, message, signature: ml_dsa44.sign(message, k44.secretKey) };
const ADDR = '0x0000000000000000000000000000000000000012';
const word = (v: number): string => '0x' + v.toString(16).padStart(64, '0');

function provider(answer: (data: string) => unknown) {
  const calls: string[] = [];

  return {
    calls,
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      calls.push(method);
      if (method === 'eth_getCode') return '0x';

      return answer((params[0] as { data: string }).data);
    },
  };
}

describe('160-bit defaults (Magicians 30775)', () => {
  it('security table: only ML-DSA-65 and SLH-DSA-SHA2-192s meet 160, and they are the defaults', () => {
    expect(DEFAULT_PQ_SCHEMES).toEqual(['ML-DSA-65', 'SLH-DSA-SHA2-192s']);
    for (const [scheme, level] of Object.entries(PQ_SCHEME_SECURITY)) {
      expect(level.meets160).toBe(level.classicalBits >= 160);
      expect(level.meets160).toBe(DEFAULT_PQ_SCHEMES.includes(scheme as never));
    }
  });

  it('default local verifier checks ML-DSA-65 and rejects a wrong message or a truncated signature', async () => {
    expect(localPqVerifier.supports('ML-DSA-65')).toBe(true);
    expect(await localPqVerifier.verify(good65)).toEqual({ valid: true, path: 'local' });
    expect((await localPqVerifier.verify({ ...good65, message: new TextEncoder().encode('other') })).valid).toBe(false);
    expect((await localPqVerifier.verify({ ...good65, signature: good65.signature.slice(1) })).valid).toBe(false);
  });

  it('default local verifier checks SLH-DSA-SHA2-192s (16,224-byte signature)', async () => {
    const s = slh_dsa_sha2_192s.keygen(new Uint8Array(72).fill(9));
    const sig = slh_dsa_sha2_192s.sign(message, s.secretKey);

    expect(sig.length).toBe(16224);
    expect(s.publicKey.length).toBe(48);
    expect((await localPqVerifier.verify({ scheme: 'SLH-DSA-SHA2-192s', publicKey: s.publicKey, message, signature: sig })).valid).toBe(true);
    sig[sig.length - 1]! ^= 1;
    expect((await localPqVerifier.verify({ scheme: 'SLH-DSA-SHA2-192s', publicKey: s.publicKey, message, signature: sig })).valid).toBe(false);
  }, 120_000);

  it('below-160 schemes need the explicit opt-in', async () => {
    expect(localPqVerifier.supports('ML-DSA-44')).toBe(false);
    expect(localPqVerifier.supports('SLH-DSA-SHA2-128s')).toBe(false);
    await expect(localPqVerifier.verify(good44)).rejects.toBeInstanceOf(PqBelow160Error);
    await expect(selectPqVerifier().verify(good44)).rejects.toThrow(/below the 160-bit target/);
    expect(selectPqVerifier()).toBe(localPqVerifier);
    expect(selectPqVerifier({ allowBelow160: true })).toBe(legacyLocalPqVerifier);
    expect(await legacyLocalPqVerifier.verify(good44)).toEqual({ valid: true, path: 'local' });
    expect(await createLocalPqVerifier({ allowBelow160: true }).verify(good44)).toEqual({ valid: true, path: 'local' });
    expect(createLocalPqVerifier({ allowBelow160: false }).supports('ML-DSA-44')).toBe(false);
  });

  it('precompile path without the opt-in refuses ML-DSA-44 before any RPC call', async () => {
    const p = provider(() => word(1));
    const v = precompilePqVerifier({ provider: p, address: ADDR, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true } });

    expect(v.supports('ML-DSA-44')).toBe(false);
    await expect(v.verify(good44)).rejects.toBeInstanceOf(PqBelow160Error);
    expect(p.calls).toEqual([]);
  });

  it('ML-DSA-65 has no placeholder scheme byte: without encode it stays local, with encode the precompile answers', async () => {
    expect(() => defaultPrecompileCalldata(good65)).toThrow(/pass encode/);

    const p = provider(() => word(1));
    const noEncode = precompilePqVerifier({ provider: p, address: ADDR, schemes: ['ML-DSA-65'] }, { flags: { eip8288Precompile: true } });

    expect(await noEncode.verify(good65)).toEqual({ valid: true, path: 'local', fallbackReason: 'unsupported-scheme' });
    expect(p.calls).toEqual([]);

    const encode = (i: PqVerifyInput) => toHex(new Uint8Array([0x65, ...i.publicKey.slice(0, 4)]));
    const withEncode = precompilePqVerifier({ provider: provider(() => word(1)), address: ADDR, schemes: ['ML-DSA-65'], encode }, { flags: { eip8288Precompile: true } });

    expect(await withEncode.verify(good65)).toEqual({ valid: true, path: 'precompile' });
  });
});
