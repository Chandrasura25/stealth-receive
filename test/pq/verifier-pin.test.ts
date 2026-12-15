import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, it } from 'vitest';

import {
  defaultPrecompileCalldata,
  precompilePqVerifier,
  verifierCodeHash,
  type PqVerifyInput,
} from '../../src/pq/index.js';

// Codehash pin for code-bearing PQ verifiers (extends the 11 Dec delegate guard rule: an address says where
// code is, a hash says which code it is).
const kp = ml_dsa44.keygen(new Uint8Array(32).fill(4));
const message = new TextEncoder().encode('ephemeral sweep pin');
const good: PqVerifyInput = { scheme: 'ML-DSA-44', publicKey: kp.publicKey, message, signature: ml_dsa44.sign(message, kp.secretKey) };
const SYSTEM = '0x00000000000000000000000000000000000081a4';
const CODE_A = '0x6080604052600160005260206000f3';
const CODE_B = '0x6080604052600060005260206000f3';
const word = (v: number): string => '0x' + v.toString(16).padStart(64, '0');
const on = { flags: { eip8288Precompile: true }, allowBelow160: true };

const HEAD = '0x' + 'ab'.repeat(32);

function chain(initialCode: string) {
  const state = { code: initialCode, calls: [] as string[], blocks: [] as unknown[], head: HEAD as string | null };
  const provider = {
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      if (method === 'eth_getBlockByNumber') return state.head === null ? null : { hash: state.head, number: '0x10' };
      state.calls.push(method);
      state.blocks.push(params[1]);
      if (method === 'eth_getCode') return state.code;
      return word((params[0] as { data: string }).data === defaultPrecompileCalldata(good) ? 1 : 0);
    },
  };
  return { state, provider };
}

describe('PQ verifier codehash pin', () => {
  it('verifierCodeHash is keccak256 of the runtime code', () => {
    expect(verifierCodeHash('0x')).toBe('0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  });

  it('pinned system verifier answers', async () => {
    const { provider } = chain(CODE_A);
    const v = precompilePqVerifier({ provider, address: SYSTEM, schemes: ['ML-DSA-44'], pinnedCodeHashes: [verifierCodeHash(CODE_A).toUpperCase().replace('0X', '0x')] }, on);
    expect(await v.verify(good)).toEqual({ valid: true, path: 'precompile' });
  });

  it('code but no pins: never trusted by address, local answers', async () => {
    const { provider, state } = chain(CODE_A);
    const v = precompilePqVerifier({ provider, address: SYSTEM, schemes: ['ML-DSA-44'] }, on);
    expect(await v.verify(good)).toEqual({ valid: true, path: 'local', fallbackReason: 'unpinned-codehash' });
    expect(state.calls).toEqual(['eth_getCode']);
  });

  it('replaced in place after a first good check: the next check falls back', async () => {
    const { provider, state } = chain(CODE_A);
    const v = precompilePqVerifier({ provider, address: SYSTEM, schemes: ['ML-DSA-44'], pinnedCodeHashes: [verifierCodeHash(CODE_A)] }, on);
    expect((await v.verify(good)).path).toBe('precompile');
    state.code = CODE_B;
    expect(await v.verify(good)).toEqual({ valid: true, path: 'local', fallbackReason: 'unpinned-codehash' });
    expect(state.calls.filter((c) => c === 'eth_call')).toHaveLength(1);
  });

  it('code removed later: falls back with no-code', async () => {
    const { provider, state } = chain(CODE_A);
    const v = precompilePqVerifier({ provider, address: SYSTEM, schemes: ['ML-DSA-44'], pinnedCodeHashes: [verifierCodeHash(CODE_A)] }, on);
    expect((await v.verify(good)).path).toBe('precompile');
    state.code = '0x';
    expect((await v.verify(good)).fallbackReason).toBe('no-code');
  });

  it('pin check and call are bound to one block hash (no TOCTOU on latest)', async () => {
    const { provider, state } = chain(CODE_A);
    const v = precompilePqVerifier({ provider, address: SYSTEM, schemes: ['ML-DSA-44'], pinnedCodeHashes: [verifierCodeHash(CODE_A)] }, on);
    expect((await v.verify(good)).path).toBe('precompile');
    expect(state.calls).toEqual(['eth_getCode', 'eth_call']);
    expect(state.blocks).toEqual([{ blockHash: HEAD }, { blockHash: HEAD }]);
  });

  it('no block hash from the node: falls back instead of checking against a moving tag', async () => {
    const { provider, state } = chain(CODE_A);
    state.head = null;
    const v = precompilePqVerifier({ provider, address: SYSTEM, schemes: ['ML-DSA-44'], pinnedCodeHashes: [verifierCodeHash(CODE_A)] }, on);
    expect(await v.verify(good)).toEqual({ valid: true, path: 'local', fallbackReason: 'call-failed' });
    expect(state.calls).toEqual([]);
  });

  it('a precompile below 0x100 is not read or pinned (cross-check covers it)', async () => {
    const { provider, state } = chain('0x');
    const v = precompilePqVerifier({ provider, address: '0x0000000000000000000000000000000000000012', schemes: ['ML-DSA-44'] }, on);
    expect(await v.verify(good)).toEqual({ valid: true, path: 'precompile' });
    expect(state.calls).toEqual(['eth_call']);
  });
});
