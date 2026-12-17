// Error and skip branches of the /pq entry that the other suites leave unrun (C-085 coverage pass).
// Each case names the source line range it covers, as reported by vitest v8 coverage on main at 5e45377.
import { describe, expect, it } from 'vitest';

import { addressBytes20 } from '../../src/pq/abi.js';
import { bigIntToBytes, bytesEqual, toHex } from '../../src/pq/bytes.js';
import { checksumAddress, isValidScalar, parseCompressedPoint, publicKeyOf } from '../../src/pq/curve.js';
import { addressBytes } from '../../src/pq/scanner.js';
import {
  SCHEME_3,
  StealthError,
  createReceiver,
  createScanner,
  createScannerSet,
  defineSuite,
  generateKeys,
  COMMITTED_TOPIC,
  commitmentOfBytes,
  registeredSuites,
  resolveCommittedMetaAddress,
  scanLog,
  selectSuite,
  type SuiteDefinition,
} from '../../src/pq/index.js';

const seed = Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + 1) & 0xff);

describe('byte helpers reject bad input', () => {
  it('addressBytes20 needs 20 bytes (abi.ts 23-24)', () => {
    expect(() => addressBytes20(new Uint8Array(19))).toThrow(StealthError);
    expect(addressBytes20(new Uint8Array(20)).length).toBe(20);
  });

  it('bigIntToBytes refuses a value that does not fit; bytesEqual is false on length (bytes.ts 38-39, 46-47)', () => {
    expect(() => bigIntToBytes(256n, 1)).toThrow(/does not fit in 1 bytes/);
    expect(bigIntToBytes(255n, 1)).toEqual(new Uint8Array([255]));
    expect(bytesEqual(new Uint8Array(2), new Uint8Array(3))).toBe(false);
  });

  it('curve helpers: wrong type or length, bad address (curve.ts 15-16, 37-38, 81-82)', () => {
    expect(isValidScalar(new Uint8Array(31))).toBe(false);
    expect(isValidScalar('00' as unknown as Uint8Array)).toBe(false);
    expect(parseCompressedPoint(new Uint8Array(32))).toBeNull();
    expect(parseCompressedPoint([2] as unknown as Uint8Array)).toBeNull();
    expect(() => checksumAddress('0x1234')).toThrow(StealthError);
  });

  it('scanner addressBytes: bad hex or wrong length is null (scanner.ts 89-90)', () => {
    expect(addressBytes('0xzz')).toBeNull();
    expect(addressBytes('0x' + '11'.repeat(19))).toBeNull();
    expect(addressBytes('0x' + '11'.repeat(20))?.length).toBe(20);
  });
});

describe('suites', () => {
  const base: SuiteDefinition = { schemeId: 9, name: 'test', kem: SCHEME_3.kem, combinerDomain: 'test-domain' };

  it('defineSuite refuses bad ids, bad KEM lengths and empty names (suite.ts 43-44, 61-62, 66-67)', () => {
    expect(() => defineSuite({ ...base, schemeId: -1 })).toThrow(/non-negative safe integer/);
    expect(() => defineSuite({ ...base, schemeId: 1.5 })).toThrow(/non-negative safe integer/);
    expect(() => defineSuite({ ...base, kem: { ...SCHEME_3.kem, ciphertextLength: 0 } })).toThrow(/kem.ciphertextLength must be a positive integer/);
    expect(() => defineSuite({ ...base, name: '' })).toThrow(/must be non-empty/);
    expect(() => defineSuite({ ...base, combinerDomain: '' })).toThrow(/must be non-empty/);
    expect(defineSuite(base).schemeId).toBe(9);
  });

  it('registeredSuites lists scheme 3 (suite.ts 128-129)', () => {
    expect(registeredSuites().map((s) => s.schemeId)).toContain(3);
  });

  it('selectSuite skips a malformed registry entry instead of throwing (selection.ts 38-39)', () => {
    const entries = new Map<number, Uint8Array>([[3, new Uint8Array(10)]]);
    expect(selectSuite(entries)).toBeNull();
  });

  it('scanLog skips announcements without a schemeId or with one beyond 2^53 (selection.ts 93-94)', () => {
    const keys = generateKeys(seed);
    const set = createScannerSet([createScanner(keys.trackingKey, publicKeyOf(keys.masterKey))]);
    const fields = { stealthAddress: new Uint8Array(20), ephemeralPubKey: new Uint8Array(1121), metadata: new Uint8Array([0]) };
    expect(scanLog(set, [{ ...fields }, { ...fields, schemeId: 2n ** 60n }])).toEqual([]);
  });
});

describe('createReceiver', () => {
  it('refuses a spending key of the wrong length (receiver.ts 72-73)', () => {
    const keys = generateKeys(seed);
    expect(() => createReceiver({ spendingKey: keys.masterKey.slice(0, 31), trackingKey: keys.trackingKey })).toThrow(/spending key must be 32 bytes/);
  });
});

describe('resolveCommittedMetaAddress, offline (sdk.ts 390-411, otherwise only reached by the live Sepolia test)', () => {
  const registry = '0x' + '22'.repeat(20);
  const registrant = '0x' + '33'.repeat(20);
  const meta = toHex(generateKeys(seed).metaAddress);
  const commitment = commitmentOfBytes(meta);
  const word = (n: number) => n.toString(16).padStart(64, '0');
  const logOf = (bytesHex: string, blockNumber: string) => {
    const b = bytesHex.slice(2);
    return {
      topics: [COMMITTED_TOPIC, '0x' + '00'.repeat(12) + registrant.slice(2), '0x' + word(3), commitment],
      data: '0x' + word(32) + word(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, '0'),
      blockNumber,
      logIndex: '0x0',
    };
  };
  const rpcWith = (logs: unknown[], committed: string = commitment) => {
    const calls: string[] = [];
    const rpc = async ({ method }: { method: string; params?: unknown[] }) => {
      calls.push(method);
      if (method === 'eth_call') return committed;
      if (method === 'eth_getLogs') return logs;
      if (method === 'eth_blockNumber') return '0x20';
      throw new Error(`unexpected ${method}`);
    };
    return { rpc, calls };
  };

  it('takes the bytes from the log and ignores a log whose bytes do not hash to the commitment', async () => {
    const tampered = meta.slice(0, -2) + (meta.endsWith('00') ? '01' : '00');
    const { rpc } = rpcWith([logOf(tampered, '0x9'), logOf(meta, '0x5')]);
    const r = await resolveCommittedMetaAddress(rpc, { registry, registrant });
    expect(r?.source).toBe('log');
    expect(r?.metaAddress.toLowerCase()).toBe(meta.toLowerCase());
    expect(r?.commitment.toLowerCase()).toBe(commitment.toLowerCase());
  });

  it('throws when a commitment exists but no log carries matching bytes', async () => {
    const { rpc } = rpcWith([]);
    await expect(resolveCommittedMetaAddress(rpc, { registry, registrant })).rejects.toThrow(/no log carries matching bytes/);
  });

  it('returns null and reads no logs when nothing is committed', async () => {
    const { rpc, calls } = rpcWith([], '0x' + '00'.repeat(32));
    expect(await resolveCommittedMetaAddress(rpc, { registry, registrant })).toBeNull();
    expect(calls).not.toContain('eth_getLogs');
  });

  it('walks backwards in chunks from the head when asked', async () => {
    const { rpc, calls } = rpcWith([logOf(meta, '0x5')]);
    const r = await resolveCommittedMetaAddress(rpc, { registry, registrant, fromBlock: 0, chunk: 16 });
    expect(r?.source).toBe('log');
    expect(calls).toContain('eth_blockNumber');
  });
});
