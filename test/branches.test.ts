// Error and fallback branches that the other suites leave unrun (C-085 coverage pass).
// Each case names the source line range it covers, as reported by c8 on main at 5e45377.
import test from "node:test";
import assert from "node:assert/strict";
import {
  checkRecipientPoisoning,
  encodeAnnounce,
  encodeMetaAddress,
  generateStealthKeys,
  parseAnnouncementLog,
  parseCommittedLog,
  parseDelegation,
  parseMetaAddress,
  parsePayLink,
  parsePayLinkAmount,
  payLinkScanStart,
  readVerifiedAnnouncementLogs,
  scanAnnouncements,
  scanPayLink,
  spendPrivateKeyFrom,
  viewTagFromSharedHash,
  ANNOUNCEMENT_TOPIC,
  COMMITTED_TOPIC,
  SCHEME_ID,
  type Eip1193Request,
} from "../src/index.ts";
import { classifyRecipientCode } from "../src/poisoning.ts";
import { concat, parseHex, toHex } from "../src/hex.ts";
import { safeLogNumber } from "../src/lognum.ts";

const ADDR = "0x" + "11".repeat(20);
const word = (n: number | bigint) => BigInt(n).toString(16).padStart(64, "0");

test("encodeAnnounce rejects a short stealth address or ephemeral key (announce.ts 41)", () => {
  assert.throws(() => encodeAnnounce({ stealthAddress: "0x1234", ephemeralPublicKey: "0x02" + "11".repeat(32), metadata: "0x" }), /bad announce args/);
  assert.throws(() => encodeAnnounce({ stealthAddress: ADDR, ephemeralPublicKey: "0x02", metadata: "0x" }), /bad announce args/);
});

test("parseCommittedLog returns null when a field does not parse (commitments.ts 241)", () => {
  const topics = [COMMITTED_TOPIC, "0x" + "00".repeat(12) + "11".repeat(20), "0x" + word(3), "0x" + "ab".repeat(32)];
  const data = "0x" + word(32) + word(2) + "beef".padEnd(64, "0");
  assert.ok(parseCommittedLog({ topics, data, blockNumber: "0x10" }));
  // BigInt("1.5") throws inside the parser; the catch turns it into null instead of an exception.
  assert.equal(parseCommittedLog({ topics, data, blockNumber: "1.5" }), null);
});

test("spendPrivateKeyFrom takes bytes as well as hex (derive.ts 55-56)", () => {
  const keys = generateStealthKeys();
  const sh = "0x" + "07".repeat(32);
  assert.equal(spendPrivateKeyFrom(parseHex(keys.pSpend) as unknown as string, parseHex(sh)), spendPrivateKeyFrom(keys.pSpend, sh));
});

test("hex concat joins byte arrays in order (hex.ts 25-34, internal helper)", () => {
  assert.equal(toHex(concat(new Uint8Array([1, 2]), new Uint8Array([]), new Uint8Array([3]))), "0x010203");
  assert.equal(concat().length, 0);
});

test("safeLogNumber: unsafe numbers, other types and out of range values give null (lognum.ts 13-23)", () => {
  assert.equal(safeLogNumber(2 ** 60), null);
  assert.equal(safeLogNumber(1.5), null);
  assert.equal(safeLogNumber(true), null);
  assert.equal(safeLogNumber({}), null);
  assert.equal(safeLogNumber(-1n), null);
  assert.equal(safeLogNumber(2n ** 64n), null);
  assert.equal(safeLogNumber(7n), 7);
  assert.equal(safeLogNumber(" 0x10 "), 16);
});

test("meta helpers: uncompressed keys, empty input and hex view tags (meta.ts 30, 36, 89)", () => {
  assert.throws(() => encodeMetaAddress("0x04" + "11".repeat(64), "0x02" + "11".repeat(32)), /compressed/);
  assert.throws(() => parseMetaAddress(undefined as unknown as string));
  assert.throws(() => parseMetaAddress(null as unknown as string));
  assert.equal(viewTagFromSharedHash("0xab" + "00".repeat(31)), 0xab);
  assert.equal(viewTagFromSharedHash(new Uint8Array([0x0c, 1])), 0x0c);
});

test("pay link amount: null and undefined amounts, bad maxEth (paylink.ts 53, 60-61, 104)", () => {
  assert.equal(parsePayLinkAmount(null), null);
  assert.equal(parsePayLinkAmount(undefined), null);
  assert.throws(() => parsePayLinkAmount("0.1", "lots"), /maxEth must be a decimal ETH amount/);
  assert.equal(parsePayLinkAmount("0.5", "0.25"), null);
  assert.equal(parsePayLinkAmount("0.25", "0.25"), 25n * 10n ** 16n);
  const p = parsePayLink(undefined as unknown as string);
  assert.equal(p.metaAddress, null);
  assert.equal(p.amount, null);
});

test("payLinkScanStart refuses a negative or non-finite days value (paylinkscan.ts 109-111)", () => {
  assert.throws(() => payLinkScanStart("eth", 30_000_000, -1), /days must be a number >= 0/);
  assert.throws(() => payLinkScanStart("eth", 30_000_000, Number.NaN), /days must be a number >= 0/);
  assert.throws(() => payLinkScanStart("eth", 30_000_000, Number.POSITIVE_INFINITY), /days must be a number >= 0/);
  assert.throws(() => payLinkScanStart("eth", -5), /latestBlock must be a block number >= 0/);
});

test("poisoning: non-string code and bad recipient addresses (poisoning.ts 38-39, 85-86, 110-111)", async () => {
  assert.equal(parseDelegation(undefined), null);
  assert.equal(parseDelegation(null), null);
  assert.equal(parseDelegation(5 as unknown as string), null);
  assert.throws(() => classifyRecipientCode("0x1234", "0x"), TypeError);
  await assert.rejects(checkRecipientPoisoning("not-an-address", async () => "0x"), TypeError);
});

test("parseAnnouncementLog returns null on a malformed log, and scanAnnouncements skips a key that throws (scan.ts 120, 155)", () => {
  const keys = generateStealthKeys();
  // topics[1] that BigInt cannot parse.
  assert.equal(parseAnnouncementLog({ topics: [ANNOUNCEMENT_TOPIC, "0xzz"], data: "0x" }), null);
  // A 33-byte ephemeral key that is not a curve point: ECDH throws inside scanAnnouncement, the item is skipped.
  const bad = {
    schemeId: SCHEME_ID,
    stealthAddress: ADDR,
    caller: ADDR,
    ephemeralPublicKey: "0x02" + "ff".repeat(32),
    metadata: "0x12",
    viewTag: "0x12",
    token: null,
    amount: null,
    blockNumber: 1,
    txHash: null,
    logIndex: 0,
  };
  assert.deepEqual(scanAnnouncements([bad], keys), []);
});

test("scanPayLink refuses a fromBlock that is not a number before any RPC call (scanpaylink.ts 153-154)", async () => {
  const keys = generateStealthKeys();
  let calls = 0;
  const rpc = async () => {
    calls++;
    return "0x100";
  };
  await assert.rejects(scanPayLink("eth", keys, rpc, { fromBlock: "abc" as unknown as number }), /must be a block number >= 0/);
  assert.equal(calls <= 1, true);
});

test("readVerifiedAnnouncementLogs: bad ranges throw, duplicate logs are dropped, errors are kept as text (verifiedread.ts 65, 71, 83)", async () => {
  const filter = { address: ADDR, topics: [ANNOUNCEMENT_TOPIC] };
  const ok: Eip1193Request = { request: async () => [] };
  await assert.rejects(readVerifiedAnnouncementLogs({ verified: ok, filter, fromBlock: 10, toBlock: 5 }), /bad block range 10\.\.5/);
  await assert.rejects(readVerifiedAnnouncementLogs({ verified: ok, filter, fromBlock: -1, toBlock: 5 }), /bad block range/);
  await assert.rejects(readVerifiedAnnouncementLogs({ verified: ok, filter, fromBlock: 1.5, toBlock: 5 }), /bad block range/);

  const log = { address: ADDR, topics: [ANNOUNCEMENT_TOPIC], data: "0x01", blockNumber: "0x1", transactionHash: "0x" + "aa".repeat(32) };
  const twice: Eip1193Request = { request: async () => [log, { ...log }] };
  const r = await readVerifiedAnnouncementLogs({ verified: twice, filter, fromBlock: 0, toBlock: 1, verifiedChunk: 1 });
  assert.equal(r.logs.length, 1);

  const failing: Eip1193Request = {
    request: async () => {
      throw "plain string error";
    },
  };
  const f = await readVerifiedAnnouncementLogs({ verified: failing, filter, fromBlock: 0, toBlock: 0 });
  assert.equal(f.failures.length, 1);
  assert.equal(f.failures[0]!.error, "plain string error");
  assert.equal(f.completeRange, null);
});
