import test from "node:test";
import assert from "node:assert/strict";
import {
  ANNOUNCEMENT_TOPIC,
  SCHEME_ID,
  buildErc20Metadata,
  buildEthMetadata,
  generateStealthKeys,
  preparePayment,
  scanAnnouncements,
} from "../src/index.ts";

// The Announcer is permissionless: once a payment's announce tx is public, anyone can copy its stealth
// address and ephemeral key and announce them again with metadata the sender never wrote. These tests
// check that scanAnnouncements keeps such a copy visible instead of dropping it without a trace.

const USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const pad = (hex: string, n = 64) => hex.replace(/^0x/i, "").padStart(n, "0");
const tail = (hex: string) => {
  const b = hex.replace(/^0x/i, "");
  const len = (b.length / 2).toString(16).padStart(64, "0");
  return len + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
};

function setup() {
  const keys = generateStealthKeys();
  const pay = preparePayment({ metaAddress: keys.metaAddress, amountWei: 10n ** 17n, ephemeralPriv: new Uint8Array(32).fill(9) });
  const log = (o: { metadata: string; caller: string; tx: string; block: string; index?: string }) => {
    const eph = tail(pay.ephemeralPublicKey);
    const md = tail(o.metadata);
    return {
      topics: [ANNOUNCEMENT_TOPIC, "0x" + pad(SCHEME_ID.toString(16)), "0x" + pad(pay.stealthAddress), "0x" + pad(o.caller)],
      data: "0x" + pad((64).toString(16)) + pad((64 + eph.length / 2).toString(16)) + eph + md,
      blockNumber: o.block,
      transactionHash: o.tx,
      logIndex: o.index ?? "0x0",
    };
  };
  return { keys, pay, log };
}

test("a front-run copy with other metadata is kept and flagged, not dropped", () => {
  const { keys, pay, log } = setup();
  // The sender pays 25 USDC. A copy that claims 1000 ETH lands earlier in the same block.
  const real = log({ metadata: buildErc20Metadata(pay.viewTag, USDC, 25_000_000n), caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x200", index: "0x5" });
  const forged = log({ metadata: buildEthMetadata(pay.viewTag, 1000n * 10n ** 18n), caller: "22".repeat(20), tx: "0x" + "bb".repeat(32), block: "0x200", index: "0x1" });

  const hits = scanAnnouncements([forged, real], keys);
  assert.equal(hits.length, 1, "one stealth address, one payment");
  const hit = hits[0]!;
  assert.equal(hit.metadataConflict, true);
  assert.equal(hit.announcements.length, 2);
  // Top-level fields describe the first log in input order, here the forged one, so callers must read the flag.
  assert.equal(hit.txHash, forged.transactionHash);
  assert.deepEqual(hit.announcements.map((a) => a.asset?.kind), ["ETH", "ERC20"]);
  assert.equal(hit.announcements[1]!.asset?.token, USDC);
  assert.equal(hit.announcements[1]!.asset?.amount, "25000000");
  assert.equal(hit.announcements[1]!.txHash, real.transactionHash);

  // Either input order gives the same set and the same flag.
  const reversed = scanAnnouncements([real, forged], keys)[0]!;
  assert.equal(reversed.metadataConflict, true);
  assert.equal(reversed.announcements.length, 2);
});

test("a replay with the same metadata from another caller is listed but is not a conflict", () => {
  const { keys, pay, log } = setup();
  const original = log({ metadata: pay.metadata, caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x100" });
  const replay = log({ metadata: pay.metadata, caller: "33".repeat(20), tx: "0x" + "cc".repeat(32), block: "0x101" });
  const hit = scanAnnouncements([original, replay], keys)[0]!;
  assert.equal(hit.metadataConflict, false);
  assert.equal(hit.announcements.length, 2);
  assert.equal(hit.txHash, original.transactionHash);
});

test("the same log twice (overlapping pages) stays one announcement", () => {
  const { keys, pay, log } = setup();
  const original = log({ metadata: pay.metadata, caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x100" });
  const hit = scanAnnouncements([original, original], keys)[0]!;
  assert.equal(hit.metadataConflict, false);
  assert.equal(hit.announcements.length, 1);
  assert.equal(hit.announcements[0]!.metadata.toLowerCase(), pay.metadata.toLowerCase());
});

test("a stranger's keys see neither the payment nor the copy", () => {
  const { pay, log } = setup();
  const stranger = generateStealthKeys();
  const real = log({ metadata: pay.metadata, caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x100" });
  const forged = log({ metadata: buildEthMetadata(pay.viewTag, 1n), caller: "22".repeat(20), tx: "0x" + "bb".repeat(32), block: "0x100", index: "0x1" });
  assert.equal(scanAnnouncements([real, forged], stranger).length, 0);
});
