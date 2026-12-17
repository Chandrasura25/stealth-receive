// Runs every README.md code example against the built package (dist/, through the package's own
// name), with a mock wallet and a mock EIP-1193 provider in place of a real chain. No network.
// Usage: npm run build && npx tsx scripts/readme-examples.ts
// Each example prints "ok" or "FAIL" with the error; the exit code is the number of failures.
import {
  ANNOUNCER,
  ANNOUNCEMENT_TOPIC,
  PAY_LINK_SCAN,
  announcementLogFilter,
  buildCommitHashTx,
  buildCommitKeysTx,
  buildPayLink,
  checkRecipientPoisoning,
  generateStealthKeys,
  getCodeFromProvider,
  httpRpc,
  metaUri,
  parsePayLink,
  payLinkScanPages,
  payLinkScanStart,
  preparePayment,
  scanAnnouncements,
  scanPayLink,
  KNOWN_POISONING_DELEGATES,
  COMMITTED_TOPIC,
} from "@ephmoney/stealth-receive";
import {
  KEY_DERIVATION_MESSAGE,
  PQ_SCHEME_SECURITY,
  buildHybridRegistration,
  createPqReceiver,
  createPqScanner,
  createReceiver,
  createStealthWalletKit,
  generateHybridKeys,
  generatePqKeys,
  hybridAnnouncementLogFilter,
  labelPqAccount,
  migrateToHybrid,
  pqAnnouncementLogFilter,
  preparePqPayment,
  prepareHybridPaymentTo,
  readPqAccountFacts,
  receivePqWithLabel,
  resolveCommittedMetaAddress,
  scanHybridLogs,
  scanPqLogs,
  selectPqVerifier,
} from "@ephmoney/stealth-receive/pq";

type Log = { address: string; topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string };

const results: { name: string; ok: boolean; note?: string }[] = [];
async function example(name: string, fn: () => unknown | Promise<unknown>) {
  try {
    await fn();
    results.push({ name, ok: true });
  } catch (e) {
    results.push({ name, ok: false, note: String((e as Error)?.message ?? e).slice(0, 300) });
  }
}
function expect(cond: unknown, what: string): asserts cond {
  if (!cond) throw new Error(`expected ${what}`);
}

const strip = (h: string) => h.replace(/^0x/i, "");
const word = (n: number | bigint) => BigInt(n).toString(16).padStart(64, "0");
const tail = (hex: string) => {
  const b = strip(hex);
  return word(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
};
const CALLER = "0x" + "c0".repeat(20);
let block = 100;

/** The Announcement log the Announcer would emit for an `announce(...)` call. */
function logFromAnnounceTx(tx: { to: string; data: string }): Log {
  const d = strip(tx.data).slice(8);
  const at = (i: number) => d.slice(i * 64, i * 64 + 64);
  const bytesAt = (off: number) => {
    const len = Number(BigInt("0x" + d.slice(off * 2, off * 2 + 64)));
    return "0x" + d.slice(off * 2 + 64, off * 2 + 64 + len * 2);
  };
  const epk = bytesAt(Number(BigInt("0x" + at(2))));
  const metadata = bytesAt(Number(BigInt("0x" + at(3))));
  const t1 = tail(epk);
  const data = "0x" + word(64) + word(64 + t1.length / 2) + t1 + tail(metadata);
  block++;
  return {
    address: tx.to,
    topics: [ANNOUNCEMENT_TOPIC, "0x" + at(0), "0x" + at(1), "0x" + "00".repeat(12) + strip(CALLER)],
    data,
    blockNumber: "0x" + block.toString(16),
    transactionHash: "0x" + word(block),
    logIndex: "0x0",
  };
}

/** A wallet that records what it would send. */
const sent: { to: string; value?: string; data?: string }[] = [];
const wallet = {
  async sendTransaction(tx: { to: string; value?: string; data?: string }) {
    sent.push(tx);
    return "0x" + word(sent.length);
  },
  // RFC 6979 is deterministic; a fixed 65-byte value stands in for a real signature here.
  async signMessage(_msg: string) {
    return "0x" + "5a".repeat(64) + "1b";
  },
};

/** An EIP-1193 provider: eth_getLogs answers from `chainLogs`, the registry reads are empty. */
const chainLogs: Log[] = [];
const provider = {
  async request({ method, params }: { method: string; params?: unknown[] }): Promise<unknown> {
    if (method === "eth_getLogs") {
      const f = (params?.[0] ?? {}) as { topics?: (string | string[] | null)[] };
      const t1 = f.topics?.[1];
      return chainLogs.filter((l) => {
        if (t1 == null) return true;
        const ids = (Array.isArray(t1) ? t1 : [t1]).map((x) => BigInt(x));
        return ids.includes(BigInt(l.topics[1]!));
      });
    }
    if (method === "eth_blockNumber") return "0x" + (block + 10).toString(16);
    if (method === "eth_chainId") return "0x1";
    if (method === "eth_getCode") return "0x";
    if (method === "eth_call") return "0x" + word(32) + word(0); // empty bytes: nothing registered
    if (method === "eth_estimateGas") return "0x5208";
    throw new Error(`mock provider: ${method} not handled`);
  },
};

// ---------------------------------------------------------------- quickstart
let keys = generateStealthKeys();
let share = "";
await example("2. recipient: generateStealthKeys + metaUri", () => {
  keys = generateStealthKeys();
  share = metaUri(keys.metaAddress);
  expect(/^st:eth:0x0[23][0-9a-f]{64}0[23][0-9a-f]{64}$/.test(share), "st:eth:0x02... (66-byte || 66-byte)");
  expect(typeof keys.pSpend === "string" && typeof keys.pView === "string", "keys.pSpend and keys.pView");
});

await example("3. sender: preparePayment with an st:eth: URI, then two wallet txs", async () => {
  const pay = preparePayment({ metaAddress: share, amountWei: 10n ** 16n });
  await wallet.sendTransaction(pay.sendTx);
  await wallet.sendTransaction(pay.announceTx);
  expect(pay.sendTx.to === pay.stealthAddress, "sendTx.to == stealthAddress");
  expect(pay.announceTx.to.toLowerCase().startsWith("0x55649e01"), "announceTx.to is the Announcer 0x55649E01...");
  expect(pay.announceTx.to === ANNOUNCER, "announceTx.to === ANNOUNCER");
  chainLogs.push(logFromAnnounceTx(pay.announceTx));
});

await example("4. recipient: announcementLogFilter + eth_getLogs + scanAnnouncements", async () => {
  const logs = (await provider.request({
    method: "eth_getLogs",
    params: [announcementLogFilter({ fromBlock: 19_000_000, toBlock: "latest" })],
  })) as Log[];
  const mine = scanAnnouncements(logs, keys);
  expect(mine.length === 1, "one payment found");
  expect(mine[0]!.stealthAddress && mine[0]!.stealthPrivateKey && mine[0]!.amount === (10n ** 16n).toString(), "stealthAddress, stealthPrivateKey, amount");
});

// ---------------------------------------------------------------- pay links
let link = "";
await example("pay links: buildPayLink + parsePayLink + preparePayment", () => {
  link = buildPayLink(keys.metaAddress, { amount: "0.05", note: "invoice 12", chain: "base" });
  expect(link.startsWith("https://eph.money/r#m=st%3Aeth%3A0x") && link.endsWith("&a=0.05&n=invoice+12&c=SCRATCH-BROKEN"), `link shape, got ${link.slice(0, 40)}...${link.slice(-30)}`);
  const p = parsePayLink(link);
  expect(p.metaAddress && p.amount === "0.05" && p.amountWei === 5n * 10n ** 16n && p.note === "invoice 12", "metaAddress, amount, amountWei, note");
  expect(p.chain.key === "base" && p.chain.id === 8453 && typeof p.chain.hex === "string" && typeof p.chain.name === "string", "chain { key, id, hex, name }");
  if (p.metaAddress && p.amountWei) {
    const { announceTx, sendTx } = preparePayment({ metaAddress: p.metaAddress, amountWei: p.amountWei });
    expect(announceTx && sendTx, "announceTx and sendTx");
  }
});

await example("pay links: scan the right chain (PAY_LINK_SCAN, payLinkScanStart, payLinkScanPages)", async () => {
  const p = parsePayLink(link);
  const cfg = PAY_LINK_SCAN[p.chain.key];
  for (const k of ["id", "announcer", "schemeId", "topics", "rpc", "logRange", "blocksPerDay", "scanFromBlock", "defaultDays", "announcerDeployBlock"]) {
    expect(k in cfg, `PAY_LINK_SCAN.base.${k}`);
  }
  expect(typeof httpRpc(cfg.rpc) === "function", "httpRpc returns a function");
  // The README uses httpRpc(cfg.rpc); the mock provider stands in for it so this runs offline.
  const rpc = (a: { method: string; params?: unknown[] }) => provider.request(a) as Promise<any>;
  const head = Number(await rpc({ method: "eth_blockNumber" }));
  const logs: any[] = [];
  for (const filter of payLinkScanPages(p, { fromBlock: payLinkScanStart(p, head), toBlock: head })) {
    logs.push(...(await rpc({ method: "eth_getLogs", params: [filter] })));
  }
  const mine = scanAnnouncements(logs, keys);
  expect(Array.isArray(mine), "scanAnnouncements result");
});

await example("pay links: scanPayLink with cursor, state, payments, done", async () => {
  let cursor = null;
  const r = await scanPayLink(link, keys, (a) => provider.request(a), { cursor, fromBlock: 0, sleep: async () => {} });
  cursor = r.state;
  expect(JSON.stringify(r.state).length > 0 && !JSON.stringify(r.state).includes(strip(keys.pSpend)), "state is JSON-safe and has no private key");
  for (const p of r.payments) expect(p.stealthAddress && p.amount && p.blockNumber !== undefined, "payment fields");
  expect(typeof r.done === "boolean", "r.done");
  if (!r.done) expect(["maxPages", "rateLimit", "aborted"].includes(r.stoppedBy as string), "stoppedBy");
});

// ---------------------------------------------------------------- poisoning
await example("EIP-7702 poisoning: checkRecipientPoisoning + getCodeFromProvider", async () => {
  const delegate = KNOWN_POISONING_DELEGATES[0]!;
  const eth = { request: async () => "0xef0100" + strip(delegate) };
  const check = await checkRecipientPoisoning("0x" + "ab".repeat(20), getCodeFromProvider(eth));
  expect(check.knownPoisoning === true && typeof check.warning === "string" && check.warning.length > 0, "flagged with a warning");
});

// ---------------------------------------------------------------- scheme 3
const signature = await wallet.signMessage(KEY_DERIVATION_MESSAGE);
let pqKeys = generatePqKeys({ signature });
await example("scheme 3: generatePqKeys from a signature, a master, or randomness", () => {
  pqKeys = generatePqKeys({ signature });
  expect(strip(pqKeys.metaAddress).length === 2500, "metaAddress is 0x + 2500 hex");
  expect(strip(pqKeys.commitment).length === 64, "commitment");
  expect(strip(pqKeys.trackingKey).length === 192, "trackingKey is 96 bytes");
  expect(strip(pqKeys.masterKey).length === 64, "masterKey");
  const byMaster = generatePqKeys({ master: "0x" + "01".repeat(32), index: 0 });
  expect(byMaster.metaAddress, "generatePqKeys({ master, index: 0 })");
  const fresh = generatePqKeys();
  expect(fresh.seed, "generatePqKeys() returns seed");
});

await example("scheme 3: preparePqPayment + wallet txs", async () => {
  const pay = preparePqPayment({ metaAddress: pqKeys.metaAddress, amountWei: 10n ** 16n });
  await wallet.sendTransaction(pay.sendTx);
  await wallet.sendTransaction(pay.announceTx);
  expect(strip(pay.ephemeralPubKey).length === 2242, "1121-byte ephemeralPubKey");
  chainLogs.push(logFromAnnounceTx(pay.announceTx));
});

await example("scheme 3: pqAnnouncementLogFilter + scanPqLogs + createPqScanner", async () => {
  const { trackingKey, metaAddress, masterKey } = pqKeys;
  const logs = (await provider.request({ method: "eth_getLogs", params: [pqAnnouncementLogFilter({ fromBlock: 24_000_000 })] })) as Log[];
  const payments = scanPqLogs(logs, { trackingKey, metaAddress, masterKey });
  expect(payments.length === 1 && payments[0]!.stealthAddress && payments[0]!.amountWei === 10n ** 16n && payments[0]!.stealthPrivateKey, "stealthAddress, amountWei, stealthPrivateKey");
  const scanner = createPqScanner(pqKeys);
  expect(scanPqLogs(logs, scanner).length === 1, "createPqScanner(keys) passed instead of keys");
});

await example("scheme 3: createPqReceiver, withKeys, close; createReceiver({ seed })", async () => {
  const { masterKey, trackingKey, metaAddress } = pqKeys;
  const logs = (await provider.request({ method: "eth_getLogs", params: [pqAnnouncementLogFilter({ fromBlock: 24_000_000 })] })) as Log[];
  const receiver = createPqReceiver({ masterKey, trackingKey, metaAddress });
  const payments = scanPqLogs(logs, receiver, { withKeys: true });
  expect(payments.length === 1 && payments[0]!.stealthPrivateKey, "withKeys adds stealthPrivateKey");
  receiver.close();
  let threw = false;
  try {
    scanPqLogs(logs, receiver);
  } catch {
    threw = true;
  }
  expect(threw, "later calls throw after close()");
  const fresh = generatePqKeys();
  const r2 = createReceiver({ seed: Uint8Array.from(Buffer.from(strip(fresh.seed!), "hex")) });
  for (const k of ["scan", "scanOne", "deriveStealthKey", "close"]) expect(typeof (r2 as any)[k] === "function", `receiver.${k}`);
  r2.close();
});

// ---------------------------------------------------------------- hybrid
await example("hybrid: generateHybridKeys, buildHybridRegistration, migrateToHybrid, prepareHybridPaymentTo, scanHybridLogs", async () => {
  const hk = generateHybridKeys({ signature });
  expect(hk.pq && hk.classic, "keys.pq and keys.classic");
  const txs = buildHybridRegistration({ pqMetaAddress: hk.pq.metaAddress, classicMetaAddress: hk.classic.metaAddress });
  expect(txs.length === 2, "two registration txs");
  const account = "0x" + "a1".repeat(20);
  const m = await migrateToHybrid(provider, { registrant: account, signature });
  expect(["new", "already-registered", "replaces-existing"].includes(m.status) && Array.isArray(m.txs), "m.status and m.txs");
  const bob = "0x" + "b0".repeat(20);
  const pay = await prepareHybridPaymentTo(provider, { registrant: bob, amountWei: 10n ** 16n });
  expect(pay === null, "null when nothing usable is registered (the mock registry is empty)");
  const filter = hybridAnnouncementLogFilter({ fromBlock: 0, toBlock: "latest" });
  expect(Array.isArray(filter.topics[1]) && (filter.topics[1] as string[]).length === 2, "topics[1] = [3, 1]");
  const logs = (await provider.request({ method: "eth_getLogs", params: [filter] })) as Log[];
  const found = scanHybridLogs(logs, { pq: createPqReceiver(hk.pq), classic: hk.classic });
  expect(Array.isArray(found), "scanHybridLogs result");
});

// ---------------------------------------------------------------- kit, label, verifier: the named entry points exist
await example("wallet kit, honest label, verifier: exported", () => {
  for (const [n, f] of Object.entries({ createStealthWalletKit, receivePqWithLabel, readPqAccountFacts, labelPqAccount, selectPqVerifier })) {
    expect(typeof f === "function", `${n} is a function`);
  }
  expect(PQ_SCHEME_SECURITY && typeof PQ_SCHEME_SECURITY === "object", "PQ_SCHEME_SECURITY");
});

// ---------------------------------------------------------------- registry commitment
await example("commitment, recipient: buildCommitKeysTx and buildCommitHashTx", async () => {
  const registry = "0x0201A0e95407A48c76825Ec0DB7626037553F954";
  const keys = pqKeys;
  await wallet.sendTransaction(buildCommitKeysTx({ registry, meta: keys.metaAddress }));
  await wallet.sendTransaction(buildCommitHashTx({ registry, meta: keys.metaAddress }));
  expect(sent.at(-1)!.to === registry, "tx.to is the registry");
});

await example("commitment, sender: resolveCommittedMetaAddress + preparePqPayment", async () => {
  const registry = "0x" + "22".repeat(20);
  const registrant = "0x" + "33".repeat(20);
  const meta = pqKeys.metaAddress;
  const commitment = pqKeys.commitment;
  const rpc = async ({ method }: { method: string; params?: unknown[] }) => {
    if (method === "eth_call") return commitment;
    if (method === "eth_getLogs")
      return [{ topics: [COMMITTED_TOPIC, "0x" + "00".repeat(12) + strip(registrant), "0x" + word(3), commitment], data: "0x" + word(32) + tail(meta), blockNumber: "0x1", logIndex: "0x0" }];
    throw new Error(method);
  };
  const resolved = await resolveCommittedMetaAddress(rpc, { registry, registrant, fromBlock: 12_270_000 });
  expect(resolved, "resolved");
  const pay = preparePqPayment({ metaAddress: resolved.metaAddress, amountWei: 10n ** 16n });
  expect(pay.stealthAddress, "payment");
});

let failed = 0;
for (const r of results) {
  if (!r.ok) failed++;
  console.log(`${r.ok ? "ok  " : "FAIL"} ${r.name}${r.note ? `\n     ${r.note}` : ""}`);
}
console.log(`\n${results.length - failed}/${results.length} README examples ran`);
process.exitCode = failed;
