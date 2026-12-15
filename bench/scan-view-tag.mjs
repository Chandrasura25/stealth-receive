// One number: what the view tag buys a wallet that scans the Announcer.
//
// A wallet scanning scheme 1 (ERC-5564 secp256k1) sees every announcement on the chain, almost all of them for
// someone else. The view tag is one byte the sender puts in the announcement. The recipient derives the shared
// secret, compares that one byte, and skips the rest (the spend key derivation, the point addition, the address
// hash) for about 255 of 256 foreign announcements.
//
//   with the view tag    scanAnnouncements(...) as shipped: compares the tag first
//   without the view tag scanAnnouncement(...) with no expectedTag: full derivation for every announcement,
//                        then compares the derived address with the announced one
//
// Same keys, same announcements, same machine, same process; both paths must find exactly the same payments.
//   npm ci && npm run build
//   node bench/scan-view-tag.mjs            (N=5000 foreign announcements + 10 of ours, 7 runs, median)
//   N=20000 RUNS=9 node bench/scan-view-tag.mjs
import { generateStealthKeys, preparePayment, scanAnnouncement, scanAnnouncements } from "../dist/index.js";
import { cpus } from "node:os";
import { performance } from "node:perf_hooks";

const N = Number(process.env.N ?? 5000);
const MINE = 10;
const RUNS = Number(process.env.RUNS ?? 7);

const me = generateStealthKeys();
const other = generateStealthKeys();
const pay = (meta, i) => {
  const p = preparePayment({ metaAddress: meta, amountWei: 10n ** 15n });
  return {
    schemeId: 1, stealthAddress: p.stealthAddress, caller: "0x" + "00".repeat(20),
    ephemeralPublicKey: p.ephemeralPublicKey, metadata: p.metadata, viewTag: p.viewTag, token: "ETH", amount: "1000000000000000",
    blockNumber: 1000 + i, txHash: null, logIndex: i,
  };
};
const logs = [];
for (let i = 0; i < N; i++) logs.push(pay(other.metaAddress, i));
for (let i = 0; i < MINE; i++) logs.splice(Math.floor(((i + 1) * N) / (MINE + 1)), 0, pay(me.metaAddress, N + i));

const withTag = () => scanAnnouncements(logs, me).map((p) => p.stealthAddress.toLowerCase());
const withoutTag = () => {
  const found = [];
  for (const a of logs) {
    const r = scanAnnouncement({ pView: me.pView, ephemeralPublicKey: a.ephemeralPublicKey, pSpend: me.pSpend, PSpend: me.PSpend });
    if (r.match && r.stealthAddress.toLowerCase() === a.stealthAddress.toLowerCase()) found.push(r.stealthAddress.toLowerCase());
  }
  return found;
};

const a = withTag(), b = withoutTag();
if (a.length !== MINE || JSON.stringify(a) !== JSON.stringify(b)) throw new Error("the two paths disagree: " + a.length + " vs " + b.length);

const time = (fn) => { const t = performance.now(); fn(); return performance.now() - t; };
const median = (xs) => [...xs].sort((x, y) => x - y)[Math.floor(xs.length / 2)];
const tA = [], tB = [];
for (let i = 0; i < RUNS; i++) { tA.push(time(withTag)); tB.push(time(withoutTag)); } // interleaved, so drift hits both
const mA = median(tA), mB = median(tB);
const total = logs.length;
console.log(`node ${process.version}, ${cpus()[0].model.trim()}, ${cpus().length} cores`);
console.log(`${total} announcements (${MINE} ours), ${RUNS} runs, median`);
console.log(`with view tag:    ${mA.toFixed(1)} ms  ${Math.round(total / (mA / 1000))} announcements/s`);
console.log(`without view tag: ${mB.toFixed(1)} ms  ${Math.round(total / (mB / 1000))} announcements/s`);
console.log(`speedup: ${(mB / mA).toFixed(2)}x, both paths found the same ${a.length} payments`);
