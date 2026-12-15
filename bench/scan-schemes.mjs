// One number: what post-quantum discovery costs a wallet that scans the Announcer.
//
// Scheme 1 (ERC-5564, secp256k1): per announcement one ECDH, a view tag compare, then the derivation on a match.
// Scheme 3 (ERC-8441, hybrid ML-KEM-768 + secp256k1): per announcement one ML-KEM-768 decapsulation and one ECDH,
// combined, then a view tag compare.
// Same machine, same process, same number of announcements, foreign keys only plus a few of ours; both paths
// must find exactly ours.
//   npm ci && npm run build
//   node bench/scan-schemes.mjs             (N=1000 per scheme, 5 runs, median)
//   N=3000 RUNS=7 node bench/scan-schemes.mjs
import { generateStealthKeys, preparePayment, scanAnnouncements } from "../dist/index.js";
import { ANNOUNCEMENT_TOPIC, createPqReceiver, generatePqKeys, preparePqPayment, scanHybridLogs } from "../dist/pq/index.js";
import { bytes as abiBytes, encodeArguments } from "../dist/pq/abi.js";
import { fromHex, toHex } from "../dist/pq/bytes.js";
import { cpus } from "node:os";
import { performance } from "node:perf_hooks";

const N = Number(process.env.N ?? 1000);
const MINE = 5;
const RUNS = Number(process.env.RUNS ?? 5);
const word = (h) => "0x" + h.replace(/^0x/, "").toLowerCase().padStart(64, "0");
const mix = (foreign, mine, mk) => {
  const xs = foreign.map((_, i) => mk(foreign[i], i));
  mine.forEach((m, i) => xs.splice(Math.floor(((i + 1) * xs.length) / (mine.length + 1)), 0, mk(m, N + i)));
  return xs;
};

// scheme 1
const me1 = generateStealthKeys(), other1 = generateStealthKeys();
const mk1 = (meta, i) => {
  const p = preparePayment({ metaAddress: meta, amountWei: 10n ** 15n });
  return { schemeId: 1, stealthAddress: p.stealthAddress, caller: "0x" + "00".repeat(20), ephemeralPublicKey: p.ephemeralPublicKey, metadata: p.metadata, viewTag: p.viewTag, token: "ETH", amount: "1000000000000000", blockNumber: 1000 + i, txHash: null, logIndex: i };
};
const logs1 = mix(Array(N).fill(other1.metaAddress), Array(MINE).fill(me1.metaAddress), mk1);

// scheme 3
const me3 = generatePqKeys({ master: "0x" + "0a".repeat(32) }), other3 = generatePqKeys({ master: "0x" + "0c".repeat(32) });
const receiver = createPqReceiver(me3);
const mk3 = (meta, i) => {
  const p = preparePqPayment({ metaAddress: meta, amountWei: 10n ** 15n });
  return {
    topics: [ANNOUNCEMENT_TOPIC, word("3"), word(p.stealthAddress), word("0xcafe")],
    data: toHex(encodeArguments([abiBytes(fromHex(p.ephemeralPubKey)), abiBytes(fromHex(p.metadata))])),
    blockNumber: "0x" + (1000 + i).toString(16), transactionHash: word((i + 1).toString(16)), logIndex: "0x0",
  };
};
const logs3 = mix(Array(N).fill(other3.metaAddress), Array(MINE).fill(me3.metaAddress), mk3);

const run1 = () => scanAnnouncements(logs1, me1).length;
const run3 = () => scanHybridLogs(logs3, { pq: receiver }).length;
if (run1() !== MINE || run3() !== MINE) throw new Error("a scan did not find exactly ours");

const time = (fn) => { const t = performance.now(); fn(); return performance.now() - t; };
const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const t1 = [], t3 = [];
for (let i = 0; i < RUNS; i++) { t1.push(time(run1)); t3.push(time(run3)); }
const m1 = median(t1), m3 = median(t3), n = N + MINE;
console.log(`node ${process.version}, ${cpus()[0].model.trim()}, ${cpus().length} cores`);
console.log(`${n} announcements per scheme (${MINE} ours), ${RUNS} runs, median`);
console.log(`scheme 1 (secp256k1):              ${m1.toFixed(1)} ms  ${Math.round(n / (m1 / 1000))} announcements/s  ${(m1 / n).toFixed(3)} ms each`);
console.log(`scheme 3 (ML-KEM-768 + secp256k1): ${m3.toFixed(1)} ms  ${Math.round(n / (m3 / 1000))} announcements/s  ${(m3 / n).toFixed(3)} ms each`);
console.log(`scheme 3 costs ${(m3 / m1).toFixed(2)}x scheme 1 per announcement`);
