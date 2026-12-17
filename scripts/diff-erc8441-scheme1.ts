// Seeded differential: stealth-receive (this repo, src/) against erc8441-ts on ERC-5564 scheme 1.
//
// erc8441-ts has no scheme 1 key derivation of its own (it implements scheme 3), so the scheme 1
// reference here is the ERC-5564 formula written out below on erc8441-ts's own curve helpers
// (requireCompressedPoint, addressOfPoint, publicKeyOf) and its own @noble/curves and @noble/hashes
// copies (a different major version from the ones this repo uses). Everything else is compared
// with erc8441-ts functions directly: announce calldata, ERC-5564 ETH metadata, Announcement log
// decoding, ERC-6538 registerKeys and stealthMetaAddressOf calldata, and the scheme 3 first,
// scheme 1 fallback choice (chooseScheme against resolveRecipient).
//
// Usage: ERC8441_TS_DIR=/path/to/erc8441-ts npx tsx scripts/diff-erc8441-scheme1.ts [cases]
// (default: ../erc8441-ts next to this repo, with its npm dependencies installed; 500 cases).
// Deterministic: same seed, same cases, same digest. Exit code 1 on any mismatch not listed in KNOWN.
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";

import {
  ANNOUNCEMENT_TOPIC,
  buildEthMetadata,
  deriveStealthAddress,
  encodeAnnounce,
  encodeMetaAddress,
  encodeMetaOf,
  encodeRegisterKeys,
  parseAnnouncementLog,
  scanAnnouncements,
} from "../src/index.ts";
import { generateKeys as srGenerateKeys, resolveRecipient } from "../src/pq/index.ts";

/** Pinned seed. Change it only together with the expected digest in the report that quotes it. */
export const SEED = "C-087/stealth-receive-vs-erc8441-ts/scheme1/v1";

const here = dirname(fileURLToPath(import.meta.url));
const dir = resolve(process.env.ERC8441_TS_DIR ?? resolve(here, "../../erc8441-ts"));
if (!existsSync(resolve(dir, "src/index.ts")) || !existsSync(resolve(dir, "node_modules/@noble/curves"))) {
  console.error(`erc8441-ts with node_modules not found at ${dir}; set ERC8441_TS_DIR`);
  process.exit(2);
}
const imp = (p: string) => import(pathToFileURL(resolve(dir, p)).href);
const ref = await imp("src/index.ts");
const refCurve = await imp("src/curve.ts");
const { secp256k1: refSecp } = await imp("node_modules/@noble/curves/secp256k1.js");
const { keccak_256: refKeccak } = await imp("node_modules/@noble/hashes/sha3.js");

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = (b: Uint8Array) => "0x" + bytesToHex(b);
const unhex = (h: string) => Uint8Array.from(Buffer.from(h.replace(/^0x/i, ""), "hex"));
const lc = (s: string) => s.toLowerCase();

/** Counter-mode SHA-256 stream from the pinned seed. */
let counter = 0;
function draw(len = 32): Uint8Array {
  const out = new Uint8Array(len);
  for (let o = 0; o < len; o += 32) {
    const block = sha256(utf8ToBytes(`${SEED}/${counter++}`));
    out.set(block.subarray(0, Math.min(32, len - o)), o);
  }
  return out;
}
function scalar(): Uint8Array {
  for (;;) {
    const b = draw();
    const v = BigInt(hex(b));
    if (v > 0n && v < N) return b;
  }
}
const pick = <T>(xs: readonly T[]) => xs[draw(1)[0]! % xs.length]!;

/** ERC-5564 scheme 1 on erc8441-ts primitives: s = compressed(e * P_view), s_h = keccak256(s). */
function refScheme1(spendSk: Uint8Array, viewSk: Uint8Array, ephSk: Uint8Array) {
  const PSpend: Uint8Array = refCurve.publicKeyOf(spendSk);
  const PView: Uint8Array = refCurve.publicKeyOf(viewSk);
  const PE: Uint8Array = refCurve.publicKeyOf(ephSk);
  const senderShared = refSecp.getSharedSecret(ephSk, PView, true) as Uint8Array;
  const receiverShared = refSecp.getSharedSecret(viewSk, PE, true) as Uint8Array;
  const sh = refKeccak(senderShared) as Uint8Array;
  const shR = refKeccak(receiverShared) as Uint8Array;
  const offset = BigInt(hex(sh)) % N;
  const stealthPoint = refCurve.requireCompressedPoint(PSpend, "spend").add(refSecp.Point.BASE.multiply(offset));
  const stealthSk = ((BigInt(hex(spendSk)) + offset) % N).toString(16).padStart(64, "0");
  return {
    PSpend: hex(PSpend),
    PView: hex(PView),
    PE: hex(PE),
    sh: hex(sh),
    receiverAgrees: hex(sh) === hex(shR),
    viewTag: sh[0]!,
    stealthAddress: refCurve.addressOfPoint(stealthPoint) as string,
    stealthKeyAddress: refCurve.addressOfPoint(refCurve.requireCompressedPoint(refCurve.publicKeyOf(unhex(stealthSk)), "stealth")) as string,
    stealthSk: "0x" + stealthSk,
  };
}

/** The Announcement log the canonical Announcer emits for an announce(...) call. */
function logFromCalldata(calldata: string, caller: string, block: number) {
  const d = calldata.replace(/^0x/, "").slice(8);
  const word = (i: number) => d.slice(i * 64, i * 64 + 64);
  const bytesAt = (off: number) => {
    const len = Number(BigInt("0x" + d.slice(off * 2, off * 2 + 64)));
    return d.slice(off * 2 + 64, off * 2 + 64 + len * 2);
  };
  const w = (n: number) => n.toString(16).padStart(64, "0");
  const tail = (b: string) => w(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
  const t1 = tail(bytesAt(Number(BigInt("0x" + word(2)))));
  const t2 = tail(bytesAt(Number(BigInt("0x" + word(3)))));
  return {
    address: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
    topics: [ANNOUNCEMENT_TOPIC, "0x" + word(0), "0x" + word(1), "0x" + "00".repeat(12) + caller.slice(2).toLowerCase()],
    data: "0x" + w(64) + w(64 + t1.length / 2) + t1 + t2,
    blockNumber: "0x" + block.toString(16),
    transactionHash: hex(sha256(utf8ToBytes(`${SEED}/tx/${block}`))),
    logIndex: "0x0",
  };
}

/** eth_call answer for stealthMetaAddressOf: ABI `bytes`. */
function abiBytes(v: Uint8Array | null): string {
  const b = v === null ? "" : bytesToHex(v);
  return "0x" + (32).toString(16).padStart(64, "0") + (b.length / 2).toString(16).padStart(64, "0") + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
}

const cases = Number(process.argv[2] ?? 500);
const mismatches: Record<string, number> = {};
const examples: Record<string, unknown> = {};
const fail = (what: string, i: number, detail: unknown) => {
  mismatches[what] = (mismatches[what] ?? 0) + 1;
  if (!(what in examples)) examples[what] = { case: i, ...((detail ?? {}) as object) };
};
const digest = sha256.create();
let checks = 0;
const eq = (what: string, i: number, a: unknown, b: unknown) => {
  checks++;
  const sa = typeof a === "bigint" ? a.toString() : JSON.stringify(a);
  const sb = typeof b === "bigint" ? b.toString() : JSON.stringify(b);
  digest.update(utf8ToBytes(`${what}=${sa};`));
  if (sa !== sb) fail(what, i, { stealthReceive: sa?.slice(0, 200), erc8441ts: sb?.slice(0, 200) });
};

const pqPool = Array.from({ length: 4 }, () => hex(srGenerateKeys(draw(128)).metaAddress));
const choiceCounts: Record<string, number> = {};

for (let i = 0; i < cases; i++) {
  const spendSk = scalar();
  const viewSk = scalar();
  const ephSk = scalar();
  const amount = BigInt(hex(draw(12))) + 1n;
  const r = refScheme1(spendSk, viewSk, ephSk);
  eq("receiver ECDH equals sender ECDH (reference)", i, r.receiverAgrees, true);
  eq("reference stealth key controls the stealth address", i, lc(r.stealthKeyAddress), lc(r.stealthAddress));

  // Sender: stealth-receive.
  const meta = encodeMetaAddress(r.PSpend, r.PView);
  const d = deriveStealthAddress(meta, ephSk);
  eq("ephemeral public key", i, lc(d.ephemeralPublicKey), lc(r.PE));
  eq("s_h = keccak256(compressed ECDH)", i, lc(d.sharedHash), lc(r.sh));
  eq("view tag", i, parseInt(d.viewTag, 16), r.viewTag);
  eq("stealth address (EIP-55)", i, d.stealthAddress, r.stealthAddress);

  // Metadata and announce calldata.
  const srMeta = buildEthMetadata(d.viewTag, amount);
  const refMeta = hex(ref.nativeTransferMetadata(r.viewTag, amount));
  eq("ERC-5564 ETH metadata", i, lc(srMeta), lc(refMeta));
  const srCall = encodeAnnounce({ stealthAddress: d.stealthAddress, ephemeralPublicKey: d.ephemeralPublicKey, metadata: srMeta, schemeId: 1 });
  const refCall = ref.encodeAnnounce({ schemeId: 1, stealthAddress: r.stealthAddress, ephemeralPubKey: unhex(r.PE), metadata: unhex(refMeta) });
  eq("announce calldata", i, lc(srCall), lc(refCall));
  const refFor = ref.encodeAnnounceFor(
    { schemeId: 1, stealthAddress: r.stealthAddress, ephemeralPubKey: unhex(r.PE), viewTag: r.viewTag },
    unhex(refMeta).slice(1),
    1,
  );
  eq("announce calldata (encodeAnnounceFor)", i, lc(srCall), lc(refFor));

  // Log decoding.
  const caller = hex(draw(20));
  const log = logFromCalldata(srCall, caller, 1000 + i);
  const pa = parseAnnouncementLog(log);
  const ra = ref.decodeAnnouncementLog(log, { announcer: log.address });
  eq("log decodes in both", i, pa !== null && ra !== null, true);
  if (pa && ra) {
    eq("log schemeId", i, BigInt(pa.schemeId), ra.schemeId);
    eq("log stealthAddress", i, lc(pa.stealthAddress), lc(ra.stealthAddress));
    eq("log caller", i, lc(pa.caller), lc(ra.caller));
    eq("log ephemeralPubKey", i, lc(pa.ephemeralPublicKey), lc(hex(ra.ephemeralPubKey)));
    eq("log metadata", i, lc(pa.metadata), lc(hex(ra.metadata)));
    eq("log view tag", i, parseInt(pa.viewTag ?? "-1", 16), ra.metadata[0]);
  }

  // Recipient: stealth-receive scan finds it, with the reference one-time key.
  const keys = { pView: hex(viewSk), pSpend: hex(spendSk), PSpend: r.PSpend };
  const found = scanAnnouncements([log], keys);
  eq("scan finds the payment", i, found.length, 1);
  if (found[0]) {
    eq("scan one-time key", i, lc(found[0].stealthPrivateKey), lc(r.stealthSk));
    eq("scan amount", i, found[0].amount, amount.toString());
  }
  const stranger = scanAnnouncements([log], { pView: hex(scalar()), pSpend: hex(spendSk), PSpend: r.PSpend });
  eq("stranger view key finds nothing", i, stranger.length, 0);

  // ERC-6538 calldata.
  eq("registerKeys(1, meta) calldata", i, lc(encodeRegisterKeys(meta, 1)), lc(ref.encodeRegisterKeys(unhex(meta), 1)));
  eq("stealthMetaAddressOf(registrant, 1) calldata", i, lc(encodeMetaOf(caller, 1)), lc(ref.encodeStealthMetaAddressOf(caller, 1)));

  // Scheme 3 first, scheme 1 fallback.
  const kind3 = pick(["none", "valid", "malformed"] as const);
  const kind1 = pick(["none", "valid", "valid", "bad-point", "short"] as const);
  const e3 = kind3 === "none" ? null : kind3 === "valid" ? unhex(pick(pqPool)) : draw(1250);
  const e1 =
    kind1 === "none" ? null : kind1 === "valid" ? unhex(meta) : kind1 === "bad-point" ? Uint8Array.from([0x05, ...draw(32), 0x02, ...draw(32)]) : unhex(meta).slice(0, 65);
  const rpc = async ({ params }: { method: string; params?: unknown[] }) => {
    const data = String((params?.[0] as { data: string }).data);
    const schemeId = Number(BigInt("0x" + data.slice(-64)));
    return abiBytes(schemeId === 3 ? e3 : e1);
  };
  const srChoice = await resolveRecipient(rpc, { registrant: caller });
  const refChoice = ref.chooseScheme(new Map<number, Uint8Array | null>([[3, e3], [1, e1]]));
  const sr = srChoice === null ? null : { schemeId: srChoice.schemeId, meta: lc(srChoice.metaAddress) };
  const rf = refChoice === null ? null : { schemeId: refChoice.schemeId, meta: lc(hex(refChoice.metaAddress)) };
  const label = `scheme choice (3:${kind3}, 1:${kind1})`;
  choiceCounts[label] = (choiceCounts[label] ?? 0) + 1;
  eq(label, i, sr, rf);
}

/**
 * Known divergence, seen on erc8441-ts main 1443698: its chooseScheme takes any 66-byte scheme 1 entry
 * (length check only), while resolveRecipient here also parses both points and skips an entry that is
 * not two compressed secp256k1 points. Not a funds risk on either side (no address can be derived from
 * such an entry), so these are counted but do not fail the run.
 */
const KNOWN = (what: string) => /^scheme choice \(3:(none|malformed), 1:bad-point\)$/.test(what);
const total = Object.values(mismatches).reduce((a, b) => a + b, 0);
const unexpected = Object.entries(mismatches).filter(([k]) => !KNOWN(k)).reduce((a, [, n]) => a + n, 0);
console.log(JSON.stringify({ seed: SEED, cases, checks, mismatches: total, unexpected, byCheck: mismatches, examples, choiceCases: choiceCounts, digest: bytesToHex(digest.digest()) }, null, 2));
process.exitCode = unexpected === 0 ? 0 : 1;
