/**
 * PQ signature verification behind one interface, ready for cheaper on-chain verification after the
 * EIP-8288 / leanPCS fork, with the current path as the fallback.
 *
 * Today every PQ check runs in JavaScript (`localPqVerifier`, noble). After the fork a precompile or a
 * system verifier contract may verify the same signatures for a fraction of the gas. Its address and
 * calldata layout are not final, so `precompilePqVerifier` takes both as parameters and nothing
 * here hard-codes a draft. The whole precompile path is behind the `eip8288Precompile` flag, off by
 * default: with the flag off the provider is never called.
 *
 * Fallback rules: the precompile answer is used only when the call succeeds and returns exactly one
 * ABI word equal to 0 or 1. No code at the address, a revert, a transport error or any other output
 * falls back to the local check. With `crossCheck` (default true while the fork is a draft) both run
 * and a disagreement throws, because one of the two verifiers is wrong.
 */
import { keccak_256 } from '@noble/hashes/sha3';
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s, slh_dsa_sha2_192s } from '@noble/post-quantum/slh-dsa.js';

import type { Eip1193Like } from '../poisoning.js';
import { fromHex, toHex, type Hex } from './bytes.js';

/** Scheme identifiers as Post-Quantum Account Facts spells them (rule 4 of ERCs PR 2327). */
export type PqSignatureScheme = 'ML-DSA-65' | 'SLH-DSA-SHA2-192s' | 'ML-DSA-44' | 'SLH-DSA-SHA2-128s';

/**
 * Classical security of each parameter set and whether it reaches the 160-bit target of Magicians
 * topic 30775. ML-DSA-65 (FIPS 204 category 3, 182 core-SVP) and SLH-DSA-SHA2-192s (FIPS 205
 * category 3, n = 24) meet it. ML-DSA-44 (category 2, 123 core-SVP) and SLH-DSA-SHA2-128s
 * (category 1, n = 16) do not, so they are verified only after an explicit `allowBelow160` opt-in.
 */
export const PQ_SCHEME_SECURITY: Readonly<Record<PqSignatureScheme, Readonly<{ classicalBits: number; nistCategory: number; meets160: boolean }>>> =
  Object.freeze({
    'ML-DSA-65': Object.freeze({ classicalBits: 182, nistCategory: 3, meets160: true }),
    'SLH-DSA-SHA2-192s': Object.freeze({ classicalBits: 192, nistCategory: 3, meets160: true }),
    'ML-DSA-44': Object.freeze({ classicalBits: 123, nistCategory: 2, meets160: false }),
    'SLH-DSA-SHA2-128s': Object.freeze({ classicalBits: 128, nistCategory: 1, meets160: false }),
  });

/** The schemes a default verifier accepts: the 160-bit capable ones. */
export const DEFAULT_PQ_SCHEMES: readonly PqSignatureScheme[] = Object.freeze(['ML-DSA-65', 'SLH-DSA-SHA2-192s'] as const);

/** Thrown when a verifier without the opt-in is asked to check a scheme below 160 bits. */
export class PqBelow160Error extends Error {
  readonly scheme: PqSignatureScheme;

  constructor(scheme: PqSignatureScheme) {
    super(`${scheme} is below the 160-bit target; pass allowBelow160: true to verify it`);
    this.name = 'PqBelow160Error';
    this.scheme = scheme;
  }
}

/** Options for a verifier. `allowBelow160` is the explicit opt-in for ML-DSA-44 and SLH-DSA-SHA2-128s. */
export type PqSecurityOptions = { allowBelow160?: boolean };

function accepts(scheme: PqSignatureScheme, allowBelow160: boolean): boolean {
  const level = Object.prototype.hasOwnProperty.call(PQ_SCHEME_SECURITY, scheme) ? PQ_SCHEME_SECURITY[scheme] : undefined;

  return level !== undefined && (level.meets160 || allowBelow160);
}

export type PqVerifyInput = {
  scheme: PqSignatureScheme;
  publicKey: Uint8Array;
  message: Uint8Array;
  signature: Uint8Array;
};

export type PqVerifyResult = {
  valid: boolean;
  /** Which path answered: `local` (JavaScript, today) or `precompile` (after the fork). */
  path: 'local' | 'precompile';
  /** Why the precompile was not used, when it was not. */
  fallbackReason?: 'flag-off' | 'no-code' | 'call-failed' | 'bad-output' | 'unsupported-scheme' | 'unpinned-codehash';
};

export interface PqVerifier {
  readonly id: string;
  supports(scheme: PqSignatureScheme): boolean;
  verify(input: PqVerifyInput): Promise<PqVerifyResult>;
}

/** Feature flags. Off by default; turn on per call site, never globally from untrusted input. */
export type PqVerifierFlags = { eip8288Precompile: boolean };
export const DEFAULT_PQ_VERIFIER_FLAGS: Readonly<PqVerifierFlags> = Object.freeze({ eip8288Precompile: false });

// Null prototype and an own-property check: a scheme name is untrusted input, and a plain object would
// answer 'toString', 'constructor', 'valueOf' or '__proto__' from Object.prototype (0.5.1 returned valid for them).
const LOCAL: Readonly<Record<PqSignatureScheme, (i: PqVerifyInput) => boolean>> = Object.freeze(
  Object.assign(Object.create(null) as Record<PqSignatureScheme, (i: PqVerifyInput) => boolean>, {
    'ML-DSA-65': (i: PqVerifyInput) => ml_dsa65.verify(i.signature, i.message, i.publicKey),
    'SLH-DSA-SHA2-192s': (i: PqVerifyInput) => slh_dsa_sha2_192s.verify(i.signature, i.message, i.publicKey),
    'ML-DSA-44': (i: PqVerifyInput) => ml_dsa44.verify(i.signature, i.message, i.publicKey),
    'SLH-DSA-SHA2-128s': (i: PqVerifyInput) => slh_dsa_sha2_128s.verify(i.signature, i.message, i.publicKey),
  }),
);

function ownScheme<T>(table: Readonly<Partial<Record<PqSignatureScheme, T>>>, scheme: unknown): scheme is PqSignatureScheme {
  return typeof scheme === 'string' && Object.hasOwn(table, scheme);
}

/**
 * Verify in JavaScript with noble. Never throws on a bad signature, returns false. An unknown scheme is
 * never valid. Without `allowBelow160` it supports only ML-DSA-65 and SLH-DSA-SHA2-192s and throws
 * `PqBelow160Error` for the other two, so a wallet cannot fall back to a weaker set by accident.
 */
export function createLocalPqVerifier(options: PqSecurityOptions = {}): PqVerifier {
  const allowBelow160 = options.allowBelow160 === true;

  return Object.freeze({
    id: allowBelow160 ? 'local-noble-legacy' : 'local-noble',
    supports: (scheme: PqSignatureScheme) => ownScheme(LOCAL, scheme) && accepts(scheme, allowBelow160),
    async verify(input: PqVerifyInput): Promise<PqVerifyResult> {
      // Unknown scheme names (toString, __proto__, ...) are never valid; only known sets below 160 bits throw.
      if (!ownScheme(LOCAL, input.scheme)) return { valid: false, path: 'local' };

      if (!accepts(input.scheme, allowBelow160)) throw new PqBelow160Error(input.scheme);

      let valid = false;

      try {
        // Only a real boolean true counts, whatever a verifier function returns.
        valid = LOCAL[input.scheme](input) === true;
      } catch {
        valid = false;
      }

      return { valid, path: 'local' };
    },
  });
}

/** The default local path: 160-bit capable schemes only (ML-DSA-65, SLH-DSA-SHA2-192s). */
export const localPqVerifier: PqVerifier = createLocalPqVerifier();

/** Explicit opt-in that also verifies ML-DSA-44 and SLH-DSA-SHA2-128s, for keys made before the 160-bit move. */
export const legacyLocalPqVerifier: PqVerifier = createLocalPqVerifier({ allowBelow160: true });

export type PrecompileConfig = {
  provider: Eip1193Like;
  /** Precompile or system verifier address. No default: the fork has not fixed one. */
  address: string;
  /** Calldata for one check. Default: `abi.encode(bytes publicKey, bytes message, bytes signature)` with a 1-byte scheme prefix. */
  encode?: (input: PqVerifyInput) => Hex;
  /** Schemes the precompile verifies. */
  schemes: readonly PqSignatureScheme[];
  block?: string;
  /**
   * Reviewed keccak256(runtime code) values (EXTCODEHASH) of a system verifier contract. A verifier with
   * code is used only when its current code hash is one of these; otherwise every check falls back with
   * `unpinned-codehash`. The code is read again on every check, so an in-place replacement at the same
   * address (as happened to EIP-8141's leanSPHINCS set at 0x81a3 on 11 Dec 2026) is caught at the next call.
   * A precompile (no code) cannot be pinned this way: keep `crossCheck` on for it.
   */
  pinnedCodeHashes?: readonly string[];
};

/** keccak256(code) as EXTCODEHASH reports it, lowercased. */
export function verifierCodeHash(code: string): Hex {
  return toHex(keccak_256(fromHex(code as Hex)));
}

/**
 * Placeholder bytes: 0xD1 is EIP-8051's ML-DSA type; SLH-DSA has no EIP-7932 type yet. ML-DSA-65 and
 * SLH-DSA-SHA2-192s have no placeholder byte at all, so they need `encode`. Pass `encode` once the fork fixes a layout.
 */
const SCHEME_BYTE: Readonly<Partial<Record<PqSignatureScheme, number>>> = Object.freeze(
  Object.assign(Object.create(null) as Partial<Record<PqSignatureScheme, number>>, { 'ML-DSA-44': 0xd1, 'SLH-DSA-SHA2-128s': 0x01 }),
);

function abiBytes(b: Uint8Array): { tail: Uint8Array } {
  const padded = new Uint8Array(32 + Math.ceil(b.length / 32) * 32);

  new DataView(padded.buffer).setBigUint64(24, BigInt(b.length));
  padded.set(b, 32);

  return { tail: padded };
}

/** Placeholder layout until the fork fixes one: `scheme(1) || abi.encode(bytes pk, bytes msg, bytes sig)`. */
export function defaultPrecompileCalldata(input: PqVerifyInput): Hex {
  const parts = [input.publicKey, input.message, input.signature].map(abiBytes);
  const heads = new Uint8Array(96);
  let offset = 96;

  parts.forEach((p, i) => {
    new DataView(heads.buffer).setBigUint64(i * 32 + 24, BigInt(offset));
    offset += p.tail.length;
  });

  if (!ownScheme(SCHEME_BYTE, input.scheme)) throw new Error(typeof input.scheme === 'string' && Object.hasOwn(PQ_SCHEME_SECURITY, input.scheme) ? `no placeholder scheme byte for ${input.scheme}; pass encode` : 'unknown PQ signature scheme');

  const byte = SCHEME_BYTE[input.scheme]!;

  const out = new Uint8Array(1 + offset);

  out[0] = byte;
  out.set(heads, 1);

  let at = 97;

  for (const p of parts) {
    out.set(p.tail, at);
    at += p.tail.length;
  }

  return toHex(out);
}

/**
 * Verifier that asks the post-fork precompile first and falls back to `fallback` (default the local
 * path). Behind `flags.eip8288Precompile`.
 */
export function precompilePqVerifier(
  config: PrecompileConfig,
  options: { flags?: PqVerifierFlags; fallback?: PqVerifier; crossCheck?: boolean } & PqSecurityOptions = {},
): PqVerifier {
  const flags = options.flags ?? DEFAULT_PQ_VERIFIER_FLAGS;
  const allowBelow160 = options.allowBelow160 === true;
  const fallback = options.fallback ?? (allowBelow160 ? legacyLocalPqVerifier : localPqVerifier);
  const crossCheck = options.crossCheck ?? true;
  const encode = config.encode ?? defaultPrecompileCalldata;
  const block = config.block ?? 'latest';
  let hasCode: boolean | undefined;
  const pins = config.pinnedCodeHashes === undefined ? undefined : new Set(config.pinnedCodeHashes.map((h) => h.toLowerCase()));

  const viaFallback = async (input: PqVerifyInput, reason: PqVerifyResult['fallbackReason']): Promise<PqVerifyResult> => {
    const answer = await fallback.verify(input);

    return { ...answer, valid: answer.valid === true, fallbackReason: reason };
  };

  return Object.freeze({
    id: `precompile:${config.address.toLowerCase()}`,
    supports: (scheme: PqSignatureScheme) => accepts(scheme, allowBelow160) && (config.schemes.includes(scheme) || fallback.supports(scheme)),
    async verify(input: PqVerifyInput): Promise<PqVerifyResult> {
      if (!ownScheme(PQ_SCHEME_SECURITY, input.scheme)) return viaFallback(input, 'unsupported-scheme');
      if (!accepts(input.scheme, allowBelow160)) throw new PqBelow160Error(input.scheme);
      if (!flags.eip8288Precompile) return viaFallback(input, 'flag-off');
      if (!config.schemes.includes(input.scheme)) return viaFallback(input, 'unsupported-scheme');
      if (config.encode === undefined && !ownScheme(SCHEME_BYTE, input.scheme)) return viaFallback(input, 'unsupported-scheme');

      let raw: unknown;

      try {
        // Below 0x100 is a precompile: no code to read or pin. Above it, the code is read on every check so a
        // replacement in place is seen, and a code-bearing verifier must match a pinned code hash.
        // With pins and a moving tag ('latest'), the code read and the call are bound to one block hash
        // (EIP-1898), so the call cannot run code other than the code that was checked.
        let at: unknown = block;

        if (BigInt(config.address) < 0x100n) {
          hasCode = true;
        } else {
          if (pins && block === 'latest') {
            const head = (await config.provider.request({ method: 'eth_getBlockByNumber', params: ['latest', false] })) as { hash?: unknown } | null;

            if (!head || typeof head.hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(head.hash)) return viaFallback(input, 'call-failed');
            at = { blockHash: head.hash };
          }

          const code = await config.provider.request({ method: 'eth_getCode', params: [config.address, at] });

          hasCode = typeof code === 'string' && code !== '0x';
          if (hasCode && !pins?.has(verifierCodeHash(code as string).toLowerCase())) return viaFallback(input, 'unpinned-codehash');
        }

        if (!hasCode) return viaFallback(input, 'no-code');

        raw = await config.provider.request({ method: 'eth_call', params: [{ to: config.address, data: encode(input) }, at] });
      } catch {
        return viaFallback(input, 'call-failed');
      }

      if (typeof raw !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(raw)) return viaFallback(input, 'bad-output');

      const word = BigInt(raw);

      if (word > 1n) return viaFallback(input, 'bad-output');

      const valid = word === 1n;

      if (crossCheck) {
        const local = await fallback.verify(input);

        if ((local.valid === true) !== valid) {
          throw new Error(`PQ verifier disagreement: precompile ${config.address} says ${valid}, ${fallback.id} says ${local.valid}`);
        }
      }

      return { valid, path: 'precompile' };
    },
  });
}

/** The verifier a wallet should use: the precompile path only when the flag is on and a config is given. */
export function selectPqVerifier(
  opts: { flags?: PqVerifierFlags; precompile?: PrecompileConfig; crossCheck?: boolean } & PqSecurityOptions = {},
): PqVerifier {
  const flags = opts.flags ?? DEFAULT_PQ_VERIFIER_FLAGS;
  const allowBelow160 = opts.allowBelow160 === true;

  if (!flags.eip8288Precompile || opts.precompile === undefined) return allowBelow160 ? legacyLocalPqVerifier : localPqVerifier;

  return precompilePqVerifier(opts.precompile, { flags, crossCheck: opts.crossCheck, allowBelow160 });
}

