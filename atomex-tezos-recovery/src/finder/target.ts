// Parse the address the user is looking for. Matching is done on the 20-byte
// blake2b hash inside the tz1, so the search never needs the network.

import { blake2b } from "@noble/hashes/blake2.js";
import { base58CheckDecode } from "../crypto/base58check";

const TZ1_PREFIX = [0x06, 0xa1, 0x9f];
const EDPK_PREFIX = [0x0d, 0x0f, 0x25, 0xd9];

export interface Target {
  hash: Uint8Array; // 20 bytes
  input: string;
}

function hasPrefix(bytes: Uint8Array, prefix: number[]): boolean {
  return prefix.every((b, i) => bytes[i] === b);
}

export function pubKeyHash(pub: Uint8Array): Uint8Array {
  return blake2b(pub, { dkLen: 20 });
}

export function parseTarget(raw: string): Target {
  const input = raw.trim();
  if (!input) throw new Error("Enter the tz1 address (or edpk public key) you are looking for.");
  if (/^(tz2|tz3|tz4)/.test(input)) {
    throw new Error(
      `${input.slice(0, 3)} addresses use a different key type (not ed25519). Atomex Tezos addresses are tz1.`,
    );
  }
  if (input.startsWith("KT1")) {
    throw new Error("KT1 is a smart contract, not a key-derived address. Look up its manager or owner tz1 instead.");
  }
  let payload: Uint8Array;
  try {
    payload = base58CheckDecode(input);
  } catch (e) {
    throw new Error(`Not a valid tz1/edpk string: ${(e as Error).message}`, { cause: e });
  }
  if (input.startsWith("tz1") && payload.length === 23 && hasPrefix(payload, TZ1_PREFIX)) {
    return { hash: payload.slice(3), input };
  }
  if (input.startsWith("edpk") && payload.length === 36 && hasPrefix(payload, EDPK_PREFIX)) {
    return { hash: pubKeyHash(payload.slice(4)), input };
  }
  throw new Error("Expected a tz1… address or an edpk… public key.");
}
