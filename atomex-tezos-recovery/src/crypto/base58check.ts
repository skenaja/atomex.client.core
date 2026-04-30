// Minimal base58check encoder/decoder. Inlined to avoid the bs58check@4 ↔
// @noble/hashes@2 dependency mismatch.

import { sha256 } from "@noble/hashes/sha2.js";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ALPHABET_MAP: Record<string, number> = {};
for (let i = 0; i < ALPHABET.length; i++) ALPHABET_MAP[ALPHABET[i]] = i;

function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";

  // Count leading zero bytes
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;

  // Convert to base58 by repeated division. Work on a copy.
  const buf = Array.from(bytes);
  let out = "";
  let start = zeros;
  while (start < buf.length) {
    let carry = 0;
    for (let i = start; i < buf.length; i++) {
      const v = (carry << 8) | buf[i];
      buf[i] = (v / 58) | 0;
      carry = v % 58;
    }
    out = ALPHABET[carry] + out;
    while (start < buf.length && buf[start] === 0) start++;
  }

  // Each leading zero byte becomes a leading "1".
  return "1".repeat(zeros) + out;
}

function base58Decode(str: string): Uint8Array {
  if (str.length === 0) return new Uint8Array();

  // Count leading "1"s (= leading zero bytes after decode).
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;

  // Decode by repeated multiplication by 58.
  const bytes: number[] = [];
  for (let i = zeros; i < str.length; i++) {
    const ch = str[i];
    const value = ALPHABET_MAP[ch];
    if (value === undefined) {
      throw new Error(`base58: invalid character "${ch}" at index ${i}`);
    }
    let carry = value;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>>= 8;
    }
  }

  // Bytes were built little-endian; reverse and prepend leading zeros.
  bytes.reverse();
  const out = new Uint8Array(zeros + bytes.length);
  out.set(bytes, zeros);
  return out;
}

export function base58CheckEncode(payload: Uint8Array): string {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(payload.length + 4);
  full.set(payload, 0);
  full.set(checksum, payload.length);
  return base58Encode(full);
}

export function base58CheckDecode(str: string): Uint8Array {
  const decoded = base58Decode(str);
  if (decoded.length < 4) throw new Error("base58check: too short");
  const payload = decoded.slice(0, decoded.length - 4);
  const checksum = decoded.slice(decoded.length - 4);
  const expected = sha256(sha256(payload)).slice(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) {
      throw new Error("base58check: checksum mismatch");
    }
  }
  return payload;
}
