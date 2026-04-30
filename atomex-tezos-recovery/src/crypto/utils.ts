// Byte / BigInt helpers. Atomex's TezosExtKey uses big-endian unsigned BigInteger
// arithmetic on key material (see TezosExtKey.cs Derive method). The resulting
// bytes are then interpreted as a little-endian Ed25519 scalar by
// ScalarMultBaseEncoded. This mismatch is preserved here exactly; the JS port
// must reproduce the same byte sequences regardless of mathematical purity.

export function bytesToBigIntBE(bytes: Uint8Array, offset = 0, length = bytes.length - offset): bigint {
  let n = 0n;
  for (let i = 0; i < length; i++) {
    n = (n << 8n) | BigInt(bytes[offset + i]);
  }
  return n;
}

export function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

// Mirror of NBitcoin BouncyCastle BigInteger.ToByteArrayUnsigned().
// Returns the minimal big-endian byte representation, no leading zeros, no sign byte.
// Returns a single 0x00 byte for value 0n (matching BouncyCastle behavior).
export function bigIntToMinimalBE(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array([0]);
  if (n < 0n) throw new Error("bigIntToMinimalBE: negative not supported");
  const bits = n.toString(16);
  const hex = bits.length % 2 === 0 ? bits : "0" + bits;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// Big-endian 4-byte encoding of an unsigned 32-bit index. Matches IndexToBytes in TezosExtKey.cs.
export function indexToBytesBE(index: number): Uint8Array {
  const out = new Uint8Array(4);
  out[0] = (index >>> 24) & 0xff;
  out[1] = (index >>> 16) & 0xff;
  out[2] = (index >>> 8) & 0xff;
  out[3] = index & 0xff;
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return hex;
}
