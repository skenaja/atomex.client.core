// Port of Atomex.Cryptography.BouncyCastle.Ed25519.SignByExtendedKey
// (Ed25519.cs:1112-1143) and the underlying ImplSign(d, h, s, pk, ...)
// (Ed25519.cs:324-347).
//
// Differences from standard Ed25519 signing:
//   - The 32-byte scalar `s` is the kL portion of the BIP32-Ed25519 extended
//     private key (already clamped). Standard Ed25519 derives `s` from
//     SHA-512(seed)[0..32] then clamps; here we skip that step.
//   - The "session secret" used to derive `r` is kR (the right half of the
//     extended private key) instead of SHA-512(seed)[32..64].
//
// Result: a standard Ed25519 signature (R || S, 64 bytes) that verifies under
// the public key kL·G with any standard Ed25519 verifier.

import { sha512 } from "@noble/hashes/sha2.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes, bytesToHex } from "../crypto/utils";
import { base58CheckEncode } from "../crypto/base58check";

const ED25519_ORDER =
  (1n << 252n) + 0x14def9dea2f79cd65812631a5cf5d3edn;

// Tezos base58check prefixes (see Atomex.Blockchain.Tezos.Internal.Prefix):
//   edpk   = 0d 0f 25 d9
//   edsig  = 09 f5 cd 86 12
const EDPK_PREFIX = new Uint8Array([0x0d, 0x0f, 0x25, 0xd9]);
const EDSIG_PREFIX = new Uint8Array([0x09, 0xf5, 0xcd, 0x86, 0x12]);

function bytesLEtoBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntToBytesLE(n: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = n;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) {
    throw new Error(`bigIntToBytesLE: value does not fit in ${length} bytes`);
  }
  return out;
}

function reduceScalar(bytes: Uint8Array): bigint {
  // Interpret as 64-byte unsigned little-endian integer, reduce mod L.
  return bytesLEtoBigInt(bytes) % ED25519_ORDER;
}

// Sign a 32-byte hash with a 64-byte BIP32-Ed25519 extended private key.
// `message` is the bytes to sign (typically the blake2b-256 hash of the
// watermarked operation; the caller is responsible for the hash step).
export function signByExtendedKey(
  extendedPrivateKey: Uint8Array,
  message: Uint8Array,
): Uint8Array {
  if (extendedPrivateKey.length !== 64) {
    throw new Error("signByExtendedKey: extendedPrivateKey must be 64 bytes");
  }
  const sBytes = extendedPrivateKey.slice(0, 32); // kL (clamped LE scalar bytes)
  const kR = extendedPrivateKey.slice(32, 64);

  // Recompute pubKey from kL (s_scalar * G).
  const sScalar = bytesLEtoBigInt(sBytes) % ED25519_ORDER;
  if (sScalar === 0n) throw new Error("signByExtendedKey: scalar reduced to zero");
  const pubBytes = ed25519.Point.BASE.multiply(sScalar).toBytes();

  // r = SHA-512(kR || message) mod L
  const rHash = sha512(concatBytes(kR, message));
  const r = reduceScalar(rHash);
  if (r === 0n) {
    // Probability ~2^-252, but defensively reject — noble multiply rejects 0n.
    throw new Error("signByExtendedKey: r reduced to zero (statistically impossible)");
  }
  const R = ed25519.Point.BASE.multiply(r).toBytes();

  // k_hash = SHA-512(R || pubKey || message) mod L
  const kHash = sha512(concatBytes(R, pubBytes, message));
  const kScalar = reduceScalar(kHash);

  // S = (r + k_hash * sScalar) mod L
  const S = (r + kScalar * sScalar) % ED25519_ORDER;

  return concatBytes(R, bigIntToBytesLE(S, 32));
}

// Self-consistency check: signs a message with the extended key and verifies
// using @noble/curves' standard Ed25519 verifier. If this returns false, the
// signature would be rejected by the Tezos network.
export function selfVerifySignature(
  extendedPrivateKey: Uint8Array,
  publicKey: Uint8Array,
  message: Uint8Array,
): boolean {
  const sig = signByExtendedKey(extendedPrivateKey, message);
  return ed25519.verify(sig, message, publicKey);
}

export function encodeEdpk(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error("encodeEdpk: pubkey must be 32 bytes");
  return base58CheckEncode(concatBytes(EDPK_PREFIX, publicKey));
}

export function encodeEdsig(signature: Uint8Array): string {
  if (signature.length !== 64) throw new Error("encodeEdsig: signature must be 64 bytes");
  return base58CheckEncode(concatBytes(EDSIG_PREFIX, signature));
}

export function signatureToHex(signature: Uint8Array): string {
  return bytesToHex(signature);
}
