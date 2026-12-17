// Port of Atomex.Client.Core/Wallet/Tezos/TezosExtKey.cs
// Section comments cite the original line numbers so divergence from the reference
// implementation can be audited.

import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  bytesToBigIntBE,
  bigIntToMinimalBE,
  indexToBytesBE,
  concatBytes,
} from "./utils";

const SCALAR_BYTES = 32;
const EXTENDED_PRIVATE_KEY_LENGTH = 64;
const CHAIN_CODE_LENGTH = 32;

// Ed25519 group order: 2^252 + 27742317777372353535851937790883648493
// Used both for rejection sampling in derivation and for scalar reduction
// before passing to noble's multiply (which expects scalar in field range).
const ED25519_ORDER =
  (1n << 252n) + 0x14def9dea2f79cd65812631a5cf5d3edn;

const TWO_POW_256 = 1n << 256n;

// Mirror of TezosExtKey.PruneScalar (line 340-345). Standard Ed25519 clamping.
export function pruneScalar(data: Uint8Array): void {
  data[0] &= 0b11111000;
  data[SCALAR_BYTES - 1] &= 0b01111111;
  data[SCALAR_BYTES - 1] |= 0b01000000;
}

// Compute Ed25519 public key bytes from a clamped 32-byte scalar (the kL portion
// of a BIP32-Ed25519 extended private key).
//
// Atomex calls Ed25519.GeneratePublicKeyFromExtended → ScalarMultBaseEncoded, which
// reads the scalar as little-endian (Decode32 in BouncyCastle Ed25519.cs).
export function publicKeyFromExtended(extendedPrivateKey: Uint8Array): Uint8Array {
  // Read first 32 bytes as little-endian scalar, reduce mod L, multiply base.
  // Reduction is mathematically transparent ((s mod L)*G == s*G) and keeps
  // noble happy if the clamped scalar happens to be ≥ L.
  let scalar = 0n;
  for (let i = SCALAR_BYTES - 1; i >= 0; i--) {
    scalar = (scalar << 8n) | BigInt(extendedPrivateKey[i]);
  }
  scalar = ((scalar % ED25519_ORDER) + ED25519_ORDER) % ED25519_ORDER;
  if (scalar === 0n) {
    // Defensive: a zero scalar would produce the identity point. Should never
    // happen for a properly clamped key — bit 254 is forced on by clamping.
    throw new Error("publicKeyFromExtended: scalar reduced to zero");
  }
  const point = ed25519.Point.BASE.multiply(scalar);
  return point.toBytes();
}

export interface ExtKey {
  privateKey: Uint8Array; // 64 bytes: kL || kR
  publicKey: Uint8Array; // 32 bytes
  chainCode: Uint8Array; // 32 bytes
  depth: number;
  childIndex: number;
}

// Mirror of TezosExtKey constructor (line 31-77).
export function masterKeyFromSeed(seed: Uint8Array): ExtKey {
  if (seed.length < SCALAR_BYTES) {
    throw new Error("masterKeyFromSeed: seed must be ≥ 32 bytes");
  }

  // masterSecret = seed[0..32]
  const masterSecret = new Uint8Array(SCALAR_BYTES);
  masterSecret.set(seed.slice(0, SCALAR_BYTES));

  // Loop: SHA-512 the masterSecret. If bit 5 of last byte (the "third highest
  // bit of last byte of kL" check from the BIP32-Ed25519 paper) is set,
  // overwrite masterSecret with k[0..32] and try again. Otherwise k is our
  // 64-byte extended private key.
  let k: Uint8Array;
  // Bound the loop to prevent any pathological infinite loops; matches the
  // intent of the original (no explicit bound but probabilistically terminates).
  for (let attempt = 0; attempt < 1000; attempt++) {
    k = sha512(masterSecret);
    if ((k[31] & 0b00100000) > 0) {
      masterSecret.set(k.slice(0, SCALAR_BYTES));
      continue;
    }
    break;
  }
  k = k!;
  if (!k) throw new Error("masterKeyFromSeed: rejection sampling did not terminate");

  // privateKey = clamp(k) where clamp affects only bytes 0 and 31 of kL.
  const privateKey = new Uint8Array(EXTENDED_PRIVATE_KEY_LENGTH);
  privateKey.set(k);
  pruneScalar(privateKey); // clamps first 32 bytes (kL) in place

  const publicKey = publicKeyFromExtended(privateKey);

  // chainCode = SHA-256(0x01 || masterSecret_after_loop)
  // Note: masterSecret here is the *latest* one used to produce the accepted k,
  // not the original seed[0..32] if the loop ran.
  const chainCode = sha256(concatBytes(new Uint8Array([0x01]), masterSecret));

  return {
    privateKey,
    publicKey,
    chainCode,
    depth: 0,
    childIndex: 0,
  };
}

// Mirror of TezosExtKey.Derive(uint index) (line 103-124, 184-327).
export function deriveChild(parent: ExtKey, index: number): ExtKey {
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw new Error("deriveChild: index must be uint32");
  }

  const k = parent.privateKey; // 64 bytes
  const pub = parent.publicKey; // 32 bytes

  const isHardened = index >>> 31 !== 0;
  const indexBytes = indexToBytesBE(index);

  // Build keyData and chainData buffers. These follow the BIP32-Ed25519 paper:
  //   soft (non-hardened): tag || pubKey || index_BE
  //   hardened:            tag || extPriv || index_BE
  // Tag bytes differ between the keyData (used for kL/kR derivation) and
  // chainData (used for the new chain code).
  let keyData: Uint8Array;
  let chainData: Uint8Array;

  if (!isHardened) {
    // Soft derivation: 1 + 32 + 4 = 37 bytes.
    keyData = new Uint8Array(1 + 32 + 4);
    keyData[0] = 0x02;
    keyData.set(pub, 1);

    chainData = new Uint8Array(1 + 32 + 4);
    chainData[0] = 0x03;
    chainData.set(pub, 1);
  } else {
    // Hardened: 1 + 64 + 4 = 69 bytes.
    keyData = new Uint8Array(1 + 64 + 4);
    keyData[0] = 0x00;
    keyData.set(k, 1);

    chainData = new Uint8Array(1 + 64 + 4);
    chainData[0] = 0x01;
    chainData.set(k, 1);
  }
  // Append big-endian index at end of keyData.
  keyData.set(indexBytes, keyData.length - 4);

  // Rejection sampling on kL — discard if kL is divisible by group order.
  // (TezosExtKey.cs line 247-257)
  let kl: bigint = 0n;
  let kr: bigint = 0n;
  let z: Uint8Array;

  // The C# code overrides keyData with z (64 bytes) on retry. We mirror this:
  // each retry the HMAC input is the previous z, NOT a new derivation.
  for (let attempt = 0; attempt < 1000; attempt++) {
    z = hmac(sha512, parent.chainCode, keyData);

    // BE-interpreted BigInteger reads, exactly mirroring NBitcoin BouncyCastle:
    //   zl = unsigned BE bytes z[0..28]   (28 bytes)
    //   zr = unsigned BE bytes z[32..64]  (32 bytes)
    //   klp = unsigned BE bytes k[0..32]  (32 bytes)
    //   krp = unsigned BE bytes k[32..64] (32 bytes)
    const zl = bytesToBigIntBE(z, 0, 28);
    const zr = bytesToBigIntBE(z, 32, 32);
    const klp = bytesToBigIntBE(k, 0, 32);
    const krp = bytesToBigIntBE(k, 32, 32);

    kl = zl * 8n + klp;
    kr = (zr + krp) % TWO_POW_256;

    // Reject if kL >= n and kL mod n == 0
    if (kl >= ED25519_ORDER && kl % ED25519_ORDER === 0n) {
      // Replace keyData with z (full 64 bytes) per TezosExtKey.cs line 250-253.
      keyData = new Uint8Array(64);
      keyData.set(z);
      continue;
    }
    break;
  }

  // Chain code derivation: separate HMAC over chainData with index appended.
  chainData.set(indexBytes, chainData.length - 4);
  const c = hmac(sha512, parent.chainCode, chainData);
  const childChainCode = c.slice(32, 32 + CHAIN_CODE_LENGTH);

  // Build child extended private key (64 bytes).
  // Mirrors the byte-level behavior of TezosExtKey.cs line 279-309:
  //   - klBytes is a 32-byte zero buffer
  //   - klNumberBytes (BE minimal) is copied to klBytes[0..klNumberBytes.Length]
  //   - PruneScalar is then applied (clamping bytes 0 and 31 of klBytes)
  //   - klBytes copied into childK[0..32]
  //   - krBytes (BE minimal) copied into childK[32..32+krBytes.Length]
  //
  // ⚠ This is NOT a standard little-endian serialization of the scalar. The
  // bytes are stored in the buffer at positions [0..L) (BE order) with zeros
  // at positions [L..32). Ed25519 then reads these as LE → produces a different
  // numeric scalar than the BigInt arithmetic computed. This is consistent
  // with Atomex's behavior in production; we reproduce it bit-for-bit.
  const childK = new Uint8Array(EXTENDED_PRIVATE_KEY_LENGTH);

  const klNumberBytes = bigIntToMinimalBE(kl);
  const klBytes = new Uint8Array(SCALAR_BYTES);
  // Copy up to 32 bytes — if kl serializes to more, take the low-end 32 bytes
  // to match what BlockCopy would do given count=klNumberBytes.Length and the
  // buffer being only SCALAR_BYTES long. In practice klNumberBytes.length is
  // ≤ 33 (since kl = 8*zl + klp, zl is < 2^224 and klp < 2^256, so kl < 2^257).
  const klCopyLen = Math.min(klNumberBytes.length, SCALAR_BYTES);
  // BlockCopy starts copying at klBytes[0]. If klNumberBytes is shorter than
  // SCALAR_BYTES, only klCopyLen bytes are written; the rest stays zero.
  // If klNumberBytes is longer than SCALAR_BYTES, the C# code would copy from
  // src offset 0 — meaning the high BE bytes — into the buffer, truncating the
  // low bytes (because the buffer is only 32 long, BlockCopy with count > dst
  // capacity throws ArgumentException). Mirror by throwing here as well to
  // surface the edge case rather than silently producing a wrong key.
  if (klNumberBytes.length > SCALAR_BYTES) {
    throw new Error(
      `deriveChild: kl serialized to ${klNumberBytes.length} bytes (> 32), ` +
        `which would throw ArgumentException in the C# reference. Index=${index}`,
    );
  }
  klBytes.set(klNumberBytes.subarray(0, klCopyLen), 0);
  pruneScalar(klBytes);
  childK.set(klBytes, 0);

  const krNumberBytes = bigIntToMinimalBE(kr);
  // C# does Buffer.BlockCopy(krBytes, 0, childK, 32, 32) — count=32 unconditionally.
  // If krNumberBytes.length < 32, this throws ArgumentException in C#. Mirror.
  if (krNumberBytes.length > SCALAR_BYTES) {
    throw new Error(
      `deriveChild: kr serialized to ${krNumberBytes.length} bytes (> 32). Index=${index}`,
    );
  }
  if (krNumberBytes.length < SCALAR_BYTES) {
    // The C# Buffer.BlockCopy with count=32 against a shorter source array
    // throws ArgumentException. We surface the same error so users hitting this
    // edge case (probability ~1/256 per byte of leading zeros in kr) get a
    // clear signal rather than a silently-wrong derivation.
    throw new Error(
      `deriveChild: kr serialized to only ${krNumberBytes.length} bytes (< 32). ` +
        `The C# reference would throw ArgumentException here. Index=${index}. ` +
        `If you hit this on a real wallet, please file an issue.`,
    );
  }
  childK.set(krNumberBytes, SCALAR_BYTES);

  const childPublicKey = publicKeyFromExtended(childK);

  return {
    privateKey: childK,
    publicKey: childPublicKey,
    chainCode: childChainCode,
    depth: parent.depth + 1,
    childIndex: index,
  };
}

// Convenience: derive an entire path like "m/44'/1729'/0'/0/0".
// Apostrophe denotes hardened (index += 0x80000000).
export function derivePath(master: ExtKey, path: string): ExtKey {
  if (!path.startsWith("m/") && path !== "m") {
    throw new Error(`derivePath: path must start with "m/" — got "${path}"`);
  }
  if (path === "m") return master;
  let key = master;
  for (const segment of path.slice(2).split("/")) {
    let hardened = false;
    let raw = segment;
    if (raw.endsWith("'") || raw.endsWith("h")) {
      hardened = true;
      raw = raw.slice(0, -1);
    }
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 0 || n >= 0x80000000) {
      throw new Error(`derivePath: invalid segment "${segment}" in path "${path}"`);
    }
    const idx = hardened ? (n + 0x80000000) >>> 0 : n;
    key = deriveChild(key, idx);
  }
  return key;
}
