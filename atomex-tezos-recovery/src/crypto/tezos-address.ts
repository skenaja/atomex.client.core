// Port of Atomex.Tezos.AddressFromKey (Currencies/Tezos.cs:170-175):
//   address = base58check(tz1_prefix || blake2b(publicKey, 20 bytes))

import { blake2b } from "@noble/hashes/blake2.js";
import { base58CheckEncode } from "./base58check";
import { concatBytes } from "./utils";

// Tz1 prefix: 0x06 0xa1 0x9f. See Atomex.Blockchain.Tezos.Internal.Prefix.Tz1.
const TZ1_PREFIX = new Uint8Array([0x06, 0xa1, 0x9f]);

export function tz1FromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) {
    throw new Error(`tz1FromPublicKey: expected 32-byte Ed25519 pubkey, got ${publicKey.length}`);
  }
  // 20-byte blake2b digest of the public key.
  const hash = blake2b(publicKey, { dkLen: 20 });
  const payload = concatBytes(TZ1_PREFIX, hash);
  return base58CheckEncode(payload);
}
