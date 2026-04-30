// Custom Taquito Signer that wraps a 64-byte BIP32-Ed25519 extended private
// key. Used to drive Taquito's contract.transfer() flow without needing a
// 32-byte edsk (which we can't construct from an HD-derived extended scalar).

import type { Signer, SignResult } from "@taquito/core";
import { blake2b } from "@noble/hashes/blake2.js";
import type { ExtKey } from "../crypto/bip32-ed25519";
import { tz1FromPublicKey } from "../crypto/tezos-address";
import {
  signByExtendedKey,
  encodeEdpk,
  encodeEdsig,
  signatureToHex,
} from "./sign";

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("hexToBytes: odd-length hex");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export class ExtendedKeySigner implements Signer {
  private readonly extKey: ExtKey;

  constructor(extKey: ExtKey) {
    this.extKey = extKey;
  }

  async publicKey(): Promise<string> {
    return encodeEdpk(this.extKey.publicKey);
  }

  async publicKeyHash(): Promise<string> {
    return tz1FromPublicKey(this.extKey.publicKey);
  }

  async secretKey(): Promise<string | undefined> {
    // Intentionally not exposed — there is no edsk for an HD-extended key.
    return undefined;
  }

  // Mirror of Atomex.Blockchain.Tezos.TezosSigner.SignHash with watermark:
  //   hash = blake2b-256(magicByte || op_bytes)
  //   sig  = SignByExtendedKey(extKey, hash)
  async sign(op: string, magicByte?: Uint8Array): Promise<SignResult> {
    const opBytes = hexToBytes(op);
    const dataForSign = magicByte
      ? new Uint8Array(magicByte.length + opBytes.length)
      : opBytes;
    if (magicByte) {
      (dataForSign as Uint8Array).set(magicByte, 0);
      (dataForSign as Uint8Array).set(opBytes, magicByte.length);
    }
    const hash = blake2b(dataForSign, { dkLen: 32 });
    const sigRaw = signByExtendedKey(this.extKey.privateKey, hash);

    return {
      bytes: op,
      sig: signatureToHex(sigRaw),
      prefixSig: encodeEdsig(sigRaw),
      sbytes: op + signatureToHex(sigRaw),
    };
  }
}
