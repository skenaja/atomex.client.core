// Candidate key-derivation algorithms for the address finder.
//
// The main recovery flow uses exactly one algorithm: the 2020 Atomex
// TezosExtKey port in ../crypto/bip32-ed25519.ts, verified against the C#
// oracle. Wallets created by later Atomex builds (or by other wallets the user
// may have restored the mnemonic into) may have derived keys differently. Each
// algorithm here is one hypothesis about how that might have happened.
//
// Only "atomex" is checked against the Atomex C# library. "slip10" is checked
// against Taquito (scripts/verify-finder.ts). The other variants are guesses
// about plausible bug fixes; they are self-consistent (sign/verify roundtrip)
// but have no external reference.

import { sha512 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  masterKeyFromSeed,
  deriveChild,
  pruneScalar,
  publicKeyFromExtended,
  type ExtKey,
} from "../crypto/bip32-ed25519";
import { bytesToBigIntBE, bigIntToMinimalBE, indexToBytesBE } from "../crypto/utils";

export type AlgoId =
  | "atomex"
  | "atomex-lestore"
  | "bip32ed"
  | "slip10"
  | "trustwallet"
  | "seed32";

// Key material at one node of a derivation tree.
//   Atomex/BIP32-Ed25519 family: k = 64-byte extended key (kL || kR)
//   SLIP-10 family:              k = 32-byte ed25519 secret
export interface Node {
  k: Uint8Array;
  pub: Uint8Array;
  chain: Uint8Array;
}

export interface Algo {
  id: AlgoId;
  label: string;
  description: string;
  // False when the algorithm can only derive hardened children.
  supportsSoft: boolean;
  // False when the algorithm has no derivation at all (key = seed slice).
  supportsChildren: boolean;
  master(seed: Uint8Array): Node;
  child(node: Node, index: number): Node;
  // 64-byte extended private key usable by chain/sign.ts signByExtendedKey.
  toExtKey(node: Node, depth: number, childIndex: number): ExtKey;
}

const TWO_POW_256 = 1n << 256n;
const HARDENED = 0x80000000;

function leInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function beInt(bytes: Uint8Array): bigint {
  return bytesToBigIntBE(bytes, 0, bytes.length);
}

function le32(n: bigint): Uint8Array {
  if (n >= TWO_POW_256) throw new Error("value does not fit in 32 bytes");
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

// ---------------------------------------------------------------------------
// BIP32-Ed25519 family (Khovratovich & Law), parameterised by the two places
// where the 2020 Atomex code deviates from the paper.

export interface Bip32EdOpts {
  // How parent kL/kR and the HMAC output halves are read as integers.
  //   false: big-endian (Atomex 2020, NBitcoin BigInteger)   true: little-endian (paper)
  readLE: boolean;
  // How child kL/kR are written back to bytes.
  //   "atomex": minimal big-endian bytes copied to offset 0 (Atomex 2020)
  //   "le":     32-byte little-endian (paper)
  store: "atomex" | "le";
  // Whether child kL is clamped again (Atomex calls PruneScalar; the paper doesn't).
  pruneChild: boolean;
}

export function bip32EdChild(parent: Node, index: number, o: Bip32EdOpts): Node {
  const k = parent.k;
  const hardened = index >>> 31 !== 0;
  const idx = indexToBytesBE(index);

  const body = hardened ? k : parent.pub;
  const keyData = new Uint8Array(1 + body.length + 4);
  const chainData = new Uint8Array(1 + body.length + 4);
  keyData[0] = hardened ? 0x00 : 0x02;
  chainData[0] = hardened ? 0x01 : 0x03;
  keyData.set(body, 1);
  chainData.set(body, 1);
  keyData.set(idx, keyData.length - 4);
  chainData.set(idx, chainData.length - 4);

  const z = hmac(sha512, parent.chain, keyData);
  const read = o.readLE ? leInt : beInt;
  const zl = read(z.subarray(0, 28));
  const zr = read(z.subarray(32, 64));
  const klp = read(k.subarray(0, 32));
  const krp = read(k.subarray(32, 64));

  const kl = zl * 8n + klp;
  const kr = (zr + krp) % TWO_POW_256;

  const childK = new Uint8Array(64);
  if (o.store === "le") {
    childK.set(le32(kl), 0);
    childK.set(le32(kr), 32);
  } else {
    const klBytes = bigIntToMinimalBE(kl);
    const krBytes = bigIntToMinimalBE(kr);
    if (klBytes.length > 32) throw new Error("kl > 32 bytes");
    if (krBytes.length !== 32) throw new Error("kr != 32 bytes");
    childK.set(klBytes, 0);
    childK.set(krBytes, 32);
  }
  if (o.pruneChild) pruneScalar(childK.subarray(0, 32));

  const c = hmac(sha512, parent.chain, chainData);
  return {
    k: childK,
    pub: publicKeyFromExtended(childK),
    chain: c.slice(32, 64),
  };
}

function atomexMaster(seed: Uint8Array): Node {
  const m = masterKeyFromSeed(seed);
  return { k: m.privateKey, pub: m.publicKey, chain: m.chainCode };
}

function extKeyFromExtended(node: Node, depth: number, childIndex: number): ExtKey {
  return {
    privateKey: node.k,
    publicKey: node.pub,
    chainCode: node.chain,
    depth,
    childIndex,
  };
}

function bip32EdAlgo(
  id: AlgoId,
  label: string,
  description: string,
  opts: Bip32EdOpts,
): Algo {
  return {
    id,
    label,
    description,
    supportsSoft: true,
    supportsChildren: true,
    master: atomexMaster,
    child: (n, i) => bip32EdChild(n, i, opts),
    toExtKey: extKeyFromExtended,
  };
}

// ---------------------------------------------------------------------------
// SLIP-10 family (32-byte secrets, standard ed25519 public keys).

const ED25519_SEED_KEY = new TextEncoder().encode("ed25519 seed");

function slipNode(i: Uint8Array): Node {
  const k = i.slice(0, 32);
  return { k, pub: ed25519.getPublicKey(k), chain: i.slice(32, 64) };
}

function slip10Master(seed: Uint8Array): Node {
  return slipNode(hmac(sha512, ED25519_SEED_KEY, seed));
}

// soft=false: SLIP-10 proper (hardened only).
// soft=true:  TrustWalletTezosExtKey.cs variant — soft children hash
//             0x00 || pubkey || index (non-standard, but it's in the Atomex repo).
function slip10Child(parent: Node, index: number, soft: boolean): Node {
  const hardened = index >>> 31 !== 0;
  if (!hardened && !soft) throw new Error("SLIP-10 ed25519 supports hardened derivation only");
  const data = new Uint8Array(1 + 32 + 4);
  data[0] = 0x00;
  data.set(hardened ? parent.k : parent.pub, 1);
  data.set(indexToBytesBE(index), 33);
  return slipNode(hmac(sha512, parent.chain, data));
}

// Expand a 32-byte ed25519 secret the standard way (SHA-512, clamp). Signing
// with this via signByExtendedKey is plain RFC 8032 ed25519.
function extKeyFromSecret(node: Node, depth: number, childIndex: number): ExtKey {
  const h = sha512(node.k);
  pruneScalar(h.subarray(0, 32));
  const pub = publicKeyFromExtended(h);
  if (!bytesEqual(pub, node.pub)) throw new Error("expanded key does not match public key");
  return { privateKey: h, publicKey: pub, chainCode: node.chain, depth, childIndex };
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------

export const ALGOS: Record<AlgoId, Algo> = {
  atomex: {
    id: "atomex",
    label: "Atomex 2020",
    description: "The TezosExtKey port used by the main tool, verified against the Atomex C# library.",
    supportsSoft: true,
    supportsChildren: true,
    master: atomexMaster,
    child: (n, i) => {
      const c = deriveChild(
        { privateKey: n.k, publicKey: n.pub, chainCode: n.chain, depth: 0, childIndex: 0 },
        i,
      );
      return { k: c.privateKey, pub: c.publicKey, chain: c.chainCode };
    },
    toExtKey: extKeyFromExtended,
  },
  "atomex-lestore": bip32EdAlgo(
    "atomex-lestore",
    "Atomex, byte-order fix",
    "Atomex 2020 maths, but child keys written as 32-byte little-endian (the storage bug fixed).",
    { readLE: false, store: "le", pruneChild: true },
  ),
  bip32ed: bip32EdAlgo(
    "bip32ed",
    "BIP32-Ed25519, paper",
    "Khovratovich-Law BIP32-Ed25519 as written in the paper (little-endian), using Atomex's master key.",
    { readLE: true, store: "le", pruneChild: false },
  ),
  slip10: {
    id: "slip10",
    label: "SLIP-10",
    description: "Standard ed25519 HD derivation (Temple, Kukai, Umami, Ledger), hardened only.",
    supportsSoft: false,
    supportsChildren: true,
    master: slip10Master,
    child: (n, i) => slip10Child(n, i, false),
    toExtKey: extKeyFromSecret,
  },
  trustwallet: {
    id: "trustwallet",
    label: "TrustWallet-style",
    description: "TrustWalletTezosExtKey.cs (commented out in Atomex's Tezos.cs): SLIP-10, plus non-standard soft derivation.",
    supportsSoft: true,
    supportsChildren: true,
    master: slip10Master,
    child: (n, i) => slip10Child(n, i, true),
    toExtKey: extKeyFromSecret,
  },
  seed32: {
    id: "seed32",
    label: "Bare seed",
    description: "No derivation: first 32 bytes of the BIP39 seed used as the ed25519 secret (older Tezos wallets).",
    supportsSoft: false,
    supportsChildren: false,
    master: (seed) => {
      const k = seed.slice(0, 32);
      return { k, pub: ed25519.getPublicKey(k), chain: new Uint8Array(32) };
    },
    child: () => {
      throw new Error("bare seed has no children");
    },
    toExtKey: extKeyFromSecret,
  },
};

export { HARDENED };
