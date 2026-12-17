// Runs one work unit: for each seed candidate, walk every grid item's
// derivation tree and compare each leaf's public-key hash with the target.
// Pure computation, no network. Used both inside Web Workers and, as a
// fallback, on the main thread.

import { mnemonicToSeedSync } from "@scure/bip39";
import { ALGOS, bytesEqual, type Node } from "./derivations";
import { parseTemplate, type GridItem, type SeedCandidate, type Unit, type VarName } from "./plan";
import { pubKeyHash } from "./target";
import { tz1FromPublicKey } from "../crypto/tezos-address";

export interface FoundKey {
  seedLabel: string;
  mnemonic: string;
  passphrase: string;
  algo: string;
  path: string;
  address: string;
  // 64-byte extended private key + public key, ready for the sweep signer.
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  chainCode: Uint8Array;
  depth: number;
  childIndex: number;
}

export interface RunHooks {
  onProgress?: (leavesDelta: number) => void;
  onMatch?: (m: FoundKey) => void;
  // Called every ~250 leaves; return true to abort. May be async so the
  // main-thread fallback can yield to the UI.
  checkpoint?: () => boolean | Promise<boolean>;
}

export interface RunResult {
  leaves: number;
  errors: number;
  aborted: boolean;
  found: boolean;
}

const enc = new TextEncoder();

async function bip39Seed(mnemonic: string, passphrase: string): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return mnemonicToSeedSync(mnemonic, passphrase);
  const key = await subtle.importKey("raw", enc.encode(mnemonic.normalize("NFKD")), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode("mnemonic" + passphrase.normalize("NFKD")),
      iterations: 2048,
      hash: "SHA-512",
    },
    key,
    512,
  );
  return new Uint8Array(bits);
}

// Seeds for stages 1-3 are the same across many units; cache the last few.
const seedCache = new Map<string, Promise<Uint8Array>>();
export function seedFor(c: SeedCandidate): Promise<Uint8Array> {
  const key = c.mnemonic + "\u0000" + c.passphrase;
  let p = seedCache.get(key);
  if (!p) {
    p = bip39Seed(c.mnemonic, c.passphrase);
    seedCache.set(key, p);
    if (seedCache.size > 8) seedCache.delete(seedCache.keys().next().value!);
  }
  return p;
}

const HARDENED = 0x80000000;

export async function runUnit(unit: Unit, targetHash: Uint8Array, hooks: RunHooks = {}): Promise<RunResult> {
  let leaves = 0;
  let pending = 0;
  let errors = 0;
  let aborted = false;
  let found = false;

  const flush = async () => {
    if (pending) hooks.onProgress?.(pending);
    pending = 0;
    if (hooks.checkpoint && (await hooks.checkpoint())) aborted = true;
  };

  for (const cand of unit.seeds) {
    const seed = await seedFor(cand);
    for (const item of unit.grid) {
      if (aborted || found) break;
      await walkItem(item, cand, seed);
    }
    if (aborted || found) break;
  }
  await flush();
  return { leaves, errors, aborted, found };

  async function walkItem(item: GridItem, cand: SeedCandidate, seed: Uint8Array) {
    const algo = ALGOS[item.algo];
    const segs = parseTemplate(item.template);
    const pathParts: string[] = [];

    const visit = async (node: Node, depth: number, childIndex: number) => {
      if (aborted || found) return;
      if (depth === segs.length) {
        leaves++;
        if (++pending >= 250) await flush();
        if (bytesEqual(pubKeyHash(node.pub), targetHash)) {
          found = true;
          const ext = algo.toExtKey(node, depth, childIndex);
          hooks.onMatch?.({
            seedLabel: cand.label,
            mnemonic: cand.mnemonic,
            passphrase: cand.passphrase,
            algo: algo.id,
            path: segs.length ? "m/" + pathParts.join("/") : "m",
            address: tz1FromPublicKey(node.pub),
            privateKey: ext.privateKey,
            publicKey: ext.publicKey,
            chainCode: ext.chainCode,
            depth,
            childIndex,
          });
        }
        return;
      }
      const s = segs[depth];
      let from: number;
      let to: number;
      if (s.variable) {
        [from, to] = item.ranges[s.variable as VarName]!;
      } else {
        from = s.fixed!;
        to = from + 1;
      }
      for (let v = from; v < to; v++) {
        if (aborted || found) return;
        const index = s.hardened ? (v + HARDENED) >>> 0 : v;
        let child: Node;
        try {
          child = algo.child(node, index);
        } catch {
          // e.g. the Atomex 2020 code throws where the C# would have thrown
          // on a short kr. Count it; that whole subtree is unreachable.
          errors++;
          continue;
        }
        pathParts.push(`${v}${s.hardened ? "'" : ""}`);
        await visit(child, depth + 1, index);
        pathParts.pop();
      }
    };

    let master: Node;
    try {
      master = algo.master(seed);
    } catch {
      errors++;
      return;
    }
    await visit(master, 0, 0);
  }
}
