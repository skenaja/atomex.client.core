// Self-test for the address finder (src/finder). Run with:
//   bun scripts/verify-finder.ts
//
// 1. The generic BIP32-Ed25519 code, run in "Atomex 2020" mode, reproduces the
//    C# oracle vectors. This checks the shared HMAC/tag/index logic that the
//    variant algorithms reuse.
// 2. SLIP-10 matches the published SLIP-0010 ed25519 test vector, and matches
//    Taquito's InMemorySigner.fromMnemonic (an independent implementation, the
//    one Temple/Kukai-style wallets use) on several paths.
// 3. WebCrypto PBKDF2 seed == @scure/bip39 seed.
// 4. Every algorithm's recovered key signs a message that verifies.
// 5. Plant-and-find: for each stage, derive an address with a known recipe and
//    check the search finds exactly that recipe.

import { mnemonicToSeedSync } from "@scure/bip39";
import { InMemorySigner } from "@taquito/signer";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ORACLE_MNEMONIC, ORACLE_VECTORS } from "../src/crypto/oracle";
import { tz1FromPublicKey } from "../src/crypto/tezos-address";
import { bytesToHex } from "../src/crypto/utils";
import { signByExtendedKey } from "../src/chain/sign";
import { ALGOS, bip32EdChild, type AlgoId, type Node } from "../src/finder/derivations";
import { runUnit, seedFor, type FoundKey } from "../src/finder/engine";
import {
  buildStageUnits,
  parseTemplate,
  type PlanOptions,
  type StageId,
  type Unit,
} from "../src/finder/plan";
import { parseTarget, pubKeyHash } from "../src/finder/target";

let failures = 0;
function check(name: string, ok: boolean, detail = "") {
  console.log(`${ok ? "OK  " : "FAIL"}  ${name}${ok || !detail ? "" : `  ${detail}`}`);
  if (!ok) failures++;
}

function deriveTo(algo: AlgoId, seed: Uint8Array, path: string): Node {
  const a = ALGOS[algo];
  let n = a.master(seed);
  for (const s of parseTemplate(path)) {
    n = a.child(n, s.hardened ? (s.fixed! + 0x80000000) >>> 0 : s.fixed!);
  }
  return n;
}

const oracleSeed = mnemonicToSeedSync(ORACLE_MNEMONIC, "");

// 1 ---------------------------------------------------------------------------
console.log("== generic BIP32-Ed25519 in Atomex mode vs C# oracle ==");
for (const v of ORACLE_VECTORS) {
  let n = ALGOS.atomex.master(oracleSeed);
  for (const s of parseTemplate(v.path)) {
    const idx = s.hardened ? (s.fixed! + 0x80000000) >>> 0 : s.fixed!;
    n = bip32EdChild(n, idx, { readLE: false, store: "atomex", pruneChild: true });
  }
  check(`generic ${v.path}`, tz1FromPublicKey(n.pub) === v.address, tz1FromPublicKey(n.pub));
  const viaAlgo = deriveTo("atomex", oracleSeed, v.path);
  check(`atomex  ${v.path}`, bytesToHex(viaAlgo.pub) === v.publicKeyHex);
}

// 2 ---------------------------------------------------------------------------
console.log("\n== SLIP-10 ==");
{
  // SLIP-0010 test vector 1 for ed25519 (public keys shown with 0x00 prefix in the spec).
  const seed = Uint8Array.from(Buffer.from("000102030405060708090a0b0c0d0e0f", "hex"));
  const vec: [string, string, string][] = [
    ["m", "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7", "a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed"],
    ["m/0'", "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3", "8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c"],
    ["m/0'/1'", "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2", "1932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187"],
  ];
  for (const [path, priv, pub] of vec) {
    const n = deriveTo("slip10", seed, path);
    check(`SLIP-0010 vector 1 ${path}`, bytesToHex(n.k) === priv && bytesToHex(n.pub) === pub,
      `got ${bytesToHex(n.k)} / ${bytesToHex(n.pub)}`);
  }
  for (const path of ["44'/1729'/0'/0'", "44'/1729'/1'/0'", "44'/1729'/0'/0'/0'", "44'/1729'/7'"]) {
    const ours = tz1FromPublicKey(deriveTo("slip10", oracleSeed, "m/" + path).pub);
    const taq = await InMemorySigner.fromMnemonic({
      mnemonic: ORACLE_MNEMONIC,
      derivationPath: path,
      curve: "ed25519",
    }).publicKeyHash();
    check(`Taquito ${path}`, ours === taq, `ours ${ours} taquito ${taq}`);
  }
}

// 3 ---------------------------------------------------------------------------
console.log("\n== PBKDF2 ==");
for (const pass of ["", "TREZOR", "pässwörd "]) {
  const a = await seedFor({ mnemonic: ORACLE_MNEMONIC, passphrase: pass, label: "" });
  const b = mnemonicToSeedSync(ORACLE_MNEMONIC, pass);
  check(`WebCrypto seed == scure seed (passphrase ${JSON.stringify(pass)})`, bytesToHex(a) === bytesToHex(b));
}

// 4 ---------------------------------------------------------------------------
console.log("\n== sign/verify with recovered keys ==");
const msg = new TextEncoder().encode("atomex finder self-test");
const signPaths: Record<AlgoId, string> = {
  atomex: "m/44'/1729'/0'/0/3",
  "atomex-lestore": "m/44'/1729'/0'/0/3",
  bip32ed: "m/44'/1729'/2'/0/3",
  slip10: "m/44'/1729'/0'/0'",
  trustwallet: "m/44'/1729'/0'/0/1",
  seed32: "m",
};
for (const [algo, path] of Object.entries(signPaths) as [AlgoId, string][]) {
  const n = deriveTo(algo, oracleSeed, path);
  const ext = ALGOS[algo].toExtKey(n, 0, 0);
  const sig = signByExtendedKey(ext.privateKey, msg);
  check(`${algo.padEnd(15)} ${path}`, ed25519.verify(sig, msg, n.pub));
}

// The variants must actually differ from each other, or they're pointless.
{
  const addrs = (["atomex", "atomex-lestore", "bip32ed", "trustwallet"] as AlgoId[]).map((a) =>
    tz1FromPublicKey(deriveTo(a, oracleSeed, "m/44'/1729'/0'/0/0").pub),
  );
  check("variants give distinct addresses at m/44'/1729'/0'/0/0", new Set(addrs).size === addrs.length, addrs.join(" "));
}

// 5 ---------------------------------------------------------------------------
console.log("\n== plant and find ==");
const opts: PlanOptions = { accounts: 5, indexes: 1000, passphraseGuesses: ["hunter2"] };

async function search(stage: StageId, mnemonic: string, passphrase: string, target: string, o = opts) {
  const units: Unit[] = buildStageUnits(stage, mnemonic, passphrase, o, 0);
  const hash = parseTarget(target).hash;
  const total = units.reduce((s, u) => s + u.leaves, 0);
  const t0 = performance.now();
  let leaves = 0;
  let found: FoundKey | null = null;
  for (const u of units) {
    const r = await runUnit(u, hash, { onMatch: (m) => (found = m), onProgress: (n) => (leaves += n) });
    if (r.found) break;
  }
  const ms = performance.now() - t0;
  return { found: found as FoundKey | null, total, leaves, ms, units: units.length };
}

const plants: { stage: StageId; algo: AlgoId; path: string; mnemonic?: string; passphrase?: string; enteredMnemonic?: string }[] = [
  { stage: "atomex-wide", algo: "atomex", path: "m/44'/1729'/3'/0/777" },
  { stage: "atomex-variants", algo: "atomex-lestore", path: "m/44'/1729'/1'/0/42" },
  { stage: "atomex-variants", algo: "bip32ed", path: "m/44'/1729'/0'/1'/7'" },
  { stage: "other-wallets", algo: "slip10", path: "m/44'/1729'/12'/0'" },
  { stage: "other-wallets", algo: "seed32", path: "m" },
  { stage: "passphrases", algo: "atomex", path: "m/44'/1729'/0'/0/4", passphrase: "Hunter2" },
];
for (const p of plants) {
  const seed = mnemonicToSeedSync(ORACLE_MNEMONIC, p.passphrase ?? "");
  const addr = tz1FromPublicKey(deriveTo(p.algo, seed, p.path).pub);
  const r = await search(p.stage, ORACLE_MNEMONIC, "", addr);
  const ok = !!r.found && r.found.algo === p.algo && r.found.path === p.path && r.found.address === addr &&
    r.found.passphrase === (p.passphrase ?? "");
  check(`${p.stage.padEnd(16)} ${p.algo} ${p.path}${p.passphrase ? ` pass="${p.passphrase}"` : ""}`, ok,
    r.found ? `found ${r.found.algo} ${r.found.path}` : "not found");
  console.log(`      ${r.leaves}/${r.total} leaves in ${(r.ms / 1000).toFixed(1)}s (${Math.round(r.leaves / (r.ms / 1000))}/s single thread)`);
}

// Mnemonic typo: plant on the real mnemonic, search from a copy with word 5 changed.
{
  const words = ORACLE_MNEMONIC.split(" ");
  const addr = tz1FromPublicKey(deriveTo("atomex", oracleSeed, "m/44'/1729'/0'/0/2").pub);
  const typo = words.slice();
  typo[4] = "abandon";
  const r = await search("mnemonic-typos", typo.join(" "), "", addr);
  check("mnemonic-typos   word 5 wrong", r.found?.mnemonic === ORACLE_MNEMONIC, r.found ? r.found.seedLabel : "not found");
  console.log(`      ${r.units} units, ${r.leaves}/${r.total} leaves in ${(r.ms / 1000).toFixed(1)}s`);
  const swapped = words.slice();
  [swapped[8], swapped[9]] = [swapped[9], swapped[8]];
  const r2 = await search("mnemonic-typos", swapped.join(" "), "", addr);
  check("mnemonic-typos   words 9/10 swapped", r2.found?.mnemonic === ORACLE_MNEMONIC, r2.found ? r2.found.seedLabel : "not found");
}

// Target parsing.
{
  const n = deriveTo("atomex", oracleSeed, "m/44'/1729'/0'/0/0");
  const edpk = await new InMemorySigner(
    // any key will do for edpk encoding; reuse Taquito's encoder on our pubkey
    "edsk3QoqBuvdamxouPhin7swCvkQNgq4jP5KZPbwWNnwdZpSpJiEbq",
  ).publicKey();
  check("parseTarget tz1", bytesToHex(parseTarget(tz1FromPublicKey(n.pub)).hash) === bytesToHex(pubKeyHash(n.pub)));
  const taqPkh = await new InMemorySigner("edsk3QoqBuvdamxouPhin7swCvkQNgq4jP5KZPbwWNnwdZpSpJiEbq").publicKeyHash();
  check("parseTarget edpk == tz1", bytesToHex(parseTarget(edpk).hash) === bytesToHex(parseTarget(taqPkh).hash));
  let threw = false;
  try { parseTarget("tz2BFTyPeYRzxd5aiBchbXN3WCZhx7BqbMBq"); } catch { threw = true; }
  check("parseTarget rejects tz2", threw);
}

console.log(failures ? `\n${failures} FAILURE(S)` : "\nALL PASS");
process.exit(failures ? 1 : 0);
