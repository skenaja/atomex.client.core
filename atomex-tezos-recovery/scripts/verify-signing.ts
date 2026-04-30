// Smoke-test the signing port: derive a child key, sign a message, verify
// using @noble/curves Ed25519. If verify returns false, our signing produces
// an invalid signature for the derived public key — recovery would not work.

import { mnemonicToSeedSync } from "@scure/bip39";
import { masterKeyFromSeed, derivePath } from "../src/crypto/bip32-ed25519";
import { signByExtendedKey, selfVerifySignature, encodeEdpk, encodeEdsig } from "../src/chain/sign";
import { tz1FromPublicKey } from "../src/crypto/tezos-address";
import { ORACLE_MNEMONIC, ORACLE_PASSPHRASE } from "../src/crypto/oracle";
import { bytesToHex } from "../src/crypto/utils";

const seed = mnemonicToSeedSync(ORACLE_MNEMONIC, ORACLE_PASSPHRASE);
const master = masterKeyFromSeed(seed);

const paths = [
  "m/44'/1729'/0'/0/0",
  "m/44'/1729'/0'/0/3",
  "m/44'/1729'/0'/1/7",
];

let allPass = true;

for (const path of paths) {
  const child = derivePath(master, path);
  // Three different message types: short, 32-byte hash, and longer text.
  const messages = [
    new TextEncoder().encode("hello tezos"),
    new Uint8Array(32).fill(0xaa), // simulate a 32-byte op hash
    new TextEncoder().encode("the quick brown fox jumps over the lazy dog"),
  ];

  console.log(`\n${path}`);
  console.log(`  tz1   = ${tz1FromPublicKey(child.publicKey)}`);
  console.log(`  edpk  = ${encodeEdpk(child.publicKey)}`);

  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    const sig = signByExtendedKey(child.privateKey, msg);
    const ok = selfVerifySignature(child.privateKey, child.publicKey, msg);
    console.log(`  msg ${i}: ${ok ? "OK  " : "FAIL"}  edsig=${encodeEdsig(sig).slice(0, 24)}...  rawHex=${bytesToHex(sig).slice(0, 24)}...`);
    if (!ok) allPass = false;
  }
}

console.log(`\n${allPass ? "ALL PASS" : "FAIL"}`);
process.exit(allPass ? 0 : 1);
