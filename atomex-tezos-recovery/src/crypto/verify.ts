// Verification harness: derives addresses for the test mnemonic and compares
// against ORACLE_VECTORS. If anything fails, real funds must NOT be entered.

import { mnemonicToSeedSync } from "@scure/bip39";
import { masterKeyFromSeed, derivePath } from "./bip32-ed25519";
import { tz1FromPublicKey } from "./tezos-address";
import { bytesToHex } from "./utils";
import {
  ORACLE_MNEMONIC,
  ORACLE_PASSPHRASE,
  ORACLE_VECTORS,
  ORACLE_MASTER_PUBKEY_HEX,
  type OracleEntry,
} from "./oracle";

export interface VerifyResult {
  path: string;
  expected: OracleEntry;
  derivedAddress: string;
  derivedPubKeyHex: string;
  pass: boolean;
}

export interface VerifyReport {
  mnemonic: string;
  masterExpected: string;
  masterActual: string;
  masterPass: boolean;
  results: VerifyResult[];
  allPass: boolean;
}

export function runVerification(): VerifyReport {
  const seed = mnemonicToSeedSync(ORACLE_MNEMONIC, ORACLE_PASSPHRASE);
  const master = masterKeyFromSeed(seed);

  const masterActual = bytesToHex(master.publicKey);
  const masterPass = masterActual === ORACLE_MASTER_PUBKEY_HEX;

  const results: VerifyResult[] = ORACLE_VECTORS.map((entry) => {
    const child = derivePath(master, entry.path);
    const derivedAddress = tz1FromPublicKey(child.publicKey);
    const derivedPubKeyHex = bytesToHex(child.publicKey);
    return {
      path: entry.path,
      expected: entry,
      derivedAddress,
      derivedPubKeyHex,
      pass:
        derivedAddress === entry.address &&
        derivedPubKeyHex === entry.publicKeyHex,
    };
  });

  return {
    mnemonic: ORACLE_MNEMONIC,
    masterExpected: ORACLE_MASTER_PUBKEY_HEX,
    masterActual,
    masterPass,
    results,
    allPass: masterPass && results.every((r) => r.pass),
  };
}
