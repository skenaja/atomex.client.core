// Headless run of the JS verification harness. Prints pass/fail per vector.
// Run with: bun scripts/verify-headless.ts

import { runVerification } from "../src/crypto/verify";

const report = runVerification();

console.log("=== JS port verification ===");
console.log(`mnemonic: ${report.mnemonic}`);
console.log(
  `master: ${report.masterPass ? "OK" : "FAIL"}  ${report.masterActual}` +
    (report.masterPass ? "" : ` (expected ${report.masterExpected})`),
);
console.log("");
for (const r of report.results) {
  const tag = r.pass ? "OK  " : "FAIL";
  console.log(`${tag}  ${r.path.padEnd(22)}  ${r.derivedAddress}` +
    (r.pass ? "" : `  (expected ${r.expected.address})`));
  if (!r.pass) {
    console.log(`         derived pubKey: ${r.derivedPubKeyHex}`);
    console.log(`         expected pubKey: ${r.expected.publicKeyHex}`);
  }
}
console.log("");
console.log(report.allPass ? "ALL PASS" : "FAIL");
process.exit(report.allPass ? 0 : 1);
