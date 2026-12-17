import { useMemo, useState } from "react";
import { runVerification, type VerifyReport } from "./crypto/verify";
import { MnemonicForm } from "./components/MnemonicForm";
import { AddressList, type DerivedAddress } from "./components/AddressList";
import { SweepForm } from "./components/SweepForm";
import { FinderPanel } from "./components/FinderPanel";
import type { ExtKey } from "./crypto/bip32-ed25519";
import "./App.css";

const DEFAULT_RPC = "https://mainnet.api.tez.ie";
const SCAN_COUNT = 20; // addresses per chain (external + internal)

function VerificationBanner({ report }: { report: VerifyReport }) {
  if (report.allPass) {
    return (
      <div className="banner pass">
        <strong>Verification passed.</strong> JS port matches Atomex C# library
        on all {report.results.length} test vectors. Recovery enabled.
      </div>
    );
  }
  return (
    <div className="banner fail">
      <strong>Verification FAILED.</strong> Mnemonic input is locked. Do not
      enter your real mnemonic.
    </div>
  );
}

function App() {
  const report = useMemo(() => runVerification(), []);
  const [master, setMaster] = useState<ExtKey | null>(null);
  const [mnemonic, setMnemonic] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [selected, setSelected] = useState<DerivedAddress | null>(null);
  const [rpcUrl, setRpcUrl] = useState(DEFAULT_RPC);
  const [showVectors, setShowVectors] = useState(false);

  return (
    <main className="container">
      <header>
        <h1>Atomex Tezos recovery</h1>
        <p className="sub">
          Re-derives Tezos addresses from your Atomex mnemonic using the same
          BIP32-Ed25519 algorithm Atomex's C# library used. Sweep XTZ to any
          address you control.
        </p>
      </header>

      <VerificationBanner report={report} />
      <button
        className="link"
        type="button"
        onClick={() => setShowVectors((s) => !s)}
      >
        {showVectors ? "hide" : "show"} verification vectors
      </button>

      {showVectors && (
        <section className="vectors">
          <pre className="mono small">{report.mnemonic}</pre>
          <div className="rows">
            <div className="row master">
              <span className={`status ${report.masterPass ? "pass" : "fail"}`}>
                {report.masterPass ? "OK" : "FAIL"}
              </span>
              <span className="path">master pubkey</span>
              <span className="value mono">{report.masterActual}</span>
            </div>
            {report.results.map((r) => (
              <div className="row" key={r.path}>
                <span className={`status ${r.pass ? "pass" : "fail"}`}>
                  {r.pass ? "OK" : "FAIL"}
                </span>
                <span className="path mono">{r.path}</span>
                <span className="value mono">{r.derivedAddress}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {report.allPass && (
        <>
          <MnemonicForm
            onMaster={(m, words, pass) => {
              setMaster(m);
              setMnemonic(words);
              setPassphrase(pass);
              setSelected(null);
            }}
          />

          {master && (
            <AddressList
              master={master}
              scanCount={SCAN_COUNT}
              onSelect={setSelected}
              selectedPath={selected?.path}
            />
          )}

          <FinderPanel
            initialMnemonic={mnemonic}
            initialPassphrase={passphrase}
            onUseKey={setSelected}
          />

          {selected && (selected.account?.balanceMutez ?? 0) > 0 && (
            <SweepForm
              source={selected}
              rpcUrl={rpcUrl}
              onRpcUrlChange={setRpcUrl}
            />
          )}

          {selected && (selected.account?.balanceMutez ?? 0) === 0 && (
            <section className="sweep-form">
              <p className="sub">
                Selected address has 0 balance — nothing to sweep. Pick a
                funded row.
              </p>
            </section>
          )}
        </>
      )}

      <footer>
        <p className="sub small">
          Runs entirely in your browser. Mnemonic and derived keys never leave
          this page. Open DevTools → Network to verify: only TzKT (balance) and
          your chosen RPC node (head, counter, simulation, injection) are
          contacted.
        </p>
      </footer>
    </main>
  );
}

export default App;
