import { useState } from "react";
import type { DerivedAddress } from "./AddressList";
import { sweep, type SweepResult } from "../chain/sweep";

interface Props {
  source: DerivedAddress;
  rpcUrl: string;
  onRpcUrlChange: (url: string) => void;
}

const TZ_ADDRESS_RE = /^(tz1|tz2|tz3|KT1)[1-9A-HJ-NP-Za-km-z]{33}$/;

export function SweepForm({ source, rpcUrl, onRpcUrlChange }: Props) {
  const [destination, setDestination] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SweepResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState(false);

  const balanceMutez = source.account?.balanceMutez ?? 0;
  const validDest = TZ_ADDRESS_RE.test(destination.trim());
  const sameAsSource = destination.trim() === source.address;

  async function handleSweep() {
    setError(null);
    setResult(null);
    setBusy(true);
    try {
      const res = await sweep({
        rpcUrl,
        sourceKey: source.child,
        destination: destination.trim(),
      });
      setResult(res);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="sweep-form">
      <h2>Sweep</h2>
      <p className="sub">
        Move <strong>all XTZ</strong> from{" "}
        <span className="mono small">{source.address}</span> ({source.path}) to
        a destination you control. Leaves 1 mutez behind to keep simulation
        deterministic; subtracts network fee + allocation burn from the
        transferred amount.
      </p>

      <div className="form-grid">
        <label>RPC node</label>
        <input
          type="text"
          value={rpcUrl}
          onChange={(e) => onRpcUrlChange(e.target.value)}
          spellCheck={false}
          disabled={busy}
        />

        <label>Source</label>
        <div className="mono small">
          {source.address}
          <br />
          <span className="sub">
            balance {(balanceMutez / 1_000_000).toFixed(6)} XTZ ·{" "}
            {source.account?.revealed ? "revealed" : "not revealed (reveal op auto-added)"}
          </span>
        </div>

        <label>Destination</label>
        <input
          type="text"
          value={destination}
          onChange={(e) => setDestination(e.target.value)}
          placeholder="tz1... / tz2... / tz3... / KT1..."
          spellCheck={false}
          autoComplete="off"
          disabled={busy}
          className={destination && !validDest ? "invalid" : ""}
        />
      </div>

      {destination && !validDest && (
        <div className="error">Destination doesn't look like a Tezos address.</div>
      )}
      {sameAsSource && (
        <div className="error">Destination is the same as source.</div>
      )}

      <label className="checkbox">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          disabled={busy}
        />
        <span>
          I have verified the destination address character-by-character. Tezos
          transactions are irreversible.
        </span>
      </label>

      <button
        className="primary"
        onClick={handleSweep}
        disabled={busy || !validDest || sameAsSource || !confirmed}
      >
        {busy ? "Sweeping…" : "Sweep all XTZ"}
      </button>

      {error && (
        <div className="error">
          <strong>Sweep failed:</strong> {error}
        </div>
      )}

      {result && (
        <div className="banner pass">
          <strong>Operation injected.</strong>
          <br />
          op hash:{" "}
          <a href={result.tzktUrl} target="_blank" rel="noreferrer" className="mono">
            {result.opHash}
          </a>
          <br />
          sent: {(Number(result.amountSentMutez) / 1_000_000).toFixed(6)} XTZ ·{" "}
          transfer fee: {(Number(result.transferFeeMutez) / 1_000_000).toFixed(6)} XTZ ·{" "}
          {result.revealFeeMutez > 0n && (
            <>
              reveal fee: {(Number(result.revealFeeMutez) / 1_000_000).toFixed(6)} XTZ ·{" "}
            </>
          )}
          burn: {(Number(result.burnMutez) / 1_000_000).toFixed(6)} XTZ
          <br />
          <span className="sub">
            Wait ~30 sec for first confirmation, ~5 min to be considered final.
          </span>
        </div>
      )}
    </section>
  );
}
