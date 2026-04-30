import { useEffect, useState } from "react";
import { derivePath, type ExtKey } from "../crypto/bip32-ed25519";
import { tz1FromPublicKey } from "../crypto/tezos-address";
import { fetchAccountsParallel, type AccountInfo } from "../chain/tzkt";

interface DerivedAddress {
  path: string;
  address: string;
  child: ExtKey;
  account?: AccountInfo;
  loading: boolean;
}

interface Props {
  master: ExtKey;
  scanCount: number; // addresses per chain
  onSelect: (entry: DerivedAddress) => void;
  selectedPath?: string;
}

export function AddressList({ master, scanCount, onSelect, selectedPath }: Props) {
  const [entries, setEntries] = useState<DerivedAddress[]>([]);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setError(null);

    // Derive synchronously (CPU-bound but fast for ~40 addresses).
    const derived: DerivedAddress[] = [];
    for (const chain of [0, 1]) {
      for (let i = 0; i < scanCount; i++) {
        const path = `m/44'/1729'/0'/${chain}/${i}`;
        const child = derivePath(master, path);
        derived.push({
          path,
          address: tz1FromPublicKey(child.publicKey),
          child,
          loading: true,
        });
      }
    }
    if (cancelled) return;
    setEntries(derived);
    setScanning(true);

    fetchAccountsParallel(derived.map((d) => d.address))
      .then((accounts) => {
        if (cancelled) return;
        setEntries((prev) =>
          prev.map((e, i) => ({ ...e, account: accounts[i], loading: false })),
        );
        setScanning(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setError(`TzKT lookup failed: ${(err as Error).message}`);
        setScanning(false);
      });

    return () => {
      cancelled = true;
    };
  }, [master, scanCount]);

  const fundedCount = entries.filter((e) => (e.account?.balanceMutez ?? 0) > 0).length;
  const totalMutez = entries.reduce(
    (sum, e) => sum + BigInt(e.account?.balanceMutez ?? 0),
    0n,
  );

  return (
    <section className="address-list">
      <h2>Derived addresses</h2>
      <p className="sub">
        Scanning {entries.length} addresses (
        <span className="mono">m/44'/1729'/0'/{`{0,1}`}/{`{0..${scanCount - 1}}`}</span>) on
        TzKT. {scanning ? "Loading balances…" : `${fundedCount} funded address${fundedCount === 1 ? "" : "es"}, total ${(Number(totalMutez) / 1_000_000).toFixed(6)} XTZ.`}
      </p>
      {error && <div className="error">{error}</div>}
      <div className="rows">
        {entries.map((e) => {
          const balance = e.account?.balanceMutez ?? 0;
          const hasFunds = balance > 0;
          const hasActivity = (e.account?.numTransactions ?? 0) > 0;
          const selected = e.path === selectedPath;
          return (
            <button
              key={e.path}
              className={`row clickable ${hasFunds ? "funded" : ""} ${selected ? "selected" : ""}`}
              onClick={() => onSelect(e)}
              disabled={e.loading}
              type="button"
            >
              <span className="path mono">{e.path}</span>
              <span className="value mono small">{e.address}</span>
              <span className="balance">
                {e.loading
                  ? "…"
                  : hasFunds
                    ? `${(balance / 1_000_000).toFixed(6)} XTZ`
                    : hasActivity
                      ? "0 XTZ (used)"
                      : "0 XTZ"}
              </span>
              <span className="reveal small">
                {e.account?.revealed ? "revealed" : ""}
              </span>
            </button>
          );
        })}
      </div>
    </section>
  );
}

export type { DerivedAddress };
