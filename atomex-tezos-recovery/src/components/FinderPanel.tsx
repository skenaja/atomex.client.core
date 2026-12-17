import { useEffect, useRef, useState } from "react";
import type { DerivedAddress } from "./AddressList";
import { fetchAccount } from "../chain/tzkt";
import { ALGOS, type AlgoId } from "../finder/derivations";
import type { FoundKey } from "../finder/engine";
import {
  STAGES,
  buildStageUnits,
  normaliseMnemonic,
  type StageId,
  type Unit,
} from "../finder/plan";
import { FinderPool } from "../finder/pool";
import { parseTarget } from "../finder/target";

interface Props {
  initialMnemonic: string;
  initialPassphrase: string;
  onUseKey: (entry: DerivedAddress) => void;
}

interface StageProgress {
  total: number;
  done: number;
  state: "pending" | "running" | "done" | "stopped" | "skipped";
  errors: number;
  ms: number;
}

const DEFAULT_STAGES: StageId[] = ["atomex-wide", "atomex-variants", "other-wallets", "passphrases"];

export function FinderPanel({ initialMnemonic, initialPassphrase, onUseKey }: Props) {
  const [target, setTarget] = useState("");
  // Follow the main form's mnemonic/passphrase until the user edits these fields.
  const [mnemonicEdit, setMnemonic] = useState<string | null>(null);
  const [passphraseEdit, setPassphrase] = useState<string | null>(null);
  const mnemonic = mnemonicEdit ?? initialMnemonic;
  const passphrase = passphraseEdit ?? initialPassphrase;
  const [guesses, setGuesses] = useState("");
  const [accounts, setAccounts] = useState(5);
  const [indexes, setIndexes] = useState(1000);
  const [enabled, setEnabled] = useState<Set<StageId>>(new Set(DEFAULT_STAGES));
  const [progress, setProgress] = useState<Partial<Record<StageId, StageProgress>>>({});
  const [running, setRunning] = useState(false);
  const [mode, setMode] = useState<string>("");
  const [error, setError] = useState<string | null>(null);
  const [match, setMatch] = useState<FoundKey | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [useBusy, setUseBusy] = useState(false);
  const poolRef = useRef<FinderPool | null>(null);

  useEffect(() => () => poolRef.current?.dispose(), []);

  function toggleStage(id: StageId) {
    setEnabled((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  }

  async function start() {
    setError(null);
    setMatch(null);
    setNotFound(false);

    let targetHash: Uint8Array;
    try {
      targetHash = parseTarget(target).hash;
    } catch (e) {
      setError((e as Error).message);
      return;
    }
    const m = normaliseMnemonic(mnemonic);
    const words = m ? m.split(" ").length : 0;
    if (words < 11 || words > 25) {
      setError(`Mnemonic has ${words} words; expected 12/15/18/21/24 (±1 for the typo stage).`);
      return;
    }
    const order = STAGES.map((s) => s.id).filter((id) => enabled.has(id));
    if (!order.length) {
      setError("Pick at least one stage.");
      return;
    }

    const opts = {
      accounts: Math.max(1, Math.min(100, accounts)),
      indexes: Math.max(1, Math.min(100000, indexes)),
      passphraseGuesses: guesses.split("\n").filter((g) => g.length > 0),
    };

    const plan: { id: StageId; units: Unit[] }[] = [];
    let nextId = 0;
    for (const id of order) {
      const units = buildStageUnits(id, m, passphrase, opts, nextId);
      nextId += units.length;
      plan.push({ id, units });
    }
    const initial: Partial<Record<StageId, StageProgress>> = {};
    for (const p of plan) {
      initial[p.id] = {
        total: p.units.reduce((s, u) => s + u.leaves, 0),
        done: 0,
        state: p.units.length ? "pending" : "skipped",
        errors: 0,
        ms: 0,
      };
    }
    setProgress(initial);
    setRunning(true);

    const pool = poolRef.current ?? new FinderPool();
    poolRef.current = pool;

    let found = null as FoundKey | null;
    let stopped = false;
    for (const { id, units } of plan) {
      if (!units.length) continue;
      const t0 = performance.now();
      setProgress((p) => ({ ...p, [id]: { ...p[id]!, state: "running" } }));
      // Batch progress updates so React isn't re-rendering per message.
      let pending = 0;
      const tick = setInterval(() => {
        if (!pending) return;
        const d = pending;
        pending = 0;
        setProgress((p) => ({ ...p, [id]: { ...p[id]!, done: p[id]!.done + d, ms: performance.now() - t0 } }));
      }, 200);
      const res = await pool.run(units, targetHash, {
        onProgress: (_u, n) => (pending += n),
        onMatch: (fk) => (found = fk),
        onError: (u, msg) => console.warn(`unit ${u.id} failed: ${msg}`),
      });
      clearInterval(tick);
      setMode(pool.mode === "workers" ? `${pool.size} workers` : "main thread (workers unavailable)");
      const d = pending;
      setProgress((p) => ({
        ...p,
        [id]: {
          ...p[id]!,
          done: res.found || res.stopped ? p[id]!.done + d : p[id]!.total,
          errors: res.errors,
          ms: performance.now() - t0,
          state: res.found ? "done" : res.stopped ? "stopped" : "done",
        },
      }));
      if (res.found) break;
      if (res.stopped) {
        stopped = true;
        break;
      }
    }
    setRunning(false);
    if (found) setMatch(found);
    else if (!stopped) setNotFound(true);
  }

  function stop() {
    poolRef.current?.stop();
  }

  async function useKey() {
    if (!match) return;
    setUseBusy(true);
    const entry: DerivedAddress = {
      path: `${match.path} (${ALGOS[match.algo as AlgoId].label})`,
      address: match.address,
      child: {
        privateKey: match.privateKey,
        publicKey: match.publicKey,
        chainCode: match.chainCode,
        depth: match.depth,
        childIndex: match.childIndex,
      },
      loading: false,
    };
    try {
      entry.account = await fetchAccount(match.address);
    } catch (e) {
      setError(`Found the key, but the TzKT balance lookup failed: ${(e as Error).message}`);
    }
    setUseBusy(false);
    onUseKey(entry);
  }

  const totalDone = Object.values(progress).reduce((s, p) => s + (p?.done ?? 0), 0);

  return (
    <section className="finder">
      <h2>Find my address</h2>
      <p className="sub">
        If the address you expect isn't in the list above, enter it here. The finder tries other
        derivation methods, paths, passphrases and mnemonic typos until one produces that address.
        Everything runs in this tab with no network requests; TzKT is only contacted if you click
        "use this key" on a match.
      </p>

      <div className="form-grid">
        <label>Address</label>
        <input
          className="mono"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="tz1… address you expect (or its edpk… public key)"
          spellCheck={false}
          disabled={running}
        />
        <label>Mnemonic</label>
        <textarea
          rows={2}
          className="mono"
          value={mnemonic}
          onChange={(e) => setMnemonic(e.target.value)}
          placeholder="Same recovery phrase as above"
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          spellCheck={false}
          disabled={running}
        />
        <label>Passphrase</label>
        <input
          type="password"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          placeholder="As used above (usually empty)"
          autoComplete="off"
          disabled={running}
        />
        <label>Guesses</label>
        <textarea
          rows={2}
          value={guesses}
          onChange={(e) => setGuesses(e.target.value)}
          placeholder="Optional: passphrases that might have been used, one per line (stage 4)"
          autoComplete="off"
          spellCheck={false}
          disabled={running}
        />
        <label>Range</label>
        <div className="finder-range">
          accounts 0–
          <input
            type="number"
            min={1}
            max={100}
            value={accounts}
            onChange={(e) => setAccounts(Number(e.target.value))}
            disabled={running}
          />
          × chains 0–1 × indexes 0–
          <input
            type="number"
            min={1}
            max={100000}
            value={indexes}
            onChange={(e) => setIndexes(Number(e.target.value))}
            disabled={running}
          />
        </div>
      </div>

      <div className="finder-stages">
        {STAGES.map((s) => {
          const p = progress[s.id];
          const pct = p && p.total ? Math.min(100, (100 * p.done) / p.total) : 0;
          return (
            <div className="finder-stage" key={s.id}>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={enabled.has(s.id)}
                  onChange={() => toggleStage(s.id)}
                  disabled={running}
                />
                <span>
                  <strong>{s.title}</strong>
                  <br />
                  <span className="sub">{s.detail}</span>
                </span>
              </label>
              {p && (
                <div className="finder-progress">
                  <div className="bar">
                    <div className={`fill ${p.state}`} style={{ width: `${pct}%` }} />
                  </div>
                  <span className="small mono">
                    {p.state === "skipped"
                      ? "nothing to try"
                      : `${p.done.toLocaleString()} / ${p.total.toLocaleString()}`}
                    {p.state === "running" && p.ms > 500
                      ? ` · ${Math.round(p.done / (p.ms / 1000)).toLocaleString()}/s`
                      : ""}
                    {p.state === "stopped" ? " · stopped" : ""}
                    {p.errors ? ` · ${p.errors} skipped (key the original code couldn't derive)` : ""}
                  </span>
                </div>
              )}
            </div>
          );
        })}
      </div>

      <div className="finder-actions">
        {!running ? (
          <button className="primary" onClick={start} type="button">
            Start search
          </button>
        ) : (
          <button onClick={stop} type="button">
            Stop
          </button>
        )}
        {mode && <span className="sub small">Ran on {mode}. {totalDone.toLocaleString()} keys checked.</span>}
      </div>

      {error && <div className="error">{error}</div>}

      {notFound && (
        <div className="finder-result none">
          <strong>No match</strong> in the stages you ran. Try the stages you skipped, a larger range,
          more passphrase guesses, or the mnemonic-typo stage. If the wallet used an imported private
          key rather than the mnemonic, no amount of searching will find it.
        </div>
      )}

      {match && (
        <div className="finder-result found">
          <strong>Match found.</strong>
          <div className="form-grid">
            <label>Address</label>
            <span className="mono">{match.address}</span>
            <label>Method</label>
            <span>
              {ALGOS[match.algo as AlgoId].label}
              <br />
              <span className="sub">{ALGOS[match.algo as AlgoId].description}</span>
            </span>
            <label>Path</label>
            <span className="mono">{match.path}</span>
            <label>Seed</label>
            <span>{match.seedLabel}</span>
            {match.mnemonic !== normaliseMnemonic(mnemonic) && (
              <>
                <label>Mnemonic</label>
                <span className="mono small">{match.mnemonic}</span>
              </>
            )}
          </div>
          <p className="sub">
            Write this recipe down. The key is held in this tab only.
          </p>
          <button className="primary" onClick={useKey} disabled={useBusy} type="button">
            {useBusy ? "Looking up balance…" : "Use this key to sweep"}
          </button>
        </div>
      )}
    </section>
  );
}
