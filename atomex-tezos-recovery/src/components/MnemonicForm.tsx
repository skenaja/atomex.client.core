import { useState } from "react";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { masterKeyFromSeed, type ExtKey } from "../crypto/bip32-ed25519";

interface Props {
  onMaster: (master: ExtKey, mnemonic: string, passphrase: string) => void;
  disabled?: boolean;
}

export function MnemonicForm({ onMaster, disabled }: Props) {
  const [mnemonic, setMnemonic] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [error, setError] = useState<string | null>(null);

  const wordCount = mnemonic.trim().split(/\s+/).filter(Boolean).length;

  function handleDerive() {
    setError(null);
    const trimmed = mnemonic.trim().replace(/\s+/g, " ").toLowerCase();
    if (!trimmed) {
      setError("Mnemonic is empty.");
      return;
    }
    if (![12, 15, 18, 21, 24].includes(wordCount)) {
      setError(`Mnemonic must be 12/15/18/21/24 words. Got ${wordCount}.`);
      return;
    }
    if (!validateMnemonic(trimmed, wordlist)) {
      setError(
        "Mnemonic failed BIP39 checksum. Check spelling. (Atomex defaulted to 15 words.)",
      );
      return;
    }
    try {
      const seed = mnemonicToSeedSync(trimmed, passphrase);
      const master = masterKeyFromSeed(seed);
      onMaster(master, trimmed, passphrase);
    } catch (e) {
      setError(`Derivation failed: ${(e as Error).message}`);
    }
  }

  return (
    <section className="mnemonic-form">
      <h2>Mnemonic</h2>
      <p className="sub">
        Type or paste your Atomex recovery phrase. Stays in your browser; never
        sent anywhere. Atomex defaulted to <strong>15 words</strong>; 12, 18,
        21, and 24 are also accepted.
      </p>
      <textarea
        rows={3}
        value={mnemonic}
        onChange={(e) => setMnemonic(e.target.value)}
        placeholder="word1 word2 word3 ..."
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        disabled={disabled}
      />
      <div className="row inline">
        <span className="word-count">
          {wordCount} word{wordCount === 1 ? "" : "s"}
        </span>
        <input
          type="password"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          placeholder="Optional passphrase (usually empty)"
          autoComplete="off"
          spellCheck={false}
          disabled={disabled}
        />
        <button onClick={handleDerive} disabled={disabled}>
          Derive addresses
        </button>
      </div>
      {error && <div className="error">{error}</div>}
    </section>
  );
}
