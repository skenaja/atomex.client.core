# atomex-tezos-recovery

Static Vite + React + TypeScript app that re-derives Atomex Tezos wallets from a mnemonic and sweeps XTZ. Runs entirely client-side — mnemonic never leaves the browser.

> **READ THE ROOT [README](../Readme.md) FIRST.** It contains the full disclaimer, verification procedure, security audit checklist, and risk discussion. Do not enter a real mnemonic until you've read it and run the verification yourself.

## Quickstart

```bash
bun install
bun run dev              # http://localhost:5173/
```

## Verify the JS port matches the Atomex C# library

```bash
bun scripts/verify-headless.ts   # 21 derivation vectors
bun scripts/verify-signing.ts    # 9 sign/verify roundtrips
```

Both should print `ALL PASS`. If not, do not use this tool. See the root README for how to reproduce the oracle from scratch (`/tmp/atomex-oracle` + `dotnet run`).

## Find my address (when the expected address isn't listed)

The "Find my address" panel takes the tz1 address (or edpk public key) the user expects and searches for a recipe that produces it. It works entirely offline and checks each key's hash against the target, cheapest stage first:

1. **Atomex 2020, wider range:** the verified algorithm over accounts 0–4 × chains 0–1 × indexes 0–999 (adjustable).
2. **Atomex derivation variants:** the storage byte-order fixed, BIP32-Ed25519 exactly as in the paper, all-hardened paths, and the `TrustWalletTezosExtKey` code that is commented out in `Tezos.cs`.
3. **Other wallet styles:** SLIP-10 (Temple/Kukai/Umami/Ledger `m/44'/1729'/n'/0'`), account-only paths, and the bare seed.
4. **Passphrase guesses:** the user's guesses with case and whitespace variations.
5. **Mnemonic typos:** one wrong word, two adjacent words swapped, one missing or extra word (checksum-valid candidates only).

Stages 4–5 use a small grid (about 110 keys per candidate). Work is spread over one Web Worker per core, at roughly 12k keys/s per core. Workers need the page served over http (see below); from `file://` it falls back to the main thread.

Only "Atomex 2020" is verified against the C# library, and SLIP-10 against Taquito. The other variants are hypotheses, checked only for internal consistency. A match is only as good as the address it reproduces, and since the address is the user's own, a match is conclusive.

```bash
bun scripts/verify-finder.ts   # oracle/Taquito cross-checks + plant-and-find for every stage
```

## Production build (run offline)

```bash
bun run build
open dist/index.html              # or: python3 -m http.server -d dist 8080
```

## Layout

```
src/
├── crypto/
│   ├── bip32-ed25519.ts          # port of TezosExtKey.cs
│   ├── tezos-address.ts          # tz1 base58check
│   ├── base58check.ts            # inlined to avoid dep mismatches
│   ├── oracle.ts                 # hardcoded test vectors from C# oracle
│   ├── verify.ts                 # runtime self-test
│   └── utils.ts
├── chain/
│   ├── sign.ts                   # Ed25519.SignByExtendedKey port + edpk/edsig
│   ├── signer.ts                 # Taquito Signer impl wrapping extended key
│   ├── tzkt.ts                   # batched balance lookup with 429 backoff
│   └── sweep.ts                  # estimate + transfer + inject
├── finder/                       # "find my address" search
│   ├── derivations.ts            # candidate algorithms (Atomex, variants, SLIP-10, …)
│   ├── plan.ts                   # stages, path templates, mnemonic/passphrase variants
│   ├── engine.ts                 # tree walk + hash match (pure, no network)
│   ├── pool.ts / worker.ts       # Web Worker pool with main-thread fallback
│   └── target.ts                 # tz1 / edpk parsing
└── components/                   # MnemonicForm, AddressList, SweepForm, FinderPanel
scripts/
├── verify-headless.ts            # CLI version of the in-app verification
├── verify-signing.ts             # signing self-test
└── verify-finder.ts              # finder self-test
```

About 800 lines of original code; everything else is React shell, types, and dependencies.

## Network endpoints (the only two ever contacted)

- **`https://api.tzkt.io`** — read-only balance/revealed-status lookup. One batched request per scan.
- **Configurable RPC node** (default `https://mainnet.api.tez.ie`) — only contacted during a sweep, for fee estimation and operation injection.

Open DevTools → Network during use to confirm. Anything else is a bug or a fork to avoid.

## License

GPL v3. **No warranty.** See root [LICENSE](../LICENSE).
