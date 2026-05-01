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
└── components/                   # MnemonicForm, AddressList, SweepForm
scripts/
├── verify-headless.ts            # CLI version of the in-app verification
└── verify-signing.ts             # signing self-test
```

About 800 lines of original code; everything else is React shell, types, and dependencies.

## Network endpoints (the only two ever contacted)

- **`https://api.tzkt.io`** — read-only balance/revealed-status lookup. One batched request per scan.
- **Configurable RPC node** (default `https://mainnet.api.tez.ie`) — only contacted during a sweep, for fee estimation and operation injection.

Open DevTools → Network during use to confirm. Anything else is a bug or a fork to avoid.

## License

GPL v3. **No warranty.** See root [LICENSE](../LICENSE).
