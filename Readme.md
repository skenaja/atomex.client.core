# Atomex Client Core — Tezos recovery fork

[![License: GPL v3](https://img.shields.io/badge/License-GPL%20v3-blue.svg?)](https://www.gnu.org/licenses/gpl-3.0)

> **WHAT THIS REPOSITORY IS**
>
> A community fork of the original [atomex-me/atomex.client.core](https://github.com/atomex-me/atomex.client.core) C# library, bundled with a small self-contained web app at [`atomex-tezos-recovery/`](atomex-tezos-recovery/) that re-derives Tezos (XTZ) wallet keys from an Atomex mnemonic and lets you sweep funds out — without needing any Atomex client (mobile, desktop, web) to be online.
>
> It exists because the official Atomex services have been decommissioned, leaving people with mnemonics they wrote down but no working software that can derive the matching `tz1...` addresses.

---

## ⚠️ Disclaimer — read this before doing anything

**This software is provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors or copyright holders be liable for any claim, damages, or other liability — including but not limited to lost funds — arising from, out of, or in connection with this software or its use.**

Concretely:

- This is **unofficial, unaudited, community-built recovery code**. Not endorsed by, affiliated with, or supported by the original Atomex team.
- It handles your **mnemonic**, which is equivalent to your private key. Anyone who obtains it can drain every wallet derived from it on every chain.
- Tezos transactions are **irreversible**. A typo in the destination address loses your funds. There is no support desk.
- I have validated derivation against the original C# library on a public test mnemonic (21 vectors, bit-identical). I have **not** independently audited every dependency, every line, or every edge case.
- You alone are responsible for verifying — by reading the code, the test results, and the network traffic — that this tool does what it claims and nothing else, **before** you enter your real mnemonic.

If you are not comfortable reading TypeScript, running scripts in a terminal, and inspecting your browser's network tab, find someone who is. Or contact a reputable Tezos infrastructure provider (e.g. Trilitech, Nomadic Labs) for assistance — though they are unlikely to help individuals.

---

## What's in this fork

| Path | What | Modified from upstream? |
|---|---|---|
| [`Atomex.Client.Core/`](Atomex.Client.Core/) | Original C# library — wallet derivation, swap logic, blockchain APIs | Two trivial fixes so the library compiles against modern .NET ([Base58.cs:141-144](Atomex.Client.Core/Cryptography/Base58.cs#L141-L144), [Forge.cs:124](Atomex.Client.Core/Blockchain/Tezos/Internal/Forge.cs#L124)) |
| [`Atomex.Client.Core.Tests/`](Atomex.Client.Core.Tests/) | Original C# tests, including [`TezosExtKeyTests.cs`](Atomex.Client.Core.Tests/Tezos/TezosExtKeyTests.cs) — the public test mnemonic used to anchor verification | Unchanged |
| [`atomex-tezos-recovery/`](atomex-tezos-recovery/) | **NEW.** Vite + React + TypeScript single-page app that re-implements the wallet's BIP32-Ed25519 derivation in JS, scans addresses via TzKT, and sweeps XTZ via Taquito + a custom signer | New |

The original Atomex C# library remains intact — you can build and use it like before. The two `.cs` patches are mechanical (`.Reverse()` LINQ ambiguity in .NET 10+) and don't change runtime behavior.

---

## How the recovery works

Atomex generated Tezos addresses using [BIP32-Ed25519](https://github.com/satoshilabs/slips/blob/master/slip-0010.md#:~:text=BIP32-Ed25519) (the Khovratovich/Cardano/Ledger-style scheme), **not** the SLIP-0010 variant used by Temple, Kukai, Trust Wallet, Trezor, etc. Same mnemonic produces different addresses under the two algorithms. That's why pasting your Atomex seed into Temple/Kukai shows a different (empty) wallet — your funds are at the BIP32-Ed25519 addresses, on chain, perfectly safe; you just need software that can re-derive them.

The recovery app reproduces Atomex's exact derivation in TypeScript:

1. **Mnemonic → seed** via standard BIP39 (`@scure/bip39`).
2. **Seed → master extended key** via Atomex's specific master-key construction (rejection-sampled SHA-512, Ed25519 clamping, SHA-256 chain code) — see [`bip32-ed25519.ts`](atomex-tezos-recovery/src/crypto/bip32-ed25519.ts), commented with citations to the original [`TezosExtKey.cs`](Atomex.Client.Core/Wallet/Tezos/TezosExtKey.cs) line numbers.
3. **Master → child keys** at path `m/44'/1729'/0'/{0,1}/{0..N}` — the Atomex runtime path from [`HdKeyStorage.cs:189`](Atomex.Client.Core/Wallet/HdKeyStorage.cs#L189).
4. **Child public key → tz1 address** via blake2b-160 + base58check with the `tz1` prefix.
5. **Balance lookup** via the public TzKT indexer.
6. **Sweep**: estimate fees with Taquito (incl. reveal op for unrevealed source addresses), build/sign/inject a transfer that empties the source minus fees + allocation burn + a 100 mutez safety reserve.

Signing uses a custom `Signer` impl that wraps the 64-byte BIP32-Ed25519 extended scalar (which has no representation as a standard `edsk` Tezos secret key and so cannot be imported into Temple/Kukai). It's a direct port of [`Ed25519.SignByExtendedKey`](Atomex.Client.Core/Cryptography/BouncyCastle/Ed25519.cs#L1112-L1143).

---

## How to verify correctness (do this before trusting it with real funds)

The recovery app ships with two test scripts and a self-test page that prove the JS implementation matches the C# library on a known public test vector.

### 1. Run the in-browser self-test

When you open the app, the top of the page is a verification panel that runs 21 vectors at startup (1 master public key + 20 derived addresses) on the public test mnemonic from [`TezosExtKeyTests.cs:13`](Atomex.Client.Core.Tests/Tezos/TezosExtKeyTests.cs#L13). It will display **"Verification passed"** in green if every vector matches the values hardcoded in [`oracle.ts`](atomex-tezos-recovery/src/crypto/oracle.ts). If any vector fails, the mnemonic input is locked.

### 2. Run the headless verification

```bash
cd atomex-tezos-recovery
bun install
bun scripts/verify-headless.ts        # derivation: 21 vectors
bun scripts/verify-signing.ts          # signing: 9 sig/verify roundtrips
```

Both should print `ALL PASS`.

### 3. Reproduce the oracle from scratch (highest assurance)

The expected addresses in [`oracle.ts`](atomex-tezos-recovery/src/crypto/oracle.ts) were generated by a tiny .NET program that calls the *original C# library directly* — not modified, not reimplemented, the actual `Atomex.Client.Core.dll` that produced your wallet's addresses in the first place. To regenerate them yourself:

```bash
# 1. Install the .NET 10+ SDK (one-line on macOS):
brew install --cask dotnet-sdk

# 2. Create a console project that references this repo's library:
mkdir -p /tmp/atomex-oracle
cd /tmp/atomex-oracle
dotnet new console
```

Replace `AtomexOracle.csproj` with:

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>disable</Nullable>
    <LangVersion>latest</LangVersion>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="<absolute-path-to>/Atomex.Client.Core/Atomex.Client.Core.csproj" />
  </ItemGroup>
</Project>
```

Replace `Program.cs` with:

```csharp
using System;
using Atomex;
using Atomex.Common;
using Atomex.Wallet.Tezos;
using NBitcoin;

var mnemonic = "return auction present awesome blast excess receive obtain explain spider iron hip curtain recipe tent aim bonus hip cliff shrug lyrics pass right spend";
using var seed = new SecureBytes(new Mnemonic(mnemonic).DeriveSeed());
using var master = new TezosExtKey(seed);
var xtz = new Tezos();

foreach (var chain in new[] { 0, 1 })
    for (uint i = 0; i < 10; i++) {
        var path = $"m/44'/1729'/0'/{chain}/{i}";
        using var child = master.Derive(new KeyPath(path));
        using var pub = child.GetPublicKey().ToUnsecuredBytes();
        Console.WriteLine($"{path}  {xtz.AddressFromKey(pub)}");
    }
```

Then `dotnet run`. Compare the 20 printed addresses line-by-line against [`oracle.ts`](atomex-tezos-recovery/src/crypto/oracle.ts). They should match exactly. If they don't, **stop** — something is wrong.

### 4. Verify against your own known address

If you remember a specific `tz1...` you used in Atomex (e.g. you can find it on [tzkt.io](https://tzkt.io) by transaction history), enter your real mnemonic in the recovery app and confirm at least one of the 40 derived addresses matches. This is the strongest possible verification — it proves on-chain that the tool computes the same address Atomex computed for *your* seed, not just for a generic test seed.

---

## How to verify it's not malicious

The recovery app is small enough to read end-to-end in 30 minutes. The complete crypto-and-network surface is:

| File | What it does | Lines |
|---|---|---|
| [`src/crypto/utils.ts`](atomex-tezos-recovery/src/crypto/utils.ts) | byte/BigInt helpers | ~60 |
| [`src/crypto/base58check.ts`](atomex-tezos-recovery/src/crypto/base58check.ts) | base58check encode/decode | ~80 |
| [`src/crypto/bip32-ed25519.ts`](atomex-tezos-recovery/src/crypto/bip32-ed25519.ts) | BIP32-Ed25519 derivation | ~270 |
| [`src/crypto/tezos-address.ts`](atomex-tezos-recovery/src/crypto/tezos-address.ts) | tz1 from public key | ~20 |
| [`src/chain/sign.ts`](atomex-tezos-recovery/src/chain/sign.ts) | extended-key Ed25519 signing | ~110 |
| [`src/chain/signer.ts`](atomex-tezos-recovery/src/chain/signer.ts) | Taquito Signer adapter | ~65 |
| [`src/chain/tzkt.ts`](atomex-tezos-recovery/src/chain/tzkt.ts) | TzKT balance lookup | ~140 |
| [`src/chain/sweep.ts`](atomex-tezos-recovery/src/chain/sweep.ts) | sweep flow | ~120 |

About **800 lines of original code total**, plus React components for the UI. Read every line. There is no obfuscation, no minification (until production build), no remote code loading.

### Things to check while reading

- The mnemonic is only ever passed to `mnemonicToSeedSync` from `@scure/bip39`. It's never logged, stringified into URLs, sent to any server, or stored anywhere persistent.
- Nothing sets `localStorage`, `sessionStorage`, `IndexedDB`, or `cookies`.
- No telemetry, no analytics, no error reporting service.
- Imports are limited to the runtime dependencies listed below — no dynamic `import()`, no `eval`, no `Function()` constructors.

### Runtime dependencies

Open [`atomex-tezos-recovery/package.json`](atomex-tezos-recovery/package.json) — every dependency is a well-known cryptography or framework library:

- `@scure/bip39`, `@noble/hashes`, `@noble/curves` — Paul Miller's audited TypeScript crypto primitives.
- `@taquito/taquito`, `@taquito/utils` — Trilitech's official Tezos SDK; widely used by Tezos wallets and dapps.
- `react`, `react-dom`, `vite`, `buffer` — UI framework + build tool + Buffer polyfill for browser.

No transitive dependency reaches the network at runtime except the two HTTP endpoints below.

### Network traffic audit

Open your browser's DevTools → Network tab before clicking "Derive addresses". You should see exactly two destinations:

1. **`https://api.tzkt.io/v1/accounts?address.in=...`** — one batched GET request listing every derived `tz1...` to fetch balances. Returns balance + revealed status. Public, read-only.
2. **`<your chosen RPC node>`** — only contacted *during* a sweep, not during scanning. Default is `https://mainnet.api.tez.ie`. Used for: head/protocol info, manager-key lookup, fee estimation simulation, operation injection. You can swap it for any public RPC (`rpc.tzbeta.net`, `mainnet.tezos.marigold.dev`) or your own.

If you see traffic to any other origin, **stop** and report it.

### Run completely offline (paranoid mode)

After installing dependencies once (with the network available), build a static bundle and run it from a `file://` URL with no network access for everything *except* TzKT and your RPC node:

```bash
cd atomex-tezos-recovery
bun run build
open dist/index.html
```

Or self-host with `python3 -m http.server -d dist 8080` and visit `http://localhost:8080`.

This guarantees no remote code is loaded after page load. Combine with a fresh browser profile + content blocker to cut everything except TzKT/RPC.

---

## Install and run

### Prerequisites

- macOS / Linux / Windows
- [Bun](https://bun.sh/) (recommended; also works with `pnpm` or `npm`)
- A modern browser (Chrome/Firefox/Safari)

### Install and start

```bash
git clone <this-repo>
cd atomex.client.core/atomex-tezos-recovery
bun install
bun run dev
```

Open the URL printed by Vite (default http://localhost:5173/). Confirm the verification banner shows green.

### Recovery walkthrough

1. **Confirm verification passed** at the top of the page. If red, do not continue.
2. **Paste your mnemonic** into the textarea. 12, 15 (Atomex default), 18, 21, or 24 words accepted. Add the optional passphrase only if you set one when creating the wallet — typically empty.
3. Click **"Derive addresses"**. The app derives 40 addresses (20 external + 20 internal) and queries TzKT for balances. Funded rows turn green.
4. **Pick the row matching the address you used in Atomex** (cross-check on tzkt.io if unsure). Click it to select.
5. **Enter your destination address** in the sweep form. This is the address that will receive your XTZ — typically a Temple, Kukai, Umami, or Ledger Tezos address you control. Triple-check it.
6. Tick the irreversibility checkbox. Click **"Sweep all XTZ"**.
7. The app estimates fees, signs locally, and injects via the RPC node. It prints the operation hash with a link to tzkt.io for confirmation. First confirmation arrives in ~30 seconds; finality in ~5 minutes.

### What is *not* supported

- **Tokens.** The current sweep moves only native XTZ. If you held FA1.2 (e.g. USDT, kUSD) or FA2 (e.g. tzBTC) tokens in Atomex, those require contract-call sweeps and are not implemented here. They remain at your `tz1...` and will need a separate sweep flow.
- **Hardware wallets.** Mnemonic-only recovery.
- **Multiple destinations.** Sweeps the entire balance to a single address.

---

## Risks specific to this recovery flow

- **Wrong derivation algorithm.** If your wallet was created by an Atomex build that used the (commented-out) `TrustWalletTezosExtKey` variant instead of the active `TezosExtKey`, addresses will not match. Check the test in step 4 above first; if no derived address matches your known one, stop.
- **Wrong passphrase.** If you used a passphrase and forget it, the derived addresses will be different (and empty), and there is no way to brute force without prior info.
- **Estimator drift.** Public RPC nodes occasionally return slightly stale state, leading to fee/burn estimates being a few mutez off. The default 100 mutez safety reserve absorbs this; if a sweep ever fails with `subtraction_underflow`, retry — the reserve will absorb most drift.
- **Phishing forks.** Only run code you cloned yourself from a source you trust. Do not paste your mnemonic into any random `*.dev` or `*.app` URL claiming to recover Atomex wallets — search results for "atomex recovery" will eventually attract scams.

---

## License

This repository inherits the original GPL v3 license from `atomex.client.core`. The recovery tool is published under the same license. See [`LICENSE`](LICENSE).

The recovery tool is provided with **NO WARRANTY**. By using it you accept all risk of loss.
