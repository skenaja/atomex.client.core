// Sweep XTZ from a derived address to a destination, signed by an HD-derived
// extended Ed25519 key. Uses Taquito for forging, fee estimation, and
// injection — but with our custom signer (Atomex extended-key signing).

import { TezosToolkit } from "@taquito/taquito";
import type { ExtKey } from "../crypto/bip32-ed25519";
import { ExtendedKeySigner } from "./signer";

export interface SweepParams {
  rpcUrl: string;
  sourceKey: ExtKey;
  destination: string; // tz1/tz2/tz3/KT1
  // Leave this many mutez behind to absorb estimator drift. Default 100 mutez
  // — generous enough to survive small simulation/reality discrepancies.
  mutezReserve?: bigint;
}

export interface SweepResult {
  opHash: string;
  amountSentMutez: bigint;
  transferFeeMutez: bigint;
  revealFeeMutez: bigint;
  burnMutez: bigint;
  sourceAddress: string;
  revealed: boolean;
  tzktUrl: string;
}

export async function sweep(params: SweepParams): Promise<SweepResult> {
  const reserve = params.mutezReserve ?? 100n;
  const tezos = new TezosToolkit(params.rpcUrl);
  const signer = new ExtendedKeySigner(params.sourceKey);
  tezos.setSignerProvider(signer);

  const sourceAddress = await signer.publicKeyHash();

  // 1. Balance + revealed status from the same RPC we'll inject through, so
  //    we're consistent with what the simulator sees.
  const balanceRpc = await tezos.tz.getBalance(sourceAddress);
  const balanceMutez = BigInt(balanceRpc.toString());
  if (balanceMutez <= reserve) {
    throw new Error(
      `Source balance (${balanceMutez} mutez) is at or below reserve (${reserve}). Nothing to sweep.`,
    );
  }

  // tezos.tz.getManagerKey returns the public key (string) if revealed, null otherwise.
  const managerKey = await tezos.rpc.getManagerKey(sourceAddress);
  const isRevealed = managerKey !== null && managerKey !== undefined;

  // 2. If unrevealed, estimate the reveal op separately. Taquito auto-prepends
  //    a reveal when transferring from an unrevealed source, and that reveal
  //    has its OWN fee that comes out of the source's balance — we must subtract
  //    it from the sweep amount or we'll hit subtraction_underflow.
  let revealFeeMutez = 0n;
  if (!isRevealed) {
    const revealEstimate = await tezos.estimate.reveal();
    if (revealEstimate) {
      revealFeeMutez = BigInt(revealEstimate.suggestedFeeMutez);
    }
  }

  // 3. Estimate transfer fee/burn using a probe amount with extra headroom
  //    above the (best-effort) total cost we'll subtract. Probe amount value
  //    doesn't affect fee/gas/storage; only that simulation succeeds.
  //
  //    Headroom guard: probe = balance - reveal_fee - reserve - 10000 mutez.
  //    If balance is too small, fall back to balance/2 so simulation still runs.
  const headroomGuess = revealFeeMutez + reserve + 10_000n;
  const probeAmount =
    balanceMutez > headroomGuess ? balanceMutez - headroomGuess : balanceMutez / 2n;
  if (probeAmount <= 0n) {
    throw new Error("Insufficient balance to estimate.");
  }

  const transferEstimate = await tezos.estimate.transfer({
    to: params.destination,
    amount: Number(probeAmount),
    mutez: true,
  });

  const transferFeeMutez = BigInt(transferEstimate.suggestedFeeMutez);
  const burnMutez = BigInt(transferEstimate.burnFeeMutez);

  // 4. Final sweep amount.
  //    All four costs come out of the source: reveal fee (if any), transfer
  //    fee, allocation burn (if dest is empty), reserve.
  const totalCost = revealFeeMutez + transferFeeMutez + burnMutez + reserve;
  if (balanceMutez <= totalCost) {
    throw new Error(
      `Total cost (${totalCost} mutez = reveal ${revealFeeMutez} + fee ${transferFeeMutez} + burn ${burnMutez} + reserve ${reserve}) ` +
        `exceeds balance (${balanceMutez}). Nothing to sweep.`,
    );
  }
  const finalAmount = balanceMutez - totalCost;

  // 5. Send. We pass explicit transfer fee/gas/storage; Taquito will still
  //    auto-prepend a reveal with its OWN auto-estimated fee (which matches
  //    revealEstimate above to within mutez).
  const op = await tezos.contract.transfer({
    to: params.destination,
    amount: Number(finalAmount),
    mutez: true,
    fee: transferEstimate.suggestedFeeMutez,
    gasLimit: transferEstimate.gasLimit,
    storageLimit: transferEstimate.storageLimit,
  });

  return {
    opHash: op.hash,
    amountSentMutez: finalAmount,
    transferFeeMutez,
    revealFeeMutez,
    burnMutez,
    sourceAddress,
    revealed: isRevealed,
    tzktUrl: `https://tzkt.io/${op.hash}`,
  };
}
