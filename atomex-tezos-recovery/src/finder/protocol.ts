import type { FoundKey } from "./engine";
import type { Unit } from "./plan";

export type WorkerRequest =
  | { type: "ping" }
  | { type: "run"; unit: Unit; targetHash: Uint8Array };

export type WorkerResponse =
  | { type: "pong" }
  | { type: "progress"; unitId: number; leaves: number }
  | { type: "match"; unitId: number; match: FoundKey }
  | { type: "done"; unitId: number; errors: number }
  | { type: "error"; unitId: number; message: string };
