/// <reference lib="webworker" />
// Web Worker wrapper around runUnit. One unit at a time; the pool terminates
// the worker to stop it.

import { runUnit } from "./engine";
import type { WorkerRequest, WorkerResponse } from "./protocol";

const post = (m: WorkerResponse) => (self as unknown as DedicatedWorkerGlobalScope).postMessage(m);

self.onmessage = async (ev: MessageEvent<WorkerRequest>) => {
  const msg = ev.data;
  if (msg.type === "ping") {
    post({ type: "pong" });
    return;
  }
  const { unit, targetHash } = msg;
  try {
    const res = await runUnit(unit, targetHash, {
      onProgress: (leaves) => post({ type: "progress", unitId: unit.id, leaves }),
      onMatch: (match) => post({ type: "match", unitId: unit.id, match }),
    });
    post({ type: "done", unitId: unit.id, errors: res.errors });
  } catch (e) {
    post({ type: "error", unitId: unit.id, message: (e as Error).message });
  }
};
