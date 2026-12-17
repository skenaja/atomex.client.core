// Spreads work units over Web Workers (one per core). If workers can't start
// (e.g. the page was opened from file://), falls back to running units on the
// main thread, yielding to the UI between batches.

import { runUnit, type FoundKey } from "./engine";
import type { Unit } from "./plan";
import type { WorkerRequest, WorkerResponse } from "./protocol";

export interface PoolCallbacks {
  onProgress: (unit: Unit, leaves: number) => void;
  onMatch: (match: FoundKey) => void;
  onError: (unit: Unit, message: string) => void;
}

export interface PoolRunResult {
  stopped: boolean;
  found: boolean;
  errors: number;
}

function startWorker(): Promise<Worker | null> {
  return new Promise((resolve) => {
    let w: Worker;
    try {
      w = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    } catch {
      resolve(null);
      return;
    }
    const timer = setTimeout(() => {
      w.terminate();
      resolve(null);
    }, 5000);
    w.onerror = () => {
      clearTimeout(timer);
      w.terminate();
      resolve(null);
    };
    w.onmessage = (ev: MessageEvent<WorkerResponse>) => {
      if (ev.data.type === "pong") {
        clearTimeout(timer);
        w.onerror = null;
        w.onmessage = null;
        resolve(w);
      }
    };
    w.postMessage({ type: "ping" } satisfies WorkerRequest);
  });
}

export class FinderPool {
  readonly size: number;
  private workers: Worker[] = [];
  private stopRequested = false;
  private stopActive: (() => void) | null = null;
  mode: "workers" | "main-thread" | "idle" = "idle";

  constructor(size = Math.max(1, Math.min(16, (navigator.hardwareConcurrency || 4) - 1))) {
    this.size = size;
  }

  private async ensureWorkers(): Promise<boolean> {
    if (this.workers.length) return true;
    const started = await Promise.all(Array.from({ length: this.size }, () => startWorker()));
    this.workers = started.filter((w): w is Worker => w !== null);
    return this.workers.length > 0;
  }

  stop(): void {
    this.stopRequested = true;
    this.stopActive?.();
  }

  dispose(): void {
    this.stop();
    for (const w of this.workers) w.terminate();
    this.workers = [];
  }

  async run(units: Unit[], targetHash: Uint8Array, cb: PoolCallbacks): Promise<PoolRunResult> {
    this.stopRequested = false;
    if (await this.ensureWorkers()) {
      this.mode = "workers";
      return this.runOnWorkers(units, targetHash, cb);
    }
    this.mode = "main-thread";
    return this.runInline(units, targetHash, cb);
  }

  private runOnWorkers(units: Unit[], targetHash: Uint8Array, cb: PoolCallbacks): Promise<PoolRunResult> {
    return new Promise((resolve) => {
      const queue = units.slice();
      const byId = new Map(units.map((u) => [u.id, u]));
      let active = 0;
      let errors = 0;
      let finished = false;

      const finish = (r: Omit<PoolRunResult, "errors">) => {
        if (finished) return;
        finished = true;
        this.stopActive = null;
        for (const w of this.workers) w.onmessage = null;
        if (r.stopped || r.found) {
          // Kill in-flight work; fresh workers are started on the next run.
          for (const w of this.workers) w.terminate();
          this.workers = [];
        }
        resolve({ ...r, errors });
      };
      this.stopActive = () => finish({ stopped: true, found: false });

      const feed = (w: Worker) => {
        if (finished) return;
        const unit = queue.shift();
        if (!unit) {
          if (active === 0) finish({ stopped: false, found: false });
          return;
        }
        active++;
        w.postMessage({ type: "run", unit, targetHash } satisfies WorkerRequest);
      };

      for (const w of this.workers) {
        w.onmessage = (ev: MessageEvent<WorkerResponse>) => {
          const m = ev.data;
          if (m.type === "pong") return;
          const unit = byId.get(m.unitId)!;
          switch (m.type) {
            case "progress":
              cb.onProgress(unit, m.leaves);
              break;
            case "match":
              cb.onMatch(m.match);
              finish({ stopped: false, found: true });
              break;
            case "done":
              errors += m.errors;
              active--;
              feed(w);
              break;
            case "error":
              cb.onError(unit, m.message);
              active--;
              feed(w);
              break;
          }
        };
      }
      if (this.stopRequested) return finish({ stopped: true, found: false });
      for (const w of this.workers) feed(w);
    });
  }

  private async runInline(units: Unit[], targetHash: Uint8Array, cb: PoolCallbacks): Promise<PoolRunResult> {
    let errors = 0;
    let lastYield = performance.now();
    for (const unit of units) {
      if (this.stopRequested) return { stopped: true, found: false, errors };
      let found = false;
      try {
        const res = await runUnit(unit, targetHash, {
          onProgress: (n) => cb.onProgress(unit, n),
          onMatch: (m) => {
            found = true;
            cb.onMatch(m);
          },
          checkpoint: async () => {
            if (performance.now() - lastYield > 50) {
              await new Promise((r) => setTimeout(r, 0));
              lastYield = performance.now();
            }
            return this.stopRequested;
          },
        });
        errors += res.errors;
      } catch (e) {
        cb.onError(unit, (e as Error).message);
      }
      if (found) return { stopped: false, found: true, errors };
    }
    return { stopped: this.stopRequested, found: false, errors };
  }
}
