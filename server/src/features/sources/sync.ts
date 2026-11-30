import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import type { ProviderRegistry } from "../../core/providers/port";
import { runSourceSyncPass } from "./service";

function jitteredInterval(baseMs: number): number {
  return Math.max(1_000, Math.round(baseMs * (0.8 + Math.random() * 0.4)));
}

export interface SourceSyncTimerOptions {
  db: Database;
  registry: ProviderRegistry;
  config: Pick<ServerConfig, "sourceSyncMs">;
  /** Optional post-pass hook (e.g. presence reconcile) injected by composition root. */
  afterPass?: () => Promise<unknown>;
}

export interface SourceSyncTimer {
  runOnce(): Promise<void>;
  stop(): void;
}

export function createSourceSyncTimer(options: SourceSyncTimerOptions): SourceSyncTimer {
  let handle: ReturnType<typeof setTimeout> | null = null;
  let running = false;
  let stopped = false;

  const runOnce = async (): Promise<void> => {
    if (running) return;
    running = true;
    try {
      await runSourceSyncPass(options.db, options.registry);
      if (options.afterPass) await options.afterPass();
    } catch (error) {
      console.warn(
        `[sources] sync pass failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    } finally {
      running = false;
    }
  };

  const schedule = (): void => {
    if (stopped || options.config.sourceSyncMs <= 0) return;
    handle = setTimeout(() => {
      void runOnce().finally(schedule);
    }, jitteredInterval(options.config.sourceSyncMs));
    handle.unref?.();
  };

  schedule();

  return {
    runOnce,
    stop() {
      stopped = true;
      if (handle) clearTimeout(handle);
      handle = null;
    },
  };
}
