import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import type { ProviderRegistry } from "../../core/providers/port";
import { runSourceSyncPass } from "./service";

function jitteredInterval(baseMs: number): number {
  return Math.max(1_000, Math.round(baseMs * (0.8 + Math.random() * 0.4)));
}

/**
 * What a post-pass hook reports back. Structural, so the composition root can
 * pass the presence reconcile without this module importing the feature.
 */
export interface SourceSyncAfterPassReport {
  checked: number;
  failed: number;
  /** Bound items the sources no longer report at all; counted, never inferred from. */
  missing?: number;
}

export interface SourceSyncTimerOptions {
  db: Database;
  registry: ProviderRegistry;
  config: Pick<ServerConfig, "sourceSyncMs">;
  /** Optional post-pass hook (e.g. presence reconcile) injected by composition root. */
  afterPass?: () => Promise<SourceSyncAfterPassReport | undefined>;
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
      const after = options.afterPass ? await options.afterPass() : undefined;
      // A reconcile that keeps losing the same bindings is the only trace an
      // operator gets when a source stops reporting an item, so it is logged
      // rather than counted and dropped.
      if (after && (after.failed > 0 || (after.missing ?? 0) > 0)) {
        console.warn(
          `[sources] presence: ${after.checked} reconciled, ${after.failed} sources failed, ` +
            `${after.missing ?? 0} bound items no longer reported`,
        );
      }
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
