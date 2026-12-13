import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ServerConfig } from "../../core/config";
import { BuildQueue } from "../exclaves";
import { ExecdDistribution } from "./execd-dist";

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "muzzle-execd-dist-"));
  dirs.push(root);
  const script = join(root, "clients/execd/build.sh");
  mkdirSync(join(root, "clients/execd/src"), { recursive: true });
  mkdirSync(join(root, "packages/protocol/src"), { recursive: true });
  // The fake build increments a counter and writes a fixed byte string, so a
  // rebuild is observable even though the content address stays the same.
  writeFileSync(
    script,
    '#!/bin/sh\necho x >> "$(dirname "$0")/counter"\nprintf binary > "$OUTFILE"\n',
  );
  writeFileSync(join(root, "clients/execd/src/index.ts"), "export const a = 1;\n");
  writeFileSync(join(root, "clients/execd/package.json"), "{}\n");
  writeFileSync(join(root, "packages/protocol/src/index.ts"), "export const b = 2;\n");
  writeFileSync(join(root, "bun.lock"), "lock\n");
  const config = {
    artifactDir: join(root, "artifacts"),
    execdBuildScript: script,
  } as unknown as ServerConfig;
  const buildQueue = new BuildQueue(1);
  return {
    root,
    config,
    buildQueue,
    dist: new ExecdDistribution({ config, buildQueue }),
    counter: join(root, "clients/execd/counter"),
  };
}

describe("ExecdDistribution cache", () => {
  test("a source change invalidates the cached binary", async () => {
    const { root, config, buildQueue, dist, counter } = fixture();

    const first = await dist.artifactFor("bun-linux-x64");
    expect(readFileSync(counter, "utf8")).toBe("x\n");

    // Same fingerprint: the pointer is trusted and the build is not repeated.
    const cached = await dist.artifactFor("bun-linux-x64");
    expect(cached.sha256).toBe(first.sha256);
    expect(readFileSync(counter, "utf8")).toBe("x\n");

    // A Hub upgrade (a new process) must rebuild when the sources changed,
    // even though the old pointer still names an existing file — the exact
    // stale-cache bug the review found.
    writeFileSync(join(root, "clients/execd/src/index.ts"), "export const a = 2;\n");
    const restarted = new ExecdDistribution({ config, buildQueue });
    const rebuilt = await restarted.artifactFor("bun-linux-x64");
    expect(readFileSync(counter, "utf8")).toBe("x\nx\n");
    expect(rebuilt.sha256).toBe(first.sha256);
  });
});
