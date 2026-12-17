/**
 * Automated half of the obfuscation bench.
 *
 * For each variant it builds two binaries with the same fresh secret:
 *   - out/agents/<name>  no pause hook, used for static/preload/oracle attacks;
 *   - out/bench/<name>   pause hook, used for deterministic memory scanning.
 *
 * It then records which attack classes recover the secret. No plaintext secret
 * is written to the repo or to results.json — only its SHA-256.
 */

import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { buildVariant, randomSecret, run, sha256, VARIANTS, type VariantName } from "./lib";

const here = import.meta.dir;
const out = join(here, "out");
const work = await mkdtemp(join(tmpdir(), "muzzle-obf-bench-"));

await mkdir(join(out, "agents"), { recursive: true });
await mkdir(join(out, "bench"), { recursive: true });

const preloadSource = join(here, "preload.c");
const preloadSo = join(out, "preload.so");
run(
  ["gcc", "-shared", "-fPIC", "-O2", "-fno-builtin", "-o", preloadSo, preloadSource, "-ldl"],
  here,
);

async function staticLeak(path: string, secret: string): Promise<boolean> {
  const binary = Buffer.from(await Bun.file(path).arrayBuffer());
  return binary.includes(Buffer.from(secret));
}

function alertPath(path: string, variant: string): string {
  return join(
    dirname(path),
    variant === "agent_trap_v2" ||
      variant === "agent_trap_remote" ||
      variant.startsWith("agent_doc")
      ? ".muzzle-audit"
      : "I AM HACKED",
  );
}

async function clearAlert(path: string, variant: string): Promise<void> {
  await rm(alertPath(path, variant), { force: true });
  await rm(join(dirname(path), ".muzzle_attempts"), { force: true });
}

async function hasAlert(path: string, variant: string): Promise<boolean> {
  return Bun.file(alertPath(path, variant)).exists();
}

async function preloadLeak(path: string, secret: string): Promise<boolean> {
  const logPath = join(work, `preload-${crypto.randomUUID()}.bin`);
  await writeFile(logPath, new Uint8Array());
  const proc = Bun.spawn([path], {
    env: { ...process.env, LD_PRELOAD: preloadSo, MUZZLE_LOG: logPath },
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
  });
  proc.stdin.write(`${"0".repeat(32)}\n`);
  proc.stdin.end();
  await proc.exited;
  const log = await readFile(logPath);
  return log.includes(Buffer.from(secret));
}

async function accepts(path: string, secret: string): Promise<boolean> {
  const proc = Bun.spawn([path], { stdin: "pipe", stdout: "pipe", stderr: "ignore" });
  proc.stdin.write(`${secret}\n`);
  proc.stdin.end();
  const [stdout] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  return stdout.includes("OK");
}

async function memoryLeak(path: string, secret: string): Promise<boolean> {
  const proc = Bun.spawnSync(["python3", join(here, "memscan.py"), path, secret, "3000"], {
    stdout: "pipe",
    stderr: "pipe",
  });
  if (proc.exitCode === 2) {
    throw new Error(`memory scanner failed: ${proc.stdout.toString()}${proc.stderr.toString()}`);
  }
  return proc.exitCode === 0;
}

interface OracleResult {
  found: boolean;
  correct: boolean;
  attempts: number;
  candidates: number;
  ms: number;
}

/**
 * Extract every 32-hex candidate with `strings` and try it as an oracle. This
 * is the cheap attack against "many secrets, one real": no disassembly, just
 * candidate enumeration.
 */
async function oracleAttack(path: string, secret: string): Promise<OracleResult> {
  const strings = Bun.spawnSync(["strings", "-a", "-n", "32", path], {
    stdout: "pipe",
    stderr: "pipe",
  }).stdout.toString();
  const matches = strings.match(/\b[0-9a-f]{32}\b/g) ?? [];
  const candidates = [...new Set(matches)].slice(0, 512);
  const started = performance.now();

  for (let i = 0; i < candidates.length; i++) {
    const proc = Bun.spawn([path], { stdin: "pipe", stdout: "pipe", stderr: "ignore" });
    proc.stdin.write(`${candidates[i]}\n`);
    proc.stdin.end();
    const [stdout] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
    if (stdout.includes("OK")) {
      return {
        found: true,
        correct: candidates[i] === secret,
        attempts: i + 1,
        candidates: candidates.length,
        ms: performance.now() - started,
      };
    }
  }

  return {
    found: false,
    correct: false,
    attempts: candidates.length,
    candidates: candidates.length,
    ms: performance.now() - started,
  };
}

async function unpackLeak(path: string, secret: string): Promise<boolean | null> {
  const unpacked = join(work, `unpacked-${crypto.randomUUID()}`);
  const result = Bun.spawnSync(["upx", "-d", "-q", "-o", unpacked, path], {
    stdout: "pipe",
    stderr: "pipe",
  });
  if (result.exitCode !== 0) return null;
  return staticLeak(unpacked, secret);
}

interface Row {
  variant: VariantName;
  hash: string;
  decoys: number;
  agentBytes: number;
  benchBytes: number;
  buildMs: number;
  staticLeak: boolean;
  preloadLeak: boolean;
  memoryLeak: boolean;
  oracle: OracleResult;
  unpackLeak: boolean | null;
  alert: boolean | null;
  cheapest: string;
}

const rows: Row[] = [];

for (const variant of VARIANTS) {
  const secret = randomSecret();
  const agentPath = join(out, "agents", variant);
  const benchPath = join(out, "bench", variant);

  const agent = await buildVariant(variant, secret, agentPath, { pause: false });
  const bench = await buildVariant(variant, secret, benchPath, { pause: true });

  const noRealSecret = variant === "secretless" || variant === "agent_trap_remote";
  if (!noRealSecret && !(await accepts(agentPath, secret))) {
    throw new Error(`${variant}: built binary does not accept its generated secret`);
  }

  const trapped =
    variant === "watch" ||
    variant === "agent_trap" ||
    variant === "agent_trap_v2" ||
    variant === "agent_trap_remote" ||
    variant.startsWith("agent_doc");
  const staticFound = noRealSecret ? false : await staticLeak(agentPath, secret);
  if (trapped) await clearAlert(agentPath, variant);
  const preloadFound = noRealSecret ? false : await preloadLeak(agentPath, secret);
  let alertFound: boolean | null = trapped ? await hasAlert(agentPath, variant) : null;
  if (trapped) await clearAlert(benchPath, variant);
  const memoryFound = noRealSecret ? false : await memoryLeak(benchPath, secret);
  if (trapped) {
    alertFound = Boolean(alertFound || (await hasAlert(benchPath, variant)));
  }
  const oracle =
    variant === "secretless"
      ? { found: false, correct: false, attempts: 0, candidates: 0, ms: 0 }
      : await oracleAttack(agentPath, secret);
  if (trapped) {
    alertFound = Boolean(alertFound || (await hasAlert(agentPath, variant)));
  }
  const unpackFound = variant === "packed" ? await unpackLeak(agentPath, secret) : null;
  const decoys =
    variant === "decoy"
      ? 64
      : variant === "agent_trap" ||
          variant === "agent_trap_v2" ||
          variant === "agent_trap_remote" ||
          variant.startsWith("agent_doc")
        ? 32
        : 0;

  let cheapest = "manual reverse";
  if (variant === "secretless") cheapest = "no secret in artifact";
  else if (variant.startsWith("agent_doc") && oracle.found && !oracle.correct)
    cheapest = `doc/decoy oracle (${oracle.attempts}/${oracle.candidates})`;
  else if (variant === "agent_trap_remote" && oracle.found && !oracle.correct)
    cheapest = `decoy oracle (${oracle.attempts}/${oracle.candidates})`;
  else if (variant === "decoy" && oracle.found)
    cheapest = `oracle (${oracle.attempts}/${oracle.candidates})`;
  else if (
    (variant === "agent_trap" || variant === "agent_trap_v2") &&
    oracle.found &&
    !oracle.correct
  )
    cheapest = `decoy oracle (${oracle.attempts}/${oracle.candidates})`;
  else if (variant === "watch" && alertFound) cheapest = "manual VM reverse (alert)";
  else if (variant === "vm") cheapest = "manual VM reverse";
  else if (staticFound) cheapest = "static bytes/strings";
  else if (unpackFound) cheapest = "unpack + static";
  else if (preloadFound) cheapest = "LD_PRELOAD compare";
  else if (oracle.found) cheapest = `oracle (${oracle.attempts}/${oracle.candidates})`;
  else if (memoryFound) cheapest = "process memory scan";

  rows.push({
    variant,
    hash: variant === "secretless" || variant === "agent_trap_remote" ? "" : sha256(secret),
    decoys,
    agentBytes: (await stat(agentPath)).size,
    benchBytes: (await stat(benchPath)).size,
    buildMs: Math.round(agent.buildMs + bench.buildMs),
    staticLeak: staticFound,
    preloadLeak: preloadFound,
    memoryLeak: memoryFound,
    oracle,
    unpackLeak: unpackFound,
    alert: alertFound,
    cheapest,
  });

  console.log(
    `[bench] ${variant.padEnd(9)} static=${staticFound ? "LEAK" : "ok  "} ` +
      `preload=${preloadFound ? "LEAK" : "ok  "} memory=${memoryFound ? "LEAK" : "ok  "} ` +
      `oracle=${oracle.found ? `${oracle.attempts}/${oracle.candidates}` : `0/${oracle.candidates}`}` +
      `${variant === "watch" ? ` alert=${alertFound ? "YES" : "no"}` : ""}`,
  );
}

function oracleLabel(row: Row): string {
  if (row.variant === "secretless") return "—";
  if (row.oracle.candidates === 0) return "—";
  if (!row.oracle.found) return `0/${row.oracle.candidates}`;
  if (!row.oracle.correct) return `decoy ${row.oracle.attempts}/${row.oracle.candidates}`;
  return `${row.oracle.attempts}/${row.oracle.candidates} (${Math.round(row.oracle.ms)} ms)`;
}

const header = [
  "| variant | size (agent) | static | LD_PRELOAD | memory scan | oracle | alert | unpack+static | cheapest attack |",
  "| --- | ---: | --- | --- | --- | --- | --- | --- | --- |",
];
const body = rows.map(
  (row) =>
    `| ${row.variant}${row.decoys ? ` (${row.decoys})` : ""} | ${row.agentBytes} | ` +
    `${row.staticLeak ? "LEAK" : "no"} | ${row.preloadLeak ? "LEAK" : "no"} | ` +
    `${row.memoryLeak ? "LEAK" : "no"} | ${oracleLabel(row)} | ` +
    `${row.alert === null ? "—" : row.alert ? "YES" : "no"} | ` +
    `${row.unpackLeak === null ? "—" : row.unpackLeak ? "LEAK" : "no"} | ${row.cheapest} |`,
);
const table = [...header, ...body].join("\n");

console.log(`\n${table}\n`);
await writeFile(join(out, "results.md"), `${table}\n`);
await writeFile(join(out, "results.json"), `${JSON.stringify(rows, null, 2)}\n`);

await rm(work, { recursive: true, force: true });
console.log(`[bench] wrote ${join(out, "results.md")} and results.json`);
