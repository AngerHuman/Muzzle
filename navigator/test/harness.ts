/**
 * Shared session-test harness for the navigator integration suites
 * (sessions-open.test.ts, sessions-tickets.test.ts): the openssl TLS
 * material, the EgressIngress listener, the baseline SessionService and the
 * openInput factory with suite defaults. Each call returns an ISOLATED
 * per-suite context — no mutable service state lives in module globals.
 *
 * TLS lifecycle: the key/cert pair is generated ONCE per process into a
 * harness-owned directory removed at process exit. Suites share the
 * read-only material, so no suite's teardown can delete files another suite
 * still reads.
 *
 * What stays in the suite file (deliberately): the module-level operation
 * bindings and useService re-pointing — tests re-point them at scoped
 * services mid-file, so the binding subset is suite-specific and the call
 * sites stay untouched; the fixture supplies the baseline service.
 */
import { join } from "node:path";
import type { ArtifactStore } from "../src/artifact-store";
import { EgressIngress } from "../src/egress-ingress";
import type { ProfileStore } from "../src/profile-store";
import { SessionService } from "../src/session-service";
import type { OpenSessionInput } from "../src/sessions";
import { createTempDir, removeTempDir } from "./temp";

let certDir: string | null = null;

/** The process-lifetime TLS material shared by every fixture (read-only). */
function tlsMaterial(): { keyPath: string; certPath: string } {
  if (certDir === null) {
    if (Bun.which("openssl") === null) {
      throw new Error("openssl is required for the session harness tests");
    }
    const dir = createTempDir("muzzle-navigator-harness-tls-");
    const result = Bun.spawnSync({
      cmd: [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "ingress.key",
        "-out",
        "ingress.crt",
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=localhost",
      ],
      cwd: dir,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (result.exitCode !== 0) {
      removeTempDir(dir);
      throw new Error(`openssl failed: ${result.stderr.toString()}`);
    }
    certDir = dir;
    process.on("exit", () => {
      if (certDir !== null) removeTempDir(certDir);
    });
  }
  return { keyPath: join(certDir, "ingress.key"), certPath: join(certDir, "ingress.crt") };
}

/** Suite openInput defaults: the four grant identity fields are required. */
export type OpenInputDefaults = Pick<
  OpenSessionInput,
  "sessionId" | "exclaveId" | "token" | "hubBootId"
> &
  Partial<OpenSessionInput>;

export interface SessionFixtureOptions {
  /** Suite artifact store (null = no media route). Passed through as-is. */
  artifactStore?: ArtifactStore | null;
  /** Suite profile store (null = no profile route). */
  profileStore?: ProfileStore | null;
  /** Wire the artifact store into the ingress media path (GET /media/...). */
  setIngressArtifacts?: boolean;
  /** Fields merged into every openInput() answer (suite defaults). */
  openInputDefaults: OpenInputDefaults;
}

export interface SessionFixture {
  readonly ingress: EgressIngress;
  readonly service: SessionService;
  /** The suite's openSession input factory (fresh grantExpiresAt per call). */
  openInput(overrides?: Record<string, unknown>): OpenSessionInput;
  /** afterAll cleanup: stop the ingress (TLS material is process-lifetime). */
  dispose(): Promise<void>;
}

export async function createSessionFixture(
  options: SessionFixtureOptions,
): Promise<SessionFixture> {
  const { keyPath, certPath } = tlsMaterial();
  const ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: keyPath,
    tlsCertPath: certPath,
  });
  await ingress.start();
  const artifactStore = options.artifactStore ?? null;
  if (artifactStore !== null && options.setIngressArtifacts === true) {
    ingress.setArtifacts(artifactStore);
  }
  const service = new SessionService({
    egressIngress: ingress,
    artifactStore,
    profileStore: options.profileStore ?? null,
  });
  const defaults = options.openInputDefaults;
  return {
    ingress,
    service,
    openInput: (overrides: Record<string, unknown> = {}) =>
      ({
        grantExpiresAt: Date.now() + 60_000,
        ...defaults,
        ...overrides,
      }) as OpenSessionInput,
    dispose: async () => {
      await ingress.stop().catch(() => {});
    },
  };
}
