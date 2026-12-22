import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Max,
  Min,
  Trim,
  Validator,
} from "@muzzle/validator";
import { startControlApi } from "./control-api";
import { CAMOUCAT_ENTRY, killAll, logLine } from "./sessions";

/**
 * Navigator entry point. Env (AGENTS.md: structured env input goes
 * through @muzzle/validator, never handwritten Number()/regex checks):
 *   NAVIGATOR_CONTROL_TOKEN  required bearer token for the control API
 *   NAVIGATOR_PORT           control API port (default 9300)
 *   NAVIGATOR_TLS_KEY        P1-20: TLS private key path (HTTPS control channel)
 *   NAVIGATOR_TLS_CERT       P1-20: TLS certificate path (HTTPS control channel)
 *   NAVIGATOR_ALLOW_INSECURE_HTTP  P1-20: dev-only opt-in for plaintext HTTP
 *   CAMOUCAT_ENTRY        optional camoucat launcher entry (read in sessions.ts)
 *
 * P1-20 fail-closed: the navigator REFUSES to start without both TLS key and
 * cert unless NAVIGATOR_ALLOW_INSECURE_HTTP=1 is explicitly set. Secret
 * values (fill_secret) cross this channel — plaintext is never the default.
 *
 * Decorator order is TC39 bottom-up: IsString → Trim → IsBlankAsAbsent →
 * CoerceNumber → IsInt → Min/Max, so a blank port reads as absent and takes
 * the fallback instead of coercing to 0.
 */

class PortEnvDto extends Validator {
  @Max(65535)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class ControlTokenEnvDto extends Validator {
  @IsNotEmpty()
  @IsString()
  value: string;
}

class OptionalPathEnvDto extends Validator {
  @IsString()
  @IsOptional()
  value?: string;
}

class AllowInsecureEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsString()
  @IsOptional()
  value?: string;
}

function envPort(raw: string | undefined, fallback: number): number {
  const result = PortEnvDto.validate({ value: raw });
  return result.ok && result.value.value !== undefined ? result.value.value : fallback;
}

function envOptionalPath(raw: string | undefined): string | undefined {
  const result = OptionalPathEnvDto.validate({ value: raw });
  if (!result.ok) return undefined;
  const v = result.value.value;
  return typeof v === "string" && v.trim() !== "" ? v : undefined;
}

function envAllowInsecure(raw: string | undefined): boolean {
  const result = AllowInsecureEnvDto.validate({ value: raw });
  return result.ok && result.value.value === "1";
}

const tokenResult = ControlTokenEnvDto.validate({ value: process.env.NAVIGATOR_CONTROL_TOKEN });
if (!tokenResult.ok) {
  logLine({ event: "navigator.start.failed", error: "NAVIGATOR_CONTROL_TOKEN is required" });
  process.exit(1);
}
const token = tokenResult.value.value;

const port = envPort(process.env.NAVIGATOR_PORT, 9300);

// P1-20: TLS cert paths for the HTTPS control channel. Both must be set
// together (enforced by startControlApi).
const tlsKeyPath = envOptionalPath(process.env.NAVIGATOR_TLS_KEY);
const tlsCertPath = envOptionalPath(process.env.NAVIGATOR_TLS_CERT);
const allowInsecure = envAllowInsecure(process.env.NAVIGATOR_ALLOW_INSECURE_HTTP);

// P1-20 fail-closed: refuse to start on plaintext unless explicitly opted in.
// Secret values cross this channel — a missing TLS config must never
// silently fall back to HTTP in production.
if (tlsKeyPath === undefined && tlsCertPath === undefined && !allowInsecure) {
  logLine({
    event: "navigator.start.failed",
    error:
      "NAVIGATOR_TLS_KEY and NAVIGATOR_TLS_CERT are required (set NAVIGATOR_ALLOW_INSECURE_HTTP=1 for dev-only plaintext)",
  });
  process.exit(1);
}

function startOrExit(
  portNumber: number,
  controlToken: string,
  keyPath?: string,
  certPath?: string,
): ReturnType<typeof startControlApi> {
  try {
    return startControlApi({
      port: portNumber,
      token: controlToken,
      ...(keyPath !== undefined ? { tlsKeyPath: keyPath } : {}),
      ...(certPath !== undefined ? { tlsCertPath: certPath } : {}),
    });
  } catch {
    logLine({ event: "navigator.start.failed", error: "control api bind failed" });
    process.exit(1);
  }
}

const server = startOrExit(port, token, tlsKeyPath, tlsCertPath);
logLine({
  event: "navigator.start",
  port: server.port,
  camoucatEntry: CAMOUCAT_ENTRY,
  tls: tlsKeyPath !== undefined,
});

let shuttingDown = false;
const shutdown = (signal: string): void => {
  if (shuttingDown) return;
  shuttingDown = true;
  logLine({ event: "navigator.shutdown", signal });
  void killAll()
    .catch(() => {})
    .then(() => process.exit(0));
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
