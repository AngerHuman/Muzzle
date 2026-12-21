import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsInt,
  IsNotEmpty,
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
 *   CAMOUCAT_ENTRY        optional camoucat launcher entry (read in sessions.ts)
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

function envPort(raw: string | undefined, fallback: number): number {
  const result = PortEnvDto.validate({ value: raw });
  return result.ok && result.value.value !== undefined ? result.value.value : fallback;
}

const tokenResult = ControlTokenEnvDto.validate({ value: process.env.NAVIGATOR_CONTROL_TOKEN });
if (!tokenResult.ok) {
  logLine({ event: "navigator.start.failed", error: "NAVIGATOR_CONTROL_TOKEN is required" });
  process.exit(1);
}
const token = tokenResult.value.value;

const port = envPort(process.env.NAVIGATOR_PORT, 9300);

function startOrExit(portNumber: number, controlToken: string): ReturnType<typeof startControlApi> {
  try {
    return startControlApi({ port: portNumber, token: controlToken });
  } catch {
    logLine({ event: "navigator.start.failed", error: "control api bind failed" });
    process.exit(1);
  }
}

const server = startOrExit(port, token);
logLine({ event: "navigator.start", port: server.port, camoucatEntry: CAMOUCAT_ENTRY });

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
