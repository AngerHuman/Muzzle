/**
 * Standalone exclave-side connector process (compose / host runs).
 * One process per exclave host; opens one dedicated mTLS channel per session
 * lease found in the lease directory.
 *
 * Env (validated with a Validator DTO per AGENTS.md):
 *   GW_HOST, GW_PORT   gateway channel endpoint (required)
 *   GW_SERVERNAME      TLS SNI servername for the gateway channel (default
 *                      "localhost"; set to the Hub's DNS name in production)
 *   CERTS_DIR          cert directory: ca.crt + connector-<exclaveId>.key/.crt (required)
 *   LEASE_DIR          lease directory polled every POLL_MS; one *.json file per
 *                      exclave: {exclaveId, sessions: [{sessionId, token,
 *                      allowlist, allowedPorts}]} (required)
 *   POLL_MS            lease poll interval (default 500)
 *   DEBUG_HEX=1        log first 32 bytes of first DATA per stream (ciphertext proof)
 *   PAUSE_MAX_MS       backpressure pause escape hatch (default 15000)
 *   ALLOW_PRIVATE_TARGETS=1  test-only: allow dialing private/loopback IPs
 *                      (default deny; used by the e2e overlay for login.poc.test)
 */
import {
  CoerceNumber,
  IsIn,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Max,
  Min,
  Validator,
} from "@muzzle/validator";
import { startLeasePoller } from "./connector";

class ConnectorEnvDto extends Validator {
  @IsNotEmpty()
  @IsString()
  GW_HOST!: string;

  @Max(65535)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  GW_PORT!: number;

  @IsString()
  @IsOptional()
  GW_SERVERNAME?: string;

  @IsNotEmpty()
  @IsString()
  CERTS_DIR!: string;

  @IsNotEmpty()
  @IsString()
  LEASE_DIR!: string;

  @Max(60000)
  @Min(50)
  @IsInt()
  @CoerceNumber()
  @IsOptional()
  POLL_MS?: number;

  @IsIn(["0", "1"])
  @IsOptional()
  DEBUG_HEX?: string;

  @Max(600000)
  @Min(0)
  @IsInt()
  @CoerceNumber()
  @IsOptional()
  PAUSE_MAX_MS?: number;

  @IsIn(["0", "1"])
  @IsOptional()
  ALLOW_PRIVATE_TARGETS?: string;
}

const parsed = ConnectorEnvDto.validate(process.env);
if (!parsed.ok) {
  console.error(`invalid connector env: ${parsed.issues[0]?.message ?? "validation failed"}`);
  process.exit(1);
}
const env = parsed.value;

const log = (m: string) => console.log(`${new Date().toISOString()} ${m}`);

const { stop } = startLeasePoller({
  gwHost: env.GW_HOST,
  gwPort: env.GW_PORT,
  gwServername: env.GW_SERVERNAME,
  certsDir: env.CERTS_DIR,
  leaseDir: env.LEASE_DIR,
  pollMs: env.POLL_MS ?? 500,
  debugHex: env.DEBUG_HEX === "1",
  pauseMaxMs: env.PAUSE_MAX_MS,
  allowPrivateTargets: env.ALLOW_PRIVATE_TARGETS === "1",
  log,
});

const shutdown = () => {
  log("shutting down");
  stop();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
