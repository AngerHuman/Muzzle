/**
 * POC: standalone target container process (compose runs).
 * Serves the HTTPS login site used to validate the browser-worker egress path.
 *
 * Env (validated with a Validator DTO per AGENTS.md):
 *   TARGET_TLS_KEY / TARGET_TLS_CERT   PEM key/cert file paths (required,
 *                                      mounted from the state dir)
 *   HTTPS_PORT                         bind port (default 443), binds 0.0.0.0
 *   TARGET_PASSWORD                    login password (default "s3cret-poc-password")
 */
import {
  CoerceNumber,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Max,
  Min,
  Validator,
} from "../../packages/validator/src/index.ts";
import { DEFAULT_TARGET_PASSWORD, startTarget } from "./target.ts";

class TargetEnvDto extends Validator {
  @IsNotEmpty()
  @IsString()
  TARGET_TLS_KEY!: string;

  @IsNotEmpty()
  @IsString()
  TARGET_TLS_CERT!: string;

  @Max(65535)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  @IsOptional()
  HTTPS_PORT?: number;

  @IsString()
  @IsOptional()
  TARGET_PASSWORD?: string;
}

const parsed = TargetEnvDto.validate(process.env);
if (!parsed.ok) {
  console.error(`invalid target env: ${parsed.issues[0]?.message ?? "validation failed"}`);
  process.exit(1);
}
const env = parsed.value;

const log = (m: string) => console.log(`${new Date().toISOString()} ${m}`);

const target = await startTarget({
  httpsPort: env.HTTPS_PORT ?? 443,
  password: env.TARGET_PASSWORD ?? DEFAULT_TARGET_PASSWORD,
  tlsKeyPath: env.TARGET_TLS_KEY,
  tlsCertPath: env.TARGET_TLS_CERT,
  log,
});

const shutdown = async () => {
  log("shutting down");
  await target.stop();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
