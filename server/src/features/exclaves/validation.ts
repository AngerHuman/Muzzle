import {
  EXCLAVE_NAME_MAX_LENGTH,
  EXCLAVE_NAME_MIN_LENGTH,
  EXCLAVE_NAME_RE,
  MAX_PORT,
} from "@muzzle/protocol";
import { SHA256_HEX_LENGTH, SHA256_HEX_RE } from "@muzzle/protocol/wire-shapes";
import {
  CoerceNumber,
  IsEnum,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  Trim,
  Validator,
} from "@muzzle/validator";
import { invalid, parseDto } from "../../core/validation";
import { BUILD_TARGETS, type BuildTarget } from "./types";

export interface ValidatedBuildInput {
  name: string;
  baseUrl: string;
  target: BuildTarget;
}

const NAME_MESSAGE = `Name must be ${EXCLAVE_NAME_MIN_LENGTH}–${EXCLAVE_NAME_MAX_LENGTH} characters and use only letters, numbers, dashes or underscores.`;
const PORT_MESSAGE = `Port must be a whole number between 1 and ${MAX_PORT}.`;

class BuildInputDto extends Validator {
  @Matches(EXCLAVE_NAME_RE, NAME_MESSAGE)
  @Trim()
  name: string;

  @Max(MAX_PORT, PORT_MESSAGE)
  @Min(1, PORT_MESSAGE)
  @IsInt(PORT_MESSAGE)
  @CoerceNumber()
  port: number;

  @IsNotEmpty("Server URL is required.")
  @IsString("Server URL is required.")
  @Trim()
  baseUrl: string;

  @IsEnum(BUILD_TARGETS, "Choose a supported build target.")
  target: BuildTarget;
}

export function validateBuildInput(body: Record<string, unknown>): ValidatedBuildInput {
  const dto = parseDto(BuildInputDto, body);
  return {
    name: dto.name,
    baseUrl: normalizeBaseUrl(dto.baseUrl, dto.port),
    target: dto.target,
  };
}

const PINS_HASH_MESSAGE = `pinsHash must be a sha256 hex digest (${SHA256_HEX_LENGTH} chars)`;

/**
 * The rotation-status query (0.10.10 T9b): query-string validation goes
 * through @muzzle/validator like every other structured input (AGENTS.md) —
 * no handwritten regex checks in the route.
 */
export class RotationStatusQueryDto extends Validator {
  @Matches(SHA256_HEX_RE, PINS_HASH_MESSAGE)
  @IsString(PINS_HASH_MESSAGE)
  @IsOptional()
  pinsHash?: string;
}

export function normalizeBaseUrl(raw: string, port: number): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    invalid("Server URL must be a valid http(s) URL.");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    invalid("Server URL must use http or https.");
  }

  if (url.username || url.password) {
    invalid("Server URL must not include credentials.");
  }

  if ((url.pathname !== "" && url.pathname !== "/") || url.search || url.hash) {
    invalid("Server URL must not include a path, query or hash.");
  }

  url.port = String(port);
  return url.origin;
}
