import { invalid, isNonEmptyString } from "../../core/validation";
import { type BuildTarget, isBuildTarget } from "./types";

export interface ValidatedBuildInput {
  name: string;
  baseUrl: string;
  target: BuildTarget;
}

const NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/;

export function validateBuildInput(body: Record<string, unknown>): ValidatedBuildInput {
  const name = typeof body.name === "string" ? body.name.trim() : "";

  if (!NAME_RE.test(name)) {
    invalid("Name must be 2–32 characters and use only letters, numbers, dashes or underscores.");
  }

  const port = Number(body.port);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    invalid("Port must be a whole number between 1 and 65535.");
  }

  if (!isNonEmptyString(body.baseUrl)) {
    invalid("Server URL is required.");
  }

  if (!isBuildTarget(body.target)) {
    invalid("Choose a supported build target.");
  }

  return {
    name,
    baseUrl: normalizeBaseUrl(body.baseUrl.trim(), port),
    target: body.target,
  };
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
