import type {
  BuildClientInput,
  BuildClientResponse,
  ClientRecord,
  LoginResponse,
  SecretRecord,
  SessionUser,
} from "./shared/types";

export const UNAUTHORIZED_EVENT = "muzzle:unauthorized";

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export interface SessionResponse {
  authenticated: true;
  user: SessionUser;
  expiresAt: string;
}

async function errorMessage(response: Response): Promise<string> {
  try {
    const payload = (await response.json()) as { error?: unknown };
    if (typeof payload.error === "string" && payload.error.length > 0) return payload.error;
  } catch {
    // Fall through to the generic message.
  }

  return `Request failed with status ${response.status}.`;
}

function notifyUnauthorized(response: Response) {
  if (response.status === 401) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
}

async function request<T>(
  path: string,
  init?: RequestInit,
  options?: { allowUnauthorized?: boolean },
): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }

  const response = await fetch(path, {
    ...init,
    headers,
    credentials: "same-origin",
    cache: "no-store",
  });

  if (!options?.allowUnauthorized) notifyUnauthorized(response);

  if (!response.ok) {
    throw new ApiError(await errorMessage(response), response.status);
  }

  return (await response.json()) as T;
}

export async function fetchSession(): Promise<SessionResponse | null> {
  const response = await fetch("/api/auth/session", {
    credentials: "same-origin",
    cache: "no-store",
  });

  if (response.status === 401) return null;
  if (!response.ok) {
    throw new ApiError(await errorMessage(response), response.status);
  }

  return (await response.json()) as SessionResponse;
}

export function login(password: string): Promise<LoginResponse> {
  return request<LoginResponse>(
    "/api/auth/login",
    {
      method: "POST",
      body: JSON.stringify({ password }),
    },
    { allowUnauthorized: true },
  );
}

export function logout(): Promise<{ ok: true }> {
  return request<{ ok: true }>("/api/auth/logout", { method: "POST" });
}

export function listClients(): Promise<ClientRecord[]> {
  return request<ClientRecord[]>("/api/clients");
}

export function listSecrets(): Promise<SecretRecord[]> {
  return request<SecretRecord[]>("/api/secrets");
}

export function buildClient(input: BuildClientInput): Promise<BuildClientResponse> {
  return request<BuildClientResponse>("/api/clients/build", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function downloadClientArtifact(id: string): Promise<string> {
  const response = await fetch(`/api/clients/${encodeURIComponent(id)}/download`, {
    credentials: "same-origin",
    cache: "no-store",
  });

  notifyUnauthorized(response);

  if (!response.ok) {
    throw new ApiError(await errorMessage(response), response.status);
  }

  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") ?? "";
  const fileName = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? "muzzle-client.json";
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = fileName;
  document.body.append(link);
  link.click();
  link.remove();

  window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
  return fileName;
}
