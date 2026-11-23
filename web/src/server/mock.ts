import {
  type BuildClientInput,
  type BuildTarget,
  type ClientRecord,
  isBuildTarget,
  type SecretRecord,
} from "../shared/types";

export class HttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "HttpError";
    this.status = status;
  }
}

const clients: ClientRecord[] = [
  {
    id: "cl_7f3a91c2",
    name: "hermes-anime",
    token: "ag_live_9f8a7b6c41d2e5a0",
    baseUrl: "http://192.168.1.100:8081",
    target: "bun-linux-x64",
    createdAt: "2026-11-21T18:42:00.000Z",
    status: "active",
    sizeBytes: 109_576_192,
    downloads: 3,
  },
  {
    id: "cl_b28e0d44",
    name: "claude-tg-bot",
    token: "ag_live_4c1e8d2a77f0b913",
    baseUrl: "https://muzzle.home.lab:8443",
    target: "bun-darwin-arm64",
    createdAt: "2026-11-16T09:15:00.000Z",
    status: "active",
    sizeBytes: 108_003_328,
    downloads: 1,
  },
  {
    id: "cl_19aa63f0",
    name: "cursor-tracker",
    token: "ag_live_2f9b0e6c14a8d372",
    baseUrl: "http://10.0.0.24:8081",
    target: "bun-darwin-x64",
    createdAt: "2026-11-08T21:03:00.000Z",
    status: "active",
    sizeBytes: 111_149_056,
    downloads: 2,
  },
  {
    id: "cl_a4c17b8e",
    name: "openclaw-lab",
    token: "ag_live_8d3c5a1f902be647",
    baseUrl: "http://10.0.0.42:8081",
    target: "bun-windows-x64",
    createdAt: "2026-10-27T13:30:00.000Z",
    status: "revoked",
    revokedAt: "2026-11-02T08:12:00.000Z",
    sizeBytes: 106_954_752,
    downloads: 0,
  },
];

const secrets: SecretRecord[] = [
  {
    id: "sec_01",
    key: "emby_key",
    maskedValue: "••••••••••••4f2a",
    modes: { plain: false, inject: false, rest: true },
    allowedDomains: ["192.168.1.50:8096"],
    allowedBins: [],
    updatedAt: "2026-11-20T16:20:00.000Z",
  },
  {
    id: "sec_02",
    key: "rutracker_cookie",
    maskedValue: "bb_session=••••••••",
    modes: { plain: false, inject: false, rest: true },
    allowedDomains: ["rutracker.org"],
    allowedBins: [],
    updatedAt: "2026-11-22T11:05:00.000Z",
  },
  {
    id: "sec_03",
    key: "qbit_pass",
    maskedValue: "••••••••••••",
    modes: { plain: false, inject: true, rest: false },
    allowedDomains: [],
    allowedBins: ["qbittorrent-nox"],
    updatedAt: "2026-11-19T08:47:00.000Z",
  },
  {
    id: "sec_04",
    key: "openai_api_key",
    maskedValue: "sk-proj-••••••••••••",
    modes: { plain: true, inject: false, rest: false },
    allowedDomains: [],
    allowedBins: [],
    updatedAt: "2026-11-18T14:31:00.000Z",
  },
  {
    id: "sec_05",
    key: "tmdb_token",
    maskedValue: "eyJhbGciOi••••",
    modes: { plain: false, inject: false, rest: true },
    allowedDomains: ["api.themoviedb.org"],
    allowedBins: [],
    updatedAt: "2026-11-14T19:02:00.000Z",
  },
  {
    id: "sec_06",
    key: "grafana_admin",
    maskedValue: "••••••••••",
    modes: { plain: false, inject: true, rest: true },
    allowedDomains: ["grafana.home.lab"],
    allowedBins: ["grafana-cli"],
    updatedAt: "2026-11-11T10:26:00.000Z",
  },
];

function randomHex(bytes: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

function normalizeBaseUrl(raw: string, port: number): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new HttpError(422, "Server URL must be a valid http(s) URL.");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new HttpError(422, "Server URL must use http or https.");
  }

  url.port = String(port);
  url.pathname = "";
  url.search = "";
  url.hash = "";
  return url.origin;
}

function validateInput(input: BuildClientInput): {
  name: string;
  baseUrl: string;
  target: BuildTarget;
} {
  const name = typeof input.name === "string" ? input.name.trim() : "";

  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/.test(name)) {
    throw new HttpError(
      422,
      "Name must be 2–32 characters and use only letters, numbers, dashes or underscores.",
    );
  }

  if (clients.some((client) => client.name.toLowerCase() === name.toLowerCase())) {
    throw new HttpError(409, `A client named “${name}” already exists.`);
  }

  const port = Number(input.port);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new HttpError(422, "Port must be a whole number between 1 and 65535.");
  }

  if (typeof input.baseUrl !== "string" || input.baseUrl.trim() === "") {
    throw new HttpError(422, "Server URL is required.");
  }

  if (typeof input.target !== "string" || !isBuildTarget(input.target)) {
    throw new HttpError(422, "Choose a supported build target.");
  }

  return {
    name,
    baseUrl: normalizeBaseUrl(input.baseUrl.trim(), port),
    target: input.target,
  };
}

export async function listClients(): Promise<ClientRecord[]> {
  await Bun.sleep(260);
  return structuredClone(clients);
}

export async function listSecrets(): Promise<SecretRecord[]> {
  await Bun.sleep(220);
  return structuredClone(secrets);
}

export async function createClient(input: BuildClientInput): Promise<ClientRecord> {
  const { name, baseUrl, target } = validateInput(input);
  const token = `ag_live_${randomHex(12)}`;
  const suffix = randomHex(3);

  // Simulate the time a compiled client takes to build.
  await Bun.sleep(1_200);

  const client: ClientRecord = {
    id: `cl_${suffix}`,
    name,
    token,
    baseUrl,
    target,
    createdAt: new Date().toISOString(),
    status: "active",
    sizeBytes: 104 * 1024 * 1024 + Math.floor(Math.random() * 7 * 1024 * 1024),
    downloads: 0,
  };

  clients.unshift(client);
  return structuredClone(client);
}

export function artifactFileName(client: ClientRecord): string {
  return `muzzle-${client.name}-${client.token.slice(-8)}.json`;
}

export function clientArtifact(client: ClientRecord): string {
  return JSON.stringify(
    {
      $schema: "https://muzzle.local/schemas/client-artifact/v0",
      mock: true,
      note: "Prototype artifact. The production build produces a compiled Bun binary with the token embedded.",
      client: {
        id: client.id,
        name: client.name,
        target: client.target,
        createdAt: client.createdAt,
      },
      runtime: {
        baseUrl: client.baseUrl,
        token: client.token,
        tokenEmbedded: true,
        transport: "mcp-jsonrpc-stdio",
      },
      secretsApi: {
        list: `${client.baseUrl}/_temp/secret`,
        get: `${client.baseUrl}/_temp/secret/:key`,
      },
      generatedAt: new Date().toISOString(),
    },
    null,
    2,
  );
}

export function findClient(id: string): ClientRecord | undefined {
  return clients.find((client) => client.id === id);
}

export async function getClientArtifact(
  id: string,
): Promise<{ client: ClientRecord; fileName: string; body: string }> {
  const client = findClient(id);
  if (!client) throw new HttpError(404, "Client not found.");

  if (client.status === "revoked") {
    throw new HttpError(410, "This client has been revoked and cannot be downloaded.");
  }

  client.downloads += 1;
  return {
    client: structuredClone(client),
    fileName: artifactFileName(client),
    body: clientArtifact(client),
  };
}
