/**
 * Exclave binary configuration. In production every value is embedded at
 * build time via `MUZZLE_EMBED_*` (see clients/basic/build.sh); the plain
 * env names remain as a fallback for local development and tests.
 */
export interface Config {
  baseUrl: string;
  /** Exclave mTLS TCP port (muzzle-tcp-v1). */
  tcpPort: number;
  /** Self-signed client certificate (PEM), embedded at build time. */
  clientCert: string;
  /** Private key (PEM) matching `clientCert`, embedded at build time. */
  clientKey: string;
  /** Server TLS certificate (PEM) pinned as the only trust anchor. */
  serverCert: string;
}

export interface ConfigInput {
  baseUrl?: string;
  tcpPort?: number;
  clientCert?: string;
  clientKey?: string;
  serverCert?: string;
}

export function getConfig(input: ConfigInput = {}): Config {
  const baseUrl = input.baseUrl ?? process.env.MUZZLE_EMBED_BASE_URL ?? process.env.BASE_URL;
  if (!baseUrl) throw new Error("BASE_URL is required");

  const tcpPortRaw =
    input.tcpPort ??
    Number(process.env.MUZZLE_EMBED_EXCLAVE_TCP_PORT ?? process.env.EXCLAVE_TCP_PORT ?? "8443");
  const tcpPort = Number.isInteger(tcpPortRaw) && tcpPortRaw > 0 ? tcpPortRaw : 8443;

  const clientCert =
    input.clientCert ?? process.env.MUZZLE_EMBED_CLIENT_CERT ?? process.env.CLIENT_CERT;
  const clientKey =
    input.clientKey ?? process.env.MUZZLE_EMBED_CLIENT_KEY ?? process.env.CLIENT_KEY;
  const serverCert =
    input.serverCert ?? process.env.MUZZLE_EMBED_SERVER_CERT ?? process.env.SERVER_CERT;

  if (!clientCert || !clientKey || !serverCert) {
    throw new Error(
      "Incomplete mTLS credentials: CLIENT_CERT, CLIENT_KEY and SERVER_CERT are all required",
    );
  }

  return { baseUrl, tcpPort, clientCert, clientKey, serverCert };
}
