import { Api } from ".";

const PENDING_MESSAGE = "Secrets protocol over WS is not implemented yet";

/**
 * Placeholder API until the secrets protocol over the enclave WS session
 * lands: every tool call surfaces a clear error instead of hitting the
 * removed `/_temp/secret*` endpoints. `initialize` and `tools/list` keep
 * working regardless of the session state.
 */
export class PendingApi extends Api {
  async get(): Promise<string | undefined> {
    throw new Error(PENDING_MESSAGE);
  }

  async list(): Promise<string[]> {
    throw new Error(PENDING_MESSAGE);
  }
}
