import { readFile } from "node:fs/promises";
import { Vault } from ".";

export class MemoryVault extends Vault {
  private readonly store = new Map<string, string>();

  async init() {
    if (!this.config.vault.seedFilePath) return;
    const raw = await readFile(this.config.vault.seedFilePath, "utf-8");
    const parsed = JSON.parse(raw) as Record<string, string>;

    for (const [key, value] of Object.entries(parsed)) this.store.set(key, value);
  }

  async get(key: string): Promise<string | undefined> {
    return this.store.get(key);
  }

  async set(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  async list(): Promise<string[]> {
    return Array.from(this.store.keys());
  }
}
