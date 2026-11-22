import type { Config } from "../config";

export abstract class Vault {
  abstract init(): Promise<void>;

  abstract get(key: string): Promise<string | undefined>;
  abstract set(key: string, value: string): Promise<void>;
  abstract delete(key: string): Promise<void>;
  abstract list(): Promise<string[]>;

  constructor(protected readonly config: Config) {}

  public async has(key: string): Promise<boolean> {
    const value = await this.get(key);
    return value !== undefined;
  }

  public async getOrThrow(key: string): Promise<string> {
    const value = await this.get(key);
    if (value === undefined) {
      throw new Error(`Key ${key} not found`);
    }
    return value;
  }
}
