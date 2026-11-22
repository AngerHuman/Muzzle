import type { Config } from "../config";

export abstract class Api {
  abstract get(key: string): Promise<string | undefined>;

  abstract list(): Promise<string[]>;

  constructor(protected readonly config: Config) {}
}
