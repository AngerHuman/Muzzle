import type { Config } from "../config";

export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

/** What `secrets.list` exposes: never a value, id or scope. */
export interface SecretSummary {
  key: string;
  modes: SecretModes;
}

export abstract class Api {
  abstract get(key: string): Promise<string>;

  abstract list(): Promise<SecretSummary[]>;

  abstract getForInject(
    key: string,
    envVar: string,
    command: string,
    args?: string[],
  ): Promise<string>;

  constructor(protected readonly config: Config) {}
}
