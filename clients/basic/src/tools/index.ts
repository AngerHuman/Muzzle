import type { Api } from "../api";

export abstract class Tool {
  abstract name: string;
  abstract description: string;

  abstract inputSchema: object;

  // TODO: add a validation based on inputSchema
  abstract execute(input: unknown): Promise<unknown>;

  constructor(protected readonly api: Api) {}

  toJSON() {
    return {
      name: this.name,
      description: this.description,
      inputSchema: this.inputSchema,
    };
  }
}
