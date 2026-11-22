import { Api } from ".";

export class HttpApi extends Api {
  async get(key: string) {
    const response = await fetch(`${this.config.baseUrl}/plain?key=${key}`, {
      method: "GET",
      headers: {
        "Content-Type": "application/json",
      },
    });

    return response.json() as Promise<string | undefined>;
  }

  async list() {
    const response = await fetch(`${this.config.baseUrl}/list`, {
      method: "GET",
      headers: {
        "Content-Type": "application/json",
      },
    });

    return response.json() as Promise<string[]>;
  }
}
