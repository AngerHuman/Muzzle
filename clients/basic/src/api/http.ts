import { Api } from ".";

export class HttpApi extends Api {
  private get headers() {
    return {
      "Content-Type": "application/json",
      Authorization: `Bearer ${this.config.token}`,
    };
  }

  private async request<T>(url: string): Promise<T> {
    const response = await fetch(url, {
      method: "GET",
      headers: this.headers,
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}: ${await response.text()}`);
    }

    return response.json() as Promise<T>;
  }

  async get(key: string) {
    return this.request<string | undefined>(`${this.config.baseUrl}/plain?key=${key}`);
  }

  async list() {
    return this.request<string[]>(`${this.config.baseUrl}/list`);
  }
}
