export interface Config {
  baseUrl: string;
  token: string;
}

export function getConfig({
  baseUrl = process.env.BASE_URL,
  token = process.env.TOKEN,
} = {}): Config {
  if (!baseUrl) throw new Error("BASE_URL is required");
  if (!token) throw new Error("TOKEN is required");

  return {
    baseUrl,
    token,
  };
}
