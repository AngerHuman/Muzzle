export function safeParse<T>(str?: string, log?: (msg: string) => void): T | undefined {
  if (!str) return;

  try {
    return JSON.parse(str);
  } catch {
    log?.(`Failed to parse: ${str.slice(0, 200)}`);
  }
}
