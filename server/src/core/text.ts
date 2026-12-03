/** Caps a diagnostic/error string at 400 chars with an ellipsis (health records, logs). */
export function truncate(text: string, max = 400): string {
  return text.length <= max ? text : `${text.slice(0, max)}…`;
}
