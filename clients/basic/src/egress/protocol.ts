/**
 * Exclave side of the per-stream TLS egress wire (navigator/src/egress-protocol.ts
 * is the mirror). The exclave dials OUT to the navigator ingress, presents
 * HELLO, waits for READY, then serves exactly one OPEN per connection: the
 * policy dialer re-checks allowlist/port, resolves ALL A/AAAA answers, denies
 * any non-public answer, dials only the validated IP, answers OK/ERR, and
 * pipes raw bytes with native TCP backpressure and half-close.
 *
 *   exclave → navigator : HELLO {v,sessionId,exclaveId,token,grantExpiresAt,hubBootId}\n
 *   navigator → exclave : READY\n | ERR <code>\n
 *   navigator → exclave : OPEN {host,port}\n
 *   exclave → navigator : OK\n | ERR <code>\n       (then raw bytes both ways)
 *
 * AGENTS.md note: the line framing itself is low-level wire framing
 * (documented exception); the OPEN JSON message is validated with a
 * @muzzle/validator DTO below before use.
 */

import { MAX_EGRESS_CONTROL_LINE } from "@muzzle/protocol/egress-policy";
import { IsInt, IsString, Max, MaxLength, Min, MinLength, Validator } from "@muzzle/validator";

export class EgressOpenDto extends Validator {
  @MaxLength(253)
  @MinLength(1)
  @IsString()
  host: string;

  @Max(65535)
  @Min(1)
  @IsInt()
  port: number;
}

export interface EgressOpenMessage {
  host: string;
  port: number;
}

/** Parse + DTO-validate an OPEN line payload. Returns null on any invalid shape. */
export function parseEgressOpen(line: string): EgressOpenMessage | null {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return null;
  }
  const result = EgressOpenDto.validate(raw);
  if (!result.ok) return null;
  return result.value as EgressOpenMessage;
}

/**
 * Incremental newline splitter for control lines.
 *
 * Handwritten byte-cursor framing (AGENTS.md documented exception): low-level
 * wire framing, not DTO-shaped input. Caps the buffered line at
 * MAX_EGRESS_CONTROL_LINE and fails closed by returning null on overflow.
 */
export class LineReader {
  private buf = Buffer.alloc(0);

  /** Push a chunk; returns complete lines (without "\n"). Null on overflow. */
  push(chunk: Buffer): string[] | null {
    this.buf = Buffer.concat([this.buf, chunk]);
    if (this.buf.length > MAX_EGRESS_CONTROL_LINE) return null;
    const lines: string[] = [];
    for (;;) {
      const idx = this.buf.indexOf(0x0a);
      if (idx === -1) break;
      lines.push(this.buf.subarray(0, idx).toString("utf8"));
      this.buf = this.buf.subarray(idx + 1);
    }
    return lines;
  }

  /** Bytes buffered but not yet terminated by "\n" (data-phase leftover). */
  get pending(): Buffer {
    return this.buf;
  }
}
