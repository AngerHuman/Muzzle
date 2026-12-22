/**
 * Navigator side of the per-stream TLS egress wire (HELLO/READY/OPEN/OK|ERR
 * + raw pipe). One outbound TLS connection per browser TCP stream, initiated
 * by the exclave host (NAT-friendly); the navigator ingress accepts it,
 * authenticates the HELLO against the session the Hub registered over the
 * control API, and parks the connection in that session's READY pool until
 * the loopback CONNECT proxy claims it for one browser stream.
 *
 * Control plane is newline-delimited JSON on the same connection, before raw
 * bytes flow:
 *
 *   exclave → navigator : HELLO {v,sessionId,exclaveId,token,grantExpiresAt,hubBootId}\n
 *   navigator → exclave : READY\n | ERR <code>\n   (then close on ERR)
 *   navigator → exclave : OPEN {host,port}\n
 *   exclave → navigator : OK\n | ERR <code>\n       (then raw bytes both ways)
 *
 * After OK the connection is a plain byte pipe with native TCP backpressure
 * and half-close — no custom framing on the data path.
 *
 * AGENTS.md note: the line framing itself is low-level wire framing
 * (documented exception); every JSON control message is validated with a
 * @muzzle/validator DTO below before use.
 */

import { EGRESS_PROTOCOL_VERSION, MAX_EGRESS_CONTROL_LINE } from "@muzzle/protocol/egress-policy";
import { IsInt, IsString, Matches, Max, Min, Validator } from "@muzzle/validator";

/** Session/exclave id shape (matches the control-API SessionPathDto). */
const ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
/** Per-session 256-bit token, hex-encoded (32 bytes). */
const TOKEN_RE = /^[0-9a-f]{64}$/;
/** Hub boot id: randomUUID() per Hub process. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class EgressHelloDto extends Validator {
  @Max(EGRESS_PROTOCOL_VERSION)
  @Min(EGRESS_PROTOCOL_VERSION)
  @IsInt()
  v: number;

  @Matches(ID_RE)
  @IsString()
  sessionId: string;

  @Matches(ID_RE)
  @IsString()
  exclaveId: string;

  @Matches(TOKEN_RE)
  @IsString()
  token: string;

  @Min(0)
  @IsInt()
  grantExpiresAt: number;

  @Matches(UUID_RE)
  @IsString()
  hubBootId: string;
}

export interface EgressHelloMessage {
  v: number;
  sessionId: string;
  exclaveId: string;
  token: string;
  grantExpiresAt: number;
  hubBootId: string;
}

/** Parse + DTO-validate a HELLO line. Returns null on any invalid shape. */
export function parseEgressHello(line: string): EgressHelloMessage | null {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return null;
  }
  const result = EgressHelloDto.validate(raw);
  if (!result.ok) return null;
  return result.value as EgressHelloMessage;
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
