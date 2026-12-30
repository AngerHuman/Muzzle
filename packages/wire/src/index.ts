/**
 * `@muzzle/wire` — the pure v2 wire codec.
 *
 * No I/O, no Bun/Node imports, no timers, no connection state: this package
 * only turns typed messages into 10-byte-header frames and back, and enforces
 * the wire's structural limits.
 */

export * from "./close";
export * from "./codec";
export * from "./error-frame";
export * from "./errors";
export * from "./frame";
export * from "./header";
export * from "./json";
export * from "./messages/base";
export * from "./messages/constants";
export * from "./messages/control";
export * from "./messages/enrollment";
export * from "./messages/entry";
export * from "./messages/events";
export * from "./messages/fields";
export * from "./messages/handshake";
export * from "./messages/ops";
export * from "./messages/union";
export * from "./registry";
export * from "./version";
