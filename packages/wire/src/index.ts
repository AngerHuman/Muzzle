/**
 * `@muzzle/wire` — the pure v2 wire codec.
 *
 * No I/O, no Bun/Node imports, no timers, no connection state: this package
 * only turns typed messages into 16-byte-header frames and back, and enforces
 * the wire's structural limits.
 */

export * from "./close";
export * from "./codec";
export * from "./errors";
export * from "./frame";
export * from "./header";
export * from "./json";
export * from "./messages/constants";
export * from "./messages/control";
export * from "./messages/enrollment";
export * from "./messages/events";
export * from "./messages/handshake";
export * from "./messages/ops";
export * from "./messages/spec";
export * from "./messages/union";
export * from "./registry";
export * from "./seq";
export * from "./version";
