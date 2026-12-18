/**
 * The UDS wire refusal messages two modules must answer identically: the
 * server's op-param DTOs and the runner's prepare DTOs both refuse a
 * wrong-shaped `args`/`cwd` with these exact strings, and the wire contract
 * pins them. The `command` messages intentionally stay separate — the server
 * boundary and the executor ask different questions of the same field.
 */

/** "`args` must be an array of strings." — shared by server.ts and runner.ts. */
export const ARGS_SHAPE_MESSAGE = "`args` must be an array of strings.";

/** "`cwd` must be a string." — shared by server.ts and runner.ts. */
export const CWD_SHAPE_MESSAGE = "`cwd` must be a string.";
