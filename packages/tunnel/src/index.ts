// Kernel entrypoint: per-connection transport only, identical on both sides.
// The exclave session lives in `@muzzle/tunnel/exclave`, the hub listener in
// `@muzzle/tunnel/hub`.

// Hosts build messages and phase whitelists from the discriminant, so it is
// part of this package's surface: no direct @muzzle/wire import is needed.
export { MESSAGE_TYPE } from "@muzzle/wire";
export * from "./tunnel";
export * from "./types";
