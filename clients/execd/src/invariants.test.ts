import { describe, expect, test } from "bun:test";
import {
  assertNotInterpreter,
  assertSafeEnv,
  FORBIDDEN_ENV_KEYS,
  INTERPRETER_DENYLIST,
  InvariantError,
  isForbiddenEnvKey,
  isInterpreterBasename,
} from "./invariants";

/**
 * The invariants are the only command-shape rules left after the policy file
 * went away, and they are documented as a sanity guard rather than a security
 * boundary (see the module comment). These tests pin the *guard* — the
 * denylist membership and the forbidden env keys — not a security
 * property: `busybox sh` and friends are expected to pass.
 */

describe("the interpreter denylist", () => {
  test("covers shells, interpreters, privilege wrappers and context movers", () => {
    for (const name of [
      "sh",
      "bash",
      "dash",
      "zsh",
      "ksh",
      "fish",
      "python3",
      "perl",
      "ruby",
      "node",
      "bun",
      "deno",
      "env",
      "sudo",
      "su",
      "doas",
      "chroot",
      "nsenter",
      "unshare",
    ]) {
      expect(INTERPRETER_DENYLIST.has(name), name).toBe(true);
      expect(isInterpreterBasename(name), name).toBe(true);
    }
  });

  test("matches case-insensitively but not by substring", () => {
    expect(isInterpreterBasename("BASH")).toBe(true);
    expect(isInterpreterBasename("Dash")).toBe(true);
    // Only the basename is compared, so a normal command keeps working.
    expect(isInterpreterBasename("git")).toBe(false);
    expect(isInterpreterBasename("busybox")).toBe(false);
  });

  test("0.10.4 T12: versioned interpreters do not bypass the denylist after realpathSync", () => {
    // Regression: the resolved binary keeps its versioned name, and the old
    // exact-match check let python3.12 / node20 through.
    for (const name of [
      "python3.12",
      "python3.11",
      "python2.7",
      "node20",
      "nodejs18",
      "perl5.36",
      "ruby3.1",
      "bash5",
      "dash0.5",
    ]) {
      expect(isInterpreterBasename(name), name).toBe(true);
    }
    // Ordinary versioned binaries whose stem is NOT denied keep working.
    for (const name of ["git2", "curl8", "openssl3", "vim9", "sum"]) {
      expect(isInterpreterBasename(name), name).toBe(false);
    }
    expect(() => assertNotInterpreter("/usr/bin/python3.12")).toThrow(InvariantError);
    expect(() => assertNotInterpreter("/usr/bin/git")).not.toThrow();
  });

  test("assertNotInterpreter refuses a shell and accepts an ordinary binary", () => {
    expect(() => assertNotInterpreter("/bin/bash")).toThrow(InvariantError);
    expect(() => assertNotInterpreter("/usr/bin/uname")).not.toThrow();
  });

  test("the refusal message says it is a sanity guard, not a boundary", () => {
    try {
      assertNotInterpreter("/bin/sh");
      expect.unreachable("a shell must be refused");
    } catch (error) {
      expect(error).toBeInstanceOf(InvariantError);
      expect((error as Error).message).toContain("denylist");
      expect((error as Error).message).toContain("not a security boundary");
    }
  });
});

describe("the environment guard", () => {
  test("names the re-executing keys", () => {
    expect([...FORBIDDEN_ENV_KEYS].sort()).toEqual([
      "BASH_ENV",
      "ENV",
      "GCONV_PATH",
      "LOCPATH",
      "PYTHONHOME",
      "PYTHONPATH",
    ]);
    expect(isForbiddenEnvKey("LD_PRELOAD")).toBe(true);
    expect(isForbiddenEnvKey("LD_LIBRARY_PATH")).toBe(true);
    expect(isForbiddenEnvKey("GIT_TRACE")).toBe(false);
  });

  test("assertSafeEnv accepts the fixed three-key env", () => {
    const env = { PATH: "/usr/sbin:/usr/bin:/sbin:/bin", HOME: "/root", LANG: "C.UTF-8" };
    expect(() => assertSafeEnv(env)).not.toThrow();
  });

  test("assertSafeEnv refuses a steerable key", () => {
    for (const key of ["LD_PRELOAD", "BASH_ENV", "PYTHONPATH", "LOCPATH"]) {
      const env: Record<string, string> = { GIT_TRACE: "1" };
      env[key] = "/tmp/x";
      expect(() => assertSafeEnv(env), key).toThrow(InvariantError);
    }
  });
});
