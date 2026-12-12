import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type LoadedPolicy, loadSudoPolicy, type SudoProfile, selectProfile } from "./policy";

/**
 * The policy loader and matcher. As in `config.test.ts`, the valid loads pass
 * `enforcePermissions: false` (the test user cannot produce root-owned
 * files); the permission rule is tested through a world-writable file, whose
 * mode check fails under any uid.
 *
 * Fixed behaviour decisions (see the Phase 2 plan §2.3): a denied interpreter
 * kills the WHOLE file (deny-all with an error), not just its profile — one
 * file, one verdict, no guessing which profile the operator meant to keep.
 */

const dirs: string[] = [];
const NO_PERMISSIONS = { enforcePermissions: false };

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-policy-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Writes one policy file (pretty JSON or raw text) with a pinned mode. */
function writePolicy(value: unknown, mode = 0o644): string {
  const file = join(makeDir(), "sudo-policy.json");
  writeFileSync(file, JSON.stringify(value, null, 2));
  chmodSync(file, mode);
  return file;
}

function load(file: string): LoadedPolicy {
  return loadSudoPolicy(file, NO_PERMISSIONS);
}

function validProfile(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    name: "systemctl-app",
    execPath: "/usr/bin/systemctl",
    argv: [
      { enum: ["status", "restart", "reload"] },
      { literal: "--" },
      { enum: ["my-app.service", "nginx.service"] },
    ],
    allowedCwd: ["/"],
    runAsUid: 0,
    runAsGid: 0,
    env: { SYSTEMD_PAGER: "" },
    maxTimeoutMs: 30_000,
    maxOutputBytes: 262_144,
    ...overrides,
  };
}

function validPolicy(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    allowedExclaves: ["ex_a1b2c3d4"],
    profiles: [validProfile()],
    ...overrides,
  };
}

describe("loadSudoPolicy", () => {
  test("loads a healthy policy: 64-hex hash of the exact bytes, no error", () => {
    const file = writePolicy(validPolicy());
    const policy = load(file);
    expect(policy.error).toBeNull();
    expect(policy.policyHash).toMatch(/^[0-9a-f]{64}$/);
    // The hash covers the raw file bytes, not a re-serialisation of them.
    expect(policy.policyHash).toBe(createHash("sha256").update(readFileSync(file)).digest("hex"));
    expect(policy.allowedExclaves).toEqual(["ex_a1b2c3d4"]);
    expect(policy.profiles).toHaveLength(1);
    // Deterministic: the same bytes hash the same.
    expect(load(file).policyHash).toBe(policy.policyHash);
  });

  test("never throws: missing, broken, non-object and v: 2 deny with an error", () => {
    const dir = makeDir();
    const cases = [
      join(dir, "absent.json"),
      join(dir, "broken.json"),
      writePolicy([]),
      writePolicy("plain string"),
      writePolicy(validPolicy({ v: 2 })),
    ];
    writeFileSync(join(dir, "broken.json"), "{ nope");
    for (const file of cases) {
      const policy = load(file);
      expect(policy.error).not.toBeNull();
      expect(policy.policyHash).toBeNull();
      expect(policy.allowedExclaves).toEqual([]);
      expect(policy.profiles).toEqual([]);
    }
  });

  test("bad permissions deny the whole file, without enforcement it loads", () => {
    const file = writePolicy(validPolicy(), 0o666);
    const denied = loadSudoPolicy(file); // the default enforces the rule
    expect(denied.error).not.toBeNull();
    expect(denied.policyHash).toBeNull();
    expect(denied.profiles).toEqual([]);
    expect(load(file).error).toBeNull();
  });

  test("a symlinked file denies the whole file (O_NOFOLLOW, F09)", () => {
    const dir = makeDir();
    const target = writePolicy(validPolicy());
    const link = join(dir, "sudo-policy-link.json");
    symlinkSync(target, link);
    const policy = load(link);
    expect(policy.error).toContain("symlink");
    expect(policy.policyHash).toBeNull();
    expect(policy.allowedExclaves).toEqual([]);
    expect(policy.profiles).toEqual([]);
  });

  test("profiles: [] is a healthy deny-all, not an error", () => {
    const policy = load(writePolicy(validPolicy({ profiles: [] })));
    expect(policy.error).toBeNull();
    expect(policy.policyHash).toMatch(/^[0-9a-f]{64}$/);
    expect(policy.profiles).toEqual([]);
    expect(
      selectProfile(policy, { execPath: "/usr/bin/systemctl", argv: ["status"], cwd: "/" }),
    ).toBeNull();
  });

  test("allowedExclaves: [] and absent both mean deny-all", () => {
    const empty = load(writePolicy(validPolicy({ allowedExclaves: [] })));
    expect(empty.error).toBeNull();
    expect(empty.allowedExclaves).toEqual([]);

    // `undefined` overrides disappear through JSON.stringify: the field absent.
    const absent = load(writePolicy(validPolicy({ allowedExclaves: undefined })));
    expect(absent.error).toBeNull();
    expect(absent.allowedExclaves).toEqual([]);
  });

  test("rejects schema violations as whole-file deny-all", () => {
    const cases: Array<Record<string, unknown>> = [
      validPolicy({ profiles: [validProfile({ name: "bad name" })] }), // name alphabet
      validPolicy({ profiles: [validProfile({ name: undefined })] }), // name missing
      validPolicy({ profiles: [validProfile({ execPath: "usr/bin/systemctl" })] }), // relative
      validPolicy({ profiles: [validProfile({ execPath: "/usr/../bin/systemctl" })] }), // ".."
      validPolicy({ profiles: [validProfile({ execPath: `/${"a".repeat(1024)}` })] }), // too long
      validPolicy({ profiles: [validProfile({ argv: [{ literal: "a", regex: "^b$" }] })] }),
      validPolicy({ profiles: [validProfile({ argv: [{ regex: "status$" }] })] }), // no "^"
      validPolicy({ profiles: [validProfile({ argv: [{ regex: "^status" }] })] }), // no "$"
      validPolicy({ profiles: [validProfile({ argv: [{ regex: "^($" }] })] }), // does not end with "$"
      validPolicy({ profiles: [validProfile({ argv: [{ regex: "^(a$" }] })] }), // unclosed group
      validPolicy({ profiles: [validProfile({ argv: [{ enum: [] }] })] }), // empty enum
      validPolicy({ profiles: [validProfile({ argv: [{ enum: ["ok", 42] }] })] }),
      validPolicy({
        profiles: [validProfile({ argv: [{ literal: `a${"\0"}b` }] })], // NUL in a literal
      }),
      validPolicy({ profiles: [validProfile({ argv: "status" })] }), // argv not an array
      validPolicy({ profiles: [validProfile({ argv: undefined })] }),
      validPolicy({
        profiles: [validProfile({ argv: [{ literal: "--" }], rest: { regex: "a$", maxItems: 2 } })],
      }), // unanchored rest
      validPolicy({
        profiles: [
          validProfile({ argv: [{ literal: "--" }], rest: { regex: "^a$", maxItems: 0 } }),
        ],
      }),
      validPolicy({
        profiles: [validProfile({ argv: [{ literal: "--" }], rest: { regex: "^a$" } })],
      }), // maxItems missing
      validPolicy({ profiles: [validProfile({ allowedCwd: [] })] }),
      validPolicy({ profiles: [validProfile({ allowedCwd: ["relative"] })] }),
      validPolicy({ profiles: [validProfile({ allowedCwd: "/" })] }), // not an array
      validPolicy({ profiles: [validProfile({ runAsUid: -1 })] }),
      validPolicy({ profiles: [validProfile({ runAsGid: 1.5 })] }),
      validPolicy({ profiles: [validProfile({ env: { LD_PRELOAD: "/x" } })] }),
      validPolicy({ profiles: [validProfile({ env: { BASH_ENV: "/x" } })] }),
      validPolicy({ profiles: [validProfile({ env: { ENV: "/x" } })] }),
      validPolicy({ profiles: [validProfile({ env: { PYTHONPATH: "/x" } })] }),
      validPolicy({ profiles: [validProfile({ env: { PYTHONHOME: "/x" } })] }),
      // Runner-owned variables: a profile must not re-point lookup or home.
      validPolicy({ profiles: [validProfile({ allowedCwd: ["/../etc"] })] }),
      validPolicy({ profiles: [validProfile({ env: { PATH: "/tmp" } })] }),
      validPolicy({ profiles: [validProfile({ env: { HOME: "/tmp" } })] }),
      validPolicy({ profiles: [validProfile({ env: { LANG: "x" } })] }),
      validPolicy({ profiles: [validProfile({ env: { lowercase: "x" } })] }),
      validPolicy({ profiles: [validProfile({ env: { X: "y".repeat(4097) } })] }),
      validPolicy({ profiles: [validProfile({ env: { X: 42 } })] }),
      validPolicy({ profiles: [validProfile({ env: undefined })] }), // required
      validPolicy({ profiles: [validProfile({ maxTimeoutMs: 500 })] }),
      validPolicy({ profiles: [validProfile({ maxTimeoutMs: 600_001 })] }),
      validPolicy({ profiles: [validProfile({ maxOutputBytes: 512 })] }),
      validPolicy({ profiles: [validProfile({ maxOutputBytes: 2_097_152 })] }),
      // Two profiles sharing one name.
      { v: 1, profiles: [validProfile(), validProfile()] },
      // Duplicate exclaves / empty exclave id.
      validPolicy({ allowedExclaves: ["ex_a", "ex_a"] }),
      validPolicy({ allowedExclaves: [""] }),
    ];
    for (const [index, value] of cases.entries()) {
      const policy = load(writePolicy(value));
      expect(policy.error, `case ${index}`).not.toBeNull();
      expect(policy.profiles, `case ${index}`).toEqual([]);
    }
  });

  test("argv: [] alone is healthy — a profile may take no arguments", () => {
    // (The case above rejects `argv: []` only when combined with an unanchored
    // rest; here the same profile loads.)
    const policy = load(
      writePolicy(validPolicy({ profiles: [validProfile({ argv: [], rest: undefined })] })),
    );
    expect(policy.error).toBeNull();
    expect(policy.profiles).toHaveLength(1);
    expect(
      selectProfile(policy, { execPath: "/usr/bin/systemctl", argv: [], cwd: "/" })?.name,
    ).toBe("systemctl-app");
    expect(
      selectProfile(policy, { execPath: "/usr/bin/systemctl", argv: ["extra"], cwd: "/" }),
    ).toBeNull();
  });

  test('allowedCwd absent defaults to ["/"]', () => {
    const profile = validProfile();
    delete profile.allowedCwd;
    const policy = load(writePolicy(validPolicy({ profiles: [profile] })));
    expect(policy.error).toBeNull();
    expect(policy.profiles[0]?.allowedCwd).toEqual(["/"]);
  });

  test("the interpreter denylist kills the whole file", () => {
    const bash = load(
      writePolicy(validPolicy({ profiles: [validProfile({ execPath: "/bin/bash" })] })),
    );
    expect(bash.error).not.toBeNull();
    expect(bash.profiles).toEqual([]);

    const python = load(
      writePolicy(validPolicy({ profiles: [validProfile({ execPath: "/usr/bin/python3" })] })),
    );
    expect(python.error).not.toBeNull();

    // Case-insensitive, and one denied interpreter sinks the healthy profiles
    // next to it: one file, one verdict.
    const mixed = load(
      writePolicy({
        v: 1,
        profiles: [
          validProfile(),
          validProfile({ name: "shell", execPath: "/bin/BASH", argv: [{ literal: "-c" }] }),
        ],
      }),
    );
    expect(mixed.error).not.toBeNull();
    expect(mixed.profiles).toEqual([]);
  });

  test("allowUnsafeInterpreter: true lifts the denylist for one profile", () => {
    const policy = load(
      writePolicy(
        validPolicy({
          profiles: [validProfile({ execPath: "/bin/bash", allowUnsafeInterpreter: true })],
        }),
      ),
    );
    expect(policy.error).toBeNull();
    expect(policy.profiles).toHaveLength(1);
    expect(policy.profiles[0]?.execPath).toBe("/bin/bash");
  });

  test("allowUnsafeInterpreter must be a boolean when present", () => {
    const policy = load(
      writePolicy(validPolicy({ profiles: [validProfile({ allowUnsafeInterpreter: "yes" })] })),
    );
    expect(policy.error).not.toBeNull();
  });
});

describe("selectProfile", () => {
  /** Two profiles: `git` (two rules, cwd-restricted) and `apt-install` (rest). */
  function twoProfilePolicy(): LoadedPolicy {
    return load(
      writePolicy({
        v: 1,
        profiles: [
          {
            name: "git",
            execPath: "/usr/bin/git",
            argv: [{ enum: ["status", "log"] }],
            allowedCwd: ["/repo"],
            runAsUid: 0,
            runAsGid: 0,
            env: {},
            maxTimeoutMs: 60_000,
            maxOutputBytes: 262_144,
          },
          {
            name: "apt-install",
            execPath: "/usr/bin/apt-get",
            argv: [{ literal: "install" }],
            rest: { regex: "^[a-z0-9][a-z0-9.+-]*$", maxItems: 3 },
            allowedCwd: ["/"],
            runAsUid: 0,
            runAsGid: 0,
            env: {},
            maxTimeoutMs: 120_000,
            maxOutputBytes: 262_144,
          },
        ],
      }),
    );
  }

  test("rest rejects a leading-dash tail unless the profile opts in", () => {
    const strict = load(
      writePolicy({
        v: 1,
        allowedExclaves: ["ex"],
        profiles: [
          validProfile({
            name: "apt",
            execPath: "/usr/bin/apt-get",
            argv: [{ literal: "install" }],
            rest: { regex: "^.*$", maxItems: 4 },
          }),
        ],
      }),
    );
    expect(
      selectProfile(strict, {
        execPath: "/usr/bin/apt-get",
        argv: ["install", "-o", "APT::Update::Pre-Invoke=/bin/sh"],
        cwd: "/",
      }),
    ).toBeNull();

    const permissive = load(
      writePolicy({
        v: 1,
        allowedExclaves: ["ex"],
        profiles: [
          validProfile({
            name: "apt",
            execPath: "/usr/bin/apt-get",
            argv: [{ literal: "install" }],
            rest: { regex: "^.*$", maxItems: 4, allowLeadingDash: true },
          }),
        ],
      }),
    );
    expect(
      selectProfile(permissive, {
        execPath: "/usr/bin/apt-get",
        argv: ["install", "-o", "x"],
        cwd: "/",
      }),
    ).not.toBeNull();
  });

  test("matches literal, enum and regex rules (regex = full match)", () => {
    const policy = load(
      writePolicy({
        v: 1,
        profiles: [
          {
            name: "rules",
            execPath: "/usr/bin/tool",
            argv: [
              { literal: "--verbose" },
              { enum: ["status", "restart"] },
              { regex: "^[a-z0-9-]+\\.service$" },
            ],
            allowedCwd: ["/"],
            runAsUid: 0,
            runAsGid: 0,
            env: {},
            maxTimeoutMs: 60_000,
            maxOutputBytes: 262_144,
          },
        ],
      }),
    );
    const base = { execPath: "/usr/bin/tool", cwd: "/" };
    const matched = selectProfile(policy, {
      ...base,
      argv: ["--verbose", "status", "nginx.service"],
    });
    expect(matched?.name).toBe("rules");
    // The returned profile is the loaded object itself — no defensive copy.
    expect(matched === policy.profiles[0]).toBe(true);
    // The regex is anchored, so a trailing fragment does not match.
    expect(
      selectProfile(policy, { ...base, argv: ["--verbose", "status", "nginx.service.bak"] }),
    ).toBeNull();
    expect(
      selectProfile(policy, { ...base, argv: ["--verbose", "stop", "nginx.service"] }),
    ).toBeNull();
    expect(
      selectProfile(policy, { ...base, argv: ["--quiet", "status", "nginx.service"] }),
    ).toBeNull();
  });

  test("execPath, argv length and cwd mismatches return null", () => {
    const policy = twoProfilePolicy();
    // Unknown execPath.
    expect(
      selectProfile(policy, { execPath: "/usr/bin/git2", argv: ["status"], cwd: "/repo" }),
    ).toBeNull();
    // Extra arguments without a `rest` rule: no wildcard tail.
    expect(
      selectProfile(policy, {
        execPath: "/usr/bin/git",
        argv: ["status", "--porcelain"],
        cwd: "/repo",
      }),
    ).toBeNull();
    // Missing argument for a positional rule.
    const twoRules = load(
      writePolicy({
        v: 1,
        profiles: [
          {
            name: "strict",
            execPath: "/usr/bin/strict",
            argv: [{ literal: "a" }, { literal: "b" }],
            allowedCwd: ["/"],
            runAsUid: 0,
            runAsGid: 0,
            env: {},
            maxTimeoutMs: 60_000,
            maxOutputBytes: 262_144,
          },
        ],
      }),
    );
    expect(
      selectProfile(twoRules, { execPath: "/usr/bin/strict", argv: ["a"], cwd: "/" }),
    ).toBeNull();
    expect(
      selectProfile(twoRules, { execPath: "/usr/bin/strict", argv: ["a", "b"], cwd: "/" })?.name,
    ).toBe("strict");
    // cwd outside allowedCwd.
    expect(
      selectProfile(policy, { execPath: "/usr/bin/git", argv: ["status"], cwd: "/elsewhere" }),
    ).toBeNull();
  });

  test("rest matches the tail fully and within maxItems", () => {
    const policy = twoProfilePolicy();
    const apt = (argv: string[]) =>
      selectProfile(policy, { execPath: "/usr/bin/apt-get", argv, cwd: "/" });
    expect(apt(["install", "nginx", "curl"])?.name).toBe("apt-install");
    // An empty tail is within the cap (0 <= maxItems).
    expect(apt(["install"])?.name).toBe("apt-install");
    // More items than maxItems.
    expect(apt(["install", "a", "b", "c", "d"])).toBeNull();
    // A tail item that does not match rest.regex fully.
    expect(apt(["install", "nginx", "BAD_UPPER"])).toBeNull();
  });

  test("a named profile is matched strictly and alone", () => {
    const policy = twoProfilePolicy();
    expect(
      selectProfile(policy, {
        execPath: "/usr/bin/git",
        argv: ["status"],
        cwd: "/repo",
        profile: "git",
      })?.name,
    ).toBe("git");
    // The named profile fails (different execPath): no fall-through to apt.
    expect(
      selectProfile(policy, {
        execPath: "/usr/bin/apt-get",
        argv: ["install"],
        cwd: "/",
        profile: "git",
      }),
    ).toBeNull();
    // Unknown name.
    expect(
      selectProfile(policy, {
        execPath: "/usr/bin/git",
        argv: ["status"],
        cwd: "/repo",
        profile: "absent",
      }),
    ).toBeNull();
  });

  test("the first matching profile in file order wins", () => {
    const broad: SudoProfile["argv"] = [{ regex: "^[a-z]+$" }];
    const narrow: SudoProfile["argv"] = [{ literal: "status" }];
    const profileShape = (name: string, argv: SudoProfile["argv"]) => ({
      name,
      execPath: "/usr/bin/tool",
      argv,
      allowedCwd: ["/"],
      runAsUid: 0,
      runAsGid: 0,
      env: {},
      maxTimeoutMs: 60_000,
      maxOutputBytes: 262_144,
    });
    const policy = load(
      writePolicy({
        v: 1,
        profiles: [profileShape("broad", broad), profileShape("narrow", narrow)],
      }),
    );
    // "status" satisfies both profiles: the first in file order wins.
    expect(
      selectProfile(policy, { execPath: "/usr/bin/tool", argv: ["status"], cwd: "/" })?.name,
    ).toBe("broad");
    // Naming the other one still reaches it.
    expect(
      selectProfile(policy, {
        execPath: "/usr/bin/tool",
        argv: ["status"],
        cwd: "/",
        profile: "narrow",
      })?.name,
    ).toBe("narrow");
  });

  test("a deny-all policy selects nothing", () => {
    const policy = load(writePolicy(validPolicy({ profiles: [] })));
    expect(
      selectProfile(policy, { execPath: "/usr/bin/systemctl", argv: ["status"], cwd: "/" }),
    ).toBeNull();
  });
});
