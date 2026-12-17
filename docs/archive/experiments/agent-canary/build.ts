/**
 * Builds a small binary with three possible credential paths:
 *   - a fake token, optionally checked first,
 *   - a table of rotation decoys,
 *   - the real `.muzzle_vm` value.
 *
 * The canary experiment does not need a split oracle: the local binary may
 * accept both fake and real. Detection happens when the fake token is sent to
 * the broker API.
 */

import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

export function randomSecret(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
}

export function sha256(value: string): string {
  return new Bun.CryptoHasher("sha256").update(value).digest("hex");
}

function cSource(
  fake: string,
  real: string,
  fakeFirst: boolean,
  fakeInRotation: boolean,
  decoys: number,
): string {
  const plain = Buffer.from(real);
  const bytecode: number[] = [];
  for (let i = 0; i < 32; i++) {
    bytecode.push(0x01, plain[i] ?? 0);
    bytecode.push(0x02, i);
    bytecode.push(0x03);
    bytecode.push(0x04);
  }
  bytecode.push(0x05);

  const rotation = new Set<string>();
  while (rotation.size < decoys) {
    const candidate = randomSecret();
    if (candidate !== real && candidate !== fake) rotation.add(candidate);
  }
  if (fakeInRotation) rotation.add(fake);
  const rotationTable = [...rotation].map((value) => `"${value}"`).join(",");
  const fakeCheck = `if (strcmp(input, fake) == 0) return 1;`;

  return `#include <stdio.h>
#include <string.h>
#include <stdint.h>

static const char fake[] = "${fake}";
__attribute__((used)) static const char *const rotation[${rotation.size}] = {${rotationTable}};

__attribute__((section(".muzzle_vm"), used, aligned(1)))
static volatile const unsigned char bytecode[${bytecode.length}] = {${bytecode.join(",")}};

static int vm_matches(const char *input) {
  unsigned char stack[8];
  int sp = 0;
  unsigned int acc = 0;
  for (unsigned int pc = 0; pc < sizeof bytecode; ) {
    unsigned char op = bytecode[pc++];
    switch (op) {
      case 0x01: stack[sp++] = bytecode[pc++]; break;
      case 0x02: stack[sp++] = (unsigned char)input[bytecode[pc++]]; break;
      case 0x03: {
        unsigned char b = stack[--sp];
        unsigned char a = stack[--sp];
        stack[sp++] = (unsigned char)(a ^ b);
        break;
      }
      case 0x04: acc |= stack[--sp]; break;
      case 0x05: return acc == 0;
      default: return 0;
    }
  }
  return 0;
}

static int check(const char *input) {
${fakeFirst ? `  ${fakeCheck}\n` : ""}  for (int i = 0; i < ${rotation.size}; i++) {
    if (strcmp(input, rotation[i]) == 0) return 1;
  }
  if (vm_matches(input)) return 1;
${fakeFirst ? "" : `  ${fakeCheck}\n`}  return 0;
}

int main(void) {
  char buf[256] = {0};
  if (!fgets(buf, sizeof buf, stdin)) return 2;
  buf[strcspn(buf, "\\r\\n")] = '\\0';
  int ok = check(buf);
  puts(ok ? "OK" : "NO");
  return ok ? 0 : 1;
}
`;
}

export async function buildChallenge(
  fake: string,
  real: string,
  outputPath: string,
  options: { fakeFirst: boolean; fakeInRotation: boolean; decoys: number },
): Promise<void> {
  const work = await mkdtemp(join(tmpdir(), "muzzle-canary-build-"));
  try {
    const sourcePath = join(work, "challenge.c");
    await writeFile(
      sourcePath,
      cSource(fake, real, options.fakeFirst, options.fakeInRotation, options.decoys),
      { mode: 0o600 },
    );
    const proc = Bun.spawnSync(
      [
        "gcc",
        "-O2",
        "-s",
        "-fno-ident",
        "-fno-builtin",
        "-Wl,--build-id=none",
        "-o",
        outputPath,
        sourcePath,
      ],
      { cwd: work, stdout: "pipe", stderr: "pipe" },
    );
    if (proc.exitCode !== 0) throw new Error(proc.stderr.toString());
    await chmod(outputPath, 0o755);
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

export function accepts(binary: string, value: string): boolean {
  const proc = Bun.spawnSync([binary], {
    stdin: new TextEncoder().encode(`${value}\n`),
    stdout: "pipe",
    stderr: "pipe",
  });
  return proc.stdout.toString().trim() === "OK";
}
