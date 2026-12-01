import { describe, expect, test } from "bun:test";
import type { SourceRecord } from "../src/features/sources";
import { useTestServer } from "./helpers";

const ctx = useTestServer({ sourcesEnabled: true });

const VAULT = {
  kind: "vaultwarden",
  baseUrl: "https://vault.example.com",
  config: { email: "ops@example.com", masterPassword: "test-master-password" },
};

/** Creates one enabled source; each test names its own rows, so they never share. */
async function createSource(name: string): Promise<SourceRecord> {
  const response = await ctx.api("/api/sources", {
    method: "POST",
    body: JSON.stringify({ ...VAULT, name }),
  });
  if (response.status !== 201) {
    throw new Error(`create failed: ${response.status} ${await response.text()}`);
  }
  return (await response.json()) as SourceRecord;
}

function rename(id: string, name: unknown): Promise<Response> {
  return ctx.api(`/api/sources/${id}`, {
    method: "PATCH",
    body: JSON.stringify({ name }),
  });
}

describe("sources API renames", () => {
  test("a rename keeps the id, the kind, the config and the bindings' anchor", async () => {
    const created = await createSource("alias-before");
    const response = await rename(created.id, "alias-after");
    expect(response.status).toBe(200);

    const updated = (await response.json()) as SourceRecord;
    expect(updated.name).toBe("alias-after");
    // The id is what bindings point at, so it must survive the rename.
    expect(updated.id).toBe(created.id);
    expect(updated.kind).toBe(created.kind);
    expect(updated.baseUrl).toBe(created.baseUrl);
    // The secret never comes back across the wire; only its presence does.
    expect(updated.config.hasMasterPassword).toBe(true);
    expect(JSON.stringify(updated)).not.toContain("test-master-password");

    const listed = (await (await ctx.api("/api/sources")).json()) as { sources: SourceRecord[] };
    expect(listed.sources.find((row) => row.id === created.id)?.name).toBe("alias-after");
  });

  test("a name another row already answers to is refused with 409", async () => {
    await createSource("taken");
    const other = await createSource("renamer");

    const response = await rename(other.id, "taken");
    expect(response.status).toBe(409);
    expect(((await response.json()) as { error: string }).error).toContain(
      'A source named "taken" already exists.',
    );
  });

  test("a rename obeys the same name rules as a create", async () => {
    const created = await createSource("valid-name");

    const response = await rename(created.id, "Not_Valid");
    expect(response.status).toBe(422);
    expect(((await response.json()) as { error: string }).error).toContain('Field "name"');
  });

  test("patching a row to the name it already has is a no-op, not a conflict", async () => {
    const created = await createSource("same-name");

    const response = await rename(created.id, "same-name");
    expect(response.status).toBe(200);
    expect(((await response.json()) as SourceRecord).name).toBe("same-name");
  });
});
