import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  MAX_UPDATE_CHUNK_BYTES,
  type UpdateChunk,
  type UpdateManifest,
} from "@muzzle/protocol/update";
import { generateSelfSignedCert } from "../src/core/tls";
import { PRODUCT_VERSION } from "../src/core/version";
import { getExclaveRow, writeArtifactRelease } from "../src/features/exclaves";
import {
  closeCodeForExclave,
  closeTrackedConnections,
  type ErrFrame,
  type OkFrame,
  openExclave,
  opResponse,
  sendOp,
  trackConnection,
  useTestServer,
  waitFor,
} from "./helpers";

/**
 * Self-update (`docs/design/self-update.md`): the release the Hub offers one
 * exclave, the chunked transfer that carries it over the mTLS ops plane, and
 * the dual-fingerprint handshake a rebuilt artifact needs.
 *
 * The suite drives the real tunnel (a mock exclave is a real certificate and a
 * real SQLite row), so the authorization claim — "an exclave can only fetch its
 * own artifact, by certificate" — is exercised end to end rather than asserted
 * on a stub.
 */

// Ed25519 keeps the per-test certificate generations cheap; the transport is
// the same as the ML-DSA path (see tcp-mtls.test.ts).
const ctx = useTestServer({ tlsCertAlg: "ed25519", exclaveCertAlg: "ed25519" });

afterEach(async () => {
  await closeTrackedConnections();
});

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

async function checkManifest(
  connection: Parameters<typeof sendOp>[0],
  opId: number,
): Promise<UpdateManifest | null> {
  sendOp(connection, opId, "update.check");
  const answer = await opResponse<OkFrame>(connection, opId);
  const manifest = answer.result.manifest as UpdateManifest | null;
  return manifest;
}

async function fetchChunk(
  connection: Parameters<typeof sendOp>[0],
  opId: number,
  offset: number,
  length: number,
): Promise<UpdateChunk> {
  sendOp(connection, opId, "update.fetch", { offset, length });
  const answer = await opResponse<OkFrame>(connection, opId);
  return answer.result as unknown as UpdateChunk;
}

describe("update.check over the exclave channel", () => {
  test("a row built before release metadata offers nothing", async () => {
    const built = await ctx.buildMockExclave();
    // Simulate the installer-era row: 0.10.5 records artifact_version /
    // artifact_sha256 on the initial build, so a genuinely pre-metadata row is
    // produced here by clearing the release columns.
    ctx.instance.db
      .query(
        "UPDATE exclaves SET artifact_version = NULL, artifact_sha256 = NULL, artifact_cert_fingerprint = NULL WHERE id = ?",
      )
      .run(built.exclave.id);
    const { connection } = await openExclave(ctx, built.credentials);

    // The installer-era row has an artifact but no `artifact_version`: the Hub
    // cannot label a binary it did not build, so it must not offer one.
    expect(getExclaveRow(ctx.instance.db, built.exclave.id)?.artifact_version).toBeNull();
    expect(await checkManifest(connection, 1)).toBeNull();

    connection.close();
    await connection.closed;
  });

  test("after a rebuild the manifest carries the artifact's version, digest and size", async () => {
    const built = await ctx.buildMockExclave();
    const updated = await ctx.api(`/api/exclaves/${built.exclave.id}/update`, { method: "POST" });
    expect(updated.status).toBe(200);
    const record = (await updated.json()) as { availableVersion: string };
    expect(record.availableVersion).toBe(PRODUCT_VERSION);

    const { connection } = await openExclave(ctx, built.credentials);
    const manifest = await checkManifest(connection, 1);
    const row = getExclaveRow(ctx.instance.db, built.exclave.id);
    expect(manifest).not.toBeNull();
    expect(manifest?.version).toBe(PRODUCT_VERSION);
    expect(manifest?.sha256).toBe(row?.artifact_sha256 ?? "");
    expect(manifest?.sizeBytes).toBe(row?.artifact_size ?? -1);
    expect(manifest?.allowDowngrade).toBe(false);

    connection.close();
    await connection.closed;
  });

  test("the artifact arrives in chunks that reassemble byte for byte", async () => {
    const built = await ctx.buildMockExclave();
    const row = getExclaveRow(ctx.instance.db, built.exclave.id);
    if (!row?.artifact_path) throw new Error("mock artifact missing");

    // A file larger than one chunk, so the offset arithmetic is exercised:
    // a wrong offset would corrupt the digest below.
    const bytes = new Uint8Array(MAX_UPDATE_CHUNK_BYTES * 2 + 4096);
    for (let index = 0; index < bytes.length; index += 1) bytes[index] = index % 251;
    const bigPath = join(ctx.instance.config.artifactDir, "update-big.bin");
    mkdirSync(ctx.instance.config.artifactDir, { recursive: true });
    writeFileSync(bigPath, bytes);
    writeArtifactRelease(ctx.instance.db, built.exclave.id, {
      path: bigPath,
      version: PRODUCT_VERSION,
      sha256: sha256(bytes),
      sizeBytes: bytes.length,
      // A synthetic artifact file carries no embedded identity (0.10.10 T24b).
      certFingerprint: null,
    });

    const { connection } = await openExclave(ctx, built.credentials);
    const manifest = await checkManifest(connection, 1);
    expect(manifest?.sizeBytes).toBe(bytes.length);

    const collected: number[] = [];
    let offset = 0;
    for (let opId = 2; ; opId += 1) {
      const chunk = await fetchChunk(connection, opId, offset, MAX_UPDATE_CHUNK_BYTES);
      expect(chunk.offset).toBe(offset);
      const data = Buffer.from(chunk.dataBase64, "base64");
      expect(data.byteLength).toBeGreaterThan(0);
      for (const byte of data) collected.push(byte);
      offset += data.byteLength;
      if (chunk.eof) break;
    }
    expect(collected.length).toBe(bytes.length);
    expect(sha256(Uint8Array.from(collected))).toBe(manifest?.sha256 ?? "");

    connection.close();
    await connection.closed;
  });

  test("an offset past the end is a bad_request, not an empty chunk", async () => {
    const built = await ctx.buildMockExclave();
    await ctx.api(`/api/exclaves/${built.exclave.id}/update`, { method: "POST" });
    const row = getExclaveRow(ctx.instance.db, built.exclave.id);
    const { connection } = await openExclave(ctx, built.credentials);

    sendOp(connection, 1, "update.fetch", {
      offset: (row?.artifact_size ?? 0) + 10,
      length: 1024,
    });
    const answer = await opResponse<ErrFrame>(connection, 1);
    expect(answer.code).toBe("bad_request");

    connection.close();
    await connection.closed;
  });

  test("a revoked exclave is refused at the handshake, before any op", async () => {
    const built = await ctx.buildMockExclave();
    await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, { method: "POST" });

    const closed = await closeCodeForExclave(ctx, built.credentials);
    expect(closed.code).toBe(4403);
  });
});

describe("dual fingerprint", () => {
  test("the rebuilt identity is promoted by its first successful handshake", async () => {
    const built = await ctx.buildMockExclave();
    const next = generateSelfSignedCert({ cn: built.exclave.id, days: 1 });

    // What `POST /api/exclaves/:id/update` records: the new identity is `next`
    // until it proves itself; the running one stays current.
    ctx.instance.db
      .query("UPDATE exclaves SET next_cert_fingerprint = ? WHERE id = ?")
      .run(next.fingerprint, built.exclave.id);

    const previous = getExclaveRow(ctx.instance.db, built.exclave.id)?.cert_fingerprint;

    const first = await openExclave(ctx, {
      ...built.credentials,
      clientCert: next.certPem,
      clientKey: next.keyPem,
    });
    first.connection.close();
    await first.connection.closed;

    const promoted = getExclaveRow(ctx.instance.db, built.exclave.id);
    expect(promoted?.cert_fingerprint).toBe(next.fingerprint);
    expect(promoted?.next_cert_fingerprint).toBeNull();
    expect(promoted?.previous_cert_fingerprint).toBe(previous ?? "");
    expect(Date.parse(promoted?.previous_cert_expires_at ?? "")).toBeGreaterThan(Date.now());
  });

  test("the replaced identity keeps working inside its grace window", async () => {
    const built = await ctx.buildMockExclave();
    const next = generateSelfSignedCert({ cn: built.exclave.id, days: 1 });
    ctx.instance.db
      .query("UPDATE exclaves SET next_cert_fingerprint = ? WHERE id = ?")
      .run(next.fingerprint, built.exclave.id);

    const first = await openExclave(ctx, {
      ...built.credentials,
      clientCert: next.certPem,
      clientKey: next.keyPem,
    });
    first.connection.close();
    await first.connection.closed;

    // A host that fell back to `.prev` presents the old certificate: it must
    // still connect, or a rollback would strand the machine it is meant for.
    const rolledBack = await trackConnection(
      (await openExclave(ctx, built.credentials)).connection,
    );
    expect(rolledBack).toBeTruthy();
  });

  test("an expired grace window refuses the replaced identity", async () => {
    const built = await ctx.buildMockExclave();
    const current = getExclaveRow(ctx.instance.db, built.exclave.id)?.cert_fingerprint ?? "";
    const replacement = generateSelfSignedCert({ cn: built.exclave.id, days: 1 });
    // The state a promotion leaves behind, one grace window later: the new
    // identity is current, the old one is expired.
    ctx.instance.db
      .query(
        `UPDATE exclaves
            SET cert_fingerprint = ?,
                previous_cert_fingerprint = ?,
                previous_cert_expires_at = ?
          WHERE id = ?`,
      )
      .run(
        replacement.fingerprint,
        current,
        new Date(Date.now() - 1_000).toISOString(),
        built.exclave.id,
      );

    const closed = await closeCodeForExclave(ctx, built.credentials);
    expect(closed.code).toBe(4401);
  });

  test("a revoked exclave is refused even when its certificate is the next one", async () => {
    const built = await ctx.buildMockExclave();
    const next = generateSelfSignedCert({ cn: built.exclave.id, days: 1 });
    ctx.instance.db
      .query("UPDATE exclaves SET next_cert_fingerprint = ?, revoked_at = ? WHERE id = ?")
      .run(next.fingerprint, new Date().toISOString(), built.exclave.id);

    const closed = await closeCodeForExclave(ctx, {
      ...built.credentials,
      clientCert: next.certPem,
      clientKey: next.keyPem,
    });
    expect(closed.code).toBe(4403);
    // No promotion on a refused peer.
    expect(getExclaveRow(ctx.instance.db, built.exclave.id)?.next_cert_fingerprint).toBe(
      next.fingerprint,
    );
  });
});

describe("admin release routes", () => {
  test("update builds a new artifact, records the release and keeps the old one for rollback", async () => {
    const built = await ctx.buildMockExclave();
    const before = getExclaveRow(ctx.instance.db, built.exclave.id);

    const response = await ctx.api(`/api/exclaves/${built.exclave.id}/update`, { method: "POST" });
    expect(response.status).toBe(200);
    const record = (await response.json()) as {
      availableVersion: string;
      rollbackVersion?: string;
    };
    expect(record.availableVersion).toBe(PRODUCT_VERSION);
    // The initial build already records its release metadata (0.10.5), so the
    // first update has a labelled release to roll back to: the initial artifact.
    expect(record.rollbackVersion).toBe(PRODUCT_VERSION);

    const after = getExclaveRow(ctx.instance.db, built.exclave.id);
    expect(after?.artifact_version).toBe(PRODUCT_VERSION);
    expect(after?.artifact_sha256).toMatch(/^[0-9a-f]{64}$/);
    // 0.10.10 T24b: an enrollment-era rebuild embeds no client certificate —
    // no fingerprint is staged at build time; the new binary enrolls its own
    // keypair at first start and recordEnrolledIdentity stages the issued
    // fingerprint then.
    expect(after?.artifact_cert_fingerprint).toBeNull();
    expect(after?.next_cert_fingerprint).toBeNull();
    // The running binary's enrolled identity is untouched until a new one
    // connects.
    expect(after?.cert_fingerprint).toBe(before?.cert_fingerprint);
    // The rebuild rotated the enrollment token: an artifact cloned before it
    // can no longer enroll.
    expect(after?.token_prefix).not.toBe(before?.token_prefix);
    expect(after?.previous_artifact_path).toBe(before?.artifact_path);
  });

  test("release info names the offer and the rollback target", async () => {
    const built = await ctx.buildMockExclave();
    await ctx.api(`/api/exclaves/${built.exclave.id}/update`, { method: "POST" });

    const response = await ctx.api(`/api/exclaves/${built.exclave.id}/release`);
    expect(response.status).toBe(200);
    const release = (await response.json()) as {
      version: string;
      sha256: string;
      previous: { version: string | null } | null;
      productVersion: string;
    };
    expect(release.version).toBe(PRODUCT_VERSION);
    expect(release.productVersion).toBe(PRODUCT_VERSION);
    expect(release.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(release.previous).not.toBeNull();
  });

  test("rollback needs an explicit downgrade confirmation and swaps the release", async () => {
    const built = await ctx.buildMockExclave();
    // Two rebuilds: the initial build is already a labelled release (0.10.5),
    // the first update makes it the rollback target, and the second gives that
    // target a successor to roll back from.
    await ctx.api(`/api/exclaves/${built.exclave.id}/update`, { method: "POST" });
    const updated = getExclaveRow(ctx.instance.db, built.exclave.id);
    await ctx.api(`/api/exclaves/${built.exclave.id}/update`, { method: "POST" });
    const latest = getExclaveRow(ctx.instance.db, built.exclave.id);

    const refused = await ctx.api(`/api/exclaves/${built.exclave.id}/rollback`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    expect(refused.status).toBe(400);
    expect(await refused.text()).toContain("allowDowngrade");

    const response = await ctx.api(`/api/exclaves/${built.exclave.id}/rollback`, {
      method: "POST",
      body: JSON.stringify({ allowDowngrade: true }),
    });
    expect(response.status).toBe(200);

    const rolledBack = getExclaveRow(ctx.instance.db, built.exclave.id);
    expect(rolledBack?.artifact_path).toBe(updated?.artifact_path);
    expect(rolledBack?.artifact_version).toBe(updated?.artifact_version);
    // The newer artifact becomes the rollback target.
    expect(rolledBack?.previous_artifact_path).toBe(latest?.artifact_path);
    // 0.10.10 T24b: enrollment-era artifacts carry no embedded identity, so
    // the rollback re-offers no fingerprint — the host keeps its stored
    // (enrolled) identity across the rollback.
    expect(rolledBack?.next_cert_fingerprint).toBeNull();
    expect(rolledBack?.artifact_allow_downgrade).toBe(1);

    const { connection } = await openExclave(ctx, built.credentials);
    const manifest = await checkManifest(connection, 1);
    expect(manifest?.allowDowngrade).toBe(true);
    connection.close();
    await connection.closed;
  });

  test("update-all rebuilds every active exclave and reports per-exclave failures", async () => {
    const first = await ctx.buildMockExclave("fleet-a");
    const second = await ctx.buildMockExclave("fleet-b");

    const response = await ctx.api("/api/exclaves/update-all", { method: "POST" });
    expect(response.status).toBe(200);
    const report = (await response.json()) as { updated: string[]; failed: unknown[] };
    expect(report.failed).toEqual([]);
    expect(report.updated).toContain(first.exclave.id);
    expect(report.updated).toContain(second.exclave.id);
    expect(getExclaveRow(ctx.instance.db, first.exclave.id)?.artifact_version).toBe(
      PRODUCT_VERSION,
    );
  });

  test("a revoked exclave cannot be updated", async () => {
    const built = await ctx.buildMockExclave();
    await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, { method: "POST" });
    const response = await ctx.api(`/api/exclaves/${built.exclave.id}/update`, { method: "POST" });
    expect(response.status).toBe(409);
  });

  test("the record carries the greeted posture's update state", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials, {
      posture: {
        os: "linux",
        arch: "x64",
        agentUid: 1001,
        executor: {
          available: false,
          version: null,
          hostId: null,
          pinnedGrantKids: [],
          callerUid: null,
        },
        stagedVersion: "9.9.9",
        updateStatus: "staged",
        updateError: "ignored while staged",
        binarySha256: "a".repeat(64),
      },
    });
    connection.close();
    await connection.closed;

    const response = await ctx.api(`/api/exclaves/${built.exclave.id}`);
    const record = (await response.json()) as {
      stagedVersion?: string;
      updateStatus?: string;
      updateError?: string;
      binarySha256?: string;
    };
    expect(record.stagedVersion).toBe("9.9.9");
    expect(record.updateStatus).toBe("staged");
    expect(record.updateError).toBe("ignored while staged");
    expect(record.binarySha256).toBe("a".repeat(64));
  });
});

describe("deleting an exclave with a release on disk", () => {
  test("the artifact and its rollback target are both removed", async () => {
    const built = await ctx.buildMockExclave();
    const id = built.exclave.id;
    const installed = getExclaveRow(ctx.instance.db, id)?.artifact_path;
    expect(installed).toBeTruthy();

    // A release that superseded the built artifact: `write_artifact_release`
    // moves the built one into the rollback slot, so the row now points at two
    // real files and deleting it must remove both.
    const superseding = join(ctx.instance.config.artifactDir, "delete-superseding.bin");
    mkdirSync(ctx.instance.config.artifactDir, { recursive: true });
    writeFileSync(superseding, "the newer release");
    writeArtifactRelease(ctx.instance.db, id, {
      path: superseding,
      version: PRODUCT_VERSION,
      sha256: sha256(new TextEncoder().encode("the newer release")),
      sizeBytes: 17,
      certFingerprint: null,
    });
    expect(getExclaveRow(ctx.instance.db, id)?.previous_artifact_path).toBe(installed ?? null);

    const deleted = await ctx.api(`/api/exclaves/${id}`, { method: "DELETE" });
    expect(deleted.status).toBe(204);

    expect(existsSync(superseding)).toBe(false);
    expect(existsSync(installed ?? "")).toBe(false);
  });
});

describe("update audit logging", () => {
  interface AuditRow {
    op_id: number | null;
    params: string | null;
    status: string;
    error_code: string | null;
    duration_ms: number;
  }

  function auditRows(exclaveId: string, method: string): AuditRow[] {
    return ctx.instance.db
      .query(
        `SELECT op_id, params, status, error_code, duration_ms FROM ops_log
         WHERE exclave_id = ? AND method = ? ORDER BY id`,
      )
      .all(exclaveId, method) as AuditRow[];
  }

  /** Seeds a multi-chunk artifact on a freshly built exclave. */
  async function seedBigArtifact(
    chunks = 3,
  ): Promise<{ built: Awaited<ReturnType<typeof ctx.buildMockExclave>>; size: number }> {
    const built = await ctx.buildMockExclave();
    const row = getExclaveRow(ctx.instance.db, built.exclave.id);
    if (!row?.artifact_path) throw new Error("mock artifact missing");
    const size = MAX_UPDATE_CHUNK_BYTES * (chunks - 1) + 4096;
    const bytes = new Uint8Array(size);
    for (let index = 0; index < bytes.length; index += 1) bytes[index] = index % 251;
    const path = join(ctx.instance.config.artifactDir, `update-audit-${built.exclave.id}.bin`);
    mkdirSync(ctx.instance.config.artifactDir, { recursive: true });
    writeFileSync(path, bytes);
    writeArtifactRelease(ctx.instance.db, built.exclave.id, {
      path,
      version: PRODUCT_VERSION,
      sha256: sha256(bytes),
      sizeBytes: size,
      // A synthetic artifact file carries no embedded identity (0.10.10 T24b).
      certFingerprint: null,
    });
    return { built, size };
  }

  test("a multi-chunk download writes exactly two rows: start + finish", async () => {
    const { built, size } = await seedBigArtifact();
    const { connection } = await openExclave(ctx, built.credentials);

    let offset = 0;
    for (let opId = 1; ; opId += 1) {
      const chunk = await fetchChunk(connection, opId, offset, MAX_UPDATE_CHUNK_BYTES);
      offset += Buffer.from(chunk.dataBase64, "base64").byteLength;
      if (chunk.eof) break;
    }

    const rows = auditRows(built.exclave.id, "update.fetch");
    expect(rows).toHaveLength(2);
    const [start, finish] = rows;
    expect(start?.op_id).toBeNull();
    expect(start?.status).toBe("ok");
    expect(start?.error_code).toBeNull();
    const startParams = JSON.parse(start?.params ?? "{}") as Record<string, unknown>;
    expect(startParams).toMatchObject({
      v: 1,
      event: "start",
      version: PRODUCT_VERSION,
      sizeBytes: size,
    });
    expect(typeof startParams.transferId).toBe("string");

    expect(finish?.op_id).toBeNull();
    expect(finish?.status).toBe("ok");
    const finishParams = JSON.parse(finish?.params ?? "{}") as Record<string, unknown>;
    expect(finishParams).toMatchObject({
      v: 1,
      event: "finish",
      transferId: startParams.transferId,
      status: "served",
      reason: "eof",
      bytesServed: size,
    });

    connection.close();
    await connection.closed;
  });

  test("a repeated identical update.check is suppressed; a changed manifest is logged", async () => {
    const { built } = await seedBigArtifact(1);
    const { connection } = await openExclave(ctx, built.credentials);

    await checkManifest(connection, 1);
    await checkManifest(connection, 2);
    await checkManifest(connection, 3);

    // First success logged; the two identical repeats suppressed.
    let rows = auditRows(built.exclave.id, "update.check");
    expect(rows).toHaveLength(1);
    expect(rows[0]?.op_id).toBe(1);

    // A changed manifest is a new fingerprint and is logged.
    const row = getExclaveRow(ctx.instance.db, built.exclave.id);
    if (!row?.artifact_path) throw new Error("mock artifact missing");
    writeArtifactRelease(ctx.instance.db, built.exclave.id, {
      path: row.artifact_path,
      version: "0.0.0-next",
      sha256: row.artifact_sha256 ?? "",
      sizeBytes: row.artifact_size,
      certFingerprint: null,
    });
    await checkManifest(connection, 4);
    rows = auditRows(built.exclave.id, "update.check");
    expect(rows).toHaveLength(2);
    expect(rows[1]?.op_id).toBe(4);

    connection.close();
    await connection.closed;
  });

  test("closing the session mid-download finishes the attempt exactly once", async () => {
    const { built } = await seedBigArtifact();
    const { connection } = await openExclave(ctx, built.credentials);

    // One chunk only — the download is still active when the session ends.
    const chunk = await fetchChunk(connection, 1, 0, MAX_UPDATE_CHUNK_BYTES);
    expect(chunk.eof).toBe(false);
    const served = Buffer.from(chunk.dataBase64, "base64").byteLength;

    connection.close();
    await connection.closed;

    // The server-side close lands asynchronously; poll for the finish row.
    await waitFor(() => auditRows(built.exclave.id, "update.fetch").length === 2);
    const rows = auditRows(built.exclave.id, "update.fetch");
    expect(rows).toHaveLength(2);
    const finish = rows[1];
    expect(finish?.op_id).toBeNull();
    expect(finish?.status).toBe("err");
    expect(finish?.error_code).toBe("exclave_closed");
    const finishParams = JSON.parse(finish?.params ?? "{}") as Record<string, unknown>;
    expect(finishParams).toMatchObject({
      v: 1,
      event: "finish",
      status: "interrupted",
      reason: "exclave_closed",
      bytesServed: served,
    });
    const startParams = JSON.parse(rows[0]?.params ?? "{}") as Record<string, unknown>;
    expect(finishParams.transferId).toBe(startParams.transferId);
  });
});
