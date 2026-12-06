import type { BuildExclaveInput, BuildExclaveResponse } from "@muzzle/protocol";

/**
 * POST /api/exclaves/build and download the artifact — the skeleton all three
 * harnesses share (server tests, e2e, contract bench). The download response
 * comes back unconsumed: one harness reads the JSON credential block, another
 * the binary bytes, a third tolerates a missing credential block.
 */
export async function buildExclaveWithArtifact(
  api: (path: string, init?: RequestInit) => Promise<Response>,
  request: BuildExclaveInput,
  init?: RequestInit,
): Promise<{ response: BuildExclaveResponse; artifact: Response }> {
  const response = await api("/api/exclaves/build", {
    method: "POST",
    body: JSON.stringify(request),
    ...init,
  });
  if (response.status !== 201) {
    throw new Error(`Build failed: ${response.status} ${await response.text()}`);
  }
  const body = (await response.json()) as BuildExclaveResponse;
  const artifact = await api(`/api/exclaves/${body.exclave.id}/download`);
  if (artifact.status !== 200) {
    throw new Error(`Download failed: ${artifact.status}`);
  }
  return { response: body, artifact };
}
