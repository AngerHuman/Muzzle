export type { SourceKindDescriptor, SourceKindSpec } from "./driver-spec";
export { registerSourceRoutes } from "./routes";
export {
  createSource,
  createSourceDirectory,
  getSource,
  listCredentialRefs,
  listSourceItems,
  listSources,
  loadProviderSlot,
  probeSource,
  runSourceSyncPass,
  toSourceRecord,
  updateSource,
} from "./service";
export { describeSourceKinds, SOURCE_SPECS, specFor } from "./specs";
export { createSourceSyncTimer } from "./sync";
export type { SourceRecord } from "./types";
export { validateSourceCreate, validateSourcePatch } from "./validation";
