export { registerSourceRoutes } from "./routes";
export {
  createSource,
  createSourceDirectory,
  deleteSource,
  getSource,
  listCredentialRefs,
  listEnabledSourceRows,
  listSourceItems,
  listSources,
  loadProviderSlot,
  probeSource,
  runSourceSyncPass,
  type SourceSyncReport,
  toSourceRecord,
  updateSource,
} from "./service";
export {
  describeSourceKinds,
  SOURCE_SPECS,
  type SourceKindDescriptor,
  type SourceKindSpec,
  specFor,
} from "./specs";
export { createSourceSyncTimer, type SourceSyncTimer } from "./sync";
export type {
  SourceDriverConfig,
  SourceKind,
  SourceRecord,
  SourceRow,
  VaultwardenConfig,
} from "./types";
export { validateSourceCreate, validateSourcePatch } from "./validation";
