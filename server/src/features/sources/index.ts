export {
  codecFor,
  describeSourceKinds,
  SOURCE_CODECS,
  type SourceCodec,
  type SourceKindDescriptor,
} from "./kinds";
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
export { createSourceSyncTimer, type SourceSyncTimer } from "./sync";
export type {
  SourceDriverConfig,
  SourceKind,
  SourceRecord,
  SourceRow,
  VaultwardenConfig,
} from "./types";
