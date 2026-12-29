// Cross-feature test consumers (the vault/browser approval tests) reach these
// through the barrel — the architecture test forbids deep feature imports.
export { insertSecretRow } from "./repository";
export { registerSecretRoutes } from "./routes";
export {
  authorizePolicy,
  authorizePolicyAccess,
  authorizePolicyField,
  countSecrets,
  deleteSecretRow,
  FIELD_EMPTY,
  FIELD_PRESENT,
  getSecretRow,
  getSecretRowByKey,
  importFlatSeedFile,
  insertPolicyRow,
  listSecretSummaries,
  revealSecret,
  revealSecretFields,
  type SecretFieldsReveal,
  type SecretFieldsRevealResult,
  type SecretListQuery,
  type SecretRevealResult,
  type SecretSummaryList,
  sensitiveFieldsForType,
  stripUriForAgents,
  toSecretRecord,
  updatePolicyType,
  updateSecretPolicy,
} from "./service";
export {
  asSecretType,
  isProviderFieldName,
  isSafeFieldName,
  type LoginUri,
  parseStoredData,
  SECRET_FIELD_NAMES,
  SECRET_TYPES,
  type SecretModes,
  type SecretRecord,
  type SecretRow,
  type SecretType,
  URI_MATCHES,
  type UriMatch,
} from "./types";
export { parseSecretKey, validateSecretCreate } from "./validation";
