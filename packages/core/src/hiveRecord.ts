import type { VaultRecord } from './types.js'

/**
 * Where a vault record lives inside an account's `json_metadata`:
 *   { "hive_passkey_vault": { "<vault hostname>": <VaultRecord> }, ...everything else untouched }
 * Records are kept per hostname because a passkey only works on the hostname it was made for.
 */
const METADATA_KEY = 'hive_passkey_vault'

type JsonObject = Record<string, unknown>

const isObject = (value: unknown): value is JsonObject =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** Returns the record for this vault hostname, or null when there is none this version can read. */
export function readRecordFromMetadata(
  jsonMetadata: string,
  vaultHost: string,
  username: string
): VaultRecord | null {
  try {
    const record = JSON.parse(jsonMetadata)[METADATA_KEY][vaultHost] as VaultRecord
    return record.version === 2 && record.username === username && Array.isArray(record.prfSlots) ? record : null
  } catch {
    return null
  }
}

/** Returns `jsonMetadata` with this vault's record added or replaced and everything else kept. */
export function addRecordToMetadata(jsonMetadata: string, vaultHost: string, record: VaultRecord): string {
  let metadata: unknown = {}
  try {
    if (jsonMetadata.trim()) metadata = JSON.parse(jsonMetadata)
  } catch {
    metadata = null
  }
  if (!isObject(metadata)) {
    throw new Error("The account's json_metadata is not a JSON object, so saving here would erase it.")
  }
  const vaults = isObject(metadata[METADATA_KEY]) ? metadata[METADATA_KEY] : {}
  return JSON.stringify({ ...metadata, [METADATA_KEY]: { ...vaults, [vaultHost]: record } })
}
