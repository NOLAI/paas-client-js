import {
  EncryptedPseudonym,
  EncryptedAttribute,
  LongEncryptedPseudonym,
  LongEncryptedAttribute,
  EncryptedPepJsonValue,
} from "@nolai/libpep-wasm";

// =============================================================================
// Data Types (matching libpep Rust types)
// =============================================================================

/**
 * Pseudonymization domain type
 */
export type PseudonymizationDomain = string;

// =============================================================================
// Status and Session Types
// =============================================================================

/**
 * Version information for the server
 */
export interface VersionInfo {
  protocol_version: string;
  min_supported_version: string;
}

/**
 * Server status response
 */
export interface StatusResponse {
  timestamp: string;
  system_id: string;
  version_info: VersionInfo;
}

/**
 * Response from starting a session
 */
export interface StartSessionResponse {
  session_id: string;
  session_key_shares: {
    pseudonym: string;
    attribute: string;
  };
}

/**
 * Response from getting sessions
 */
export interface SessionResponse {
  sessions: string[];
}

/**
 * Request to end a session
 */
export interface EndSessionRequest {
  session_id: string;
}

// =============================================================================
// Public keys
// =============================================================================

/**
 * The public key that a pseudonym or an attribute is encrypted under, in hex.
 */
export type PublicKey = string;

/**
 * The public keys of a session. Records and JSON values are encrypted under both.
 */
export interface PublicKeys {
  pseudonym: PublicKey;
  attribute: PublicKey;
}

/**
 * What data of type T is encrypted under.
 */
export type PublicKeyOf<T> = T extends
  EncryptedPepJsonValue | EncryptedData | LongEncryptedData
  ? PublicKeys
  : PublicKey;

/**
 * Encrypted items with the public key they are encrypted under. Transcryptors need that key, and
 * return the batch with the key for the result.
 */
export interface EncryptedBatch<T> {
  items: T[];
  publicKey: PublicKeyOf<T>;
}

// =============================================================================
// Transcryption requests and responses
// =============================================================================

/**
 * The sessions and, unless for rekeying, the domains to convert between.
 */
export interface Conversion {
  domain_from?: PseudonymizationDomain;
  domain_to?: PseudonymizationDomain;
  session_from: string;
  session_to: string;
}

/**
 * Request to convert a single item.
 */
export interface SingleRequest extends Conversion {
  encrypted: unknown;
  public_key: PublicKey | PublicKeys;
}

export interface SingleResponse {
  result: unknown;
  public_key: PublicKey | PublicKeys;
}

/**
 * An EncryptedBatch in JSON.
 */
export interface EncryptedBatchJson {
  items: unknown[];
  public_key: PublicKey | PublicKeys;
}

/**
 * Request to convert a batch.
 */
export interface BatchRequest extends Conversion {
  encrypted: EncryptedBatchJson;
}

export interface BatchResponse {
  result: EncryptedBatchJson;
}

// =============================================================================
// Runtime Data Types (for internal use with wasm objects)
// =============================================================================

/**
 * Encrypted data with wasm object types (for internal use)
 */
export interface EncryptedData {
  encrypted_pseudonym: EncryptedPseudonym[];
  encrypted_attribute: EncryptedAttribute[];
}

/**
 * Long encrypted data with wasm object types (for internal use)
 */
export interface LongEncryptedData {
  encrypted_pseudonym: LongEncryptedPseudonym[];
  encrypted_attribute: LongEncryptedAttribute[];
}

// =============================================================================
// Helper types for polymorphic API
// =============================================================================

/**
 * Union type for all pseudonym types that can be used with pseudonymize
 */
export type AnyEncryptedPseudonym = EncryptedPseudonym | LongEncryptedPseudonym;

/**
 * Union type for all attribute types that can be used with rekey
 */
export type AnyEncryptedAttribute = EncryptedAttribute | LongEncryptedAttribute;

/**
 * Union type for all data types that can be used with transcrypt
 */
export type AnyEncryptedData =
  EncryptedData | LongEncryptedData | EncryptedPepJsonValue;

/**
 * Everything that can be encrypted and converted
 */
export type AnyEncrypted =
  AnyEncryptedPseudonym | AnyEncryptedAttribute | AnyEncryptedData;

// =============================================================================
// Type guards for detecting data types
// =============================================================================

/**
 * Check if a pseudonym is a LongEncryptedPseudonym
 */
export function isLongEncryptedPseudonym(
  pseudonym: AnyEncryptedPseudonym,
): pseudonym is LongEncryptedPseudonym {
  return "encryptedPseudonyms" in pseudonym;
}

/**
 * Check if an attribute is a LongEncryptedAttribute
 */
export function isLongEncryptedAttribute(
  attribute: AnyEncryptedAttribute,
): attribute is LongEncryptedAttribute {
  return "encryptedAttributes" in attribute;
}

/**
 * Check if data is EncryptedPepJsonValue
 */
export function isEncryptedPepJsonValue(
  data: AnyEncryptedData,
): data is EncryptedPepJsonValue {
  return "structure" in data && typeof data.structure === "function";
}

/**
 * Check if data is LongEncryptedData
 */
export function isLongEncryptedData(
  data: AnyEncryptedData,
): data is LongEncryptedData {
  if (isEncryptedPepJsonValue(data)) return false;
  const d = data as EncryptedData | LongEncryptedData;
  return (
    d.encrypted_pseudonym.length > 0 &&
    isLongEncryptedPseudonym(d.encrypted_pseudonym[0] as AnyEncryptedPseudonym)
  );
}
