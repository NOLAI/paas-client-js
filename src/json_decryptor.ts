import {
  AttributeSessionKeyShare,
  BlindedAttributeGlobalSecretKey,
  BlindedGlobalSecretKeys,
  BlindedPseudonymGlobalSecretKey,
  Client,
  EncryptedPepJsonValue,
  PseudonymSessionKeyShare,
  SessionKeyShares,
} from "@nolai/libpep-wasm";
import { pepJson } from "./codec.js";

/**
 * A pair of keys, or of shares of them, in hex.
 */
interface HexPair {
  pseudonym: string;
  attribute: string;
}

/**
 * What the keys of a session are made of, as plain text, so that it can be passed to a Web Worker.
 */
export interface SessionSecrets {
  blindedGlobalKeys: HexPair;
  keyShares: HexPair[];
}

export function blindedGlobalKeys(keys: HexPair): BlindedGlobalSecretKeys {
  return new BlindedGlobalSecretKeys(
    BlindedPseudonymGlobalSecretKey.fromHex(keys.pseudonym),
    BlindedAttributeGlobalSecretKey.fromHex(keys.attribute),
  );
}

/**
 * Decrypts JSON values of one session, without a connection to the transcryptors.
 */
export class JsonDecryptor {
  private client: Client;

  constructor(secrets: SessionSecrets) {
    this.client = new Client(
      blindedGlobalKeys(secrets.blindedGlobalKeys),
      secrets.keyShares.map(
        (share) =>
          new SessionKeyShares(
            PseudonymSessionKeyShare.fromHex(share.pseudonym),
            AttributeSessionKeyShare.fromHex(share.attribute),
          ),
      ),
    );
  }

  /**
   * Decrypt JSON objects, as they are in an EncryptedBatchJson. Returns them in the same order.
   */
  decrypt(items: unknown[]): Record<string, unknown>[] {
    const encrypted = items.map(pepJson.decode) as EncryptedPepJsonValue[];
    return this.client
      .decryptJsonBatch(encrypted)
      .map((value) => Object.fromEntries(value.toJson()));
  }
}
