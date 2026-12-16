import {
  Attribute,
  Client as PEPClient,
  EncryptedAttribute,
  EncryptedPseudonym,
  EncryptedPepJsonValue,
  LongAttribute,
  LongEncryptedAttribute,
  LongEncryptedPseudonym,
  LongPseudonym,
  PepJsonValue,
  Pseudonym,
  SessionKeys,
  SessionKeyShares,
} from "@nolai/libpep-wasm";

import { codecOf, pepJson } from "./codec.js";
import { blindedGlobalKeys, SessionSecrets } from "./json_decryptor.js";
import {
  PseudonymizationDomain,
  AnyEncryptedPseudonym,
  AnyEncryptedAttribute,
  AnyEncryptedData,
  Conversion,
  EncryptedBatch,
  EncryptedBatchJson,
  PublicKey,
  PublicKeyOf,
  PublicKeys,
} from "./messages.js";
import {
  Operation,
  TranscryptorClient,
  TranscryptorError,
  TranscryptorErrorType,
} from "./transcryptor_client.js";
import { EncryptionContext, EncryptionContexts, SystemId } from "./sessions.js";
import { PAASConfig } from "./config.js";
import { SystemAuths } from "./auth.js";

/**
 * Types of errors that can occur in the PseudonymService
 */
export enum PseudonymServiceErrorType {
  TranscryptorError = "TranscryptorError",
  MissingAuth = "MissingAuth",
  MissingSession = "MissingSession",
  MissingSessionKeyShare = "MissingSessionKeyShare",
  UninitializedPEPClient = "UninitializedPEPClient",
  UninitializedTranscryptor = "UninitializedTranscryptor",
  InconsistentConfig = "InconsistentConfig",
}

/**
 * Error class for PseudonymService errors
 */
export class PseudonymServiceError extends Error {
  type: PseudonymServiceErrorType;
  details?: Record<string, string>;
  cause?: Error;

  constructor(
    type: PseudonymServiceErrorType,
    message: string,
    cause?: Error,
    details?: Record<string, string>,
  ) {
    super(message);
    this.type = type;
    this.cause = cause;
    this.details = details;
    this.name = "PseudonymServiceError";
  }

  static transcryptorError(error: TranscryptorError): PseudonymServiceError {
    return new PseudonymServiceError(
      PseudonymServiceErrorType.TranscryptorError,
      error.message,
      error,
    );
  }

  static missingAuth(systemId: SystemId): PseudonymServiceError {
    return new PseudonymServiceError(
      PseudonymServiceErrorType.MissingAuth,
      `No auth found for system ${systemId}`,
      undefined,
      { systemId },
    );
  }

  static missingSession(systemId: SystemId): PseudonymServiceError {
    return new PseudonymServiceError(
      PseudonymServiceErrorType.MissingSession,
      `No session found for system ${systemId}`,
      undefined,
      { systemId },
    );
  }

  static missingSessionKeyShare(systemId: SystemId): PseudonymServiceError {
    return new PseudonymServiceError(
      PseudonymServiceErrorType.MissingSessionKeyShare,
      `No session key share found for system ${systemId}`,
      undefined,
      { systemId },
    );
  }

  static uninitializedPEPClient(): PseudonymServiceError {
    return new PseudonymServiceError(
      PseudonymServiceErrorType.UninitializedPEPClient,
      "PEP crypto client not initialized",
    );
  }

  static uninitializedTranscryptor(): PseudonymServiceError {
    return new PseudonymServiceError(
      PseudonymServiceErrorType.UninitializedTranscryptor,
      "Transcryptor does not have session",
    );
  }

  static inconsistentConfig(system: SystemId): PseudonymServiceError {
    return new PseudonymServiceError(
      PseudonymServiceErrorType.InconsistentConfig,
      `Inconsistent config received from ${system}`,
      undefined,
      { system },
    );
  }
}

/**
 * Information needed to store and restore session key shares
 */
export interface SystemSessionKeyShares {
  [systemId: string]: SessionKeyShares; // SessionKeyShare hex string
}

/**
 * Information needed to dump and restore service state
 */
export interface PseudonymServiceDump {
  sessions: EncryptionContexts;
  sessionKeys: SessionKeys;
  sessionKeyShares: SystemSessionKeyShares;
}

/**
 * Service for pseudonymizing data across multiple transcryptors
 */
export class PseudonymService {
  private transcryptors: TranscryptorClient[] = [];
  private pepCryptoClient: PEPClient | null = null;
  private config: PAASConfig;

  /**
   * Create a new PseudonymService
   */
  private constructor(config: PAASConfig) {
    this.config = config;
  }

  /**
   * Initialize the PseudonymService with authentication tokens
   */
  public static async new(
    config: PAASConfig,
    auths: SystemAuths,
  ): Promise<PseudonymService> {
    const service = new PseudonymService(config);

    // Create all transcryptors
    const transcryptorPromises = config.transcryptors.map(async (tc) => {
      const auth = auths.get(tc.system_id);
      if (!auth) {
        throw PseudonymServiceError.missingAuth(tc.system_id);
      }

      try {
        const transcryptor = await TranscryptorClient.new(tc, auth);

        // Check if the config is consistent with the reported config
        // Fails if the configs are inconsistent
        await transcryptor.checkConfig(config);

        return transcryptor;
      } catch (error) {
        if (error instanceof TranscryptorError) {
          throw PseudonymServiceError.transcryptorError(error);
        }
        throw error;
      }
    });

    service.transcryptors = await Promise.all(transcryptorPromises);
    return service;
  }

  /**
   * Restore a PseudonymService from a saved state
   */
  public static async restore(
    config: PAASConfig,
    auths: SystemAuths,
    sessionIds: EncryptionContexts,
    sessionKeyShares: SystemSessionKeyShares,
    sessionKeys: SessionKeys,
  ): Promise<PseudonymService> {
    const service = new PseudonymService(config);

    // Restore all transcryptors
    const transcryptorPromises = config.transcryptors.map(async (tc) => {
      const auth = auths.get(tc.system_id);
      if (!auth) {
        throw PseudonymServiceError.missingAuth(tc.system_id);
      }

      const sessionId = sessionIds.get(tc.system_id);
      if (!sessionId) {
        throw PseudonymServiceError.missingSession(tc.system_id);
      }

      const keyShare = sessionKeyShares[tc.system_id];
      if (!keyShare) {
        throw PseudonymServiceError.missingSessionKeyShare(tc.system_id);
      }

      try {
        return await TranscryptorClient.restore(tc, auth, sessionId, keyShare);
      } catch (error) {
        if (error instanceof TranscryptorError) {
          throw PseudonymServiceError.transcryptorError(error);
        }
        throw error;
      }
    });

    service.transcryptors = await Promise.all(transcryptorPromises);

    // Restore PEP client
    service.pepCryptoClient = PEPClient.restore(sessionKeys);

    return service;
  }

  /**
   * Save the current state of the PseudonymService
   */
  public dump(): PseudonymServiceDump {
    if (!this.pepCryptoClient) {
      throw PseudonymServiceError.uninitializedPEPClient();
    }
    const sessions = this.getCurrentSessions();

    // Get session keys from PEP client
    const sessionKeys = this.pepCryptoClient.dump();

    // Get session key shares from transcryptors
    const sessionKeyShares: SystemSessionKeyShares = {};
    for (const transcryptor of this.transcryptors) {
      const keyShares = transcryptor.getKeyShares();
      if (keyShares) {
        sessionKeyShares[transcryptor.getSystemId()] = keyShares;
      }
    }

    return {
      sessions,
      sessionKeys,
      sessionKeyShares,
    };
  }

  /**
   * Check if the PEP crypto client is initialized
   */
  public isInitialized(): boolean {
    return this.pepCryptoClient !== null;
  }

  /**
   * Initialize the PseudonymService by starting sessions with all transcryptors
   */
  public async init(): Promise<void> {
    const sks: SessionKeyShares[] = [];

    // Start sessions with all transcryptors
    for (const transcryptor of this.transcryptors) {
      try {
        const { keyShares } = await transcryptor.startSession();
        sks.push(keyShares);
      } catch (error) {
        if (error instanceof TranscryptorError) {
          throw PseudonymServiceError.transcryptorError(error);
        }
        throw error;
      }
    }

    // Initialize the PEP crypto client
    this.pepCryptoClient = new PEPClient(
      blindedGlobalKeys(this.config.blinded_global_keys),
      sks,
    );
  }

  /**
   * End all sessions
   */
  public async end(): Promise<void> {
    // End sessions with all transcryptors
    const promises = this.transcryptors.map(async (transcryptor) => {
      try {
        await transcryptor.endSession();
      } catch (error) {
        if (error instanceof TranscryptorError) {
          throw PseudonymServiceError.transcryptorError(error);
        }
        throw error;
      }
    });

    await Promise.all(promises);
  }

  /**
   * Refresh a transcryptor's session
   */
  public async refreshSession(transcryptorIndex: number): Promise<void> {
    if (
      transcryptorIndex < 0 ||
      transcryptorIndex >= this.transcryptors.length
    ) {
      throw new Error(`Invalid transcryptor index: ${transcryptorIndex}`);
    }

    const transcryptor = this.transcryptors[transcryptorIndex];
    const oldKeyShares = transcryptor.getKeyShares();

    try {
      // Start a new session for the transcryptor
      const { keyShares: newKeyShares } = await transcryptor.startSession();

      // Update the session key in the PEP crypto client if it exists
      if (oldKeyShares && this.pepCryptoClient) {
        this.pepCryptoClient.updateSessionSecretKeys(
          oldKeyShares,
          newKeyShares,
        );
      } else {
        // Otherwise initialize all sessions
        await this.init();
      }
    } catch (error) {
      if (error instanceof TranscryptorError) {
        throw PseudonymServiceError.transcryptorError(error);
      }
      throw error;
    }
  }

  /**
   * Call `convert` for every transcryptor in turn. If one of them does not know our session (any
   * more), start a new session with it and try again.
   */
  private async throughTranscryptors(
    sessionsFrom: EncryptionContexts,
    convert: (
      transcryptor: TranscryptorClient,
      conversion: Conversion,
    ) => Promise<void>,
    domainFrom?: PseudonymizationDomain,
    domainTo?: PseudonymizationDomain,
  ): Promise<void> {
    if (!this.pepCryptoClient) {
      await this.init();
    }

    for (const [index, transcryptor] of this.transcryptors.entries()) {
      const systemId = transcryptor.getSystemId();
      const sessionFrom = sessionsFrom.get(systemId);
      if (!sessionFrom) {
        throw PseudonymServiceError.missingSession(systemId);
      }
      // Reads the session of the transcryptor anew for every attempt.
      const attempt = async () => {
        const sessionTo = transcryptor.getSessionId();
        if (!sessionTo) {
          throw PseudonymServiceError.uninitializedTranscryptor();
        }
        await convert(transcryptor, {
          // eslint-disable-next-line camelcase
          domain_from: domainFrom,
          // eslint-disable-next-line camelcase
          domain_to: domainTo,
          // eslint-disable-next-line camelcase
          session_from: sessionFrom,
          // eslint-disable-next-line camelcase
          session_to: sessionTo,
        });
      };

      try {
        try {
          await attempt();
        } catch (error) {
          if (
            error instanceof TranscryptorError &&
            error.type === TranscryptorErrorType.InvalidSession
          ) {
            await this.refreshSession(index);
            await attempt();
          } else {
            throw error;
          }
        }
      } catch (error) {
        if (error instanceof TranscryptorError) {
          throw PseudonymServiceError.transcryptorError(error);
        }
        throw error;
      }
    }
  }

  /**
   * Transform an encrypted pseudonym into your own pseudonym.
   * `publicKey` is the key it is encrypted under: that of the sender, see getPublicKeys.
   */
  public async pseudonymize<T extends AnyEncryptedPseudonym>(
    encrypted: T,
    publicKey: PublicKeyOf<T>,
    sessionsFrom: EncryptionContexts,
    domainFrom: PseudonymizationDomain,
    domainTo: PseudonymizationDomain,
  ): Promise<T> {
    let data = { result: encrypted, publicKey };
    await this.throughTranscryptors(
      sessionsFrom,
      async (transcryptor, conversion) => {
        data = await transcryptor.convert(
          "pseudonymize",
          data.result,
          data.publicKey,
          conversion,
        );
      },
      domainFrom,
      domainTo,
    );
    return data.result;
  }

  /**
   * Transform a batch of encrypted pseudonyms into your own pseudonyms.
   * The order of the result is different, to prevent linking.
   */
  public async pseudonymizeBatch<T extends AnyEncryptedPseudonym>(
    encrypted: EncryptedBatch<T>,
    sessionsFrom: EncryptionContexts,
    domainFrom: PseudonymizationDomain,
    domainTo: PseudonymizationDomain,
  ): Promise<EncryptedBatch<T>> {
    if (encrypted.items.length === 0) {
      return encrypted;
    }
    const codec = codecOf(encrypted.items[0]);
    const result = await this.convertBatch(
      "pseudonymize",
      codec.path,
      {
        items: encrypted.items.map(codec.encode),
        // eslint-disable-next-line camelcase
        public_key: encrypted.publicKey,
      },
      sessionsFrom,
      domainFrom,
      domainTo,
    );
    return {
      items: result.items.map(codec.decode) as T[],
      publicKey: result.public_key as PublicKeyOf<T>,
    };
  }

  /**
   * Transform an attribute encrypted in another session into one you can decrypt.
   * `publicKey` is the key it is encrypted under: that of the sender, see getPublicKeys.
   */
  public async rekey<T extends AnyEncryptedAttribute>(
    encrypted: T,
    publicKey: PublicKeyOf<T>,
    sessionsFrom: EncryptionContexts,
  ): Promise<T> {
    let data = { result: encrypted, publicKey };
    await this.throughTranscryptors(
      sessionsFrom,
      async (transcryptor, conversion) => {
        data = await transcryptor.convert(
          "rekey",
          data.result,
          data.publicKey,
          conversion,
        );
      },
    );
    return data.result;
  }

  /**
   * Transform a batch of attributes encrypted in another session into ones you can decrypt.
   * The order of the result is different, to prevent linking.
   */
  public async rekeyBatch<T extends AnyEncryptedAttribute>(
    encrypted: EncryptedBatch<T>,
    sessionsFrom: EncryptionContexts,
  ): Promise<EncryptedBatch<T>> {
    if (encrypted.items.length === 0) {
      return encrypted;
    }
    const codec = codecOf(encrypted.items[0]);
    const result = await this.convertBatch(
      "rekey",
      codec.path,
      {
        items: encrypted.items.map(codec.encode),
        // eslint-disable-next-line camelcase
        public_key: encrypted.publicKey,
      },
      sessionsFrom,
    );
    return {
      items: result.items.map(codec.decode) as T[],
      publicKey: result.public_key as PublicKeyOf<T>,
    };
  }

  /**
   * Transform encrypted data into data you can decrypt.
   * `publicKey` is the key it is encrypted under: that of the sender, see getPublicKeys.
   */
  public async transcrypt<T extends AnyEncryptedData>(
    encrypted: T,
    publicKey: PublicKeyOf<T>,
    sessionsFrom: EncryptionContexts,
    domainFrom: PseudonymizationDomain,
    domainTo: PseudonymizationDomain,
  ): Promise<T> {
    let data = { result: encrypted, publicKey };
    await this.throughTranscryptors(
      sessionsFrom,
      async (transcryptor, conversion) => {
        data = await transcryptor.convert(
          "transcrypt",
          data.result,
          data.publicKey,
          conversion,
        );
      },
      domainFrom,
      domainTo,
    );
    return data.result;
  }

  /**
   * Transform a batch of encrypted data into data you can decrypt.
   * The order of the result is different, to prevent linking.
   */
  public async transcryptBatch<T extends AnyEncryptedData>(
    encrypted: EncryptedBatch<T>,
    sessionsFrom: EncryptionContexts,
    domainFrom: PseudonymizationDomain,
    domainTo: PseudonymizationDomain,
  ): Promise<EncryptedBatch<T>> {
    if (encrypted.items.length === 0) {
      return encrypted;
    }
    const codec = codecOf(encrypted.items[0]);
    const result = await this.convertBatch(
      "transcrypt",
      codec.path,
      {
        items: encrypted.items.map(codec.encode),
        // eslint-disable-next-line camelcase
        public_key: encrypted.publicKey,
      },
      sessionsFrom,
      domainFrom,
      domainTo,
    );
    return {
      items: result.items.map(codec.decode) as T[],
      publicKey: result.public_key as PublicKeyOf<T>,
    };
  }

  /**
   * Like transcryptBatch, for a batch of JSON values that is in JSON itself, as it arrived from a
   * server. The result is in JSON as well. Decode and decrypt it with a JsonDecryptor, which can be
   * done in a Web Worker.
   */
  public async transcryptJsonBatch(
    encrypted: EncryptedBatchJson,
    sessionsFrom: EncryptionContexts,
    domainFrom: PseudonymizationDomain,
    domainTo: PseudonymizationDomain,
  ): Promise<EncryptedBatchJson> {
    return this.convertBatch(
      "transcrypt",
      pepJson.path,
      encrypted,
      sessionsFrom,
      domainFrom,
      domainTo,
    );
  }

  /**
   * Pass a batch in JSON through all transcryptors.
   */
  private async convertBatch(
    operation: Operation,
    type: string,
    encrypted: EncryptedBatchJson,
    sessionsFrom: EncryptionContexts,
    domainFrom?: PseudonymizationDomain,
    domainTo?: PseudonymizationDomain,
  ): Promise<EncryptedBatchJson> {
    let batch = encrypted;
    if (batch.items.length > 0) {
      await this.throughTranscryptors(
        sessionsFrom,
        async (transcryptor, conversion) => {
          batch = await transcryptor.convertBatch(
            operation,
            type,
            batch,
            conversion,
          );
        },
        domainFrom,
        domainTo,
      );
    }
    return batch;
  }

  /**
   * What is needed to decrypt data of the current session elsewhere, such as in a Web Worker. Get it
   * right after transcrypting the data, as a session can be replaced by a new one later.
   * This is secret: do not store it or send it to a server.
   */
  public getSessionSecrets(): SessionSecrets {
    return {
      blindedGlobalKeys: { ...this.config.blinded_global_keys },
      keyShares: this.transcryptors.map((transcryptor) => {
        const shares = transcryptor.getKeyShares();
        if (!shares) {
          throw PseudonymServiceError.uninitializedTranscryptor();
        }
        return {
          pseudonym: shares.pseudonym.toHex(),
          attribute: shares.attribute.toHex(),
        };
      }),
    };
  }

  /**
   * Encryptable message types
   */
  public async encrypt(
    message: Pseudonym,
  ): Promise<
    [EncryptedPseudonym, EncryptionContexts, PublicKeyOf<EncryptedPseudonym>]
  >;
  public async encrypt(
    message: Attribute,
  ): Promise<
    [EncryptedAttribute, EncryptionContexts, PublicKeyOf<EncryptedAttribute>]
  >;
  public async encrypt(
    message: LongPseudonym,
  ): Promise<
    [
      LongEncryptedPseudonym,
      EncryptionContexts,
      PublicKeyOf<LongEncryptedPseudonym>,
    ]
  >;
  public async encrypt(
    message: LongAttribute,
  ): Promise<
    [
      LongEncryptedAttribute,
      EncryptionContexts,
      PublicKeyOf<LongEncryptedAttribute>,
    ]
  >;
  public async encrypt(
    message: PepJsonValue,
  ): Promise<
    [
      EncryptedPepJsonValue,
      EncryptionContexts,
      PublicKeyOf<EncryptedPepJsonValue>,
    ]
  >;
  /**
   * Encrypt a message using the PEPClient.
   * Polymorphic: accepts Pseudonym, Attribute, LongPseudonym, LongAttribute, or PepJsonValue.
   */
  public async encrypt(
    message:
      Pseudonym | Attribute | LongPseudonym | LongAttribute | PepJsonValue,
  ): Promise<
    [
      (
        | EncryptedPseudonym
        | EncryptedAttribute
        | LongEncryptedPseudonym
        | LongEncryptedAttribute
        | EncryptedPepJsonValue
      ),
      EncryptionContexts,
      PublicKey | PublicKeys,
    ]
  > {
    if (!this.pepCryptoClient) {
      await this.init();
    }

    if (!this.pepCryptoClient) {
      throw PseudonymServiceError.uninitializedPEPClient();
    }

    let encrypted:
      | EncryptedPseudonym
      | EncryptedAttribute
      | LongEncryptedPseudonym
      | LongEncryptedAttribute
      | EncryptedPepJsonValue;

    if (message instanceof Pseudonym) {
      encrypted = this.pepCryptoClient.encryptPseudonym(message);
    } else if (message instanceof Attribute) {
      encrypted = this.pepCryptoClient.encryptData(message);
    } else if (message instanceof LongPseudonym) {
      encrypted = this.pepCryptoClient.encryptLongPseudonym(message);
    } else if (message instanceof LongAttribute) {
      encrypted = this.pepCryptoClient.encryptLongData(message);
    } else if (message instanceof PepJsonValue) {
      encrypted = this.pepCryptoClient.encryptJson(message);
    } else {
      throw new Error("Unsupported message type for encryption");
    }

    return [encrypted, this.getCurrentSessions(), this.publicKeyFor(message)];
  }

  /**
   * Batch encrypt messages using the PEPClient.
   * All messages must be of the same type.
   */
  public async encryptBatch(
    messages: Pseudonym[],
  ): Promise<[EncryptedBatch<EncryptedPseudonym>, EncryptionContexts]>;
  public async encryptBatch(
    messages: Attribute[],
  ): Promise<[EncryptedBatch<EncryptedAttribute>, EncryptionContexts]>;
  public async encryptBatch(
    messages: LongPseudonym[],
  ): Promise<[EncryptedBatch<LongEncryptedPseudonym>, EncryptionContexts]>;
  public async encryptBatch(
    messages: LongAttribute[],
  ): Promise<[EncryptedBatch<LongEncryptedAttribute>, EncryptionContexts]>;
  public async encryptBatch(
    messages: PepJsonValue[],
  ): Promise<[EncryptedBatch<EncryptedPepJsonValue>, EncryptionContexts]>;
  public async encryptBatch(
    messages:
      | Pseudonym[]
      | Attribute[]
      | LongPseudonym[]
      | LongAttribute[]
      | PepJsonValue[],
  ): Promise<[EncryptedBatch<any>, EncryptionContexts]> {
    if (!this.pepCryptoClient) {
      await this.init();
    }

    if (!this.pepCryptoClient) {
      throw PseudonymServiceError.uninitializedPEPClient();
    }

    if (messages.length === 0) {
      return [
        { items: [], publicKey: this.getPublicKeys() },
        this.getCurrentSessions(),
      ];
    }

    const first = messages[0];
    let encrypted:
      | EncryptedPseudonym[]
      | EncryptedAttribute[]
      | LongEncryptedPseudonym[]
      | LongEncryptedAttribute[]
      | EncryptedPepJsonValue[];

    if (first instanceof Pseudonym) {
      encrypted = this.pepCryptoClient.encryptPseudonymBatch(
        messages as Pseudonym[],
      );
    } else if (first instanceof Attribute) {
      encrypted = this.pepCryptoClient.encryptDataBatch(
        messages as Attribute[],
      );
    } else if (first instanceof LongPseudonym) {
      encrypted = this.pepCryptoClient.encryptLongPseudonymBatch(
        messages as LongPseudonym[],
      );
    } else if (first instanceof LongAttribute) {
      encrypted = this.pepCryptoClient.encryptLongDataBatch(
        messages as LongAttribute[],
      );
    } else if (first instanceof PepJsonValue) {
      encrypted = this.pepCryptoClient.encryptJsonBatch(
        messages as PepJsonValue[],
      );
    } else {
      throw new Error("Unsupported message type for batch encryption");
    }

    return [
      { items: encrypted, publicKey: this.publicKeyFor(first) },
      this.getCurrentSessions(),
    ];
  }

  /**
   * Get the public keys of the current session. Whoever transcrypts something that was encrypted in
   * it needs them. encrypt and encryptBatch return the one that is needed.
   */
  public getPublicKeys(): PublicKeys {
    if (!this.pepCryptoClient) {
      throw PseudonymServiceError.uninitializedPEPClient();
    }
    const keys = this.pepCryptoClient.dump().public();
    return {
      pseudonym: keys.pseudonym[0].toHex(),
      attribute: keys.attribute[0].toHex(),
    };
  }

  private publicKeyFor(
    message:
      Pseudonym | Attribute | LongPseudonym | LongAttribute | PepJsonValue,
  ): PublicKey | PublicKeys {
    const keys = this.getPublicKeys();
    if (message instanceof Pseudonym || message instanceof LongPseudonym) {
      return keys.pseudonym;
    }
    if (message instanceof Attribute || message instanceof LongAttribute) {
      return keys.attribute;
    }
    return keys;
  }

  /**
   * Get the current sessions
   */
  public getCurrentSessions(): EncryptionContexts {
    const sessionsMap = new Map<SystemId, EncryptionContext>();

    for (const transcryptor of this.transcryptors) {
      const sessionId = transcryptor.getSessionId();
      if (!sessionId) {
        throw PseudonymServiceError.uninitializedTranscryptor();
      }

      sessionsMap.set(transcryptor.getSystemId(), sessionId);
    }

    return new EncryptionContexts(sessionsMap);
  }

  /**
   * Decryptable encrypted types
   */
  public decrypt(encrypted: EncryptedPseudonym): Pseudonym;
  public decrypt(encrypted: EncryptedAttribute): Attribute;
  public decrypt(encrypted: LongEncryptedPseudonym): LongPseudonym;
  public decrypt(encrypted: LongEncryptedAttribute): LongAttribute;
  public decrypt(encrypted: EncryptedPepJsonValue): PepJsonValue;
  /**
   * Decrypt an encrypted message using the PEPClient.
   * Polymorphic: accepts EncryptedPseudonym, EncryptedAttribute, LongEncryptedPseudonym, LongEncryptedAttribute, or EncryptedPepJsonValue.
   */
  public decrypt(
    encrypted:
      | EncryptedPseudonym
      | EncryptedAttribute
      | LongEncryptedPseudonym
      | LongEncryptedAttribute
      | EncryptedPepJsonValue,
  ): Pseudonym | Attribute | LongPseudonym | LongAttribute | PepJsonValue {
    if (!this.pepCryptoClient) {
      throw PseudonymServiceError.uninitializedPEPClient();
    }

    if (encrypted instanceof EncryptedPseudonym) {
      return this.pepCryptoClient.decryptPseudonym(encrypted);
    } else if (encrypted instanceof EncryptedAttribute) {
      return this.pepCryptoClient.decryptData(encrypted);
    } else if (encrypted instanceof LongEncryptedPseudonym) {
      return this.pepCryptoClient.decryptLongPseudonym(encrypted);
    } else if (encrypted instanceof LongEncryptedAttribute) {
      return this.pepCryptoClient.decryptLongData(encrypted);
    } else if (encrypted instanceof EncryptedPepJsonValue) {
      return this.pepCryptoClient.decryptJson(encrypted);
    } else {
      throw new Error("Unsupported message type for decryption");
    }
  }

  /**
   * Batch decrypt encrypted messages using the PEPClient.
   * All messages must be of the same type.
   */
  public decryptBatch(encrypted: EncryptedPseudonym[]): Pseudonym[];
  public decryptBatch(encrypted: EncryptedAttribute[]): Attribute[];
  public decryptBatch(encrypted: LongEncryptedPseudonym[]): LongPseudonym[];
  public decryptBatch(encrypted: LongEncryptedAttribute[]): LongAttribute[];
  public decryptBatch(encrypted: EncryptedPepJsonValue[]): PepJsonValue[];
  public decryptBatch(
    encrypted:
      | EncryptedPseudonym[]
      | EncryptedAttribute[]
      | LongEncryptedPseudonym[]
      | LongEncryptedAttribute[]
      | EncryptedPepJsonValue[],
  ):
    | Pseudonym[]
    | Attribute[]
    | LongPseudonym[]
    | LongAttribute[]
    | PepJsonValue[] {
    if (!this.pepCryptoClient) {
      throw PseudonymServiceError.uninitializedPEPClient();
    }

    if (encrypted.length === 0) {
      return [];
    }

    const first = encrypted[0];

    if (first instanceof EncryptedPseudonym) {
      return this.pepCryptoClient.decryptPseudonymBatch(
        encrypted as EncryptedPseudonym[],
      );
    } else if (first instanceof EncryptedAttribute) {
      return this.pepCryptoClient.decryptDataBatch(
        encrypted as EncryptedAttribute[],
      );
    } else if (first instanceof LongEncryptedPseudonym) {
      return this.pepCryptoClient.decryptLongPseudonymBatch(
        encrypted as LongEncryptedPseudonym[],
      );
    } else if (first instanceof LongEncryptedAttribute) {
      return this.pepCryptoClient.decryptLongDataBatch(
        encrypted as LongEncryptedAttribute[],
      );
    } else if (first instanceof EncryptedPepJsonValue) {
      return this.pepCryptoClient.decryptJsonBatch(
        encrypted as EncryptedPepJsonValue[],
      );
    } else {
      throw new Error("Unsupported message type for batch decryption");
    }
  }
}
