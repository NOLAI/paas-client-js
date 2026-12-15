import {
  EncryptedAttribute,
  EncryptedPepJsonValue,
  EncryptedPseudonym,
  LongEncryptedAttribute,
  LongEncryptedPseudonym,
} from "@nolai/libpep-wasm";
import {
  AnyEncrypted,
  AnyEncryptedData,
  EncryptedData,
  isEncryptedPepJsonValue,
  isLongEncryptedData,
  LongEncryptedData,
} from "./messages.js";

/**
 * How a type of encrypted data is named in paths and represented in JSON.
 */
export interface Codec {
  path: string;
  encode(item: AnyEncrypted): unknown;
  decode(json: unknown): AnyEncrypted;
}

function required<T>(value: T | undefined): T {
  if (value === undefined) {
    throw new Error("Invalid ciphertext");
  }
  return value;
}

const pseudonym: Codec = {
  path: "pseudonym",
  encode: (item) => (item as EncryptedPseudonym).toBase64(),
  decode: (json) => required(EncryptedPseudonym.fromBase64(json as string)),
};

const longPseudonym: Codec = {
  path: "long_pseudonym",
  encode: (item) => (item as LongEncryptedPseudonym).serialize(),
  decode: (json) => LongEncryptedPseudonym.deserialize(json as string),
};

const attribute: Codec = {
  path: "attribute",
  encode: (item) => (item as EncryptedAttribute).toBase64(),
  decode: (json) => required(EncryptedAttribute.fromBase64(json as string)),
};

const longAttribute: Codec = {
  path: "long_attribute",
  encode: (item) => (item as LongEncryptedAttribute).serialize(),
  decode: (json) => LongEncryptedAttribute.deserialize(json as string),
};

export const pepJson: Codec = {
  path: "json",
  encode: (item) => JSON.parse((item as EncryptedPepJsonValue).toJSON()),
  decode: (json) => EncryptedPepJsonValue.fromJSON(JSON.stringify(json)),
};

/**
 * A record is the pseudonyms joined with `|`, a `;`, and the attributes joined with `|`.
 */
const record: Codec = {
  path: "record",
  encode: (item) => {
    const data = item as EncryptedData;
    return [data.encrypted_pseudonym, data.encrypted_attribute]
      .map((part) => part.map((x) => x.toBase64()).join("|"))
      .join(";");
  },
  decode: (json) => {
    const [pseudonyms, attributes] = (json as string)
      .split(";")
      .map((part) => (part === "" ? [] : part.split("|")));
    return {
      // eslint-disable-next-line camelcase
      encrypted_pseudonym: pseudonyms.map(pseudonym.decode),
      // eslint-disable-next-line camelcase
      encrypted_attribute: attributes.map(attribute.decode),
    } as EncryptedData;
  },
};

/**
 * A long record is like a record, but with items joined with `~`, after their number and a `:`.
 */
const longRecord: Codec = {
  path: "long_record",
  encode: (item) => {
    const data = item as LongEncryptedData;
    return [data.encrypted_pseudonym, data.encrypted_attribute]
      .map(
        (part) => `${part.length}:${part.map((x) => x.serialize()).join("~")}`,
      )
      .join(";");
  },
  decode: (json) => {
    const [pseudonyms, attributes] = (json as string).split(";").map((part) => {
      const [count, items] = part.split(":");
      return count === "0" ? [] : items.split("~");
    });
    return {
      // eslint-disable-next-line camelcase
      encrypted_pseudonym: pseudonyms.map(longPseudonym.decode),
      // eslint-disable-next-line camelcase
      encrypted_attribute: attributes.map(longAttribute.decode),
    } as LongEncryptedData;
  },
};

export function codecOf(item: AnyEncrypted): Codec {
  if (item instanceof EncryptedPseudonym) return pseudonym;
  if (item instanceof LongEncryptedPseudonym) return longPseudonym;
  if (item instanceof EncryptedAttribute) return attribute;
  if (item instanceof LongEncryptedAttribute) return longAttribute;
  if (isEncryptedPepJsonValue(item as AnyEncryptedData)) return pepJson;
  return isLongEncryptedData(item as AnyEncryptedData) ? longRecord : record;
}
