import {
  EncryptedData,
  JsonDecryptor,
  LongEncryptedData,
  PAASConfig,
  PseudonymService,
  SystemAuths,
  TranscryptorConfig,
} from "../dist/paas-client.js";
import {
  Attribute,
  LongAttribute,
  LongPseudonym,
  PepJsonValue,
  Pseudonym,
} from "@nolai/libpep-wasm";
import { setupServer } from "msw/node";
import { http, HttpResponse } from "msw";

const SHARE =
  "5f5289d6909083257b9372c362a1905a0f0370181c5b75af812815513edcda0a";
const OTHER_SHARE =
  "5f5289d6909083257b9372c362a1905a0f0370181c5b75af812815513edcda09";
let share = SHARE;
const KEY = "6cc6d8c611e2ce3ab06c2328954726d50505419d92160bb21e128fd49397940d";
const systems = ["t1", "t2"];
const config: PAASConfig = {
  // eslint-disable-next-line camelcase
  blinded_global_keys: { pseudonym: KEY, attribute: KEY },
  // eslint-disable-next-line camelcase
  global_public_keys: { pseudonym: KEY, attribute: KEY },
  transcryptors: systems.map(
    (id) => new TranscryptorConfig(id, `http://${id}.example`),
  ),
};

/**
 * Transcryptors that return what they get, if it is for their current session. The shares are the
 * same for every session, so that the client can decrypt the result.
 */
const current = new Map<string, string>();
let started = 0;
let calls: { path: string; body: any }[] = [];
const server = setupServer(
  ...systems.flatMap((id) => [
    http.get(`http://${id}.example/status`, () =>
      HttpResponse.json({
        // eslint-disable-next-line camelcase
        system_id: id,
        timestamp: "2026-01-01T00:00:00Z",
        // eslint-disable-next-line camelcase
        version_info: {
          // eslint-disable-next-line camelcase
          protocol_version: "0.15.0",
          // eslint-disable-next-line camelcase
          min_supported_version: "0.15.0",
        },
      }),
    ),
    http.get(`http://${id}.example/config`, () => HttpResponse.json(config)),
    http.post(`http://${id}.example/sessions/start`, () => {
      current.set(id, `${id}_${++started}`);
      return HttpResponse.json({
        // eslint-disable-next-line camelcase
        session_id: current.get(id),
        // eslint-disable-next-line camelcase
        session_key_shares: { pseudonym: share, attribute: share },
      });
    }),
    http.post(`http://${id}.example/:operation/:type`, async (info) => {
      const body = (await info.request.json()) as any;
      calls.push({ path: new URL(info.request.url).pathname, body });
      if (body.session_to !== current.get(id)) {
        return HttpResponse.json({ error: "Unknown session" }, { status: 404 });
      }
      return HttpResponse.json({
        result: body.encrypted,
        // eslint-disable-next-line camelcase
        public_key: body.public_key,
      });
    }),
  ]),
);

async function newService(): Promise<PseudonymService> {
  const tokens = new Map(systems.map((id) => [id, "token"]));
  const service = await PseudonymService.new(
    config,
    SystemAuths.fromTokens(tokens),
  );
  await service.init();
  return service;
}

describe("Sessions and types", () => {
  beforeAll(() => server.listen());
  beforeEach(() => (calls = []));
  afterAll(() => server.close());

  test("An expired session is replaced and used", async () => {
    const service = await newService();
    const values = [1, 2, 3].map((n) => PepJsonValue.fromValue({ n }));
    const [batch, sessions] = await service.encryptBatch(values);
    const transcrypt = () => service.transcryptBatch(batch, sessions, "a", "b");
    await transcrypt();
    expect(calls.length).toBe(2);

    systems.forEach((id) => current.set(id, "ended"));
    calls = [];
    const result = await transcrypt();
    // For both: refused, and again with the new session.
    expect(calls.length).toBe(4);
    expect(calls[1].body.session_to).toBe(current.get("t1"));
    expect(calls[3].body.session_to).toBe(current.get("t2"));
    expect(calls[1].body.session_to).not.toBe(calls[0].body.session_to);
    const numbers = service
      .decryptBatch(result.items)
      .map((v) => Object.fromEntries(v.toJson()).n);
    expect(numbers).toEqual([1, 2, 3]);

    calls = [];
    await transcrypt();
    expect(calls.length).toBe(2);
  });

  test("Session secrets are those of the new session after a renewal", async () => {
    const service = await newService();
    const before = service.getSessionSecrets();
    // Plain data, as it has to be for a Web Worker
    expect(JSON.parse(JSON.stringify(before))).toEqual(before);

    share = OTHER_SHARE;
    await service.refreshSession(0);
    share = SHARE;
    const after = service.getSessionSecrets();
    expect(after).not.toEqual(before);

    const value = PepJsonValue.fromValue({ text: "secret" });
    const [batch] = await service.encryptBatch([value]);
    const items = [JSON.parse(batch.items[0].toJSON())];
    expect(new JsonDecryptor(after).decrypt(items)).toEqual([
      { text: "secret" },
    ]);
    expect(() => new JsonDecryptor(before).decrypt(items)).toThrow();
  });

  test("Batches contain their public key", async () => {
    const service = await newService();
    const keys = service.getPublicKeys();
    expect(keys.pseudonym).toMatch(/^[0-9a-f]{64}$/);

    const json = [PepJsonValue.fromValue({ n: 1 })];
    const [batch, sessions] = await service.encryptBatch(json);
    const result = await service.transcryptBatch(batch, sessions, "a", "b");
    expect(calls[0].path).toBe("/transcrypt_batch/json");
    expect(calls[0].body.encrypted.public_key).toEqual(keys);
    expect(result.publicKey).toEqual(keys);

    // The same batch as it arrives from a server
    const received = JSON.parse(JSON.stringify(calls[0].body.encrypted));
    const fromJson = await service.transcryptJsonBatch(
      received,
      sessions,
      "a",
      "b",
    );
    expect(fromJson.public_key).toEqual(keys);
    const decryptor = new JsonDecryptor(service.getSessionSecrets());
    expect(decryptor.decrypt(fromJson.items)).toEqual([{ n: 1 }]);

    const pseudonyms = [Pseudonym.random(), Pseudonym.random()];
    const [encrypted] = await service.encryptBatch(pseudonyms);
    expect(encrypted.publicKey).toBe(keys.pseudonym);

    calls = [];
    const empty = { items: [], publicKey: keys };
    expect(
      (await service.transcryptBatch(empty, sessions, "a", "b")).items,
    ).toEqual([]);
    expect(calls.length).toBe(0);
  });

  test("Single items and records of every type", async () => {
    const service = await newService();
    const keys = service.getPublicKeys();
    const pseudonym = Pseudonym.random();
    const [encrypted, sessions, publicKey] = await service.encrypt(pseudonym);
    expect(publicKey).toBe(keys.pseudonym);
    const result = await service.pseudonymize(
      encrypted,
      publicKey,
      sessions,
      "a",
      "b",
    );
    expect(service.decrypt(result).toHex()).toBe(pseudonym.toHex());

    const attribute = Attribute.random();
    const [encryptedAttribute, , attributeKey] =
      await service.encrypt(attribute);
    expect(attributeKey).toBe(keys.attribute);
    await service.rekey(encryptedAttribute, attributeKey, sessions);
    expect(calls[calls.length - 1].path).toBe("/rekey/attribute");

    const record: EncryptedData = {
      // eslint-disable-next-line camelcase
      encrypted_pseudonym: [encrypted],
      // eslint-disable-next-line camelcase
      encrypted_attribute: [encryptedAttribute, encryptedAttribute],
    };
    const transcrypted = await service.transcrypt(
      record,
      keys,
      sessions,
      "a",
      "b",
    );
    expect(calls[calls.length - 1].path).toBe("/transcrypt/record");
    expect(calls[calls.length - 1].body.encrypted).toMatch(
      /^[^|;]{88};[^|;]{88}\|[^|;]{88}$/,
    );
    expect(transcrypted.encrypted_attribute.length).toBe(2);
    expect(service.decrypt(transcrypted.encrypted_pseudonym[0]).toHex()).toBe(
      pseudonym.toHex(),
    );

    const text = "longer than one block of sixteen bytes";
    const [longPseudonym] = await service.encrypt(
      LongPseudonym.fromStringPadded(text),
    );
    const [longAttribute] = await service.encrypt(
      LongAttribute.fromStringPadded(text),
    );
    const longRecord: LongEncryptedData = {
      // eslint-disable-next-line camelcase
      encrypted_pseudonym: [longPseudonym],
      // eslint-disable-next-line camelcase
      encrypted_attribute: [longAttribute],
    };
    const longResult = await service.transcrypt(
      longRecord,
      keys,
      sessions,
      "a",
      "b",
    );
    expect(calls[calls.length - 1].path).toBe("/transcrypt/long_record");
    expect(
      service.decrypt(longResult.encrypted_attribute[0]).toStringPadded(),
    ).toBe(text);
  });
});
