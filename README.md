# PAAS client (JavaScript/TypeScript)

[![npm](https://img.shields.io/npm/v/@nolai/paas-client.svg)](https://www.npmjs.com/package/@nolai/paas-client)
[![Downloads](https://img.shields.io/npm/dm/@nolai/paas-client.svg)](https://www.npmjs.com/package/@nolai/paas-client)
[![License](https://img.shields.io/npm/l/@nolai/paas-client.svg)](https://github.com/NOLAI/paas-client-js/blob/main/LICENSE)

This project contains the JavaScript/TypeScript client implementation for PAAS, the PEP Authorisation API Service (or _Pseudonymization as a Service_).
It implements interaction with multiple [PAAS servers](https://github.com/NOLAI/paas-server) using the [PAAS API](https://github.com/NOLAI/paas-api).

PAAS forms a REST API around [`libpep`](https://github.com/NOLAI/libpep) for homomorphic pseudonymization.
Using multiple PAAS transcryptors, it is possible to blindly convert encrypted pseudonyms, encrypted by clients, into different encrypted pseudonyms for different clients, in a distributed manner.
As long as 1 transcryptor is not compromised, the pseudonymization is secure, meaning that nobody can link pseudonyms of different clients together.

Each transcryptor is able to enforce access control policies, such as only allowing pseudonymization for certain domains or contexts.
This way, using PAAS, you can enforce central monitoring and control over unlinkable data processing in different domains or contexts.

## Installation

The JS/TS client is available [here](https://www.npmjs.com/package/@nolai/paas-client)

To install it, run:

`npm install @nolai/paas-client @nolai/libpep-wasm`

or

`yarn add @nolai/paas-client @nolai/libpep-wasm`

> [!CAUTION]
> Make sure to allways have the same `@nolai/libpep-wasm` version as `@nolai/paas-client`. Some bundlers could download the other version and paas-client would be not using the same wasm file that you use in other parts of your project

## Usage

We provide a simple example of how to use the client.

```typescript
const auths = SystemAuths.fromTokens(
  new Map([
    ["test_system_1", "test_token_1"],
    ["test_system_2", "test_token_2"],
  ]),
);
const service = await PseudonymService.new(config, auths);
await service.init();

// The sender encrypts a batch. It contains the public key it is encrypted under, and has to be sent
// along with the sessions.
const [batch, sessions] = await service.encryptBatch(values);

// The receiver has it transcrypted to its own domain and session, and decrypts it.
const received = await service.transcryptBatch(
  batch,
  sessions,
  "domain1",
  "domain2",
);
const decrypted = service.decryptBatch(received.items);

// If the batch arrived as JSON, it does not have to be decoded first. This is faster, and the
// decryption can be done in a Web Worker: JsonDecryptor only needs plain data.
const json = await service.transcryptJsonBatch(
  batchJson,
  sessions,
  "domain1",
  "domain2",
);
const objects = new JsonDecryptor(service.getSessionSecrets()).decrypt(
  json.items,
);

// For a single item, send the public key along separately.
const [encrypted, contexts, publicKey] = await service.encrypt(pseudonym);
const result = await service.pseudonymize(
  encrypted,
  publicKey,
  contexts,
  "domain1",
  "domain2",
);
```
