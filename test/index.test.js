const { test } = require("node:test");
const assert = require("node:assert");
const crypto = require("crypto");
const GooglePaymentToken = require("../dist/cjs/index.js").default;

const RECIPIENT_ID = "merchant:12345678901234567890";
const future = () => String(Date.now() + 3600000);
const ecKeyPair = () => crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const spki = (key) => key.export({ type: "spki", format: "der" }).toString("base64");

function signedData(...parts) {
  return Buffer.concat(
    parts.flatMap((part) => {
      const length = Buffer.alloc(4);
      length.writeUInt32LE(Buffer.byteLength(part));
      return [length, Buffer.from(part)];
    })
  );
}

function rootKey(keyPair) {
  return { keyValue: spki(keyPair.publicKey), protocolVersion: "ECv2", keyExpiration: future() };
}

const merchant = ecKeyPair();
const merchantPem = merchant.privateKey.export({ type: "sec1", format: "pem" });

// Builds a token the way Google does: the root key signs the intermediate key,
// which signs the message encrypted for the merchant.
function buildToken(signIntermediate) {
  const intermediate = ecKeyPair();
  const signedKey = JSON.stringify({ keyValue: spki(intermediate.publicKey), keyExpiration: future() });

  const ephemeral = crypto.createECDH("prime256v1");
  ephemeral.generateKeys();
  const ephemeralPublicKey = ephemeral.getPublicKey();
  const { x, y } = merchant.publicKey.export({ format: "jwk" });
  const merchantPoint = Buffer.concat([Buffer.from([4]), Buffer.from(x, "base64url"), Buffer.from(y, "base64url")]);
  const sharedSecret = ephemeral.computeSecret(merchantPoint);
  const keys = Buffer.from(
    crypto.hkdfSync("sha256", Buffer.concat([ephemeralPublicKey, sharedSecret]), Buffer.alloc(32), "Google", 64)
  );

  const message = JSON.stringify({
    gatewayMerchantId: "test",
    messageExpiration: future(),
    messageId: "test-message",
    paymentMethod: "CARD",
    paymentMethodDetails: { pan: "4111111111111111", expirationMonth: 12, expirationYear: 2030, authMethod: "PAN_ONLY" },
  });
  const cipher = crypto.createCipheriv("aes-256-ctr", keys.subarray(0, 32), Buffer.alloc(16));
  const encryptedMessage = Buffer.concat([cipher.update(message), cipher.final()]);
  const tag = crypto.createHmac("sha256", keys.subarray(32)).update(encryptedMessage).digest();
  const signedMessage = JSON.stringify({
    encryptedMessage: encryptedMessage.toString("base64"),
    ephemeralPublicKey: ephemeralPublicKey.toString("base64"),
    tag: tag.toString("base64"),
  });

  return {
    protocolVersion: "ECv2",
    signature: crypto
      .sign("sha256", signedData("Google", RECIPIENT_ID, "ECv2", signedMessage), intermediate.privateKey)
      .toString("base64"),
    intermediateSigningKey: { signedKey, signatures: signIntermediate(signedData("Google", "ECv2", signedKey)) },
    signedMessage,
  };
}

const signWith = (keyPair) => (data) => crypto.sign("sha256", data, keyPair.privateKey).toString("base64");
const decrypt = (rootKeys, token) => new GooglePaymentToken(rootKeys, RECIPIENT_ID, merchantPem).decrypt(token);

test("decrypts a token whose intermediate key is signed by the root key", () => {
  const root = ecKeyPair();
  const token = buildToken((data) => [signWith(root)(data)]);

  assert.strictEqual(decrypt([rootKey(root)], token).paymentMethodDetails.pan, "4111111111111111");
});

test("rejects a token with no intermediate key signatures", () => {
  const root = ecKeyPair();
  const token = buildToken(() => []);

  assert.throws(() => decrypt([rootKey(root)], token), /Could not verify intermediate signing key signature/);
});

test("rejects an intermediate key signed by a key that is not a root key", () => {
  const root = ecKeyPair();
  const token = buildToken((data) => [signWith(ecKeyPair())(data)]);

  assert.throws(() => decrypt([rootKey(root)], token), /Could not verify intermediate signing key signature/);
});

test("accepts an intermediate key signed by any one of several root keys", () => {
  const [oldRoot, newRoot] = [ecKeyPair(), ecKeyPair()];
  const token = buildToken((data) => [signWith(newRoot)(data)]);

  assert.doesNotThrow(() => decrypt([rootKey(oldRoot), rootKey(newRoot)], token));
});

test("accepts a valid intermediate key signature listed after an invalid one", () => {
  const root = ecKeyPair();
  const token = buildToken((data) => [signWith(ecKeyPair())(data), signWith(root)(data)]);

  assert.doesNotThrow(() => decrypt([rootKey(root)], token));
});
