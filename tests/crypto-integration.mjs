import assert from "node:assert/strict";

const values = new Map();
globalThis.window = globalThis;
globalThis.localStorage = {
    getItem: key => values.has(key) ? values.get(key) : null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: key => values.delete(key)
};

await import("../client/crypto.bundle.js");
const api = globalThis.cryptoState;

const alice = await api.loadOrCreate("alice_test", "Alice test password 2026!", {});
const aliceAgain = await api.loadOrCreate("alice_test", "Alice test password 2026!", {});
assert.equal(alice.kemPublicKeyBase64, aliceAgain.kemPublicKeyBase64, "Alice's encrypted key backup must survive reload");
assert.equal(alice.signaturePublicKeyBase64, aliceAgain.signaturePublicKeyBase64, "Alice's signing identity must survive reload");
await assert.rejects(
    () => api.loadOrCreate("alice_test", "wrong password", {}),
    "Wrong password must not unlock private keys"
);

const bob = await api.loadOrCreate("bob_test", "Bob test password 2026!", {});
api.setKeys(alice);

const recipients = {
    "1": {
        publicKey: alice.kemPublicKeyBase64,
        signaturePublicKey: alice.signaturePublicKeyBase64,
        kemPublicKeySignature: alice.kemPublicKeySignatureBase64
    },
    "2": {
        publicKey: bob.kemPublicKeyBase64,
        signaturePublicKey: bob.signaturePublicKeyBase64,
        kemPublicKeySignature: bob.kemPublicKeySignatureBase64
    }
};

const encrypted = await api.encryptMessage("private integration test", recipients, 1, 2, null);
assert.equal(encrypted.envelopes["1"] !== undefined, true);
assert.equal(encrypted.envelopes["2"] !== undefined, true);
const signedMessage = {
    ...encrypted,
    senderPublicKey: alice.kemPublicKeyBase64,
    senderKemPublicKeySignature: alice.kemPublicKeySignatureBase64
};

const firstVerification = await api.verifyMessage(
    signedMessage, alice.signaturePublicKeyBase64, "alice_test"
);
assert.equal(firstVerification.verified, true);
assert.equal(firstVerification.firstSeen, true, "A first valid message must automatically pin its sender identity");
assert.equal(api.isTrustedIdentity("alice_test", alice.signaturePublicKeyBase64), true);

const repeatedVerification = await api.verifyMessage(
    signedMessage, alice.signaturePublicKeyBase64, "alice_test"
);
assert.equal(repeatedVerification.verified, true);
assert.equal(repeatedVerification.firstSeen, false, "An already pinned identity must not be re-pinned");

// PostgreSQL returns TIMESTAMPTZ values in an equivalent ISO form using
// +00:00 (and potentially extra fractional digits). That must not invalidate
// a signature created over the browser's original toISOString() timestamp.
const postgresTimestampMessage = {
    ...signedMessage,
    timestamp: signedMessage.timestamp.replace(/Z$/, "+00:00")
};
const persistedVerification = await api.verifyMessage(
    postgresTimestampMessage, alice.signaturePublicKeyBase64, "alice_test"
);
assert.equal(persistedVerification.verified, true);
assert.equal(persistedVerification.firstSeen, false);

assert.throws(
    () => api.trustIdentity("alice_test", bob.signaturePublicKeyBase64),
    /changed/,
    "A changed signing key must never replace an existing pin automatically"
);

api.setKeys(bob);
assert.equal(await api.decryptMessage(encrypted, 2), "private integration test");

const tampered = { ...signedMessage, ciphertext: signedMessage.ciphertext.slice(0, -4) + "AAAA" };
await assert.rejects(
    () => api.verifyMessage(tampered, alice.signaturePublicKeyBase64, "alice_test"),
    "Signed message modifications must be rejected"
);
await assert.rejects(
    () => api.verifyMessage(tampered, alice.signaturePublicKeyBase64, "eve_test"),
    "An invalid signature must not be trusted on first use"
);
assert.equal(
    api.isTrustedIdentity("eve_test", alice.signaturePublicKeyBase64),
    false,
    "An invalid message must not create a first-use identity pin"
);

const missingCertificate = { ...signedMessage };
delete missingCertificate.senderPublicKey;
delete missingCertificate.senderKemPublicKeySignature;
await assert.rejects(
    () => api.verifyMessage(missingCertificate, alice.signaturePublicKeyBase64, "no_certificate_test"),
    /certificate is missing/,
    "Messages without a sender identity certificate must not be pinned"
);
assert.equal(
    api.isTrustedIdentity("no_certificate_test", alice.signaturePublicKeyBase64),
    false,
    "A missing identity certificate must not create a first-use pin"
);

const invalidCertificate = {
    ...signedMessage,
    senderKemPublicKeySignature: bob.kemPublicKeySignatureBase64
};
await assert.rejects(
    () => api.verifyMessage(invalidCertificate, alice.signaturePublicKeyBase64, "mallory_test"),
    /certificate is invalid/,
    "A first-use identity must present a valid certificate binding its ML-KEM key"
);
assert.equal(
    api.isTrustedIdentity("mallory_test", alice.signaturePublicKeyBase64),
    false,
    "An invalid KEM certificate must not create a first-use identity pin"
);

console.log("Browser key persistence, signed KEM identities, message signatures, and AES-GCM round trip passed.");
