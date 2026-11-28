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

api.trustIdentity("alice_test", alice.signaturePublicKeyBase64);
assert.equal(await api.verifyMessage(encrypted, alice.signaturePublicKeyBase64, "alice_test"), true);

api.setKeys(bob);
assert.equal(await api.decryptMessage(encrypted, 2), "private integration test");

const tampered = { ...encrypted, ciphertext: encrypted.ciphertext.slice(0, -4) + "AAAA" };
await assert.rejects(
    () => api.verifyMessage(tampered, alice.signaturePublicKeyBase64, "alice_test"),
    "Signed message modifications must be rejected"
);

console.log("Browser key persistence, signed KEM identities, message signatures, and AES-GCM round trip passed.");
