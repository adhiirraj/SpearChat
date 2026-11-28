import assert from "node:assert/strict";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const receiver = ml_kem768.keygen();
const encapsulated = ml_kem768.encapsulate(receiver.publicKey);
const decapsulated = ml_kem768.decapsulate(encapsulated.cipherText, receiver.secretKey);
assert.deepEqual(decapsulated, encapsulated.sharedSecret, "ML-KEM-768 shared secrets must match");

const signingKeys = ml_dsa65.keygen();
const message = new TextEncoder().encode("SpearChat cryptographic round-trip test");
const signature = ml_dsa65.sign(message, signingKeys.secretKey);
assert.equal(ml_dsa65.verify(signature, message, signingKeys.publicKey), true);
assert.equal(ml_dsa65.verify(signature, new TextEncoder().encode("tampered"), signingKeys.publicKey), false);

const base64 = bytes => Buffer.from(bytes).toString("base64");
const kemPublicKeyBase64 = base64(receiver.publicKey);
const certificateMessage = new TextEncoder().encode(
    "SpearChat ML-KEM-768 identity key v1:" + kemPublicKeyBase64
);
const kemCertificate = ml_dsa65.sign(certificateMessage, signingKeys.secretKey);
assert.equal(
    ml_dsa65.verify(kemCertificate, certificateMessage, signingKeys.publicKey),
    true,
    "ML-DSA identity must authenticate the exact ML-KEM public key"
);
const substitutedKemKey = ml_kem768.keygen();
const substitutedMessage = new TextEncoder().encode(
    "SpearChat ML-KEM-768 identity key v1:" + base64(substitutedKemKey.publicKey)
);
assert.equal(
    ml_dsa65.verify(kemCertificate, substitutedMessage, signingKeys.publicKey),
    false,
    "A substituted ML-KEM public key must fail its identity certificate"
);

console.log("ML-KEM-768, ML-DSA-65, and signed KEM identity-binding tests passed.");
