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

console.log("ML-KEM-768 encapsulation and ML-DSA-65 signature round trips passed.");
