import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const cryptoState = (() => {
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const STORAGE_PREFIX = "spearchat.keys.v3.";
    const TRUST_PREFIX = "spearchat.trusted-signing-keys.v1.";
    const KDF_ITERATIONS = 600000;
    const KEM_CERT_CONTEXT = "SpearChat ML-KEM-768 identity key v1:";

    function toBase64(input) {
        const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
        let binary = "";
        for (let offset = 0; offset < bytes.length; offset += 0x8000) {
            binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
        }
        return btoa(binary);
    }

    function fromBase64(value) {
        if (typeof value !== "string" || value.length > 100000) throw new Error("Invalid encoded key material");
        const binary = atob(value);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    }

    function canonicalMessage(message) {
        // The browser signs Date.toISOString() values (millisecond precision,
        // UTC "Z"). PostgreSQL TIMESTAMPTZ serializes the same instant as
        // "+00:00" and may include six fractional digits. Normalize before
        // reconstructing the signed payload so persisted messages verify
        // identically to their live WebSocket form.
        const parsedTimestamp = new Date(message.timestamp);
        if (!Number.isFinite(parsedTimestamp.getTime())) {
            throw new Error("Invalid signed message timestamp");
        }
        const canonicalTimestamp = parsedTimestamp.toISOString();
        const envelopes = {};
        for (const key of Object.keys(message.envelopes || {}).sort((a, b) => Number(a) - Number(b))) {
            const envelope = message.envelopes[key];
            envelopes[key] = {
                kemCiphertext: envelope.kemCiphertext,
                salt: envelope.salt,
                wrapNonce: envelope.wrapNonce,
                wrappedKey: envelope.wrappedKey
            };
        }
        return JSON.stringify({
            version: 1,
            senderId: Number(message.senderId),
            recipientId: message.recipientId == null ? null : Number(message.recipientId),
            roomId: message.roomId == null ? null : Number(message.roomId),
            timestamp: canonicalTimestamp,
            ciphertext: String(message.ciphertext),
            nonce: String(message.nonce),
            envelopes
        });
    }

    async function deriveStorageKey(password, salt, iterations = KDF_ITERATIONS) {
        const material = await crypto.subtle.importKey(
            "raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]
        );
        return crypto.subtle.deriveKey(
            { name: "PBKDF2", hash: "SHA-256", salt, iterations },
            material,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    async function encryptBundle(username, password, keyBundle) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const storageKey = await deriveStorageKey(password, salt);
        const plaintext = encoder.encode(JSON.stringify({
            kemPublicKey: toBase64(keyBundle.kemPublicKey),
            kemSecretKey: toBase64(keyBundle.kemSecretKey),
            signaturePublicKey: toBase64(keyBundle.signaturePublicKey),
            signatureSecretKey: toBase64(keyBundle.signatureSecretKey),
            kemPublicKeySignature: toBase64(keyBundle.kemPublicKeySignature)
        }));
        const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, storageKey, plaintext);
        return {
            format: "spearchat-key-backup-v3",
            username,
            kdf: "PBKDF2-SHA256",
            iterations: KDF_ITERATIONS,
            salt: toBase64(salt),
            iv: toBase64(iv),
            ciphertext: toBase64(new Uint8Array(encrypted))
        };
    }

    async function decryptBundle(record, password) {
        if (!record || record.format !== "spearchat-key-backup-v3" ||
            record.kdf !== "PBKDF2-SHA256" ||
            !Number.isInteger(record.iterations) ||
            record.iterations < 600000 || record.iterations > 2000000) {
            throw new Error("Unsupported or invalid encrypted key backup");
        }
        const storageKey = await deriveStorageKey(password, fromBase64(record.salt), record.iterations);
        let plaintext;
        try {
            plaintext = await crypto.subtle.decrypt(
                { name: "AES-GCM", iv: fromBase64(record.iv) },
                storageKey,
                fromBase64(record.ciphertext)
            );
        } catch (error) {
            throw new Error("Could not unlock your private keys. Check your password or restore the correct backup. (" + error.message + ")");
        }
        const decoded = JSON.parse(decoder.decode(plaintext));
        const bundle = {
            kemPublicKey: fromBase64(decoded.kemPublicKey),
            kemSecretKey: fromBase64(decoded.kemSecretKey),
            signaturePublicKey: fromBase64(decoded.signaturePublicKey),
            signatureSecretKey: fromBase64(decoded.signatureSecretKey),
            kemPublicKeySignature: fromBase64(decoded.kemPublicKeySignature)
        };
        if (bundle.kemPublicKey.length !== 1184 || bundle.kemSecretKey.length !== 2400 ||
            bundle.signaturePublicKey.length !== 1952 || bundle.signatureSecretKey.length !== 4032 ||
            bundle.kemPublicKeySignature.length !== 3309) {
            throw new Error("Key backup has unexpected ML-KEM / ML-DSA key lengths");
        }
        if (!verifyKemCertificate(
            toBase64(bundle.kemPublicKey),
            toBase64(bundle.signaturePublicKey),
            toBase64(bundle.kemPublicKeySignature)
        )) {
            throw new Error("Your encrypted backup contains an invalid ML-KEM identity certificate");
        }
        return bundle;
    }

    async function loadOrCreate(username, password, remoteKeys = {}) {
        if (!username || !password) throw new Error("Login credentials are required to unlock your keys");
        const storageKey = STORAGE_PREFIX + username.toLowerCase();
        const stored = localStorage.getItem(storageKey);
        let bundle;

        if (stored) {
            const record = JSON.parse(stored);
            bundle = await decryptBundle(record, password);
        } else {
            const remoteKem = remoteKeys.kemPublicKey || "";
            const remoteSig = remoteKeys.signaturePublicKey || "";
            if (remoteKem && fromBase64(remoteKem).length === 1184 &&
                remoteSig && fromBase64(remoteSig).length === 1952) {
                throw new Error("Your server has an ML-KEM identity key but this browser has no private-key backup. Import your encrypted key backup before continuing.");
            }
            const kem = ml_kem768.keygen();
            const signature = ml_dsa65.keygen();
            const kemPublicKeyBase64 = toBase64(kem.publicKey);
            const kemPublicKeySignature = ml_dsa65.sign(
                encoder.encode(KEM_CERT_CONTEXT + kemPublicKeyBase64),
                signature.secretKey
            );
            bundle = {
                kemPublicKey: kem.publicKey,
                kemSecretKey: kem.secretKey,
                signaturePublicKey: signature.publicKey,
                signatureSecretKey: signature.secretKey,
                kemPublicKeySignature
            };
            const record = await encryptBundle(username.toLowerCase(), password, bundle);
            localStorage.setItem(storageKey, JSON.stringify(record));
        }

        const kemPublicKey = toBase64(bundle.kemPublicKey);
        const signaturePublicKey = toBase64(bundle.signaturePublicKey);
        const kemPublicKeySignature = toBase64(bundle.kemPublicKeySignature);
        const remoteKemLength = remoteKeys.kemPublicKey ? fromBase64(remoteKeys.kemPublicKey).length : 0;
        const remoteSignatureLength = remoteKeys.signaturePublicKey ? fromBase64(remoteKeys.signaturePublicKey).length : 0;
        if (remoteKemLength === 1184 && remoteKeys.kemPublicKey !== kemPublicKey) {
            throw new Error("Your local ML-KEM key does not match the server identity. Login stopped to prevent silent key replacement.");
        }
        if (remoteSignatureLength === 1952 && remoteKeys.signaturePublicKey !== signaturePublicKey) {
            throw new Error("Your local ML-DSA key does not match the server identity. Login stopped to prevent silent key replacement.");
        }
        if (remoteKemLength === 1184) {
            if (!remoteKeys.kemPublicKeySignature || !verifyKemCertificate(
                remoteKeys.kemPublicKey,
                remoteKeys.signaturePublicKey,
                remoteKeys.kemPublicKeySignature
            )) {
                throw new Error("The server's ML-KEM key is not authenticated by its pinned ML-DSA identity. Login stopped.");
            }
            if (remoteKeys.kemPublicKeySignature !== kemPublicKeySignature) {
                throw new Error("Your local ML-KEM certificate does not match the server identity.");
            }
        }

        return {
            ...bundle,
            kemPublicKeyBase64: kemPublicKey,
            kemPublicKeySignatureBase64: kemPublicKeySignature,
            signaturePublicKeyBase64: signaturePublicKey
        };
    }

    async function importBackupFile(file, username) {
        if (!file || file.size > 100000) throw new Error("Backup file is missing or too large");
        const record = JSON.parse(await file.text());
        if (record.username !== username.trim().toLowerCase()) {
            throw new Error("This encrypted key backup belongs to a different username");
        }
        if (record.format !== "spearchat-key-backup-v3") throw new Error("Unsupported key backup format");
        localStorage.setItem(STORAGE_PREFIX + record.username, JSON.stringify(record));
    }

    function exportBackup(username) {
        const record = localStorage.getItem(STORAGE_PREFIX + username.toLowerCase());
        if (!record) throw new Error("No encrypted key backup is stored in this browser");
        const blob = new Blob([record], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "spearchat-" + username.toLowerCase() + "-key-backup.json";
        link.click();
        URL.revokeObjectURL(url);
    }

    function verifyKemCertificate(kemPublicKeyBase64, signaturePublicKeyBase64, certificateBase64) {
        try {
            const kemPublicKey = fromBase64(kemPublicKeyBase64);
            const signaturePublicKey = fromBase64(signaturePublicKeyBase64);
            const certificate = fromBase64(certificateBase64);
            if (kemPublicKey.length !== 1184 || signaturePublicKey.length !== 1952 || certificate.length !== 3309) {
                return false;
            }
            return ml_dsa65.verify(
                certificate,
                encoder.encode(KEM_CERT_CONTEXT + kemPublicKeyBase64),
                signaturePublicKey
            );
        } catch {
            return false;
        }
    }

    async function deriveWrappingKey(sharedSecret, salt) {
        const material = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
        return crypto.subtle.deriveKey(
            { name: "HKDF", hash: "SHA-256", salt, info: encoder.encode("SpearChat message-key wrap v1") },
            material,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    async function encryptMessage(plaintext, recipients, senderId, recipientId = null, roomId = null) {
        if (typeof plaintext !== "string" || !plaintext.length || encoder.encode(plaintext).length > 16000) {
            throw new Error("Message must contain 1–16,000 UTF-8 bytes");
        }
        const contentKeyBytes = crypto.getRandomValues(new Uint8Array(32));
        const contentKey = await crypto.subtle.importKey(
            "raw", contentKeyBytes, { name: "AES-GCM" }, false, ["encrypt"]
        );
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
            { name: "AES-GCM", iv: nonce }, contentKey, encoder.encode(plaintext)
        ));
        const envelopes = {};

        const recipientEntries = Object.entries(recipients).sort((a, b) => Number(a[0]) - Number(b[0]));
        if (!recipientEntries.length || recipientEntries.length > 50) {
            throw new Error("Invalid message recipient set");
        }

        for (const [userId, recipient] of recipientEntries) {
            if (!recipient || !verifyKemCertificate(
                recipient.publicKey,
                recipient.signaturePublicKey,
                recipient.kemPublicKeySignature
            )) {
                throw new Error("Recipient " + userId + " has an unauthenticated ML-KEM public key");
            }
            const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromBase64(recipient.publicKey));
            const salt = crypto.getRandomValues(new Uint8Array(32));
            const wrapNonce = crypto.getRandomValues(new Uint8Array(12));
            const wrappingKey = await deriveWrappingKey(sharedSecret, salt);
            const wrappedKey = new Uint8Array(await crypto.subtle.encrypt(
                { name: "AES-GCM", iv: wrapNonce }, wrappingKey, contentKeyBytes
            ));
            envelopes[String(userId)] = {
                kemCiphertext: toBase64(cipherText),
                salt: toBase64(salt),
                wrapNonce: toBase64(wrapNonce),
                wrappedKey: toBase64(wrappedKey)
            };
        }

        const unsigned = {
            version: 1,
            senderId: Number(senderId),
            recipientId: recipientId == null ? null : Number(recipientId),
            roomId: roomId == null ? null : Number(roomId),
            timestamp: new Date().toISOString(),
            ciphertext: toBase64(ciphertext),
            nonce: toBase64(nonce),
            envelopes
        };
        const signature = ml_dsa65.sign(encoder.encode(canonicalMessage(unsigned)), this.keys.signatureSecretKey);
        return { ...unsigned, signature: toBase64(signature) };
    }

    function readTrustedIdentities() {
        const raw = localStorage.getItem(TRUST_PREFIX + "map");
        if (!raw) return {};
        let trusted;
        try {
            trusted = JSON.parse(raw);
        } catch {
            throw new Error("The local identity-key store is unreadable. Refusing to trust new identities.");
        }
        if (!trusted || typeof trusted !== "object" || Array.isArray(trusted)) {
            throw new Error("The local identity-key store is invalid. Refusing to trust new identities.");
        }
        return trusted;
    }

    function isTrustedIdentity(username, signaturePublicKeyBase64) {
        const publicKey = fromBase64(signaturePublicKeyBase64);
        if (publicKey.length !== 1952) throw new Error("Invalid ML-DSA-65 signing identity");
        const normalized = String(username).trim().toLowerCase();
        const trusted = readTrustedIdentities();
        const previous = trusted[normalized];
        if (previous && previous !== signaturePublicKeyBase64) {
            throw new Error("The signing key for " + normalized + " changed. Messages are blocked until the identity change is independently verified.");
        }
        return previous === signaturePublicKeyBase64;
    }

    // Trust on first use (TOFU): pin a valid identity once, then reject every
    // later key change. If directory key material is supplied, also validate
    // that the signing key certifies the account's ML-KEM-768 public key.
    function trustIdentity(username, signaturePublicKeyBase64, kemPublicKeyBase64 = null, kemCertificateBase64 = null) {
        const normalized = String(username).trim().toLowerCase();
        if (!normalized) throw new Error("A username is required to pin an identity");
        const signaturePublicKey = fromBase64(signaturePublicKeyBase64);
        if (signaturePublicKey.length !== 1952) throw new Error("Invalid ML-DSA-65 signing identity");

        const hasKemMaterial = kemPublicKeyBase64 !== null || kemCertificateBase64 !== null;
        if (hasKemMaterial && (
            typeof kemPublicKeyBase64 !== "string" ||
            typeof kemCertificateBase64 !== "string" ||
            !verifyKemCertificate(kemPublicKeyBase64, signaturePublicKeyBase64, kemCertificateBase64)
        )) {
            throw new Error("The contact's ML-KEM key certificate is invalid. Identity was not pinned.");
        }

        const trusted = readTrustedIdentities();
        const previous = trusted[normalized];
        if (previous && previous !== signaturePublicKeyBase64) {
            throw new Error("The signing key for " + normalized + " changed. Messages are blocked until the identity change is independently verified.");
        }
        if (!previous) {
            trusted[normalized] = signaturePublicKeyBase64;
            localStorage.setItem(TRUST_PREFIX + "map", JSON.stringify(trusted));
        }
        return !previous;
    }

    async function verifyMessage(message, signaturePublicKeyBase64, senderUsername) {
        if (typeof message.senderPublicKey !== "string" ||
            typeof message.senderKemPublicKeySignature !== "string") {
            throw new Error("Sender identity certificate is missing. Message was not trusted.");
        }
        const signaturePublicKey = fromBase64(signaturePublicKeyBase64);
        const signature = fromBase64(message.signature);
        if (signaturePublicKey.length !== 1952 || signature.length !== 3309) {
            throw new Error("Invalid ML-DSA-65 message-signature material");
        }

        // Verify the actual message before pinning a first-seen sender key.
        // A bad signature must never create a trusted identity entry.
        const valid = ml_dsa65.verify(
            signature,
            encoder.encode(canonicalMessage(message)),
            signaturePublicKey
        );
        if (!valid) throw new Error("Message signature verification failed");

        const firstSeen = trustIdentity(
            senderUsername,
            signaturePublicKeyBase64,
            message.senderPublicKey,
            message.senderKemPublicKeySignature
        );
        return { verified: true, firstSeen };
    }

    async function decryptMessage(message, userId) {
        const envelope = message.envelopes && message.envelopes[String(userId)];
        if (!envelope) throw new Error("No encrypted key envelope for this account");
        const sharedSecret = ml_kem768.decapsulate(
            fromBase64(envelope.kemCiphertext), this.keys.kemSecretKey
        );
        const wrappingKey = await deriveWrappingKey(sharedSecret, fromBase64(envelope.salt));
        const contentKeyBytes = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: fromBase64(envelope.wrapNonce) },
            wrappingKey,
            fromBase64(envelope.wrappedKey)
        );
        const contentKey = await crypto.subtle.importKey(
            "raw", contentKeyBytes, { name: "AES-GCM" }, false, ["decrypt"]
        );
        const plaintext = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: fromBase64(message.nonce) },
            contentKey,
            fromBase64(message.ciphertext)
        );
        return decoder.decode(plaintext);
    }

    function setKeys(bundle) {
        this.keys = bundle;
    }

    async function fingerprint(publicKeyBase64) {
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", fromBase64(publicKeyBase64)));
        return Array.from(digest.slice(0, 16)).map(x => x.toString(16).padStart(2, "0")).join(":");
    }

    return {
        loadOrCreate,
        importBackupFile,
        exportBackup,
        encryptMessage,
        decryptMessage,
        verifyMessage,
        verifyKemCertificate,
        trustIdentity,
        isTrustedIdentity,
        setKeys,
        fingerprint,
        toBase64,
        fromBase64
    };
})();

window.cryptoState = cryptoState;
