const chat = {
    activeRecipient: null,
    activeRecipientId: null,
    activeRoomId: null,
    typingTimer: null,
    lastConversationPrefix: "spearchat.last-conversation.v1.",

    rememberConversation: (conversation) => {
        if (!auth.username) return;
        try {
            localStorage.setItem(
                chat.lastConversationPrefix + auth.username.toLowerCase(),
                JSON.stringify(conversation)
            );
        } catch {
            // Conversation history remains on the server even if local preference storage is unavailable.
        }
    },

    restoreLastConversation: (rooms = [], dms = []) => {
        if (!auth.username) return false;
        let saved;
        try {
            saved = JSON.parse(localStorage.getItem(
                chat.lastConversationPrefix + auth.username.toLowerCase()
            ) || "null");
        } catch {
            saved = null;
        }
        if (!saved || typeof saved !== "object") return false;

        if (saved.type === "dm" && typeof saved.username === "string") {
            const peer = dms.find(user =>
                user.username && user.username.toLowerCase() === saved.username.toLowerCase()
            );
            if (peer) {
                chat.loadDM(peer.username);
                return true;
            }
        }

        if (saved.type === "room") {
            const room = rooms.find(item => Number(item.id) === Number(saved.roomId));
            if (room) {
                chat.loadRoom(room.id, room.name);
                return true;
            }
        }

        try {
            localStorage.removeItem(chat.lastConversationPrefix + auth.username.toLowerCase());
        } catch {}
        return false;
    },

    loadDM: async (username) => {
        chat.rememberConversation({ type: "dm", username });
        chat.activeRecipient = username;
        chat.activeRecipientId = null;
        chat.activeRoomId = null;
        ui.setActiveChat(username, "DIRECT MESSAGE");
        app.ws.send(JSON.stringify({ type: "fetch_dm", username }));
        try {
            const peer = await app.getRecipientPublicKey(username);
            chat.activeRecipientId = peer.userId;
            const firstSeen = window.cryptoState.trustIdentity(
                peer.username,
                peer.signaturePublicKey,
                peer.publicKey,
                peer.kemPublicKeySignature
            );
            const fingerprint = await window.cryptoState.fingerprint(peer.signaturePublicKey);
            ui.showPeerFingerprint(peer.username, fingerprint, firstSeen);
            if (firstSeen) {
                ui.showStatus(
                    "First contact: this valid signing identity was pinned automatically. For stronger protection against first-contact impersonation, compare the fingerprint through a separate trusted channel. Future key changes will be blocked.",
                    false
                );
            }
        } catch (error) {
            ui.showStatus(error.message, true);
        }
    },

    loadRoom: async (roomId, name, fetchMembers = true) => {
        chat.rememberConversation({ type: "room", roomId: Number(roomId) });
        chat.activeRecipient = null;
        chat.activeRecipientId = null;
        chat.activeRoomId = Number(roomId);
        ui.setActiveChat(name, "ENCRYPTED ROOM");
        if (fetchMembers || !app.roomMembers[roomId]) {
            app.ws.send(JSON.stringify({ type: "get_room_members", roomId: Number(roomId) }));
        }
        app.ws.send(JSON.stringify({ type: "fetch_room", roomId: Number(roomId) }));
    },

    createRoom: () => {
        const name = prompt("Room name (1–64 characters):");
        if (!name || !name.trim()) return;
        const memberText = prompt("Invite usernames, separated by commas. Leave blank for a private room:");
        const members = (memberText || "")
            .split(",")
            .map(value => value.trim().toLowerCase())
            .filter(Boolean);
        app.ws.send(JSON.stringify({
            type: "create_room",
            name: name.trim(),
            members
        }));
    },

    handleTyping: () => {
        if (!chat.activeRecipient) return;
        clearTimeout(chat.typingTimer);
        app.ws.send(JSON.stringify({
            type: "typing",
            to: chat.activeRecipient
        }));
        chat.typingTimer = setTimeout(() => {}, 800);
    },

    sendForm: async (event) => {
        if (event) event.preventDefault();
        const input = document.getElementById("chat-input");
        const plaintext = input.value.trim();
        if (!plaintext) return;
        input.value = "";

        try {
            let encrypted;
            if (chat.activeRoomId) {
                const members = await app.getRoomMembers(chat.activeRoomId);
                const recipients = {};
                for (const member of members) {
                    if (!member.public_key || !member.signature_public_key) {
                        throw new Error(member.username + " has not registered ML-KEM / ML-DSA keys");
                    }
                    if (member.id !== auth.userId) {
                        const firstSeen = window.cryptoState.trustIdentity(
                            member.username,
                            member.signature_public_key,
                            member.public_key,
                            member.public_key_signature
                        );
                        if (firstSeen) {
                            const fp = await window.cryptoState.fingerprint(member.signature_public_key);
                            ui.showPeerFingerprint(member.username, fp, true);
                            ui.showStatus(
                                member.username + "'s valid signing identity was pinned automatically on first use. Key changes will be blocked.",
                                false
                            );
                        }
                    }
                    recipients[String(member.id)] = {
                        publicKey: member.public_key,
                        signaturePublicKey: member.signature_public_key,
                        kemPublicKeySignature: member.public_key_signature
                    };
                }
                encrypted = await window.cryptoState.encryptMessage(
                    plaintext, recipients, auth.userId, null, chat.activeRoomId
                );
                app.ws.send(JSON.stringify({
                    type: "room",
                    roomId: chat.activeRoomId,
                    ...encrypted
                }));
            } else if (chat.activeRecipient) {
                const peer = await app.getRecipientPublicKey(chat.activeRecipient);
                chat.activeRecipientId = peer.userId;
                const firstSeen = window.cryptoState.trustIdentity(
                    peer.username,
                    peer.signaturePublicKey,
                    peer.publicKey,
                    peer.kemPublicKeySignature
                );
                if (firstSeen) {
                    const fp = await window.cryptoState.fingerprint(peer.signaturePublicKey);
                    ui.showPeerFingerprint(peer.username, fp, true);
                    ui.showStatus(
                        "First contact: the valid signing identity was pinned automatically. Compare the fingerprint out of band for stronger first-contact assurance.",
                        false
                    );
                }
                const recipients = {
                    [String(auth.userId)]: {
                        publicKey: app.myKeys.kemPublicKeyBase64,
                        signaturePublicKey: app.myKeys.signaturePublicKeyBase64,
                        kemPublicKeySignature: app.myKeys.kemPublicKeySignatureBase64
                    },
                    [String(peer.userId)]: {
                        publicKey: peer.publicKey,
                        signaturePublicKey: peer.signaturePublicKey,
                        kemPublicKeySignature: peer.kemPublicKeySignature
                    }
                };
                encrypted = await window.cryptoState.encryptMessage(
                    plaintext, recipients, auth.userId, peer.userId, null
                );
                app.ws.send(JSON.stringify({
                    type: "dm",
                    recipientId: peer.userId,
                    ...encrypted
                }));
            } else {
                throw new Error("Select a direct message or room first");
            }
            ui.appendMessage(auth.username, plaintext, encrypted.timestamp, "text", true);
        } catch (error) {
            ui.showStatus("Message not sent: " + error.message, true);
        }
    },

    receive: async (message, forceDisplay = false) => {
        try {
            const verification = await window.cryptoState.verifyMessage(
                message,
                message.senderSignaturePublicKey,
                message.sender
            );
            if (verification.firstSeen) {
                const fingerprint = await window.cryptoState.fingerprint(message.senderSignaturePublicKey);
                ui.showPeerFingerprint(message.sender, fingerprint, true);
                ui.showStatus(
                    message.sender + "'s first valid message signature was verified and the identity key was pinned automatically. Compare the fingerprint out of band for stronger first-contact assurance.",
                    false
                );
            }
            const plaintext = await window.cryptoState.decryptMessage(message, auth.userId);
            const isActive =
                (message.type === "dm" && (
                    message.senderId === chat.activeRecipientId ||
                    message.senderId === auth.userId && message.recipientId === chat.activeRecipientId
                )) ||
                (message.type === "room" && Number(message.roomId) === Number(chat.activeRoomId));
            if (isActive || forceDisplay) {
                ui.appendMessage(message.sender, plaintext, message.timestamp, "text", message.senderId === auth.userId);
                ui.hideTypingIndicator();
            } else {
                ui.showStatus("New encrypted message from " + message.sender + ". Open the conversation to view it.", false);
            }
        } catch (error) {
            if (message.senderSignaturePublicKey) {
                try {
                    const fingerprint = await window.cryptoState.fingerprint(message.senderSignaturePublicKey);
                    const trusted = window.cryptoState.isTrustedIdentity(message.sender, message.senderSignaturePublicKey);
                    ui.showPeerFingerprint(message.sender, fingerprint, !trusted, message.senderSignaturePublicKey);
                } catch {}
            }
            ui.appendMessage("SECURITY", "MESSAGE HIDDEN — " + error.message, message.timestamp, "text", false);
            ui.showStatus(
                "This message failed automatic authenticity verification and was not decrypted. " + error.message,
                true
            );
        }
    },

    renderHistory: async (messages, context = {}) => {
        // Ignore a delayed history response if the user has already opened another conversation.
        if (context.username &&
            (!chat.activeRecipient || chat.activeRecipient.toLowerCase() !== context.username.toLowerCase())) {
            return;
        }
        if (context.roomId != null && Number(chat.activeRoomId) !== Number(context.roomId)) {
            return;
        }
        ui.clearMessages();
        for (const message of messages) {
            await chat.receive(message, true);
        }
    }
};

document.addEventListener("DOMContentLoaded", () => {
    const input = document.getElementById("chat-input");
    const newRoom = document.getElementById("new-conv");
    const backup = document.getElementById("export-key-backup");
    if (input) {
        input.addEventListener("keydown", event => {
            if (event.key === "Enter" && !event.shiftKey) {
                chat.sendForm(event);
            } else {
                chat.handleTyping();
            }
        });
    }
    if (newRoom) newRoom.addEventListener("click", chat.createRoom);
    if (backup) backup.addEventListener("click", app.exportKeyBackup);
});
