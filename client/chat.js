const chat = {
    activeRecipient: null,
    activeRecipientId: null,
    activeRoomId: null,
    typingTimer: null,

    loadDM: async (username) => {
        chat.activeRecipient = username;
        chat.activeRecipientId = null;
        chat.activeRoomId = null;
        ui.setActiveChat(username, "DIRECT MESSAGE");
        app.ws.send(JSON.stringify({ type: "fetch_dm", username }));
        try {
            const peer = await app.getRecipientPublicKey(username);
            chat.activeRecipientId = peer.userId;
            const firstUse = window.cryptoState.trustIdentity(peer.username, peer.signaturePublicKey);
            const fingerprint = await window.cryptoState.fingerprint(peer.signaturePublicKey);
            ui.showPeerFingerprint(peer.username, fingerprint);
            if (firstUse) ui.showStatus("First contact: compare " + peer.username + "'s signing-key fingerprint through a separate trusted channel.", true);
        } catch (error) {
            ui.showStatus(error.message, true);
        }
    },

    loadRoom: async (roomId, name, fetchMembers = true) => {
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
                        const firstUse = window.cryptoState.trustIdentity(member.username, member.signature_public_key);
                        if (firstUse) {
                            const fp = await window.cryptoState.fingerprint(member.signature_public_key);
                            ui.showStatus("First contact with " + member.username + ". Verify fingerprint: " + fp, true);
                        }
                    }
                    recipients[String(member.id)] = member.public_key;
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
                const recipients = {
                    [String(auth.userId)]: app.myKeys.kemPublicKeyBase64,
                    [String(peer.userId)]: peer.publicKey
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
            await window.cryptoState.verifyMessage(
                message,
                message.senderSignaturePublicKey,
                message.sender
            );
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
            ui.appendMessage("SECURITY", "Message hidden: " + error.message, message.timestamp, "text", false);
            ui.showStatus("Message authenticity or key verification failed. Do not trust this message until the sender's fingerprint is verified.", true);
        }
    },

    renderHistory: async (messages) => {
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
