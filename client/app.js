const app = {
    ws: new WebSocket(
        (window.location.protocol === "https:" ? "wss://" : "ws://") +
        window.location.host + "/ws"
    ),
    myKeys: null,
    pkCache: {},
    pendingPkResolvers: {},
    pendingRoomResolvers: {},
    roomMembers: {},

    init: () => {
        app.ws.addEventListener("open", () => {
            const indicator = document.getElementById("connection-status");
            if (indicator) indicator.textContent = "CONNECTED";
        });
        app.ws.addEventListener("close", () => {
            const indicator = document.getElementById("connection-status");
            if (indicator) indicator.textContent = "DISCONNECTED — RELOAD TO RECONNECT";
        });
        app.ws.addEventListener("error", () => {
            const indicator = document.getElementById("connection-status");
            if (indicator) indicator.textContent = "CONNECTION ERROR";
        });

        app.ws.onmessage = async (event) => {
            let message;
            try {
                message = JSON.parse(event.data);
            } catch {
                return;
            }

            if (message.type === "error" || message.error) {
                auth.handleError(message);
                return;
            }

            if (message.type === "register_success") {
                auth.handleSuccess(message);
                return;
            }

            if (message.type === "login_success") {
                auth.handleSuccess(message);
                return;
            }

            if (message.type === "auth_success") {
                await app.handleAuthenticated(message);
                return;
            }

            if (message.type === "keys_registered") {
                app.ws.send(JSON.stringify({ type: "fetch_sidebar" }));
                auth.handleSuccess({ type: "auth_success" });
                return;
            }

            if (message.type === "pk_response") {
                const resolver = app.pendingPkResolvers[message.username.toLowerCase()];
                if (resolver) {
                    delete app.pendingPkResolvers[message.username.toLowerCase()];
                    if (message.publicKey && message.userId) {
                        const result = {
                            userId: message.userId,
                            username: message.username,
                            publicKey: message.publicKey,
                            signaturePublicKey: message.signaturePublicKey,
                            kemPublicKeySignature: message.kemPublicKeySignature
                        };
                        app.pkCache[message.username.toLowerCase()] = result;
                        resolver.resolve(result);
                    } else {
                        resolver.reject(new Error(message.error || "User has no registered cryptographic identity"));
                    }
                }
                return;
            }

            if (message.type === "room_members") {
                const roomId = Number(message.roomId);
                app.roomMembers[roomId] = Array.isArray(message.members) ? message.members : [];
                if (Number(chat.activeRoomId) === roomId) {
                    ui.renderMembers(app.roomMembers[roomId]);
                }
                const resolver = app.pendingRoomResolvers[roomId];
                if (resolver) {
                    delete app.pendingRoomResolvers[roomId];
                    resolver.resolve(app.roomMembers[roomId]);
                }
                return;
            }

            if (message.type === "room_created") {
                app.roomMembers[Number(message.room.id)] = Array.isArray(message.members) ? message.members : [];
                ui.addRoomToList(message.room);
                chat.loadRoom(message.room.id, message.room.name, false);
                return;
            }

            if (message.type === "room_added") {
                ui.addRoomToList(message.room);
                return;
            }

            if (message.type === "sidebar_data") {
                const rooms = message.rooms || [];
                const dms = message.dms || [];
                ui.renderRoomList(rooms);
                ui.renderDMList(dms);
                if (!chat.restoreLastConversation(rooms, dms)) {
                    ui.setActiveChat("SELECT A CONVERSATION", "");
                }
                return;
            }

            if (message.type === "message_history") {
                chat.renderHistory(message.messages || [], {
                    username: message.username || null,
                    roomId: message.roomId == null ? null : message.roomId
                });
                return;
            }

            if (message.type === "dm" || message.type === "room") {
                chat.receive(message);
                return;
            }

            if (message.type === "typing") {
                ui.showTypingIndicator(message.sender);
            }
        };
    },

    handleAuthenticated: async (message) => {
        try {
            const bundle = await window.cryptoState.loadOrCreate(
                message.username,
                auth.unlockPassword,
                {
                    kemPublicKey: message.publicKey || "",
                    signaturePublicKey: message.signaturePublicKey || "",
                    kemPublicKeySignature: message.kemPublicKeySignature || ""
                }
            );
            auth.unlockPassword = null;
            app.myKeys = bundle;
            window.cryptoState.setKeys(bundle);
            auth.username = message.username;
            auth.userId = message.userId;

            app.ws.send(JSON.stringify({
                type: "register_keys",
                publicKey: bundle.kemPublicKeyBase64,
                signaturePublicKey: bundle.signaturePublicKeyBase64,
                kemPublicKeySignature: bundle.kemPublicKeySignatureBase64
            }));
            ui.showFingerprint(await window.cryptoState.fingerprint(bundle.signaturePublicKeyBase64));
            ui.showStatus("Keys unlocked in this browser. Export an encrypted backup before changing devices.", false);
        } catch (error) {
            auth.unlockPassword = null;
            ui.showError(error.message || "Could not unlock cryptographic keys");
            app.ws.close(1008, "Key unlock failed");
        }
    },

    getRecipientPublicKey: (username) => {
        const normalized = username.trim().toLowerCase();
        if (app.pkCache[normalized]) return Promise.resolve(app.pkCache[normalized]);
        if (app.pendingPkResolvers[normalized]) return new Promise((resolve, reject) => {
            const old = app.pendingPkResolvers[normalized];
            app.pendingPkResolvers[normalized] = {
                resolve: value => { old.resolve(value); resolve(value); },
                reject
            };
        });
        return new Promise((resolve, reject) => {
            app.pendingPkResolvers[normalized] = { resolve, reject };
            app.ws.send(JSON.stringify({ type: "get_pk", username: normalized }));
        });
    },

    getRoomMembers: (roomId) => {
        if (app.roomMembers[roomId]) return Promise.resolve(app.roomMembers[roomId]);
        return new Promise((resolve, reject) => {
            app.pendingRoomResolvers[roomId] = { resolve, reject };
            app.ws.send(JSON.stringify({ type: "get_room_members", roomId }));
        });
    },

    exportKeyBackup: () => {
        try {
            window.cryptoState.exportBackup(auth.username);
            ui.showStatus("Encrypted key backup downloaded. Keep it somewhere private.", false);
        } catch (error) {
            ui.showError(error.message);
        }
    }
};

document.addEventListener("DOMContentLoaded", app.init);
