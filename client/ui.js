const ui = {
    switchAuthTab: (tabName) => {
        document.querySelectorAll(".auth-tabs button").forEach(button => button.classList.remove("active"));
        document.getElementById("tab-" + tabName).classList.add("active");
        document.getElementById("auth-submit-btn").textContent = tabName.toUpperCase();
        auth.mode = tabName;
        document.getElementById("auth-error").classList.add("hidden");
    },

    showError: (message) => {
        const element = document.getElementById("auth-error");
        if (element) {
            element.textContent = message;
            element.classList.remove("hidden");
        }
        ui.showStatus(message, true);
    },

    showStatus: (message, isError = false) => {
        const element = document.getElementById("app-status");
        if (!element) return;
        element.textContent = message;
        element.dataset.error = isError ? "true" : "false";
        element.classList.remove("hidden");
    },

    showFingerprint: (fingerprint) => {
        const element = document.getElementById("identity-fingerprint");
        if (element) element.textContent = "YOUR SIGNING KEY FINGERPRINT: " + fingerprint;
        const button = document.getElementById("trust-peer-key");
        if (button) button.classList.add("hidden");
    },

    showPeerFingerprint: (username, fingerprint, needsTrust, signaturePublicKey) => {
        const element = document.getElementById("identity-fingerprint");
        if (element) element.textContent = username.toUpperCase() + " SIGNING KEY: " + fingerprint + " — VERIFY OUT OF BAND";
        const button = document.getElementById("trust-peer-key");
        if (!button) return;
        button.dataset.username = username;
        button.dataset.publicKey = signaturePublicKey;
        button.classList.toggle("hidden", !needsTrust);
        button.onclick = () => {
            try {
                window.cryptoState.trustIdentity(button.dataset.username, button.dataset.publicKey);
                button.classList.add("hidden");
                ui.showStatus("Identity key pinned for " + button.dataset.username + ". Messages signed by a different key will be blocked. Keep the fingerprint comparison record.", false);
            } catch (error) {
                ui.showStatus(error.message, true);
            }
        };
    },

    showChat: () => {
        document.getElementById("auth-view").classList.add("hidden");
        document.getElementById("auth-view").classList.remove("active");
        document.getElementById("chat-view").classList.remove("hidden");
        document.getElementById("chat-view").classList.add("active");
    },

    _addListItem: (section, title, subtitle, onClick, badge = "") => {
        const item = document.createElement("button");
        item.type = "button";
        item.className = "list-item";
        const avatar = document.createElement("span");
        avatar.className = "avatar";
        avatar.textContent = String(title).slice(0, 2).toUpperCase();
        const info = document.createElement("span");
        info.className = "item-info";
        const name = document.createElement("span");
        name.className = "item-name";
        name.textContent = title;
        const preview = document.createElement("span");
        preview.className = "item-preview";
        preview.textContent = subtitle || "...";
        info.append(name, preview);
        if (badge) {
            const label = document.createElement("small");
            label.textContent = badge;
            info.append(label);
        }
        item.append(avatar, info);
        item.addEventListener("click", onClick);
        section.appendChild(item);
    },

    renderRoomList: (rooms) => {
        const section = document.getElementById("rooms-section");
        section.replaceChildren();
        rooms.forEach(room => {
            ui._addListItem(section, room.name, "ENCRYPTED ROOM", () => chat.loadRoom(room.id, room.name));
        });
    },

    addRoomToList: (room) => {
        const section = document.getElementById("rooms-section");
        if ([...section.querySelectorAll(".item-name")].some(el => el.textContent === room.name)) return;
        ui._addListItem(section, room.name, "ENCRYPTED ROOM", () => chat.loadRoom(room.id, room.name));
    },

    renderDMList: (users) => {
        const section = document.getElementById("dms-section");
        section.replaceChildren();
        users.forEach(user => {
            if (user.username === auth.username) return;
            ui._addListItem(
                section,
                user.username,
                user.public_key ? "ML-KEM-768" : "KEY NOT REGISTERED",
                () => chat.loadDM(user.username),
                user.signature_public_key ? "ML-DSA-65" : ""
            );
        });
    },

    setActiveChat: (name, subtitle) => {
        document.getElementById("active-chat-name").textContent = name;
        document.getElementById("active-chat-members").textContent = subtitle || "";
        const trustButton = document.getElementById("trust-peer-key");
        if (trustButton) trustButton.classList.add("hidden");
        const fingerprint = document.getElementById("identity-fingerprint");
        if (fingerprint) fingerprint.textContent = "";
        ui.clearMessages();
        const status = document.getElementById("app-status");
        if (status) status.classList.add("hidden");
    },

    clearMessages: () => {
        document.getElementById("messages").replaceChildren();
    },

    appendMessage: (sender, content, timestamp, type = "text", isSelf = false) => {
        const container = document.getElementById("messages");
        const message = document.createElement("div");
        message.className = "message " + (isSelf ? "sent" : "received");
        const bubble = document.createElement("div");
        bubble.className = "msg-bubble";
        bubble.textContent = type === "file" ? "[FILE] " + content : content;
        const meta = document.createElement("div");
        meta.className = "msg-meta";
        const senderNode = document.createElement("span");
        senderNode.textContent = sender;
        const timeNode = document.createElement("span");
        timeNode.textContent = timestamp ? new Date(timestamp).toLocaleTimeString() : new Date().toLocaleTimeString();
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.textContent = "ML-KEM + ML-DSA";
        meta.append(senderNode, timeNode, badge);
        message.append(bubble, meta);
        container.appendChild(message);
        container.scrollTop = container.scrollHeight;
        return message;
    },

    showTypingIndicator: (username) => {
        const indicator = document.getElementById("typing-indicator");
        indicator.textContent = username + " IS TYPING...";
        indicator.classList.remove("hidden");
        clearTimeout(ui.typingTimeout);
        ui.typingTimeout = setTimeout(ui.hideTypingIndicator, 3000);
    },

    hideTypingIndicator: () => {
        document.getElementById("typing-indicator").classList.add("hidden");
    },

    typingTimeout: null
};
