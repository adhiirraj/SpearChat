const ui = {
    statusTimer: null,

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
        clearTimeout(ui.statusTimer);
        element.textContent = message;
        element.dataset.error = isError ? "true" : "false";
        element.classList.remove("hidden");

        // Status is a transient notice, not a permanent chat-header banner.
        // Security failures remain visible on the affected message itself.
        ui.statusTimer = setTimeout(ui.clearStatus, isError ? 8000 : 5000);
    },

    clearStatus: () => {
        clearTimeout(ui.statusTimer);
        ui.statusTimer = null;
        const element = document.getElementById("app-status");
        if (!element) return;
        element.textContent = "";
        element.classList.add("hidden");
        delete element.dataset.error;
    },

    showFingerprint: (fingerprint) => {
        const element = document.getElementById("identity-fingerprint");
        if (element) element.textContent = "YOUR SIGNING KEY FINGERPRINT: " + fingerprint;
    },

    showPeerFingerprint: (username, fingerprint, firstSeen = false) => {
        const element = document.getElementById("identity-fingerprint");
        if (element) {
            const state = firstSeen ? "AUTO-PINNED ON FIRST USE" : "IDENTITY KEY PINNED";
            element.textContent = username.toUpperCase() + " SIGNING KEY: " + fingerprint + " — " + state;
        }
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
        return item;
    },

    renderRoomList: (rooms) => {
        const section = document.getElementById("rooms-section");
        section.replaceChildren();
        rooms.forEach(ui.addRoomToList);
    },

    addRoomToList: (room) => {
        const section = document.getElementById("rooms-section");
        const roomId = String(room.id);
        if ([...section.querySelectorAll("[data-room-id]")].some(el => el.dataset.roomId === roomId)) return;
        const item = ui._addListItem(
            section,
            room.name,
            "ENCRYPTED ROOM",
            () => chat.loadRoom(room.id, room.name)
        );
        item.dataset.roomId = roomId;
    },

    renderMembers: (members = [], emptyMessage = "NO MEMBERS FOUND") => {
        const section = document.getElementById("members");
        const count = document.getElementById("members-count");
        if (!section) return;

        section.replaceChildren();
        const safeMembers = Array.isArray(members) ? members : [];
        if (count) count.textContent = safeMembers.length ? String(safeMembers.length).padStart(2, "0") : "";

        if (safeMembers.length === 0) {
            const empty = document.createElement("p");
            empty.className = "members-empty";
            empty.textContent = emptyMessage;
            section.appendChild(empty);
            return;
        }

        safeMembers.forEach(member => {
            const row = document.createElement("div");
            row.className = "member-row";

            const avatar = document.createElement("span");
            avatar.className = "avatar";
            avatar.textContent = String(member.username || "?").slice(0, 2).toUpperCase();

            const info = document.createElement("span");
            info.className = "item-info";

            const name = document.createElement("span");
            name.className = "item-name";
            const isSelf = Number(member.id) === Number(auth.userId);
            name.textContent = String(member.username || "UNKNOWN") + (isSelf ? " (YOU)" : "");

            const detail = document.createElement("span");
            detail.className = "item-preview";
            detail.textContent = member.public_key && member.signature_public_key
                ? "ML-KEM-768 · ML-DSA-65"
                : "KEYS NOT REGISTERED";

            info.append(name, detail);
            row.append(avatar, info);
            section.appendChild(row);
        });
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
        const fingerprint = document.getElementById("identity-fingerprint");
        if (fingerprint) fingerprint.textContent = "";
        ui.clearMessages();
        ui.clearStatus();
        if (subtitle !== "ENCRYPTED ROOM") {
            ui.renderMembers([], "OPEN AN ENCRYPTED ROOM TO VIEW ITS MEMBERS.");
        }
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
