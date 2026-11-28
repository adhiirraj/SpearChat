const auth = {
    mode: "login",
    token: null,
    username: null,
    userId: null,
    unlockPassword: null,

    submit: (event) => {
        event.preventDefault();
        const username = document.getElementById("username").value.trim().toLowerCase();
        const password = document.getElementById("password").value;
        if (!username || !password) return;
        if (auth.mode === "register" && password.length < 12) {
            ui.showError("Use a password with at least 12 characters.");
            return;
        }
        auth.unlockPassword = password;
        auth.username = username;
        document.getElementById("auth-error").classList.add("hidden");
        app.ws.send(JSON.stringify({
            type: auth.mode,
            username,
            password
        }));
    },

    handleSuccess: (message) => {
        if (message.type === "register_success") {
            ui.switchAuthTab("login");
            ui.showStatus("Account created. Sign in to generate your encrypted identity keys.", false);
            return;
        }

        if (message.type === "login_success") {
            auth.token = message.token;
            auth.username = message.username;
            auth.userId = message.userId;
            app.ws.send(JSON.stringify({ type: "auth", token: auth.token }));
            return;
        }

        if (message.type === "auth_success") {
            ui.showChat(auth.username);
        }
    },

    handleError: (message) => {
        ui.showError(message.error || "Something went wrong");
    },

    importBackup: async () => {
        const fileInput = document.getElementById("key-backup-file");
        const username = document.getElementById("username").value.trim().toLowerCase();
        const file = fileInput.files && fileInput.files[0];
        if (!file) {
            fileInput.click();
            return;
        }
        if (!username) {
            ui.showError("Enter your username before importing a key backup.");
            fileInput.value = "";
            return;
        }
        try {
            await window.cryptoState.importBackupFile(file, username);
            ui.showStatus("Encrypted key backup imported. Sign in with the password used when it was exported.", false);
            fileInput.value = "";
        } catch (error) {
            ui.showError(error.message);
            fileInput.value = "";
        }
    }
};


document.addEventListener("DOMContentLoaded", () => {
    const backupFile = document.getElementById("key-backup-file");
    if (backupFile) backupFile.addEventListener("change", auth.importBackup);
});
