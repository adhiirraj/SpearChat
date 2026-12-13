const isLocalHost = ["localhost", "127.0.0.1", "[::1]"].includes(window.location.hostname);
const websocketProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";

window.SPEARCHAT_WS_URL = isLocalHost
    ? `${websocketProtocol}//${window.location.hostname}:10000/ws`
    : "wss://spearchat-6oxa.onrender.com/ws";
