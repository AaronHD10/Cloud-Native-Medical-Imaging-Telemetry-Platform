const isLocalHost =
    window.location.hostname === "localhost" ||
    window.location.hostname === "127.0.0.1" ||
    window.location.protocol === "file:";

export const SESSION_STORAGE_KEY = "pyc_auth_session";

export const API_URL = isLocalHost
    ? "http://127.0.0.1:8000/api"
    : `${window.location.origin}/api`;
