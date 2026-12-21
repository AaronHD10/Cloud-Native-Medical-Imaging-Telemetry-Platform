const isLocalHost =
    window.location.hostname === "localhost" ||
    window.location.hostname === "127.0.0.1" ||
    window.location.protocol === "file:";

const PRODUCTION_API_URL = "https://pyc-clinical-api.onrender.com/api";

export const API_URL = isLocalHost
    ? "http://127.0.0.1:8000/api"
    : PRODUCTION_API_URL || `${window.location.origin}/api`;

export const SESSION_STORAGE_KEY = "pyc_clinical_session";
