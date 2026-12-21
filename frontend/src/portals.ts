import { API_URL, SESSION_STORAGE_KEY } from "./config.js";

type NodeId = "node1" | "node2" | "node3";
type StatusKind = "success" | "error" | "process";

interface AuthSession {
    full_name: string;
    role: string;
    assigned_node: string;
    level: number;
    token: string;
}

interface UploadResponse {
    status: string;
    id: number;
    transit_sha256_verified: string;
    stored_sha256: string;
    hipaa_deidentified: boolean;
    dicom_metadata: Record<string, unknown> | null;
    signal_metrics: Record<string, unknown> | null;
    file_size_mb: number;
    storage: string;
    detail?: string;
}

let authToken = "";

const NODE_PREFIX: Record<NodeId, string> = {
    node1: "n1",
    node2: "n2",
    node3: "n3",
};

function getEl<T extends HTMLElement>(id: string): T {
    const el = document.getElementById(id);
    if (!el) {
        throw new Error(`Missing DOM element: ${id}`);
    }
    return el as T;
}

function setStatus(element: HTMLElement, message: string, kind: StatusKind): void {
    element.innerText = message;
    element.className = `status-box status-${kind}`;
    element.style.display = "block";
}

function clearStatuses(): void {
    document.querySelectorAll<HTMLElement>(".status-box").forEach((box) => {
        box.className = "status-box";
        box.innerText = "";
        box.style.display = "none";
    });
}

function switchTab(nodeId: NodeId): void {
    document.querySelectorAll<HTMLElement>(".tab-section").forEach((tab) => {
        tab.classList.remove("active");
    });
    document.querySelectorAll<HTMLElement>(".nav-item[data-node]").forEach((nav) => {
        nav.classList.toggle("active", nav.dataset.node === nodeId);
    });
    getEl<HTMLElement>(`tab-${nodeId}`).classList.add("active");
    clearStatuses();
}

function startDashboard(session: AuthSession): void {
    authToken = session.token;
    getEl<HTMLElement>("login-screen").style.display = "none";
    getEl<HTMLElement>("dashboard").style.display = "flex";
    getEl<HTMLElement>("sidebar-user-name").innerText = session.full_name;
    getEl<HTMLElement>("sidebar-user-role").innerText = `${session.role} (${session.assigned_node})`;

    const centralLink = getEl<HTMLElement>("nav-central-link");
    centralLink.classList.toggle("hidden", !(session.level >= 2 || session.assigned_node === "ALL"));

    const nodes: NodeId[] = ["node1", "node2", "node3"];
    let firstTab: NodeId = "node1";

    nodes.forEach((node) => {
        const navItem = getEl<HTMLElement>(`nav-${node}`);
        const allowed = session.assigned_node === "ALL" || session.assigned_node === node.toUpperCase();
        navItem.style.display = allowed ? "flex" : "none";
        if (allowed && session.assigned_node === node.toUpperCase()) {
            firstTab = node;
        }
    });

    switchTab(firstTab);
}

function logout(clearPassword = true, message = ""): void {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
    authToken = "";
    if (clearPassword) {
        getEl<HTMLInputElement>("login-password").value = "";
    }
    const errorDiv = getEl<HTMLElement>("login-error");
    if (message) {
        errorDiv.innerText = message;
        errorDiv.style.display = "block";
    } else {
        errorDiv.style.display = "none";
    }
    getEl<HTMLElement>("dashboard").style.display = "none";
    getEl<HTMLElement>("login-screen").style.display = "flex";
}

async function handleLogin(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const errorDiv = getEl<HTMLElement>("login-error");
    const submitBtn = getEl<HTMLButtonElement>("btn-login-submit");
    const email = getEl<HTMLInputElement>("login-email").value.trim();
    const password = getEl<HTMLInputElement>("login-password").value;

    errorDiv.style.display = "none";
    submitBtn.disabled = true;

    try {
        const response = await fetch(`${API_URL}/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password }),
        });

        if (response.ok) {
            const session = (await response.json()) as AuthSession;
            sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(session));
            startDashboard(session);
        } else {
            const err = (await response.json().catch(() => ({}))) as { detail?: string };
            errorDiv.innerText = err.detail || "Invalid credentials.";
            errorDiv.style.display = "block";
        }
    } catch {
        errorDiv.innerText = "Connection error reaching the central server.";
        errorDiv.style.display = "block";
    } finally {
        submitBtn.disabled = false;
    }
}

async function submitClinicalData(nodeId: NodeId, submitBtn: HTMLButtonElement): Promise<void> {
    const prefix = NODE_PREFIX[nodeId];
    const fileInput = getEl<HTMLInputElement>(`${prefix}-file`);
    const statusBox = getEl<HTMLElement>(`status-${nodeId}`);

    if (!fileInput.files || fileInput.files.length === 0) {
        setStatus(statusBox, "Select a clinical file before initiating transmission.", "error");
        return;
    }

    if (!window.crypto || !window.crypto.subtle) {
        setStatus(statusBox, "Secure context required: Web Crypto SHA-256 requires HTTPS or localhost.", "error");
        return;
    }

    const file = fileInput.files[0];
    submitBtn.disabled = true;
    setStatus(statusBox, "Computing SHA-256 cryptographic checksum...", "process");

    try {
        const buffer = await file.arrayBuffer();
        const digest = await crypto.subtle.digest("SHA-256", buffer);
        const hashHex = Array.from(new Uint8Array(digest))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");

        const formData = new FormData();
        formData.append("file", file);
        formData.append("patient_id", getEl<HTMLInputElement>(`${prefix}-patient`).value.trim());
        formData.append("study_id", getEl<HTMLInputElement>(`${prefix}-study`).value.trim());
        formData.append("modality", getEl<HTMLSelectElement>(`${prefix}-modality`).value);
        formData.append("operator_name", getEl<HTMLInputElement>(`${prefix}-operator`).value.trim());
        formData.append("source_node", nodeId.toUpperCase());
        formData.append("client_sha256", hashHex);

        const reportEl = document.getElementById(`${prefix}-report`) as HTMLTextAreaElement | null;
        formData.append("clinical_report", reportEl ? reportEl.value.trim() : "N/A - 1D Physiological Signal");

        setStatus(statusBox, "Transmitting encrypted payload to central cloud server...", "process");

        const response = await fetch(`${API_URL}/nodes/${nodeId}/upload`, {
            method: "POST",
            headers: { Authorization: `Bearer ${authToken}` },
            body: formData,
        });

        if (response.status === 401) {
            logout(false, "Session expired. Please sign in again.");
            return;
        }

        const data = (await response.json()) as UploadResponse;
        if (response.ok) {
            const storageLabel = data.storage === "cloudflare_r2" ? "Cloudflare R2" : "Server Storage";
            const hipaaNote = data.hipaa_deidentified ? " · HIPAA PHI tags stripped" : "";
            const bpmNote =
                data.signal_metrics && data.signal_metrics.estimated_bpm
                    ? ` · Est. HR: ${data.signal_metrics.estimated_bpm} bpm`
                    : "";
            setStatus(
                statusBox,
                `Transfer verified (${storageLabel} · ${data.file_size_mb} MB${hipaaNote}${bpmNote}). SHA-256: ${data.stored_sha256.substring(0, 20)}...`,
                "success"
            );
        } else {
            setStatus(statusBox, `Server alert: ${data.detail || "Upload failed"}`, "error");
        }
    } catch {
        setStatus(statusBox, "503 Error: Central server unreachable or blocked by network.", "error");
    } finally {
        submitBtn.disabled = false;
    }
}

function initPortals(): void {
    getEl<HTMLFormElement>("login-form").addEventListener("submit", (e) => {
        void handleLogin(e);
    });

    document.querySelectorAll<HTMLButtonElement>(".demo-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            getEl<HTMLInputElement>("login-email").value = btn.dataset.email || "";
            getEl<HTMLInputElement>("login-password").value = btn.dataset.password || "";
            getEl<HTMLElement>("login-error").style.display = "none";
        });
    });

    document.querySelectorAll<HTMLElement>(".nav-item[data-node]").forEach((nav) => {
        nav.addEventListener("click", () => {
            const node = nav.dataset.node as NodeId | undefined;
            if (node) switchTab(node);
        });
    });

    getEl<HTMLElement>("btn-logout").addEventListener("click", () => logout(true));

    (["node1", "node2", "node3"] as NodeId[]).forEach((node) => {
        getEl<HTMLButtonElement>(`btn-submit-${node}`).addEventListener("click", (e) => {
            void submitClinicalData(node, e.currentTarget as HTMLButtonElement);
        });
    });

    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return;
    try {
        const session = JSON.parse(raw) as AuthSession;
        if (session && session.token) {
            startDashboard(session);
        }
    } catch {
        sessionStorage.removeItem(SESSION_STORAGE_KEY);
    }
}

window.addEventListener("DOMContentLoaded", initPortals);
