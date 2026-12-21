import { API_URL, SESSION_STORAGE_KEY } from "./config.js";

declare const Plotly: {
    newPlot: (
        el: HTMLElement | string,
        data: unknown[],
        layout?: Record<string, unknown>,
        config?: Record<string, unknown>
    ) => void;
    purge: (el: HTMLElement | string) => void;
};

interface AuthSession {
    full_name: string;
    role: string;
    assigned_node: string;
    level: number;
    token: string;
}

interface ClinicalStudy {
    id: number;
    patient_id: string;
    study_id: string;
    modality: string;
    source_node: string;
    operator_name: string;
    original_filename: string;
    file_size_mb: number;
    file_size_bytes: number;
    sha256_hash: string;
    clinical_report: string;
    dicom_metadata: Record<string, unknown> | null;
    hipaa_deidentified: boolean;
    encrypted_at_rest: boolean;
    signal_metrics: Record<string, unknown> | null;
    has_preview: boolean;
    storage_backend: string;
    created_at: string;
}

interface StatsSummary {
    total_studies: number;
    total_volume_mb: number;
    deidentified_count: number;
    by_node: {
        NODE1: number;
        NODE2: number;
        NODE3: number;
    };
}

interface WaveformPayload {
    study_id: string;
    modality: string;
    x: number[];
    y: number[];
    metrics: Record<string, unknown>;
}

interface AuditEntry {
    created_utc: string;
    user_name: string;
    user_role: string;
    action: string;
    source_node: string;
    record_id: string;
    details: Record<string, unknown> | null;
}

let authToken = "";
let activePreviewUrl: string | null = null;

function getEl<T extends HTMLElement>(id: string): T {
    const el = document.getElementById(id);
    if (!el) {
        throw new Error(`Missing DOM element: ${id}`);
    }
    return el as T;
}

function escapeHtml(text: unknown): string {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
}

function logout(message = ""): void {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
    authToken = "";
    getEl<HTMLElement>("central-app").style.display = "none";
    getEl<HTMLElement>("login-screen").style.display = "flex";
    const errBox = getEl<HTMLElement>("login-error");
    if (message) {
        errBox.innerText = message;
        errBox.style.display = "block";
    } else {
        errBox.style.display = "none";
    }
}

async function apiFetch(path: string): Promise<Response> {
    const res = await fetch(`${API_URL}${path}`, {
        headers: { Authorization: `Bearer ${authToken}` },
    });
    if (res.status === 401 || res.status === 403) {
        logout("Session expired or missing Central HQ permissions.");
        throw new Error("Unauthorized");
    }
    return res;
}

async function updateHealthBadges(): Promise<void> {
    try {
        const res = await fetch(`${API_URL}/health`);
        if (!res.ok) return;
        const data = (await res.json()) as {
            storage_mode: string;
            redis_mode: string;
            encryption_at_rest?: string;
        };
        getEl<HTMLElement>("storage-badge").innerText =
            data.storage_mode === "cloudflare_r2" ? "Storage: Cloudflare R2" : "Storage: Server Disk";
        getEl<HTMLElement>("redis-badge").innerText =
            data.redis_mode === "redis" ? "Cache/RateLimit: Redis" : "Cache/RateLimit: Memory";
        getEl<HTMLElement>("enc-badge").innerText =
            data.encryption_at_rest === "aes-256-gcm" ? "Encryption: AES-256-GCM" : "Encryption: Standard";
    } catch {
        return;
    }
}

async function loadStats(): Promise<void> {
    try {
        const res = await apiFetch("/stats");
        if (!res.ok) return;
        const stats = (await res.json()) as StatsSummary;
        getEl<HTMLElement>("stat-total").innerText = String(stats.total_studies);
        getEl<HTMLElement>("stat-volume").innerText = `${stats.total_volume_mb} MB`;
        getEl<HTMLElement>("stat-deid").innerText = String(stats.deidentified_count);
        getEl<HTMLElement>("stat-n1").innerText = String(stats.by_node.NODE1);
        getEl<HTMLElement>("stat-n2").innerText = String(stats.by_node.NODE2);
        getEl<HTMLElement>("stat-n3").innerText = String(stats.by_node.NODE3);
    } catch {
        return;
    }
}

async function downloadStudy(studyId: number, filename: string): Promise<void> {
    try {
        const res = await apiFetch(`/studies/${studyId}/download`);
        if (!res.ok) {
            const err = (await res.json().catch(() => ({}))) as { detail?: string };
            alert(`Download failed: ${err.detail || "File unavailable"}`);
            return;
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = filename || `study_${studyId}`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
    } catch {
        alert("Failed to download clinical file.");
    }
}

async function exportJsonEndpoint(path: string, filename: string): Promise<void> {
    try {
        const res = await apiFetch(path);
        if (!res.ok) {
            alert("Failed to export clinical standard resource.");
            return;
        }
        const data = await res.json();
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
    } catch {
        alert("Error exporting clinical resource.");
    }
}

function closeInspector(): void {
    getEl<HTMLElement>("inspector-modal").classList.add("hidden");
    if (activePreviewUrl) {
        URL.revokeObjectURL(activePreviewUrl);
        activePreviewUrl = null;
    }
    Plotly.purge("ecg-plot");
}

async function inspectStudy(study: ClinicalStudy): Promise<void> {
    getEl<HTMLElement>("inspector-title").innerText = `${study.study_id} · ${study.modality}`;
    getEl<HTMLElement>("inspector-subtitle").innerText =
        `Patient ${study.patient_id} · ${study.source_node} · ${study.original_filename}`;

    const dicomPanel = getEl<HTMLElement>("inspector-dicom-panel");
    const signalPanel = getEl<HTMLElement>("inspector-signal-panel");
    dicomPanel.classList.add("hidden");
    signalPanel.classList.add("hidden");

    if (study.source_node === "NODE1") {
        signalPanel.classList.remove("hidden");
        const metricsBox = getEl<HTMLElement>("ecg-metrics");
        metricsBox.innerText = "Loading signal telemetry...";
        getEl<HTMLElement>("inspector-modal").classList.remove("hidden");

        try {
            const res = await apiFetch(`/studies/${study.id}/waveform`);
            if (!res.ok) {
                metricsBox.innerText = "Could not parse signal waveform.";
                return;
            }
            const wf = (await res.json()) as WaveformPayload;
            const bpmText = wf.metrics.estimated_bpm ? `${wf.metrics.estimated_bpm} bpm` : "N/A";
            metricsBox.innerHTML =
                `<span>Samples: <b>${escapeHtml(wf.metrics.samples)}</b></span>` +
                `<span>Duration: <b>${escapeHtml(wf.metrics.duration_sec)} s</b></span>` +
                `<span>Range: <b>${escapeHtml(wf.metrics.min_mv)} to ${escapeHtml(wf.metrics.max_mv)} mV</b></span>` +
                `<span>Est. Heart Rate: <b>${escapeHtml(bpmText)}</b></span>`;

            Plotly.newPlot(
                "ecg-plot",
                [
                    {
                        x: wf.x,
                        y: wf.y,
                        type: "scatter",
                        mode: "lines",
                        line: { color: "#0d9488", width: 2 },
                        name: wf.modality,
                    },
                ],
                {
                    margin: { t: 24, r: 20, b: 44, l: 55 },
                    xaxis: { title: "Time (ms)", gridcolor: "#e2e8f0" },
                    yaxis: { title: "Amplitude (mV)", gridcolor: "#e2e8f0" },
                    paper_bgcolor: "#ffffff",
                    plot_bgcolor: "#f8fafc",
                },
                { responsive: true, displaylogo: false }
            );
        } catch {
            metricsBox.innerText = "Error retrieving signal waveform.";
        }
        return;
    }

    if (study.has_preview) {
        dicomPanel.classList.remove("hidden");
        const imgEl = getEl<HTMLImageElement>("inspector-preview-img");
        const metaEl = getEl<HTMLElement>("inspector-dicom-meta");
        imgEl.removeAttribute("src");
        metaEl.innerText = study.dicom_metadata
            ? JSON.stringify(study.dicom_metadata, null, 2)
            : "Raster image preview (no DICOM tags).";
        getEl<HTMLElement>("inspector-modal").classList.remove("hidden");

        try {
            const res = await apiFetch(`/studies/${study.id}/preview`);
            if (res.ok) {
                const blob = await res.blob();
                activePreviewUrl = URL.createObjectURL(blob);
                imgEl.src = activePreviewUrl;
            }
        } catch {
            return;
        }
    }
}

async function loadStudies(): Promise<void> {
    const tbody = getEl<HTMLElement>("studies-tbody");
    tbody.innerHTML =
        '<tr><td colspan="8" style="text-align:center; padding:30px;"><i class="fas fa-spinner fa-spin"></i> Loading clinical studies...</td></tr>';

    const node = getEl<HTMLSelectElement>("filter-node").value;
    const q = getEl<HTMLInputElement>("filter-text").value;

    try {
        const res = await apiFetch(`/studies?node=${encodeURIComponent(node)}&q=${encodeURIComponent(q)}`);
        const studies = (await res.json()) as ClinicalStudy[];
        tbody.innerHTML = "";

        if (studies.length === 0) {
            tbody.innerHTML =
                '<tr><td colspan="8" style="text-align:center; padding:30px;">No clinical studies match the selected filters.</td></tr>';
            return;
        }

        studies.forEach((study) => {
            const dateStr = new Date(study.created_at).toLocaleString("en-US", {
                dateStyle: "short",
                timeStyle: "short",
            });
            const storageBadge =
                study.storage_backend === "cloudflare_r2"
                    ? "R2"
                    : study.storage_backend === "postgres_seed"
                      ? "Seed DB"
                      : "Server Disk";
            const hipaaBadge = study.hipaa_deidentified
                ? '<span class="badge-hipaa">HIPAA De-ID</span>'
                : "";
            const encBadge = study.encrypted_at_rest
                ? '<span class="badge-enc">AES-256-GCM</span>'
                : "";
            const canInspect = study.source_node === "NODE1" || study.has_preview;

            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td><strong>${escapeHtml(dateStr)}</strong></td>
                <td>${escapeHtml(study.source_node)}<br><span class="sub-text">${escapeHtml(study.operator_name)}</span></td>
                <td><strong>${escapeHtml(study.patient_id)}</strong><br><span class="sub-text">${escapeHtml(study.study_id)}</span></td>
                <td>${escapeHtml(study.modality)} ${hipaaBadge}${encBadge}</td>
                <td><i class="fas fa-file-medical" style="color: var(--primary);"></i> ${escapeHtml(study.original_filename)}<br><span class="badge-storage">${escapeHtml(storageBadge)} · ${escapeHtml(study.file_size_mb)} MB</span></td>
                <td class="report-cell" title="${escapeHtml(study.clinical_report)}">${escapeHtml(study.clinical_report)}</td>
                <td>
                    <div class="badge-ok"><i class="fas fa-shield-alt"></i> Verified</div><br>
                    <div class="hash-text" title="${escapeHtml(study.sha256_hash)}">SHA: ${escapeHtml((study.sha256_hash || "").substring(0, 10))}...</div>
                </td>
                <td class="actions-cell"></td>
            `;

            const actionsCell = tr.querySelector(".actions-cell") as HTMLElement;
            if (canInspect) {
                const inspectBtn = document.createElement("button");
                inspectBtn.type = "button";
                inspectBtn.className = "btn-inspect";
                inspectBtn.innerHTML =
                    study.source_node === "NODE1"
                        ? '<i class="fas fa-wave-square"></i> ECG'
                        : '<i class="fas fa-eye"></i> Preview';
                inspectBtn.addEventListener("click", () => {
                    void inspectStudy(study);
                });
                actionsCell.appendChild(inspectBtn);
            }

            const dlBtn = document.createElement("button");
            dlBtn.type = "button";
            dlBtn.className = "btn-download";
            dlBtn.innerHTML = '<i class="fas fa-download"></i> Download';
            dlBtn.addEventListener("click", () => {
                void downloadStudy(study.id, study.original_filename);
            });
            actionsCell.appendChild(dlBtn);

            tbody.appendChild(tr);
        });
    } catch {
        tbody.innerHTML =
            '<tr><td colspan="8" style="text-align:center; padding:30px; color:#ef4444;">Failed to load studies from central API.</td></tr>';
    }
}

async function loadAudit(): Promise<void> {
    const action = getEl<HTMLSelectElement>("audit-action").value;
    const tbody = getEl<HTMLElement>("audit-tbody");
    try {
        const res = await apiFetch(`/audit?action=${encodeURIComponent(action)}&limit=80`);
        const logs = (await res.json()) as AuditEntry[];
        tbody.innerHTML = "";
        if (logs.length === 0) {
            tbody.innerHTML =
                '<tr><td colspan="6" style="text-align:center; padding:24px;">No audit events found.</td></tr>';
            return;
        }
        logs.forEach((item) => {
            const tr = document.createElement("tr");
            const detailText = item.details ? JSON.stringify(item.details) : "—";
            tr.innerHTML = `
                <td>${escapeHtml(item.created_utc)}</td>
                <td><b>${escapeHtml(item.user_name)}</b><br><span class="sub-text">${escapeHtml(item.user_role)}</span></td>
                <td><span class="badge-storage">${escapeHtml(item.action)}</span></td>
                <td>${escapeHtml(item.source_node)}</td>
                <td>${escapeHtml(item.record_id)}</td>
                <td><div class="hash-text" style="max-width:340px; word-break:break-word;">${escapeHtml(detailText)}</div></td>
            `;
            tbody.appendChild(tr);
        });
    } catch {
        tbody.innerHTML =
            '<tr><td colspan="6" style="text-align:center; color:#ef4444;">Error loading audit log.</td></tr>';
    }
}

async function reloadAll(): Promise<void> {
    await loadStats();
    await loadStudies();
    if (!getEl<HTMLElement>("view-audit").classList.contains("hidden")) {
        await loadAudit();
    }
}

function switchView(view: "studies" | "audit"): void {
    const isStudies = view === "studies";
    getEl<HTMLElement>("view-studies").classList.toggle("hidden", !isStudies);
    getEl<HTMLElement>("view-audit").classList.toggle("hidden", isStudies);
    getEl<HTMLElement>("btn-view-studies").classList.toggle("active-view", isStudies);
    getEl<HTMLElement>("btn-view-audit").classList.toggle("active-view", !isStudies);
    if (!isStudies) {
        void loadAudit();
    }
}

async function openConsole(): Promise<void> {
    getEl<HTMLElement>("login-screen").style.display = "none";
    getEl<HTMLElement>("central-app").style.display = "block";
    await updateHealthBadges();
    await reloadAll();
}

async function handleLogin(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const errBox = getEl<HTMLElement>("login-error");
    errBox.style.display = "none";
    const email = getEl<HTMLInputElement>("login-email").value.trim();
    const password = getEl<HTMLInputElement>("login-password").value;

    try {
        const res = await fetch(`${API_URL}/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password }),
        });
        const data = (await res.json().catch(() => ({}))) as Partial<AuthSession> & { detail?: string };
        if (!res.ok) {
            errBox.innerText = data.detail || "Invalid credentials.";
            errBox.style.display = "block";
            return;
        }
        if ((data.level || 1) < 2 || !data.token) {
            errBox.innerText = "Access denied: Central HQ credentials required.";
            errBox.style.display = "block";
            return;
        }
        authToken = data.token;
        sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(data));
        await openConsole();
    } catch {
        errBox.innerText = "Failed to connect to central cloud backend.";
        errBox.style.display = "block";
    }
}

function initCentral(): void {
    getEl<HTMLFormElement>("login-form").addEventListener("submit", (e) => {
        void handleLogin(e);
    });

    getEl<HTMLButtonElement>("btn-demo-central").addEventListener("click", () => {
        getEl<HTMLInputElement>("login-email").value = "central@clinicalnet.org";
        getEl<HTMLInputElement>("login-password").value = "Central2026!";
        getEl<HTMLElement>("login-error").style.display = "none";
    });

    getEl<HTMLButtonElement>("btn-view-studies").addEventListener("click", () => switchView("studies"));
    getEl<HTMLButtonElement>("btn-view-audit").addEventListener("click", () => switchView("audit"));
    getEl<HTMLButtonElement>("btn-sync").addEventListener("click", () => {
        void reloadAll();
    });
    getEl<HTMLButtonElement>("btn-logout").addEventListener("click", () => logout());
    getEl<HTMLButtonElement>("btn-close-inspector").addEventListener("click", closeInspector);
    getEl<HTMLButtonElement>("btn-export-fhir-imaging").addEventListener("click", () => {
        void exportJsonEndpoint("/fhir/ImagingStudy", "pyc_fhir_imaging_studies.json");
    });
    getEl<HTMLButtonElement>("btn-export-fhir-report").addEventListener("click", () => {
        void exportJsonEndpoint("/fhir/DiagnosticReport", "pyc_fhir_diagnostic_reports.json");
    });
    getEl<HTMLButtonElement>("btn-export-qido").addEventListener("click", () => {
        void exportJsonEndpoint("/dicomweb/studies", "pyc_dicomweb_qido_studies.json");
    });

    getEl<HTMLInputElement>("filter-text").addEventListener("keyup", () => {
        void loadStudies();
    });
    getEl<HTMLSelectElement>("filter-node").addEventListener("change", () => {
        void loadStudies();
    });
    getEl<HTMLSelectElement>("audit-action").addEventListener("change", () => {
        void loadAudit();
    });

    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return;
    try {
        const session = JSON.parse(raw) as AuthSession;
        if (session && session.token && session.level >= 2) {
            authToken = session.token;
            void openConsole();
        }
    } catch {
        sessionStorage.removeItem(SESSION_STORAGE_KEY);
    }
}

window.addEventListener("DOMContentLoaded", initCentral);
