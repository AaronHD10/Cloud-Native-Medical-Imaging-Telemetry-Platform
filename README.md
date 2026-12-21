# Distributed Clinical Telemetry & Medical Imaging Network (PyC)

Containerized multi-node clinical transfer and Central HQ review platform built with **FastAPI**, **TypeScript**, **Plotly.js**, **pydicom** (HIPAA Safe Harbor de-identification + PNG preview), **AES-256-GCM** encryption at rest, **DICOMweb** (`STOW-RS`, `QIDO-RS`, `WADO-RS`), **HL7 FHIR R4**, **Redis**, **PostgreSQL (NeonDB)**, **Cloudflare R2**, **Docker**, **Render**, **Netlify**, and **Terraform (AWS EC2)**.

## Architecture

```text
Netlify (TypeScript -> Static Web) ---> Render (Docker FastAPI + JSON Logs + X-Request-ID)
  frontend/index.html & consulta.html     |---> AES-256-GCM + pydicom HIPAA De-ID
                                          |---> Render Key Value (Redis Rate Limit & Cache)
                                          |---> NeonDB (PostgreSQL + Immutable Audit Log)
                                          |---> Cloudflare R2 (Encrypted Clinical Payloads)
```

## Key Features
- **Containerized Backend (`Docker`) + Portable Deployment:** Runs cleanly via `render.yaml` (Render Docker Web Service + free Render Key Value Redis) paired with `netlify.toml` (Netlify TypeScript build), or as a full multi-container stack (`docker-compose.yml`) on any Linux VM / AWS EC2 (`terraform/`).
- **DICOM HIPAA De-Identification & Preview (`pydicom` + `Pillow` + `NumPy`):**
  - Parses incoming `.dcm` studies, extracts non-PHI imaging metadata (`Modality`, `StudyInstanceUID`, `StudyDescription`, matrix size, frames), strips HIPAA Safe Harbor PHI tags (`PatientName`, `PatientID`, `PatientBirthDate`, `InstitutionName`, `ReferringPhysicianName`, private tags), and renders a normalized PNG preview in the Central HQ Console.
- **Encryption at Rest (`AES-256-GCM` via `cryptography`):**
  - Encrypts clinical payloads and rendered image previews with `AES-256-GCM` (`PYCENC1` envelope + random 96-bit nonce) before persisting to Cloudflare R2 or server storage, and decrypts transparently on authorized Central HQ retrieval.
- **Clinical Interoperability (`DICOMweb PS3.18` + `HL7 FHIR R4`):**
  - **DICOMweb:** `POST /api/dicomweb/studies` (`STOW-RS` supporting `multipart/related; type="application/dicom"`), `GET /api/dicomweb/studies` (`QIDO-RS` returning `application/dicom+json`), `GET /api/dicomweb/studies/{id}` (`WADO-RS`), and `GET /api/dicomweb/studies/{id}/rendered`.
  - **HL7 FHIR R4:** `GET /api/fhir/ImagingStudy` and `GET /api/fhir/DiagnosticReport` returning FHIR R4 `Bundle` JSON resources (exportable directly from the Central HQ Console).
- **Interactive ECG / 1D Signal Viewer (`Plotly.js` + `NumPy`):**
  - Analyzes uploaded 1D telemetry (`.csv`, `.txt`, `.dat`) to compute sample count, duration, voltage range (`mV`), and estimated heart rate (`bpm`), rendering zoomable waveforms in the Central HQ Console.
- **End-to-End SHA-256 Cryptographic Integrity & Immutable Audit:**
  - Browser computes `SHA-256` via Web Crypto (`crypto.subtle.digest`) prior to upload; FastAPI verifies the transit `SHA-256` before HIPAA processing/encryption and re-verifies the decrypted payload `SHA-256` on download (`X-Integrity-Verified: true`).
  - All events are persisted to `study_audit_log`, protected at the database layer by `trg_study_audit_immutable`.
- **Observability & Distributed Caching (`Structured JSON Logs` + `Redis`):**
  - Every HTTP request emits structured single-line JSON logs with `X-Request-ID` tracing; Redis powers cross-worker login rate limiting and 30-second stats caching.
- **AWS Infrastructure as Code (`Terraform`):**
  - Included under `terraform/` for provisioning AWS EC2 + Security Groups when deploying to dedicated AWS infrastructure.

> **Scope Note (Free Portfolio vs. Regulated Hospital Production):** Application-level AES-256-GCM encryption, JSON structured logging, FHIR R4, and DICOMweb are implemented at zero external cost. Full enterprise hospital compliance in production additionally requires a signed **HIPAA BAA**, hardware-backed **AWS KMS**, **Multi-AZ** load balancing/failover, and **IEC 62304 / ISO 13485** SaMD certification if used for primary clinical diagnosis.

## Operational Workflow

```mermaid
flowchart LR
    A["1. Node Login (PBKDF2 + Redis Rate Limit)"] --> B["2. Client SHA-256 or DICOMweb STOW-RS"]
    B --> C["3. HTTPS Upload (Portals or STOW-RS)"]
    C --> D["4. Transit Check + HIPAA De-ID + ECG DSP"]
    D --> E["5. AES-256-GCM Encryption -> R2 and NeonDB"]
    E --> F["6. Central HQ Preview, FHIR/QIDO-RS and Download"]
```

## Project Structure

```text
proyecto PyC/
├── main.py                       # FastAPI backend (AES-256-GCM, DICOMweb, FHIR R4, pydicom, Redis, R2)
├── schema.sql                    # PostgreSQL schema, immutability trigger & English seed data
├── requirements.txt              # Production Python dependencies
├── requirements-dev.txt          # Test dependencies (pytest, httpx)
├── package.json                  # TypeScript build configuration
├── tsconfig.json                 # Strict TypeScript compiler options
├── Dockerfile                    # FastAPI production container (supports Render $PORT & Docker Compose)
├── Dockerfile.web                # Multi-stage TypeScript compiler + Nginx container
├── docker-compose.yml            # Local/VM Redis + API + Web orchestration
├── render.yaml                   # Render Blueprint (Docker Web Service + free Key Value Redis)
├── netlify.toml                  # Netlify build config (runs tsc & publishes frontend/)
├── .env.example                  # Environment variable template
├── .github/workflows/ci.yml      # GitHub Actions CI (pytest + tsc)
├── deploy/                       # EC2 / Ubuntu Nginx & bootstrap scripts
├── terraform/                    # AWS EC2 + Security Group IaC
├── tests/
│   └── test_api.py               # Offline pytest suite (AES-256-GCM, DICOMweb, FHIR, Redis, R2)
└── frontend/
    ├── index.html                # Node transmission portals shell
    ├── consulta.html             # Central HQ viewer, Plotly/DICOM modal & FHIR/QIDO exports
    └── src/
        ├── config.ts             # Environment API URL resolver
        ├── portals.ts            # TypeScript portal logic
        └── central.ts            # TypeScript Central HQ logic
```

## Local Setup

1. Create a PostgreSQL database on **NeonDB** and run `schema.sql` in the Neon **SQL Editor**.
2. Create `.env` from `.env.example` and configure `DATABASE_URL`, `SECRET_KEY`, and `DATA_ENCRYPTION_KEY`.
3. Run the full containerized stack locally:
   ```bash
   docker compose up --build
   ```
   - Node Portals: `http://localhost:8080/`
   - Central HQ Console: `http://localhost:8080/consulta.html`
4. Or run offline tests directly:
   ```bash
   python -m venv .venv
   pip install -r requirements-dev.txt
   pytest -v
   ```

### Demo Accounts (from `schema.sql`)
| Role | Email | Password | Scope |
|---|---|---|---|
| Central HQ | `central@clinicalnet.org` | `Central2026!` | All nodes + Central Viewer + FHIR/DICOMweb + Audit |
| Node Operator 1 | `node1@clinicalnet.org` | `Node1_2026!` | `NODE1` (1D Signals) |
| Node Operator 2 | `node2@clinicalnet.org` | `Node2_2026!` | `NODE2` (2D Imaging / DICOM) |
| Node Operator 3 | `node3@clinicalnet.org` | `Node3_2026!` | `NODE3` (3D Volumes) |

## Deployment Guide: NeonDB + Cloudflare R2 + Render (Docker & Redis) + Netlify

1. **NeonDB:** Create a dedicated database (or project) at [neon.tech](https://neon.tech), run `schema.sql` in the **SQL Editor**, and copy `DATABASE_URL`.
2. **Cloudflare R2:** Create a private bucket (e.g., `pyc-estudios`) and copy `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and `R2_BUCKET_NAME`. *(Required for persistent DICOM/signal storage on Render's ephemeral disk).*
3. **Render (via `render.yaml` Blueprint):**
   - Go to **Render Dashboard → New → Blueprint**, connect your GitHub repository, and apply `render.yaml`.
   - Render creates **`pyc-redis-cache`** (free Key Value Redis) and **`pyc-clinical-api`** (Docker Web Service) and auto-generates `SECRET_KEY` and `DATA_ENCRYPTION_KEY`.
   - Enter `DATABASE_URL` and your 4 `R2_*` environment variables when prompted.
   - Verify `https://<YOUR-RENDER-URL>/api/health` returns `"storage_mode": "cloudflare_r2"` and `"redis_mode": "redis"`.
4. **Netlify:**
   - Update `PRODUCTION_API_URL` in `frontend/src/config.ts` with your exact Render URL (`https://<YOUR-RENDER-URL>/api`) and push to GitHub.
   - In **Netlify → Add new site → Import an existing project**, connect the same GitHub repository (`netlify.toml` automatically runs `npm run build` and publishes `frontend/`).
   - Optionally set `ALLOWED_ORIGINS` on Render to your exact `https://<YOUR-SITE>.netlify.app` URL.
