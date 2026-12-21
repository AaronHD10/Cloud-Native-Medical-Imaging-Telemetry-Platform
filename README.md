# Distributed Clinical Telemetry & Medical Imaging Network (PyC)

Containerized multi-node clinical transfer and Central HQ review platform built with **FastAPI**, **TypeScript**, **Plotly.js**, **pydicom** (HIPAA Safe Harbor de-identification + PNG preview), **AES-256-GCM** encryption at rest, **DICOMweb** (`STOW-RS`, `QIDO-RS`, `WADO-RS`), **HL7 FHIR R4**, **Redis**, **PostgreSQL (NeonDB)**, **Cloudflare R2**, **Docker Compose**, and **Terraform (AWS EC2)**.

## Architecture

```text
Care Node Portals (TypeScript -> Nginx) --\
DICOMweb STOW-RS Clients                ---+--> Host Nginx (HTTPS / Certbot) ---> Docker Web (Nginx)
Central HQ Console (TypeScript + Plotly) --/                                        |---> FastAPI API (JSON Logs + X-Request-ID)
                                                                                          |---> AES-256-GCM + pydicom HIPAA De-ID
                                                                                          |---> Redis (Rate Limit & Stats Cache)
                                                                                          |---> NeonDB (PostgreSQL + Immutable Audit)
                                                                                          |---> Cloudflare R2 (or EC2 Volume)
```

## Key Features
- **Containerized Stack (`Docker` + `Docker Compose`):** Orchestrates `redis:7-alpine`, the Python FastAPI backend (`Dockerfile`), and a multi-stage Node/Nginx web container (`Dockerfile.web`) that compiles strict TypeScript automatically.
- **DICOM HIPAA De-Identification & Preview (`pydicom` + `Pillow` + `NumPy`):**
  - Parses incoming `.dcm` studies, extracts non-PHI imaging metadata (`Modality`, `StudyInstanceUID`, `StudyDescription`, matrix size, frames), strips HIPAA Safe Harbor PHI tags (`PatientName`, `PatientID`, `PatientBirthDate`, `InstitutionName`, `ReferringPhysicianName`, private tags), and renders a normalized PNG preview in the Central HQ Console.
- **Encryption at Rest (`AES-256-GCM` via `cryptography`):**
  - Encrypts clinical payloads and rendered image previews with `AES-256-GCM` (`PYCENC1` envelope + random 96-bit nonce) before persisting to Cloudflare R2 or EC2 disk, and decrypts transparently on authorized Central HQ retrieval.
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
  - Provisions the AWS Security Group (`22`, `80`, `443`) and encrypted Ubuntu 24.04 EC2 instance with Docker pre-installed (`terraform/main.tf`).

> **Scope Note (Free Portfolio vs. Regulated Hospital Production):** Application-level AES-256-GCM encryption, JSON structured logging, FHIR R4, and DICOMweb are implemented at zero external cost. Full enterprise hospital compliance in production additionally requires a signed **HIPAA BAA**, hardware-backed **AWS KMS**, **Multi-AZ** load balancing/failover, and **IEC 62304 / ISO 13485** SaMD certification if used for primary clinical diagnosis.

## Operational Workflow

```mermaid
flowchart LR
    A["1. Node Login (PBKDF2 + Redis Rate Limit)"] --> B["2. Client SHA-256 or DICOMweb STOW-RS"]
    B --> C["3. HTTPS Nginx Proxy (100 MB Max)"]
    C --> D["4. Transit Check + HIPAA De-ID + ECG DSP"]
    D --> E["5. AES-256-GCM Encryption -> R2 or EC2"]
    E --> F["6. Central HQ Preview, FHIR/QIDO-RS and Download"]
```

## Project Structure

```text
proyecto PyC/
├── main.py                       # FastAPI backend (AES-256-GCM, DICOMweb, FHIR R4, pydicom, Redis, R2)
├── schema.sql                   # PostgreSQL schema, immutability trigger & English seed data
├── requirements.txt              # Production Python dependencies
├── requirements-dev.txt          # Test dependencies (pytest, httpx)
├── package.json                  # TypeScript build configuration
├── tsconfig.json                 # Strict TypeScript compiler options
├── Dockerfile                    # FastAPI production container
├── Dockerfile.web                # Multi-stage TypeScript compiler + Nginx container
├── docker-compose.yml            # Redis + API + Web orchestration
├── .env.example                  # Environment variable template (incl. DATA_ENCRYPTION_KEY)
├── .github/workflows/ci.yml      # GitHub Actions CI (pytest + tsc)
├── deploy/
│   ├── nginx.docker.conf         # Container Nginx config
│   ├── nginx.host.conf           # EC2 host Nginx reverse proxy for Certbot HTTPS
│   └── setup_ec2.sh              # EC2 Ubuntu setup script
├── terraform/
│   ├── main.tf                   # AWS EC2 + Security Group IaC
│   ├── variables.tf              # Terraform input variables
│   ├── outputs.tf                # Public IP, sslip.io domain & SSH command outputs
│   └── terraform.tfvars.example  # Sample Terraform variables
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
   - API Health: `http://localhost:8080/api/health`
4. Run offline backend unit/integration tests:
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

## AWS EC2 Deployment (Terraform + Docker Compose + Certbot HTTPS)

1. **Provision Infrastructure with Terraform:**
   ```bash
   cd terraform
   cp terraform.tfvars.example terraform.tfvars
   # Set your AWS key_pair_name and allowed_ssh_cidr
   terraform init
   terraform apply
   ```
   Note the `ec2_public_ip` and `suggested_sslip_domain` outputs.
2. **Deploy Stack on EC2:**
   ```bash
   ssh -i <your-key>.pem ubuntu@<EC2_PUBLIC_IP>
   git clone <YOUR_REPO_URL> /opt/proyecto_pyc
   cd /opt/proyecto_pyc
   cp .env.example .env
   # Populate DATABASE_URL, SECRET_KEY, DATA_ENCRYPTION_KEY, ALLOWED_ORIGINS, and optional R2_* variables
   chmod +x deploy/setup_ec2.sh
   ./deploy/setup_ec2.sh <EC2_PUBLIC_IP>.sslip.io
   sudo certbot --nginx -d <EC2_PUBLIC_IP>.sslip.io
   ```
3. **Verify Production Endpoints:**
   - API Health: `https://<EC2_PUBLIC_IP>.sslip.io/api/health`
   - Node Portals: `https://<EC2_PUBLIC_IP>.sslip.io/`
   - Central HQ Console: `https://<EC2_PUBLIC_IP>.sslip.io/consulta.html`
   - DICOMweb QIDO-RS: `https://<EC2_PUBLIC_IP>.sslip.io/api/dicomweb/studies`
   - HL7 FHIR ImagingStudy: `https://<EC2_PUBLIC_IP>.sslip.io/api/fhir/ImagingStudy`
