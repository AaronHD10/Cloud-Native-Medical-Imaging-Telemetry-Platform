from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import json
import math

from fastapi.testclient import TestClient
import numpy as np
import pydicom
from pydicom.dataset import FileDataset, FileMetaDataset
from pydicom.uid import ExplicitVRLittleEndian, SecondaryCaptureImageStorage, generate_uid
import pytest

import main


class FakeR2Client:
    def __init__(self):
        self.objects = {}

    def put_object(self, Bucket, Key, Body, ContentType="", Metadata=None):
        self.objects[(Bucket, Key)] = {
            "body": Body,
            "content_type": ContentType,
            "metadata": Metadata or {},
        }

    def get_object(self, Bucket, Key):
        item = self.objects.get((Bucket, Key))
        if item is None:
            raise KeyError(Key)

        class _Body:
            def __init__(self, data):
                self._data = data

            def read(self):
                return self._data

        return {"Body": _Body(item["body"])}


class FakePipeline:
    def __init__(self, redis_store):
        self.store = redis_store
        self.ops = []

    def incr(self, key):
        self.ops.append(("incr", key))
        return self

    def expire(self, key, ttl):
        self.ops.append(("expire", key, ttl))
        return self

    def execute(self):
        results = []
        for op in self.ops:
            if op[0] == "incr":
                val = int(self.store.data.get(op[1], 0)) + 1
                self.store.data[op[1]] = str(val)
                results.append(val)
            elif op[0] == "expire":
                self.store.ttls[op[1]] = op[2]
                results.append(True)
        return results


class FakeRedis:
    def __init__(self):
        self.data = {}
        self.ttls = {}

    def ping(self):
        return True

    def get(self, key):
        return self.data.get(key)

    def ttl(self, key):
        return self.ttls.get(key, 60)

    def setex(self, key, ttl, value):
        self.data[key] = value
        self.ttls[key] = ttl

    def delete(self, key):
        self.data.pop(key, None)
        self.ttls.pop(key, None)

    def pipeline(self):
        return FakePipeline(self)


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self._result = []
        self._idx = 0

    def execute(self, query, params=None):
        q = " ".join(query.split())
        params = params or ()
        self._result = []
        self._idx = 0

        if q == "SELECT 1 AS ok":
            self._result = [{"ok": 1}]
            return

        if q.startswith("SELECT id, full_name, role, assigned_node, password_hash, is_active, token_version FROM network_users WHERE LOWER(email) = %s"):
            email = params[0]
            row = next((u for u in self.db["users"] if u["email"].lower() == email), None)
            self._result = [dict(row)] if row else []
            return

        if q.startswith("SELECT id, full_name, role, assigned_node, is_active, token_version FROM network_users WHERE id = %s"):
            uid = params[0]
            row = next((u for u in self.db["users"] if u["id"] == uid), None)
            self._result = [dict(row)] if row else []
            return

        if q.startswith("INSERT INTO clinical_studies"):
            (
                pat,
                std,
                mod,
                node,
                op_name,
                orig,
                stored,
                mb,
                bts,
                sha,
                rep,
                r2k,
                prev_r2,
                dicom_meta,
                deid,
                sig_metrics,
            ) = params
            new_id = max((e["id"] for e in self.db["studies"]), default=0) + 1
            self.db["studies"].append(
                {
                    "id": new_id,
                    "patient_id": pat,
                    "study_id": std,
                    "modality": mod,
                    "source_node": node,
                    "operator_name": op_name,
                    "original_filename": orig,
                    "stored_filename": stored,
                    "file_size_mb": mb,
                    "file_size_bytes": bts,
                    "sha256_hash": sha,
                    "clinical_report": rep,
                    "r2_object_key": r2k,
                    "file_bytes": None,
                    "preview_r2_key": prev_r2,
                    "preview_bytes": None,
                    "dicom_metadata": getattr(dicom_meta, "adapted", dicom_meta),
                    "hipaa_deidentified": deid,
                    "encrypted_at_rest": True,
                    "signal_metrics": getattr(sig_metrics, "adapted", sig_metrics),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            self._result = [{"id": new_id}]
            return

        if q.startswith("SELECT id, patient_id, study_id, modality, source_node, operator_name, original_filename, sha256_hash"):
            rows = sorted(self.db["studies"], key=lambda x: x["id"], reverse=True)[:100]
            self._result = [dict(e) for e in rows]
            return

        if q.startswith("SELECT id, patient_id, study_id, modality, source_node"):
            rows = list(self.db["studies"])
            idx = 0
            if "source_node = %s" in q:
                node = params[idx]
                idx += 1
                rows = [e for e in rows if e["source_node"] == node]
            if "ILIKE %s" in q:
                term = params[idx].strip("%").lower()
                idx += 4
                rows = [
                    e
                    for e in rows
                    if term in e["patient_id"].lower()
                    or term in e["study_id"].lower()
                    or term in e["original_filename"].lower()
                    or term in e["operator_name"].lower()
                ]
            limit = params[idx]
            rows = sorted(rows, key=lambda x: x["id"], reverse=True)[:limit]
            res = []
            for e in rows:
                backend = (
                    "cloudflare_r2"
                    if e.get("r2_object_key")
                    else ("postgres_seed" if e.get("file_bytes") is not None else "ec2_local_disk")
                )
                has_prev = bool(
                    e.get("preview_r2_key")
                    or e.get("preview_bytes") is not None
                    or e["original_filename"].lower().endswith((".png", ".jpg", ".jpeg", ".dcm"))
                )
                res.append(
                    {
                        "id": e["id"],
                        "patient_id": e["patient_id"],
                        "study_id": e["study_id"],
                        "modality": e["modality"],
                        "source_node": e["source_node"],
                        "operator_name": e["operator_name"],
                        "original_filename": e["original_filename"],
                        "file_size_mb": e["file_size_mb"],
                        "file_size_bytes": e["file_size_bytes"],
                        "sha256_hash": e["sha256_hash"],
                        "clinical_report": e["clinical_report"],
                        "dicom_metadata": e["dicom_metadata"],
                        "hipaa_deidentified": e["hipaa_deidentified"],
                        "encrypted_at_rest": e["encrypted_at_rest"],
                        "signal_metrics": e["signal_metrics"],
                        "has_preview": has_prev,
                        "storage_backend": backend,
                        "created_at": e["created_at"],
                    }
                )
            self._result = res
            return

        if "AS total_studies" in q:
            rows = self.db["studies"]
            self._result = [
                {
                    "total_studies": len(rows),
                    "total_volume_mb": sum(float(e["file_size_mb"]) for e in rows),
                    "node1": sum(1 for e in rows if e["source_node"] == "NODE1"),
                    "node2": sum(1 for e in rows if e["source_node"] == "NODE2"),
                    "node3": sum(1 for e in rows if e["source_node"] == "NODE3"),
                    "deidentified_count": sum(1 for e in rows if e.get("hipaa_deidentified")),
                }
            ]
            return

        if "FROM clinical_studies WHERE id = %s" in q:
            sid = params[0]
            row = next((e for e in self.db["studies"] if e["id"] == sid), None)
            self._result = [dict(row)] if row else []
            return

        if q.startswith("INSERT INTO study_audit_log"):
            uid, uname, urole, act, node, rec, det, ip = params
            new_id = max((a["id"] for a in self.db["audit"]), default=0) + 1
            self.db["audit"].append(
                {
                    "id": new_id,
                    "user_id": uid,
                    "user_name": uname,
                    "user_role": urole,
                    "action": act,
                    "source_node": node,
                    "record_id": rec,
                    "details": getattr(det, "adapted", det),
                    "source_ip": ip,
                    "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
            return

        if q.startswith("SELECT id, user_name, user_role, action, source_node"):
            rows = list(self.db["audit"])
            idx = 0
            if "WHERE action = %s" in q:
                act = params[idx]
                idx += 1
                rows = [r for r in rows if r["action"] == act]
            limit = params[idx]
            rows = sorted(rows, key=lambda x: x["id"], reverse=True)[:limit]
            self._result = [dict(r) for r in rows]
            return

        raise AssertionError(f"Unhandled SQL query in FakeCursor: {q}")

    def fetchone(self):
        if self._idx >= len(self._result):
            return None
        row = self._result[self._idx]
        self._idx += 1
        return row

    def fetchall(self):
        rows = self._result[self._idx :]
        self._idx = len(self._result)
        return rows

    def close(self):
        pass


def build_synthetic_dicom_with_phi() -> bytes:
    file_meta = FileMetaDataset()
    file_meta.MediaStorageSOPClassUID = SecondaryCaptureImageStorage
    file_meta.MediaStorageSOPInstanceUID = generate_uid()
    file_meta.TransferSyntaxUID = ExplicitVRLittleEndian
    file_meta.ImplementationClassUID = generate_uid()

    ds = FileDataset("test.dcm", {}, file_meta=file_meta, preamble=b"\x00" * 128)
    ds.is_little_endian = True
    ds.is_implicit_VR = False
    ds.PatientName = "John Doe"
    ds.PatientID = "REAL-SSN-9999"
    ds.PatientBirthDate = "19850101"
    ds.InstitutionName = "Private Secret Hospital"
    ds.ReferringPhysicianName = "Dr. Confidential"
    ds.StudyInstanceUID = "1.2.826.0.1.3680043.8.498.123456"
    ds.SOPInstanceUID = file_meta.MediaStorageSOPInstanceUID
    ds.SOPClassUID = SecondaryCaptureImageStorage
    ds.StudyID = "STD-DCM-02"
    ds.Modality = "CR"
    ds.StudyDescription = "Chest PA"
    ds.PhotometricInterpretation = "MONOCHROME2"
    ds.SamplesPerPixel = 1
    ds.Rows = 16
    ds.Columns = 16
    ds.BitsAllocated = 8
    ds.BitsStored = 8
    ds.HighBit = 7
    ds.PixelRepresentation = 0
    ds.PixelData = (np.arange(256, dtype=np.uint8)).tobytes()

    buf = BytesIO()
    pydicom.dcmwrite(buf, ds, enforce_file_format=True)
    return buf.getvalue()


def build_synthetic_ecg_csv() -> bytes:
    lines = ["time_ms,ecg_mv"]
    for i in range(100):
        t_ms = i * 20
        phase = (i % 38) / 38.0
        r_peak = 1.2 * math.exp(-((phase - 0.37) / 0.02) ** 2)
        lines.append(f"{t_ms},{round(r_peak, 4)}")
    return ("\n".join(lines) + "\n").encode("utf-8")


@pytest.fixture
def env_app(monkeypatch, tmp_path):
    db = {
        "users": [
            {
                "id": 1,
                "full_name": "Dr. Alejandro Vega",
                "email": "central@clinicalnet.org",
                "password_hash": main.hash_password("Central2026!"),
                "role": "Central HQ",
                "assigned_node": "ALL",
                "is_active": True,
                "token_version": 1,
            },
            {
                "id": 2,
                "full_name": "Diana Castro, RN",
                "email": "node1@clinicalnet.org",
                "password_hash": main.hash_password("Node1_2026!"),
                "role": "Node Operator",
                "assigned_node": "NODE1",
                "is_active": True,
                "token_version": 1,
            },
        ],
        "studies": [],
        "audit": [],
    }

    @contextmanager
    def fake_cursor(commit=False):
        yield FakeCursor(db)

    fake_redis = FakeRedis()
    upload_dir = str(tmp_path / "uploads")
    monkeypatch.setattr(main, "get_cursor", fake_cursor)
    monkeypatch.setattr(main, "get_redis_client", lambda: fake_redis)
    monkeypatch.setattr(main, "SECRET_KEY", "test-pyc-english-secret-key")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "0123456789abcdef" * 4)
    monkeypatch.setattr(main, "UPLOAD_DIR", upload_dir)
    main._LOGIN_ATTEMPTS.clear()
    main._R2_CACHE["cfg"] = None
    main._R2_CACHE["client"] = None
    for key in ("R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET_NAME"):
        monkeypatch.delenv(key, raising=False)

    return TestClient(main.app), db, fake_redis


def login_token(client, email, password):
    res = client.post("/api/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["token"]


def test_health_request_id_and_redis_rate_limiting(env_app):
    client, _, fake_redis = env_app
    health = client.get("/api/health")
    assert health.status_code == 200
    assert "x-request-id" in health.headers
    assert health.json()["redis_mode"] == "redis"
    assert health.json()["encryption_at_rest"] == "aes-256-gcm"

    for _ in range(main.LOGIN_MAX_ATTEMPTS):
        assert client.post("/api/login", json={"email": "central@clinicalnet.org", "password": "wrong"}).status_code == 401
    assert client.post("/api/login", json={"email": "central@clinicalnet.org", "password": "wrong"}).status_code == 429
    assert any(k.startswith("pyc:ratelimit:") for k in fake_redis.data)


def test_node1_ecg_waveform_bpm_and_fhir_export(env_app):
    client, db, fake_redis = env_app
    n1_token = login_token(client, "node1@clinicalnet.org", "Node1_2026!")
    central_token = login_token(client, "central@clinicalnet.org", "Central2026!")
    n1_headers = {"Authorization": f"Bearer {n1_token}"}
    central_headers = {"Authorization": f"Bearer {central_token}"}

    ecg_bytes = build_synthetic_ecg_csv()
    sha_ecg = hashlib.sha256(ecg_bytes).hexdigest()

    assert client.post(
        "/api/nodes/node2/upload",
        headers=n1_headers,
        data={
            "patient_id": "PAT-1",
            "study_id": "STD-1",
            "modality": "CR",
            "source_node": "NODE2",
            "operator_name": "Op",
            "client_sha256": sha_ecg,
        },
        files={"file": ("img.png", ecg_bytes, "image/png")},
    ).status_code == 403

    mismatch = client.post(
        "/api/nodes/node1/upload",
        headers=n1_headers,
        data={
            "patient_id": "PAT-1",
            "study_id": "STD-1",
            "modality": "ECG",
            "source_node": "NODE1",
            "operator_name": "Diana",
            "client_sha256": "0" * 64,
        },
        files={"file": ("ecg.csv", ecg_bytes, "text/csv")},
    )
    assert mismatch.status_code == 400
    assert any(a["action"] == "INTEGRITY_MISMATCH" for a in db["audit"])

    up = client.post(
        "/api/nodes/node1/upload",
        headers=n1_headers,
        data={
            "patient_id": "PAT-1001",
            "study_id": "STD-ECG-01",
            "modality": "Electrocardiogram (ECG)",
            "source_node": "NODE1",
            "operator_name": "Diana Castro, RN",
            "client_sha256": sha_ecg,
            "clinical_report": "Normal sinus rhythm",
        },
        files={"file": ("ecg.csv", ecg_bytes, "text/csv")},
    )
    assert up.status_code == 201
    body = up.json()
    assert body["encrypted_at_rest"] is True
    assert body["signal_metrics"]["samples"] == 100
    assert body["signal_metrics"]["estimated_bpm"] > 50

    assert client.get("/api/studies", headers=n1_headers).status_code == 403
    wf = client.get(f"/api/studies/{body['id']}/waveform", headers=central_headers)
    assert wf.status_code == 200
    assert len(wf.json()["x"]) == 100

    fhir_img = client.get("/api/fhir/ImagingStudy", headers=central_headers)
    assert fhir_img.status_code == 200
    assert fhir_img.json()["resourceType"] == "Bundle"
    assert fhir_img.json()["entry"][0]["resource"]["resourceType"] == "ImagingStudy"

    fhir_rep = client.get("/api/fhir/DiagnosticReport", headers=central_headers)
    assert fhir_rep.status_code == 200
    assert fhir_rep.json()["entry"][0]["resource"]["resourceType"] == "DiagnosticReport"

    stats = client.get("/api/stats", headers=central_headers)
    assert stats.status_code == 200
    assert main.STATS_CACHE_KEY in fake_redis.data


def test_dicom_aes256_gcm_r2_and_dicomweb_stow_qido_wado(env_app, monkeypatch):
    client, db, _ = env_app
    central_token = login_token(client, "central@clinicalnet.org", "Central2026!")
    headers = {"Authorization": f"Bearer {central_token}"}

    fake_r2 = FakeR2Client()
    monkeypatch.setenv("R2_ACCOUNT_ID", "acc123")
    monkeypatch.setenv("R2_ACCESS_KEY_ID", "key123")
    monkeypatch.setenv("R2_SECRET_ACCESS_KEY", "sec123")
    monkeypatch.setenv("R2_BUCKET_NAME", "pyc-studies")
    monkeypatch.setattr(main, "get_r2_client", lambda: (fake_r2, "pyc-studies"))

    raw_dcm = build_synthetic_dicom_with_phi()
    boundary = "dicomboundary123"
    stow_body = (
        f"--{boundary}\r\n"
        f"Content-Type: application/dicom\r\n"
        f"Content-Disposition: attachment; filename=\"chest_stow.dcm\"\r\n\r\n"
    ).encode("utf-8") + raw_dcm + f"\r\n--{boundary}--\r\n".encode("utf-8")

    stow_res = client.post(
        "/api/dicomweb/studies",
        headers={
            **headers,
            "Content-Type": f"multipart/related; type=\"application/dicom\"; boundary={boundary}",
        },
        content=stow_body,
    )
    assert stow_res.status_code == 201, stow_res.text
    assert stow_res.headers["content-type"].startswith("application/dicom+json")
    stow_json = stow_res.json()
    sid = stow_json["00081199"]["Value"][0]["00081199_id"]

    r2_key = db["studies"][0]["r2_object_key"]
    encrypted_blob = fake_r2.objects[("pyc-studies", r2_key)]["body"]
    assert encrypted_blob.startswith(main.ENC_MAGIC)
    assert b"John Doe" not in encrypted_blob
    assert b"Chest PA" not in encrypted_blob

    qido = client.get("/api/dicomweb/studies?Modality=CR", headers=headers)
    assert qido.status_code == 200
    assert qido.headers["content-type"].startswith("application/dicom+json")
    qido_list = json.loads(qido.content)
    assert len(qido_list) == 1
    assert qido_list[0]["00100010"]["Value"][0]["Alphabetic"] == "ANONYMIZED"

    wado = client.get(f"/api/dicomweb/studies/{sid}", headers=headers)
    assert wado.status_code == 200
    assert wado.headers["content-type"].startswith("application/dicom")
    assert wado.headers["x-integrity-verified"] == "true"

    deid_ds = pydicom.dcmread(BytesIO(wado.content), force=True)
    assert str(deid_ds.PatientName) == "ANONYMIZED"
    assert "InstitutionName" not in deid_ds
    assert "PatientBirthDate" not in deid_ds

    rendered = client.get(f"/api/dicomweb/studies/{sid}/rendered", headers=headers)
    assert rendered.status_code == 200
    assert rendered.headers["content-type"] == "image/png"
    assert rendered.content.startswith(b"\x89PNG")

    dl = client.get(f"/api/studies/{sid}/download", headers=headers)
    assert dl.status_code == 200
    assert dl.headers["x-encrypted-at-rest"] == "true"

    fake_r2.objects[("pyc-studies", r2_key)]["body"] = b"tampered-ciphertext"
    assert client.get(f"/api/studies/{sid}/download", headers=headers).status_code == 500
