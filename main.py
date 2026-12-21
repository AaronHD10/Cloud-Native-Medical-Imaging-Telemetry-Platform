import base64
from collections import defaultdict, deque
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import default as email_policy
import hashlib
import hmac
from io import BytesIO
import json
import logging
import mimetypes
import os
import re
import secrets
import threading
import time
from typing import Any, Optional
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import numpy as np
from PIL import Image
import psycopg2
from psycopg2.extras import Json, RealDictCursor
from pydantic import BaseModel
import pydicom
import redis
from redis.exceptions import RedisError

load_dotenv()

_REQUEST_ID_CTX: ContextVar[str] = ContextVar("request_id", default="-")


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": _REQUEST_ID_CTX.get(),
            "message": record.getMessage(),
        }
        extra_data = getattr(record, "structured_data", None)
        if isinstance(extra_data, dict):
            payload.update(extra_data)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"))


_handler = logging.StreamHandler()
_handler.setFormatter(JsonLogFormatter())
logging.root.handlers = [_handler]
logging.root.setLevel(logging.INFO)
logger = logging.getLogger("pyc_api")

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
_env_secret = os.getenv("SECRET_KEY", "").strip()
if _env_secret:
    SECRET_KEY = _env_secret
else:
    SECRET_KEY = secrets.token_hex(32)
    logger.warning("SECRET_KEY not set; using ephemeral key for this process.")

TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "28800"))
LOGIN_MAX_ATTEMPTS = int(os.getenv("LOGIN_MAX_ATTEMPTS", "5"))
LOGIN_WINDOW_SECONDS = int(os.getenv("LOGIN_WINDOW_SECONDS", "300"))
UPLOAD_DIR = os.getenv("UPLOAD_DIR", "uploads")
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_MB", "50")) * 1024 * 1024
STATS_CACHE_KEY = "pyc:stats:summary"
STATS_CACHE_TTL = 30
ENC_MAGIC = b"PYCENC1"
ENC_AAD = b"pyc-clinical-v1"

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
] or ["*"]

NODES_CONFIG = {
    "node1": {
        "origin": "NODE1",
        "extensions": {".csv", ".txt", ".dat"},
        "description": "1D Signals",
    },
    "node2": {
        "origin": "NODE2",
        "extensions": {".jpg", ".jpeg", ".png", ".dcm"},
        "description": "2D Imaging",
    },
    "node3": {
        "origin": "NODE3",
        "extensions": {".mp4", ".avi", ".zip", ".dcm"},
        "description": "3D Volumes",
    },
}

HIPAA_PHI_TAGS = (
    "PatientName",
    "PatientID",
    "PatientBirthDate",
    "PatientBirthTime",
    "PatientAddress",
    "PatientTelephoneNumbers",
    "PatientMotherBirthName",
    "OtherPatientIDs",
    "OtherPatientIDsSequence",
    "OtherPatientNames",
    "EthnicGroup",
    "InstitutionName",
    "InstitutionAddress",
    "InstitutionalDepartmentName",
    "ReferringPhysicianName",
    "ReferringPhysicianAddress",
    "ReferringPhysicianTelephoneNumbers",
    "PerformingPhysicianName",
    "NameOfPhysiciansReadingStudy",
    "OperatorsName",
    "AccessionNumber",
    "StudyID",
    "DeviceSerialNumber",
    "RequestingPhysician",
)

_LOGIN_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
_LOGIN_LOCK = threading.Lock()
_R2_CACHE: dict[str, Any] = {"cfg": None, "client": None}
_REDIS_CACHE: dict[str, Any] = {"url": None, "client": None}

os.makedirs(UPLOAD_DIR, exist_ok=True)

app = FastAPI(
    title="PyC Clinical Telemetry & Medical Imaging API",
    version="4.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer(auto_error=False)


@app.middleware("http")
async def request_tracing_middleware(request: Request, call_next):
    req_id = request.headers.get("x-request-id", "").strip()[:64] or uuid.uuid4().hex[:16]
    token = _REQUEST_ID_CTX.set(req_id)
    start = time.perf_counter()
    try:
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.info(
            "http_request",
            extra={
                "structured_data": {
                    "event": "http_request",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                }
            },
        )
        response.headers["X-Request-ID"] = req_id
        return response
    finally:
        _REQUEST_ID_CTX.reset(token)


def get_encryption_key() -> bytes:
    raw_key = os.getenv("DATA_ENCRYPTION_KEY", "").strip()
    if raw_key:
        if re.fullmatch(r"[0-9a-fA-F]{64}", raw_key):
            return bytes.fromhex(raw_key)
        try:
            decoded = base64.b64decode(raw_key, validate=True)
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
        return hashlib.sha256(raw_key.encode("utf-8")).digest()
    return hashlib.sha256(b"pyc-aes256-gcm:" + SECRET_KEY.encode("utf-8")).digest()


def encrypt_at_rest(plaintext: bytes) -> bytes:
    key = get_encryption_key()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, ENC_AAD)
    return ENC_MAGIC + nonce + ciphertext


def decrypt_at_rest(stored_bytes: bytes) -> bytes:
    if not stored_bytes.startswith(ENC_MAGIC):
        return stored_bytes
    if len(stored_bytes) < len(ENC_MAGIC) + 12 + 16:
        raise HTTPException(status_code=500, detail="Corrupted encrypted payload envelope.")
    nonce_start = len(ENC_MAGIC)
    nonce_end = nonce_start + 12
    nonce = stored_bytes[nonce_start:nonce_end]
    ciphertext = stored_bytes[nonce_end:]
    try:
        return AESGCM(get_encryption_key()).decrypt(nonce, ciphertext, ENC_AAD)
    except InvalidTag as exc:
        raise HTTPException(
            status_code=500,
            detail="Decryption failed: invalid DATA_ENCRYPTION_KEY or tampered payload.",
        ) from exc


def get_redis_client() -> Optional[redis.Redis]:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return None
    if _REDIS_CACHE["url"] != redis_url or _REDIS_CACHE["client"] is None:
        try:
            client = redis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
            client.ping()
            _REDIS_CACHE["url"] = redis_url
            _REDIS_CACHE["client"] = client
        except RedisError:
            _REDIS_CACHE["url"] = redis_url
            _REDIS_CACHE["client"] = None
            return None
    return _REDIS_CACHE["client"]


def redis_available() -> bool:
    client = get_redis_client()
    if client is None:
        return False
    try:
        return bool(client.ping())
    except RedisError:
        _REDIS_CACHE["client"] = None
        return False


def _r2_config() -> tuple[str, str, str, str]:
    return (
        os.getenv("R2_ACCOUNT_ID", "").strip(),
        os.getenv("R2_ACCESS_KEY_ID", "").strip(),
        os.getenv("R2_SECRET_ACCESS_KEY", "").strip(),
        os.getenv("R2_BUCKET_NAME", "").strip(),
    )


def r2_enabled() -> bool:
    return all(bool(v) for v in _r2_config())


def get_r2_client():
    cfg = _r2_config()
    if not all(cfg):
        return None, ""
    if _R2_CACHE["cfg"] != cfg or _R2_CACHE["client"] is None:
        account_id, access_key, secret_key, _ = cfg
        r2_cfg = Config(
            region_name="auto",
            signature_version="s3v4",
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
        )
        _R2_CACHE["client"] = boto3.client(
            service_name="s3",
            endpoint_url=f"https://{account_id}.r2.cloudflarestorage.com",
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=r2_cfg,
        )
        _R2_CACHE["cfg"] = cfg
    return _R2_CACHE["client"], cfg[3]


def upload_r2_object(object_key: str, payload: bytes, content_type: str, metadata: dict[str, str]) -> None:
    client, bucket = get_r2_client()
    if client is None:
        raise RuntimeError("Cloudflare R2 is not configured.")
    try:
        client.put_object(
            Bucket=bucket,
            Key=object_key,
            Body=payload,
            ContentType=content_type,
            Metadata=metadata,
        )
    except (ClientError, BotoCoreError) as exc:
        logger.exception("Error uploading object to R2: %s", exc)
        raise HTTPException(
            status_code=502,
            detail="Failed to store object in Cloudflare R2.",
        ) from exc


def download_r2_object(object_key: str) -> bytes:
    client, bucket = get_r2_client()
    if client is None:
        raise HTTPException(
            status_code=500,
            detail="Object resides in R2 but R2 credentials are missing.",
        )
    try:
        resp = client.get_object(Bucket=bucket, Key=object_key)
        return resp["Body"].read()
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("NoSuchKey", "404"):
            raise HTTPException(status_code=404, detail="Object not found in R2.") from exc
        logger.exception("Error downloading object from R2: %s", exc)
        raise HTTPException(
            status_code=502,
            detail="Failed to download object from Cloudflare R2.",
        ) from exc
    except BotoCoreError as exc:
        logger.exception("Network error contacting R2: %s", exc)
        raise HTTPException(
            status_code=502,
            detail="Network error contacting Cloudflare R2.",
        ) from exc


@contextmanager
def get_cursor(commit: bool = False):
    db_url = os.getenv("DATABASE_URL", "").strip() or DATABASE_URL
    if not db_url:
        raise HTTPException(
            status_code=500,
            detail="DATABASE_URL is not configured on the server.",
        )

    conn = None
    cursor = None
    try:
        conn = psycopg2.connect(
            db_url,
            cursor_factory=RealDictCursor,
            connect_timeout=10,
        )
        cursor = conn.cursor()
        yield cursor
        if commit:
            conn.commit()
    except HTTPException:
        if conn:
            conn.rollback()
        raise
    except psycopg2.Error as exc:
        if conn:
            conn.rollback()
        logger.exception("Database error: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="Internal database query error.",
        ) from exc
    finally:
        if cursor is not None:
            cursor.close()
        if conn is not None:
            conn.close()


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        200_000,
    ).hex()
    return f"pbkdf2_sha256${salt_hex}${digest}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    if not stored_hash:
        return False

    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        if len(parts) != 3:
            return False
        _, salt_hex, expected_hex = parts
        try:
            computed_hex = hashlib.pbkdf2_hmac(
                "sha256",
                plain_password.encode("utf-8"),
                bytes.fromhex(salt_hex),
                200_000,
            ).hex()
        except ValueError:
            return False
        return hmac.compare_digest(computed_hex, expected_hex)

    return hmac.compare_digest(plain_password, stored_hash)


def compute_level(role: str, assigned_node: str) -> int:
    if "Central HQ" in (role or "") or assigned_node == "ALL":
        return 2
    return 1


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_token(payload: dict) -> str:
    data = {**payload, "exp": int(time.time()) + TOKEN_TTL_SECONDS}
    body_b64 = _b64url_encode(json.dumps(data, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(
        SECRET_KEY.encode("utf-8"),
        body_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{body_b64}.{_b64url_encode(sig)}"


def verify_token(token: str) -> dict:
    try:
        body_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            SECRET_KEY.encode("utf-8"),
            body_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise ValueError("Invalid signature")
        payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Expired token")
        return payload
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session. Please sign in again.",
        ) from exc


def extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host
    return ""


def _purge_memory_attempts(bucket: deque[float], now_ts: float) -> None:
    cutoff = now_ts - LOGIN_WINDOW_SECONDS
    while bucket and bucket[0] < cutoff:
        bucket.popleft()


def check_rate_limit(client_ip: str, email: str) -> None:
    key = f"pyc:ratelimit:{client_ip}:{email}"
    r_client = get_redis_client()
    if r_client is not None:
        try:
            count_raw = r_client.get(key)
            if count_raw is not None and int(count_raw) >= LOGIN_MAX_ATTEMPTS:
                ttl = max(1, int(r_client.ttl(key)))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Too many failed attempts. Try again in {ttl} seconds.",
                    headers={"Retry-After": str(ttl)},
                )
            return
        except RedisError:
            pass

    now_ts = time.time()
    with _LOGIN_LOCK:
        bucket = _LOGIN_ATTEMPTS[key]
        _purge_memory_attempts(bucket, now_ts)
        if len(bucket) >= LOGIN_MAX_ATTEMPTS:
            retry_after = max(1, int(LOGIN_WINDOW_SECONDS - (now_ts - bucket[0])))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many failed attempts. Try again in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)},
            )


def record_login_failure(client_ip: str, email: str) -> None:
    key = f"pyc:ratelimit:{client_ip}:{email}"
    r_client = get_redis_client()
    if r_client is not None:
        try:
            pipe = r_client.pipeline()
            pipe.incr(key)
            pipe.expire(key, LOGIN_WINDOW_SECONDS)
            pipe.execute()
            return
        except RedisError:
            pass

    now_ts = time.time()
    with _LOGIN_LOCK:
        bucket = _LOGIN_ATTEMPTS[key]
        _purge_memory_attempts(bucket, now_ts)
        bucket.append(now_ts)


def clear_login_failures(client_ip: str, email: str) -> None:
    key = f"pyc:ratelimit:{client_ip}:{email}"
    r_client = get_redis_client()
    if r_client is not None:
        try:
            r_client.delete(key)
        except RedisError:
            pass
    with _LOGIN_LOCK:
        _LOGIN_ATTEMPTS.pop(key, None)


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> dict:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    payload = verify_token(credentials.credentials)

    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, full_name, role, assigned_node, is_active, token_version
            FROM network_users
            WHERE id = %s
            """,
            (payload.get("sub"),),
        )
        user_db = cursor.fetchone()

    if (
        not user_db
        or not user_db.get("is_active", True)
        or int(user_db.get("token_version", 1)) != int(payload.get("tv", -1))
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session revoked or user deactivated.",
        )

    level = compute_level(user_db["role"], user_db["assigned_node"])
    return {
        "sub": user_db["id"],
        "full_name": user_db["full_name"],
        "role": user_db["role"],
        "assigned_node": user_db["assigned_node"],
        "level": level,
        "tv": user_db["token_version"],
    }


def require_central_hq(user: dict) -> None:
    if user.get("level", 1) < 2:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Restricted to Central HQ personnel.",
        )


def write_audit_log(
    cursor,
    user_id: Optional[int],
    user_name: str,
    user_role: str,
    action: str,
    source_node: str,
    record_id: str,
    details: Optional[dict] = None,
    source_ip: str = "",
) -> None:
    cursor.execute(
        """
        INSERT INTO study_audit_log (
            user_id, user_name, user_role, action,
            source_node, record_id, details, source_ip
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            user_id,
            user_name,
            user_role,
            action,
            source_node,
            str(record_id),
            Json(details) if details is not None else None,
            source_ip[:64],
        ),
    )


def _render_pixel_array_to_png(arr: np.ndarray, photometric: str = "") -> Optional[bytes]:
    if arr.ndim == 4:
        arr = arr[arr.shape[0] // 2]
    elif arr.ndim == 3 and arr.shape[-1] not in (3, 4):
        arr = arr[arr.shape[0] // 2]

    arr_f = arr.astype(np.float64)
    min_val = float(np.min(arr_f))
    max_val = float(np.max(arr_f))
    if max_val > min_val:
        norm = ((arr_f - min_val) / (max_val - min_val)) * 255.0
    else:
        norm = np.zeros_like(arr_f)
    arr_u8 = np.clip(norm, 0, 255).astype(np.uint8)

    if arr_u8.ndim == 2 and photometric.upper() == "MONOCHROME1":
        arr_u8 = 255 - arr_u8

    img = Image.fromarray(arr_u8)
    if img.mode not in ("L", "RGB", "RGBA"):
        img = img.convert("RGB")
    img.thumbnail((720, 720), Image.Resampling.LANCZOS)
    out = BytesIO()
    img.save(out, format="PNG")
    return out.getvalue()


def process_dicom_payload(raw_bytes: bytes, study_id: str) -> tuple[bytes, dict[str, Any], Optional[bytes]]:
    try:
        ds = pydicom.dcmread(BytesIO(raw_bytes), force=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid DICOM file structure.") from exc

    photometric = str(ds.get("PhotometricInterpretation", ""))
    metadata: dict[str, Any] = {
        "modality": str(ds.get("Modality", "OT")),
        "study_instance_uid": str(ds.get("StudyInstanceUID", ""))[:64],
        "sop_instance_uid": str(ds.get("SOPInstanceUID", ""))[:64],
        "sop_class_uid": str(ds.get("SOPClassUID", ""))[:64],
        "study_date": str(ds.get("StudyDate", ""))[:16],
        "study_description": str(ds.get("StudyDescription", ""))[:120],
        "series_description": str(ds.get("SeriesDescription", ""))[:120],
        "photometric_interpretation": photometric,
        "rows": int(ds.get("Rows", 0)) if ds.get("Rows") is not None else None,
        "columns": int(ds.get("Columns", 0)) if ds.get("Columns") is not None else None,
        "bits_allocated": int(ds.get("BitsAllocated", 0)) if ds.get("BitsAllocated") is not None else None,
        "number_of_frames": int(ds.get("NumberOfFrames", 1)) if ds.get("NumberOfFrames") is not None else 1,
        "phi_tags_stripped": True,
    }

    preview_png: Optional[bytes] = None
    try:
        if "PixelData" in ds:
            preview_png = _render_pixel_array_to_png(ds.pixel_array, photometric)
    except Exception as exc:
        logger.warning("Could not extract DICOM preview pixels: %s", exc)

    for tag in HIPAA_PHI_TAGS:
        if tag in ds:
            del ds[tag]

    ds.PatientName = "ANONYMIZED"
    ds.PatientID = f"ANON-{study_id[:20]}"
    ds.PatientIdentityRemoved = "YES"
    ds.DeidentificationMethod = "HIPAA Safe Harbor Profile"
    ds.remove_private_tags()

    out_buf = BytesIO()
    pydicom.dcmwrite(out_buf, ds, enforce_file_format=False)
    return out_buf.getvalue(), metadata, preview_png


def generate_raster_preview(raw_bytes: bytes) -> Optional[bytes]:
    try:
        img = Image.open(BytesIO(raw_bytes))
        if img.mode not in ("L", "RGB", "RGBA"):
            img = img.convert("RGB")
        img.thumbnail((720, 720), Image.Resampling.LANCZOS)
        out = BytesIO()
        img.save(out, format="PNG")
        return out.getvalue()
    except Exception:
        return None


def parse_signal_1d(raw_bytes: bytes) -> tuple[list[float], list[float], dict[str, Any]]:
    text = raw_bytes.decode("utf-8", errors="replace")
    xs: list[float] = []
    ys: list[float] = []
    for line in text.splitlines():
        clean = line.strip()
        if not clean:
            continue
        parts = [p.strip() for p in re.split(r"[,;\t\s]+", clean) if p.strip()]
        try:
            if len(parts) >= 2:
                xs.append(float(parts[0]))
                ys.append(float(parts[1]))
            elif len(parts) == 1:
                ys.append(float(parts[0]))
                xs.append(float((len(ys) - 1) * 4))
        except ValueError:
            continue

    if len(ys) < 2:
        raise HTTPException(
            status_code=400,
            detail="1D signal file must contain at least 2 numeric samples.",
        )

    y_arr = np.array(ys, dtype=np.float64)
    x_arr = np.array(xs, dtype=np.float64)
    duration_sec = max(0.0, float((x_arr[-1] - x_arr[0]) / 1000.0)) if x_arr[-1] > x_arr[0] else float(len(ys) * 0.004)
    min_mv = float(np.min(y_arr))
    max_mv = float(np.max(y_arr))
    mean_mv = float(np.mean(y_arr))
    std_mv = float(np.std(y_arr))

    threshold = mean_mv + max(0.45 * (max_mv - mean_mv), 1.5 * std_mv)
    min_step_ms = 250.0
    peaks_x: list[float] = []
    for i in range(1, len(ys) - 1):
        if ys[i] >= threshold and ys[i] >= ys[i - 1] and ys[i] > ys[i + 1]:
            if not peaks_x or (xs[i] - peaks_x[-1]) >= min_step_ms:
                peaks_x.append(xs[i])

    estimated_bpm: Optional[float] = None
    if len(peaks_x) >= 2:
        rr_intervals = np.diff(np.array(peaks_x)) / 1000.0
        avg_rr = float(np.mean(rr_intervals))
        if avg_rr > 0:
            estimated_bpm = round(60.0 / avg_rr, 1)

    metrics = {
        "samples": len(ys),
        "duration_sec": round(duration_sec, 2),
        "min_mv": round(min_mv, 4),
        "max_mv": round(max_mv, 4),
        "estimated_bpm": estimated_bpm,
    }

    if len(xs) > 600:
        idx = np.linspace(0, len(xs) - 1, 600, dtype=int)
        xs = [xs[i] for i in idx]
        ys = [ys[i] for i in idx]

    return xs, ys, metrics


def _save_file_bytes(key_prefix: str, stored_name: str, payload: bytes, content_type: str, metadata: dict[str, str]) -> Optional[str]:
    if r2_enabled():
        r2_key = f"{key_prefix}/{stored_name}"
        upload_r2_object(r2_key, payload, content_type, metadata)
        return r2_key

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    path = os.path.join(UPLOAD_DIR, stored_name)
    with open(path, "wb") as f:
        f.write(payload)
    return None


def _load_study_bytes(study: dict, prefer_preview: bool = False) -> Optional[bytes]:
    raw_stored: Optional[bytes] = None
    if prefer_preview:
        if study.get("preview_r2_key"):
            raw_stored = download_r2_object(study["preview_r2_key"])
        elif study.get("preview_bytes") is not None:
            raw_stored = bytes(study["preview_bytes"])
        elif study.get("stored_filename"):
            preview_path = os.path.join(UPLOAD_DIR, f"preview_{study['stored_filename']}.png")
            if os.path.exists(preview_path):
                with open(preview_path, "rb") as f:
                    raw_stored = f.read()
        return decrypt_at_rest(raw_stored) if raw_stored is not None else None

    if study.get("r2_object_key"):
        raw_stored = download_r2_object(study["r2_object_key"])
    elif study.get("file_bytes") is not None:
        raw_stored = bytes(study["file_bytes"])
    else:
        candidates = [
            os.path.join(UPLOAD_DIR, study["stored_filename"]) if study.get("stored_filename") else "",
            os.path.join(UPLOAD_DIR, os.path.basename(study["original_filename"])),
        ]
        for path in candidates:
            if path and os.path.exists(path):
                with open(path, "rb") as f:
                    raw_stored = f.read()
                break

    return decrypt_at_rest(raw_stored) if raw_stored is not None else None


def store_processed_study(
    node_key: str,
    official_origin: str,
    patient_id: str,
    study_id: str,
    modality: str,
    operator_name: str,
    original_filename: str,
    raw_bytes: bytes,
    transit_sha256: str,
    clinical_report: str,
    user: dict,
    client_ip: str,
    audit_action: str = "UPLOAD_SUCCESS",
) -> dict[str, Any]:
    extension = os.path.splitext(original_filename)[1].lower()
    payload_to_store = raw_bytes
    dicom_metadata: Optional[dict[str, Any]] = None
    hipaa_deidentified = False
    signal_metrics: Optional[dict[str, Any]] = None
    preview_png: Optional[bytes] = None

    if extension == ".dcm":
        payload_to_store, dicom_metadata, preview_png = process_dicom_payload(
            raw_bytes,
            study_id,
        )
        hipaa_deidentified = True
    elif extension in (".jpg", ".jpeg", ".png"):
        preview_png = generate_raster_preview(raw_bytes)
    elif node_key == "node1":
        _, _, signal_metrics = parse_signal_1d(raw_bytes)

    stored_sha256 = hashlib.sha256(payload_to_store).hexdigest()
    file_size_bytes = len(payload_to_store)
    file_size_mb = round(file_size_bytes / (1024 * 1024), 4)
    stored_filename = f"{node_key}_{secrets.token_hex(6)}_{original_filename}"
    media_type = mimetypes.guess_type(original_filename)[0] or "application/octet-stream"

    encrypted_payload = encrypt_at_rest(payload_to_store)
    r2_key = _save_file_bytes(
        f"studies/{node_key}",
        stored_filename,
        encrypted_payload,
        "application/octet-stream" if encrypted_payload.startswith(ENC_MAGIC) else media_type,
        {
            "sha256": stored_sha256,
            "study_id": study_id[:64],
            "encrypted": "aes-256-gcm",
        },
    )

    preview_r2_key: Optional[str] = None
    if preview_png is not None:
        encrypted_preview = encrypt_at_rest(preview_png)
        if r2_enabled():
            preview_r2_key = _save_file_bytes(
                f"previews/{node_key}",
                f"preview_{stored_filename}.png",
                encrypted_preview,
                "application/octet-stream",
                {"study_id": study_id[:64], "encrypted": "aes-256-gcm"},
            )
        else:
            os.makedirs(UPLOAD_DIR, exist_ok=True)
            with open(os.path.join(UPLOAD_DIR, f"preview_{stored_filename}.png"), "wb") as pf:
                pf.write(encrypted_preview)

    with get_cursor(commit=True) as cursor:
        cursor.execute(
            """
            INSERT INTO clinical_studies (
                patient_id, study_id, modality, source_node, operator_name,
                original_filename, stored_filename, file_size_mb, file_size_bytes,
                sha256_hash, clinical_report, r2_object_key, file_bytes,
                preview_r2_key, preview_bytes, dicom_metadata, hipaa_deidentified,
                encrypted_at_rest, signal_metrics
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NULL, %s, NULL, %s, %s, TRUE, %s)
            RETURNING id;
            """,
            (
                patient_id,
                study_id,
                modality,
                official_origin,
                operator_name,
                original_filename,
                stored_filename,
                file_size_mb,
                file_size_bytes,
                stored_sha256,
                clinical_report,
                r2_key,
                preview_r2_key,
                Json(dicom_metadata) if dicom_metadata is not None else None,
                hipaa_deidentified,
                Json(signal_metrics) if signal_metrics is not None else None,
            ),
        )
        new_id = cursor.fetchone()["id"]
        write_audit_log(
            cursor,
            user["sub"],
            user["full_name"],
            user["role"],
            audit_action,
            official_origin,
            study_id,
            {
                "record_id": new_id,
                "patient_id": patient_id,
                "filename": original_filename,
                "file_size_bytes": file_size_bytes,
                "transit_sha256": transit_sha256,
                "stored_sha256": stored_sha256,
                "hipaa_deidentified": hipaa_deidentified,
                "encrypted_at_rest": "aes-256-gcm",
                "storage": "cloudflare_r2" if r2_key else "ec2_local_disk",
            },
            client_ip,
        )

    r_client = get_redis_client()
    if r_client is not None:
        try:
            r_client.delete(STATS_CACHE_KEY)
        except RedisError:
            pass

    return {
        "status": "success",
        "id": new_id,
        "transit_sha256_verified": transit_sha256,
        "stored_sha256": stored_sha256,
        "hipaa_deidentified": hipaa_deidentified,
        "encrypted_at_rest": True,
        "dicom_metadata": dicom_metadata,
        "signal_metrics": signal_metrics,
        "file_size_mb": file_size_mb,
        "storage": "cloudflare_r2" if r2_key else "ec2_local_disk",
    }


def _to_iso_datetime(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc).isoformat()
        return value.isoformat()
    if value:
        return str(value)
    return datetime.now(timezone.utc).isoformat()


def build_fhir_imaging_study(study: dict) -> dict[str, Any]:
    dicom_meta = study.get("dicom_metadata") or {}
    modality_code = str(dicom_meta.get("modality") or study.get("modality") or "OT")
    study_uid = str(dicom_meta.get("study_instance_uid") or f"urn:pyc:study:{study['study_id']}")
    frames = int(dicom_meta.get("number_of_frames") or 1)
    return {
        "resourceType": "ImagingStudy",
        "id": str(study["id"]),
        "identifier": [
            {"system": "urn:dicom:uid", "value": study_uid},
            {"system": "urn:pyc:study-id", "value": study["study_id"]},
            {"system": "urn:pyc:sha256", "value": study["sha256_hash"]},
        ],
        "status": "available",
        "modality": [{"code": modality_code, "display": study["modality"]}],
        "subject": {"reference": f"Patient/ANON-{study['study_id']}"},
        "started": _to_iso_datetime(study.get("created_at")),
        "numberOfSeries": 1,
        "numberOfInstances": frames,
        "description": study.get("clinical_report") or study["modality"],
        "series": [
            {
                "uid": f"{study_uid}.1",
                "number": 1,
                "modality": {"code": modality_code},
                "description": dicom_meta.get("series_description") or study["original_filename"],
                "numberOfInstances": frames,
            }
        ],
    }


def build_fhir_diagnostic_report(study: dict) -> dict[str, Any]:
    return {
        "resourceType": "DiagnosticReport",
        "id": str(study["id"]),
        "identifier": [{"system": "urn:pyc:study-id", "value": study["study_id"]}],
        "status": "final",
        "category": [{"text": study["source_node"]}],
        "code": {"text": study["modality"]},
        "subject": {"reference": f"Patient/ANON-{study['study_id']}"},
        "effectiveDateTime": _to_iso_datetime(study.get("created_at")),
        "performer": [{"display": study["operator_name"]}],
        "imagingStudy": [{"reference": f"ImagingStudy/{study['id']}"}],
        "conclusion": study.get("clinical_report") or "No clinical narrative provided.",
    }


def build_qido_study_json(study: dict, base_url: str) -> dict[str, Any]:
    dicom_meta = study.get("dicom_metadata") or {}
    study_uid = str(dicom_meta.get("study_instance_uid") or f"2.25.{study['id']}")
    modality_code = str(dicom_meta.get("modality") or study.get("modality") or "OT")
    study_date = str(dicom_meta.get("study_date") or datetime.now(timezone.utc).strftime("%Y%m%d"))
    retrieve_url = f"{base_url}/api/dicomweb/studies/{study['id']}"
    return {
        "00080020": {"vr": "DA", "Value": [study_date]},
        "00080060": {"vr": "CS", "Value": [modality_code]},
        "00081030": {"vr": "LO", "Value": [str(dicom_meta.get("study_description") or study["modality"])]},
        "00081190": {"vr": "UR", "Value": [retrieve_url]},
        "00100010": {"vr": "PN", "Value": [{"Alphabetic": "ANONYMIZED"}]},
        "00100020": {"vr": "LO", "Value": [f"ANON-{study['study_id']}"]},
        "0020000D": {"vr": "UI", "Value": [study_uid]},
        "00200010": {"vr": "SH", "Value": [study["study_id"]]},
    }


def _extract_stow_dicom_parts(content_type: str, body: bytes) -> list[tuple[str, bytes]]:
    lowered = content_type.lower()
    if "multipart/related" in lowered:
        raw_mime = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + body
        msg = BytesParser(policy=email_policy).parsebytes(raw_mime)
        parts: list[tuple[str, bytes]] = []
        if msg.is_multipart():
            for part in msg.iter_parts():
                payload = part.get_payload(decode=True)
                if payload:
                    filename = part.get_filename() or f"stow_{len(parts) + 1}.dcm"
                    parts.append((os.path.basename(filename), payload))
        return parts
    if "application/dicom" in lowered:
        return [("stow_instance.dcm", body)]
    return []


class LoginRequest(BaseModel):
    email: str
    password: str


@app.get("/")
def root():
    return {"message": "PyC Clinical Telemetry & Imaging API running", "status": "ok"}


@app.get("/api/health")
def health_check():
    with get_cursor() as cursor:
        cursor.execute("SELECT 1 AS ok")
        cursor.fetchone()
    return {
        "status": "ok",
        "database": "connected",
        "storage_mode": "cloudflare_r2" if r2_enabled() else "ec2_local_disk",
        "redis_mode": "redis" if redis_available() else "memory_fallback",
        "encryption_at_rest": "aes-256-gcm",
    }


@app.post("/api/login")
def login(data: LoginRequest, request: Request):
    email = data.email.strip().lower()
    client_ip = extract_client_ip(request)
    check_rate_limit(client_ip, email)

    auth_error: Optional[HTTPException] = None
    login_response: Optional[dict] = None

    with get_cursor(commit=True) as cursor:
        cursor.execute(
            """
            SELECT id, full_name, role, assigned_node, password_hash, is_active, token_version
            FROM network_users
            WHERE LOWER(email) = %s
            """,
            (email,),
        )
        user = cursor.fetchone()

        if not user or not verify_password(data.password, user["password_hash"]):
            record_login_failure(client_ip, email)
            write_audit_log(
                cursor,
                user["id"] if user else None,
                user["full_name"] if user else email,
                user["role"] if user else "Unknown",
                "LOGIN_FAILED",
                user["assigned_node"] if user else "",
                email,
                {"reason": "invalid_credentials"},
                client_ip,
            )
            auth_error = HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials.",
            )
        elif not user.get("is_active", True):
            write_audit_log(
                cursor,
                user["id"],
                user["full_name"],
                user["role"],
                "LOGIN_BLOCKED",
                user["assigned_node"],
                email,
                {"reason": "account_inactive"},
                client_ip,
            )
            auth_error = HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account deactivated. Contact Central HQ.",
            )
        else:
            clear_login_failures(client_ip, email)
            level = compute_level(user["role"], user["assigned_node"])
            token = create_token(
                {
                    "sub": user["id"],
                    "full_name": user["full_name"],
                    "role": user["role"],
                    "assigned_node": user["assigned_node"],
                    "level": level,
                    "tv": user.get("token_version", 1),
                }
            )
            write_audit_log(
                cursor,
                user["id"],
                user["full_name"],
                user["role"],
                "LOGIN_SUCCESS",
                user["assigned_node"],
                email,
                {"level": level},
                client_ip,
            )
            login_response = {
                "full_name": user["full_name"],
                "role": user["role"],
                "assigned_node": user["assigned_node"],
                "level": level,
                "token": token,
            }

    if auth_error is not None:
        raise auth_error

    return login_response


@app.post("/api/nodes/{node_id}/upload", status_code=status.HTTP_201_CREATED)
async def upload_clinical_study(
    node_id: str,
    request: Request,
    file: UploadFile = File(...),
    patient_id: str = Form(...),
    study_id: str = Form(...),
    modality: str = Form(...),
    source_node: str = Form(...),
    operator_name: str = Form(...),
    client_sha256: str = Form(...),
    clinical_report: str = Form(""),
    user: dict = Depends(get_current_user),
):
    node_key = node_id.strip().lower()
    if node_key not in NODES_CONFIG:
        raise HTTPException(status_code=404, detail="Unknown clinical node.")

    node_cfg = NODES_CONFIG[node_key]
    official_origin = node_cfg["origin"]
    if user["assigned_node"] != "ALL" and user["assigned_node"] != official_origin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is only authorized to transmit from {user['assigned_node']}.",
        )

    original_filename = os.path.basename(file.filename or "")
    _, extension = os.path.splitext(original_filename)
    extension = extension.lower()
    if extension not in node_cfg["extensions"]:
        allowed = ", ".join(sorted(node_cfg["extensions"]))
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file format for {official_origin}. Allowed: {allowed}",
        )

    clean_client_hash = client_sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", clean_client_hash):
        raise HTTPException(status_code=400, detail="Invalid client SHA-256 signature.")

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum size limit ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
        )
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    transit_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    client_ip = extract_client_ip(request)

    if clean_client_hash != transit_sha256:
        with get_cursor(commit=True) as cursor:
            write_audit_log(
                cursor,
                user["sub"],
                user["full_name"],
                user["role"],
                "INTEGRITY_MISMATCH",
                official_origin,
                study_id.strip(),
                {
                    "patient_id": patient_id.strip(),
                    "filename": original_filename,
                    "client_sha256": clean_client_hash,
                    "server_sha256": transit_sha256,
                },
                client_ip,
            )
        raise HTTPException(
            status_code=400,
            detail="Integrity verification failed: SHA-256 checksum mismatch.",
        )

    return store_processed_study(
        node_key=node_key,
        official_origin=official_origin,
        patient_id=patient_id.strip(),
        study_id=study_id.strip(),
        modality=modality.strip(),
        operator_name=operator_name.strip(),
        original_filename=original_filename,
        raw_bytes=raw_bytes,
        transit_sha256=transit_sha256,
        clinical_report=clinical_report.strip(),
        user=user,
        client_ip=client_ip,
        audit_action="UPLOAD_SUCCESS",
    )


@app.get("/api/studies")
def list_studies(
    node: str = "ALL",
    q: str = "",
    limit: int = 100,
    user: dict = Depends(get_current_user),
):
    require_central_hq(user)
    safe_limit = max(1, min(limit, 200))

    where_clauses = []
    params: list[Any] = []

    clean_node = node.strip().upper()
    if clean_node and clean_node != "ALL":
        where_clauses.append("source_node = %s")
        params.append(clean_node)

    if q.strip():
        like = f"%{q.strip()}%"
        where_clauses.append(
            "(patient_id ILIKE %s OR study_id ILIKE %s OR original_filename ILIKE %s OR operator_name ILIKE %s)"
        )
        params.extend([like, like, like, like])

    where_sql = "WHERE " + " AND ".join(where_clauses) if where_clauses else ""
    params.append(safe_limit)

    with get_cursor() as cursor:
        cursor.execute(
            f"""
            SELECT id, patient_id, study_id, modality, source_node,
                   operator_name, original_filename, file_size_mb, file_size_bytes,
                   sha256_hash, clinical_report, dicom_metadata, hipaa_deidentified,
                   encrypted_at_rest, signal_metrics,
                   (preview_r2_key IS NOT NULL OR preview_bytes IS NOT NULL OR LOWER(original_filename) ~ '\\.(png|jpe?g|dcm)$') AS has_preview,
                   CASE
                       WHEN r2_object_key IS NOT NULL THEN 'cloudflare_r2'
                       WHEN file_bytes IS NOT NULL THEN 'postgres_seed'
                       ELSE 'ec2_local_disk'
                   END AS storage_backend,
                   created_at
            FROM clinical_studies
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT %s
            """,
            tuple(params),
        )
        return cursor.fetchall()


@app.get("/api/stats")
def get_stats(user: dict = Depends(get_current_user)):
    require_central_hq(user)

    r_client = get_redis_client()
    if r_client is not None:
        try:
            cached = r_client.get(STATS_CACHE_KEY)
            if cached:
                return json.loads(cached)
        except RedisError:
            pass

    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_studies,
                COALESCE(SUM(file_size_mb), 0) AS total_volume_mb,
                COALESCE(SUM(CASE WHEN source_node = 'NODE1' THEN 1 ELSE 0 END), 0) AS node1,
                COALESCE(SUM(CASE WHEN source_node = 'NODE2' THEN 1 ELSE 0 END), 0) AS node2,
                COALESCE(SUM(CASE WHEN source_node = 'NODE3' THEN 1 ELSE 0 END), 0) AS node3,
                COALESCE(SUM(CASE WHEN hipaa_deidentified THEN 1 ELSE 0 END), 0) AS deidentified_count
            FROM clinical_studies
            """
        )
        stats = cursor.fetchone()

    result = {
        "total_studies": int(stats["total_studies"]),
        "total_volume_mb": round(float(stats["total_volume_mb"]), 4),
        "deidentified_count": int(stats["deidentified_count"]),
        "by_node": {
            "NODE1": int(stats["node1"]),
            "NODE2": int(stats["node2"]),
            "NODE3": int(stats["node3"]),
        },
    }

    if r_client is not None:
        try:
            r_client.setex(STATS_CACHE_KEY, STATS_CACHE_TTL, json.dumps(result))
        except RedisError:
            pass

    return result


def _retrieve_and_verify_study(study_pk: int, request: Request, user: dict) -> tuple[dict, bytes, str]:
    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, study_id, source_node, original_filename, stored_filename,
                   sha256_hash, encrypted_at_rest, r2_object_key, file_bytes
            FROM clinical_studies
            WHERE id = %s
            """,
            (study_pk,),
        )
        study = cursor.fetchone()

    if not study:
        raise HTTPException(status_code=404, detail="Clinical study not found.")

    content = _load_study_bytes(study, prefer_preview=False)
    if content is None:
        raise HTTPException(status_code=404, detail="Study payload not found in storage.")

    actual_hash = hashlib.sha256(content).hexdigest()
    client_ip = extract_client_ip(request)

    if study.get("sha256_hash") and actual_hash != study["sha256_hash"].lower():
        with get_cursor(commit=True) as cursor:
            write_audit_log(
                cursor,
                user["sub"],
                user["full_name"],
                user["role"],
                "INTEGRITY_ALERT",
                study["source_node"],
                study["study_id"],
                {"expected": study["sha256_hash"], "actual": actual_hash},
                client_ip,
            )
        raise HTTPException(
            status_code=500,
            detail="Critical integrity alert: stored payload does not match recorded SHA-256.",
        )

    with get_cursor(commit=True) as cursor:
        write_audit_log(
            cursor,
            user["sub"],
            user["full_name"],
            user["role"],
            "DOWNLOAD_STUDY",
            study["source_node"],
            study["study_id"],
            {"record_id": study_pk, "filename": study["original_filename"]},
            client_ip,
        )

    return study, content, actual_hash


@app.get("/api/studies/{study_pk}/download")
def download_study(
    study_pk: int,
    request: Request,
    user: dict = Depends(get_current_user),
):
    require_central_hq(user)
    study, content, actual_hash = _retrieve_and_verify_study(study_pk, request, user)

    safe_filename = os.path.basename(study["original_filename"]).replace('"', "")
    media_type = mimetypes.guess_type(safe_filename)[0] or "application/octet-stream"
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Content-SHA256": actual_hash,
            "X-Integrity-Verified": "true",
            "X-Encrypted-At-Rest": "true" if study.get("encrypted_at_rest") else "false",
        },
    )


@app.get("/api/studies/{study_pk}/preview")
def preview_study(
    study_pk: int,
    user: dict = Depends(get_current_user),
):
    require_central_hq(user)

    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, study_id, source_node, original_filename, stored_filename,
                   r2_object_key, file_bytes, preview_r2_key, preview_bytes
            FROM clinical_studies
            WHERE id = %s
            """,
            (study_pk,),
        )
        study = cursor.fetchone()

    if not study:
        raise HTTPException(status_code=404, detail="Clinical study not found.")

    preview_bytes = _load_study_bytes(study, prefer_preview=True)
    if preview_bytes is None:
        raw_bytes = _load_study_bytes(study, prefer_preview=False)
        if raw_bytes is not None:
            ext = os.path.splitext(study["original_filename"])[1].lower()
            if ext == ".dcm":
                _, _, preview_bytes = process_dicom_payload(raw_bytes, study["study_id"])
            elif ext in (".png", ".jpg", ".jpeg"):
                preview_bytes = generate_raster_preview(raw_bytes)

    if preview_bytes is None:
        raise HTTPException(status_code=404, detail="No visual preview available for this study.")

    return Response(content=preview_bytes, media_type="image/png")


@app.get("/api/studies/{study_pk}/waveform")
def waveform_study(
    study_pk: int,
    user: dict = Depends(get_current_user),
):
    require_central_hq(user)

    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, study_id, modality, source_node, original_filename, stored_filename,
                   r2_object_key, file_bytes, signal_metrics
            FROM clinical_studies
            WHERE id = %s
            """,
            (study_pk,),
        )
        study = cursor.fetchone()

    if not study:
        raise HTTPException(status_code=404, detail="Clinical study not found.")
    if study["source_node"] != "NODE1":
        raise HTTPException(status_code=400, detail="Waveform endpoint only applies to NODE1 1D signals.")

    raw_bytes = _load_study_bytes(study, prefer_preview=False)
    if raw_bytes is None:
        raise HTTPException(status_code=404, detail="Signal file not found in storage.")

    xs, ys, metrics = parse_signal_1d(raw_bytes)
    return {
        "study_id": study["study_id"],
        "modality": study["modality"],
        "x": xs,
        "y": ys,
        "metrics": study.get("signal_metrics") or metrics,
    }


@app.get("/api/fhir/ImagingStudy")
def fhir_list_imaging_studies(user: dict = Depends(get_current_user)):
    require_central_hq(user)
    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, patient_id, study_id, modality, source_node, operator_name,
                   original_filename, sha256_hash, clinical_report, dicom_metadata, created_at
            FROM clinical_studies
            ORDER BY created_at DESC, id DESC
            LIMIT 100
            """
        )
        studies = cursor.fetchall()

    entries = [
        {
            "fullUrl": f"urn:pyc:ImagingStudy:{s['id']}",
            "resource": build_fhir_imaging_study(s),
        }
        for s in studies
    ]
    return {
        "resourceType": "Bundle",
        "type": "searchset",
        "total": len(entries),
        "entry": entries,
    }


@app.get("/api/fhir/DiagnosticReport")
def fhir_list_diagnostic_reports(user: dict = Depends(get_current_user)):
    require_central_hq(user)
    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, patient_id, study_id, modality, source_node, operator_name,
                   original_filename, sha256_hash, clinical_report, dicom_metadata, created_at
            FROM clinical_studies
            ORDER BY created_at DESC, id DESC
            LIMIT 100
            """
        )
        studies = cursor.fetchall()

    entries = [
        {
            "fullUrl": f"urn:pyc:DiagnosticReport:{s['id']}",
            "resource": build_fhir_diagnostic_report(s),
        }
        for s in studies
    ]
    return {
        "resourceType": "Bundle",
        "type": "searchset",
        "total": len(entries),
        "entry": entries,
    }


@app.get("/api/dicomweb/studies")
def dicomweb_qido_studies(
    request: Request,
    Modality: str = "",
    StudyInstanceUID: str = "",
    user: dict = Depends(get_current_user),
):
    require_central_hq(user)
    with get_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, patient_id, study_id, modality, source_node, operator_name,
                   original_filename, sha256_hash, clinical_report, dicom_metadata, created_at
            FROM clinical_studies
            ORDER BY created_at DESC, id DESC
            LIMIT 100
            """
        )
        studies = cursor.fetchall()

    base_url = str(request.base_url).rstrip("/")
    results = []
    for s in studies:
        qido_obj = build_qido_study_json(s, base_url)
        if Modality and Modality.upper() not in str(qido_obj["00080060"]["Value"][0]).upper():
            continue
        if StudyInstanceUID and StudyInstanceUID != str(qido_obj["0020000D"]["Value"][0]):
            continue
        results.append(qido_obj)

    return Response(
        content=json.dumps(results),
        media_type="application/dicom+json",
    )


@app.get("/api/dicomweb/studies/{study_pk}")
def dicomweb_wado_retrieve(
    study_pk: int,
    request: Request,
    user: dict = Depends(get_current_user),
):
    require_central_hq(user)
    study, content, actual_hash = _retrieve_and_verify_study(study_pk, request, user)
    ext = os.path.splitext(study["original_filename"])[1].lower()
    media_type = "application/dicom" if ext == ".dcm" else (mimetypes.guess_type(study["original_filename"])[0] or "application/octet-stream")
    safe_filename = os.path.basename(study["original_filename"]).replace('"', "")
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Content-SHA256": actual_hash,
            "X-Integrity-Verified": "true",
        },
    )


@app.get("/api/dicomweb/studies/{study_pk}/rendered")
def dicomweb_wado_rendered(
    study_pk: int,
    user: dict = Depends(get_current_user),
):
    return preview_study(study_pk, user)


@app.post("/api/dicomweb/studies", status_code=status.HTTP_201_CREATED)
async def dicomweb_stow_studies(
    request: Request,
    user: dict = Depends(get_current_user),
):
    if user["assigned_node"] not in ("ALL", "NODE2", "NODE3"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DICOMweb STOW-RS requires NODE2, NODE3, or Central HQ access.",
        )

    content_type = request.headers.get("content-type", "")
    body = await request.body()
    if len(body) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"STOW-RS payload exceeds maximum size limit ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
        )
    if not body:
        raise HTTPException(status_code=400, detail="Empty STOW-RS request body.")

    parts = _extract_stow_dicom_parts(content_type, body)
    if not parts:
        raise HTTPException(
            status_code=415,
            detail="Unsupported STOW-RS Content-Type. Use multipart/related; type=\"application/dicom\" or application/dicom.",
        )

    node_key = "node3" if user["assigned_node"] == "NODE3" else "node2"
    official_origin = NODES_CONFIG[node_key]["origin"]
    client_ip = extract_client_ip(request)
    base_url = str(request.base_url).rstrip("/")

    stored_items = []
    for idx, (filename, raw_bytes) in enumerate(parts, start=1):
        try:
            ds = pydicom.dcmread(BytesIO(raw_bytes), force=True, stop_before_pixels=True)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid DICOM part #{idx}.") from exc

        study_id = str(ds.get("StudyID") or ds.get("StudyInstanceUID") or f"STOW-{secrets.token_hex(4)}")[:60]
        modality = str(ds.get("Modality") or "DICOM")[:100]
        sop_class = str(ds.get("SOPClassUID") or "1.2.840.10008.5.1.4.1.1.7")
        sop_instance = str(ds.get("SOPInstanceUID") or f"2.25.{secrets.randbelow(10**12)}")
        transit_sha = hashlib.sha256(raw_bytes).hexdigest()

        saved = store_processed_study(
            node_key=node_key,
            official_origin=official_origin,
            patient_id=f"ANON-{study_id[:16]}",
            study_id=study_id,
            modality=modality,
            operator_name=user["full_name"],
            original_filename=filename if filename.lower().endswith(".dcm") else f"{filename}.dcm",
            raw_bytes=raw_bytes,
            transit_sha256=transit_sha,
            clinical_report=str(ds.get("StudyDescription") or "Ingested via DICOMweb STOW-RS"),
            user=user,
            client_ip=client_ip,
            audit_action="DICOMWEB_STOW",
        )
        stored_items.append(
            {
                "00081150": {"vr": "UI", "Value": [sop_class]},
                "00081155": {"vr": "UI", "Value": [sop_instance]},
                "00081190": {"vr": "UR", "Value": [f"{base_url}/api/dicomweb/studies/{saved['id']}"]},
                "00081199_id": saved["id"],
            }
        )

    stow_response = {
        "00081190": {"vr": "UR", "Value": [f"{base_url}/api/dicomweb/studies"]},
        "00081199": {"vr": "SQ", "Value": stored_items},
    }
    return Response(
        content=json.dumps(stow_response),
        status_code=status.HTTP_201_CREATED,
        media_type="application/dicom+json",
    )


@app.get("/api/audit")
def list_audit_events(
    action: str = "ALL",
    limit: int = 80,
    user: dict = Depends(get_current_user),
):
    require_central_hq(user)
    safe_limit = max(1, min(limit, 200))

    where_sql = ""
    params: list[Any] = []
    if action and action != "ALL":
        where_sql = "WHERE action = %s"
        params.append(action)
    params.append(safe_limit)

    with get_cursor() as cursor:
        cursor.execute(
            f"""
            SELECT id, user_name, user_role, action, source_node,
                   record_id, details, source_ip,
                   TO_CHAR(created_utc, 'YYYY-MM-DD HH24:MI:SS') AS created_utc
            FROM study_audit_log
            {where_sql}
            ORDER BY id DESC
            LIMIT %s
            """,
            tuple(params),
        )
        return cursor.fetchall()
