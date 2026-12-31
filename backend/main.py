"""
TunnelXray FastAPI Backend (SIH26160)
Provides:
  - GET  /health
  - GET  /api/metrics
  - POST /predict-features
  - POST /analyze-pcap
  - GET  /api/analyses
  - POST /api/auth/register
  - POST /api/auth/verify-otp
  - POST /api/auth/login
"""
from __future__ import annotations

import hashlib
import json
import math
import struct
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import db
from .train_model import FEATURE_NAMES, main as train_models

BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"
RF_PATH = MODELS_DIR / "rf_classifier.pkl"
ISO_PATH = MODELS_DIR / "iso_forest.pkl"
METRICS_PATH = MODELS_DIR / "metrics.json"

app = FastAPI(title="TunnelXray ML & Security Backend", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

rf_model: Any = None
iso_model: Any = None
model_metrics: dict[str, Any] = {}


@app.on_event("startup")
def startup() -> None:
    global rf_model, iso_model, model_metrics
    db.init_db()
    if not (RF_PATH.exists() and ISO_PATH.exists() and METRICS_PATH.exists()):
        train_models()
    rf_model = joblib.load(RF_PATH)
    iso_model = joblib.load(ISO_PATH)
    model_metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))


class FeatureVectorRequest(BaseModel):
    features: list[float] = Field(..., min_length=18, max_length=18)


class RegisterRequest(BaseModel):
    email: str
    full_name: str
    password: str
    role: str = "Security Analyst"


class VerifyOtpRequest(BaseModel):
    email: str
    code: str
    purpose: str = "signup"


class LoginRequest(BaseModel):
    email: str
    password: str


def _parse_pcap_features(data: bytes) -> dict[str, Any]:
    if len(data) < 24:
        raise ValueError("File too small to be a valid PCAP capture.")
    magic = struct.unpack(">I", data[:4])[0]
    if magic == 0xD4C3B2A1:
        endian, ns = "<", False
    elif magic == 0xA1B2C3D4:
        endian, ns = ">", False
    elif magic == 0x4D3CB2A1:
        endian, ns = "<", True
    elif magic == 0xA1B23C4D:
        endian, ns = ">", True
    else:
        raise ValueError(f"Unsupported capture magic 0x{magic:08x}. Expected standard .pcap format.")

    link_type = struct.unpack(f"{endian}I", data[20:24])[0]
    offset = 24
    timestamps: list[float] = []
    lengths: list[int] = []
    proto_counts: Counter[str] = Counter()

    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
        offset += 16
        if incl_len > len(data) - offset:
            break
        pkt = data[offset : offset + incl_len]
        offset += incl_len

        ts = ts_sec + (ts_frac / 1e9 if ns else ts_frac / 1e6)
        timestamps.append(ts)
        lengths.append(orig_len)

        eth_off = 14 if link_type == 1 and len(pkt) >= 14 else 0
        if link_type == 1 and len(pkt) >= 14:
            eth_type = (pkt[12] << 8) | pkt[13]
            if eth_type == 0x0800 and len(pkt) >= eth_off + 20:
                ip_proto = pkt[eth_off + 9]
                if ip_proto == 50:
                    proto_counts["ESP"] += 1
                elif ip_proto == 51:
                    proto_counts["AH"] += 1
                elif ip_proto == 17:
                    ihl = (pkt[eth_off] & 0x0F) * 4
                    if len(pkt) >= eth_off + ihl + 4:
                        sp = (pkt[eth_off + ihl] << 8) | pkt[eth_off + ihl + 1]
                        dp = (pkt[eth_off + ihl + 2] << 8) | pkt[eth_off + ihl + 3]
                        proto_counts["IKEv2" if sp in (500, 4500) or dp in (500, 4500) else "UDP"] += 1
                    else:
                        proto_counts["UDP"] += 1
                elif ip_proto == 6:
                    proto_counts["TCP"] += 1
                else:
                    proto_counts["OTHER"] += 1
            else:
                proto_counts["OTHER"] += 1
        else:
            proto_counts["RAW"] += 1

    total = max(1, len(lengths))
    iats_ms = [max(0.0, (timestamps[i + 1] - timestamps[i]) * 1000.0) for i in range(len(timestamps) - 1)]
    iat_arr = np.array(iats_ms or [0.0], dtype=float)
    len_arr = np.array(lengths or [0], dtype=float)

    def _entropy(vals: np.ndarray) -> float:
        if len(vals) == 0:
            return 0.0
        _, counts = np.unique(np.round(vals, -1), return_counts=True)
        probs = counts / counts.sum()
        return float(-np.sum(probs * np.log2(probs + 1e-12)))

    def _autocorr_lag1(vals: np.ndarray) -> float:
        if len(vals) < 3 or np.std(vals) == 0:
            return 0.0
        return float(np.corrcoef(vals[:-1], vals[1:])[0, 1])

    duration_s = max(0.001, (timestamps[-1] - timestamps[0]) if len(timestamps) > 1 else 0.001)
    ipsec_count = proto_counts["ESP"] + proto_counts["AH"] + proto_counts["IKEv2"]

    features = [
        float(np.mean(iat_arr)),
        float(np.var(iat_arr)),
        0.0,
        2.0,
        float(np.mean(len_arr)),
        float(np.std(len_arr)),
        0.0,
        float(np.max(len_arr)),
        float(np.min(len_arr)),
        1.0,
        1.0,
        float(np.mean(iat_arr) * 5.0),
        float(min(50, len(lengths))),
        _entropy(len_arr),
        _entropy(iat_arr),
        _autocorr_lag1(len_arr),
        float(len(lengths) / duration_s),
        float(duration_s),
    ]

    return {
        "packet_count": len(lengths),
        "ipsec_ratio": round(ipsec_count / total, 4),
        "protocol_counts": dict(proto_counts),
        "features": features,
    }


def _predict_vector(features: list[float]) -> dict[str, Any]:
    arr = pd.DataFrame([features], columns=FEATURE_NAMES)
    probs = rf_model.predict_proba(arr)[0]
    best_idx = int(np.argmax(probs))
    pred_class = str(rf_model.classes_[best_idx])
    confidence = float(probs[best_idx])
    raw_iso = float(iso_model.decision_function(arr)[0])
    is_anomaly = bool(iso_model.predict(arr)[0] == -1)
    anomaly_score = round(max(0.0, min(1.0, 0.5 - raw_iso)), 4)

    return {
        "predictedClass": pred_class,
        "confidence": round(confidence, 4),
        "classProbabilities": {str(c): round(float(p), 4) for c, p in zip(rf_model.classes_, probs)},
        "anomalyScore": anomaly_score,
        "isAnomaly": is_anomaly,
        "featureNames": FEATURE_NAMES,
    }


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "modelsLoaded": rf_model is not None and iso_model is not None,
        "modelVersion": model_metrics.get("modelVersion"),
        "database": str(db.DB_PATH.name),
    }


@app.get("/api/metrics")
def get_metrics() -> dict[str, Any]:
    return model_metrics


@app.get("/api/analyses")
def get_analyses() -> dict[str, Any]:
    return {"analyses": db.list_recent_analyses(25)}


@app.post("/predict-features")
def predict_features(req: FeatureVectorRequest) -> dict[str, Any]:
    if not all(math.isfinite(x) for x in req.features):
        raise HTTPException(status_code=400, detail="All feature values must be finite numbers.")
    return _predict_vector(req.features)


@app.post("/analyze-pcap")
async def analyze_pcap(file: UploadFile = File(...)) -> dict[str, Any]:
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    sha256 = hashlib.sha256(data).hexdigest()
    try:
        parsed = _parse_pcap_features(data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    prediction = _predict_vector(parsed["features"])
    db.record_analysis(
        file_name=file.filename or "capture.pcap",
        sha256=sha256,
        packet_count=parsed["packet_count"],
        ipsec_ratio=parsed["ipsec_ratio"],
        predicted_class=prediction["predictedClass"],
        confidence=prediction["confidence"],
        anomaly_score=prediction["anomalyScore"],
        is_anomaly=prediction["isAnomaly"],
    )
    return {
        "fileName": file.filename or "capture.pcap",
        "sha256": sha256,
        "packetCount": parsed["packet_count"],
        "ipsecRatio": parsed["ipsec_ratio"],
        "protocolCounts": parsed["protocol_counts"],
        "extractedFeatures": {n: round(v, 4) for n, v in zip(FEATURE_NAMES, parsed["features"])},
        "inference": prediction,
    }


@app.post("/api/auth/register")
def register(req: RegisterRequest) -> dict[str, Any]:
    if db.get_user(req.email):
        raise HTTPException(status_code=409, detail="Account already exists.")
    if len(req.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")
    user = db.create_user(req.email, req.full_name, req.password, req.role)
    try:
        _otp = db.issue_otp(req.email, purpose="signup")
        # In production dispatch _otp via SMTP server instead of returning it.
    except ValueError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return {"success": True, "user": user, "otpIssued": True}


@app.post("/api/auth/verify-otp")
def verify_otp_endpoint(req: VerifyOtpRequest) -> dict[str, Any]:
    ok = db.verify_otp(req.email, req.code, req.purpose)
    if not ok:
        raise HTTPException(status_code=400, detail="Invalid, expired, or rate-limited verification code.")
    return {"success": True, "verified": True}


@app.post("/api/auth/login")
def login(req: LoginRequest) -> dict[str, Any]:
    row = db.get_user(req.email)
    if not row or not db.verify_password(req.password, row["password_hash"], row["salt"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    return {
        "success": True,
        "user": {
            "id": row["id"],
            "email": row["email"],
            "fullName": row["full_name"],
            "role": row["role"],
            "verified": bool(row["verified"]),
        },
    }
