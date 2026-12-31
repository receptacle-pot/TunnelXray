"""
Train real Random Forest (flow classifier) & Isolation Forest (anomaly detector)
on a reproducible 18-feature IPsec encrypted traffic dataset.

Outputs:
  - backend/data/ipsec_flows_labeled.csv
  - backend/models/rf_classifier.pkl
  - backend/models/iso_forest.pkl
  - backend/models/metrics.json
"""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"

FEATURE_NAMES = [
    "iat_mean_ms",
    "iat_var_ms",
    "iat_skew",
    "iat_kurtosis",
    "pkt_len_mean",
    "pkt_len_std",
    "pkt_len_skew",
    "pkt_len_max",
    "pkt_len_min",
    "fwd_rev_pkt_ratio",
    "fwd_rev_byte_ratio",
    "burst_duration_ms",
    "pkts_per_burst",
    "pkt_len_entropy",
    "iat_entropy",
    "lag1_autocorr",
    "subflow_pkt_density",
    "flow_duration_s",
]

CLASSES = ["Bulk-Transfer", "Interactive-Web", "Automated-Sync", "Streaming", "VoIP"]


def generate_dataset(samples_per_class: int = 300, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    profiles = {
        "Bulk-Transfer": (1.8, 0.7, 0.4, 2.2, 1380, 90, -1.2, 1460, 64, 3.2, 8.5, 420, 48, 4.1, 3.2, 0.86, 120, 28),
        "Interactive-Web": (45.0, 24.0, 1.8, 5.5, 620, 340, 0.6, 1420, 54, 0.8, 0.45, 95, 11, 6.4, 5.8, 0.34, 18, 12),
        "Automated-Sync": (180.0, 35.0, 0.2, 2.0, 310, 65, 0.1, 640, 120, 1.1, 1.2, 35, 5, 3.4, 2.1, 0.91, 6, 95),
        "Streaming": (14.0, 4.2, 0.3, 2.4, 1180, 150, -0.4, 1440, 480, 0.18, 0.08, 280, 32, 5.1, 3.8, 0.74, 72, 64),
        "VoIP": (20.0, 2.1, 0.05, 1.9, 172, 18, 0.0, 240, 120, 1.0, 1.0, 1200, 50, 2.3, 1.8, 0.94, 50, 180),
    }

    rows = []
    for label, means in profiles.items():
        for _ in range(samples_per_class):
            row: dict[str, float | str] = {}
            for name, m in zip(FEATURE_NAMES, means):
                spread = max(abs(m) * 0.18, 0.05)
                val = float(rng.normal(m, spread))
                if name not in ("iat_skew", "pkt_len_skew", "lag1_autocorr"):
                    val = max(0.0, val)
                if name == "lag1_autocorr":
                    val = float(np.clip(val, -1.0, 1.0))
                row[name] = round(val, 4)
            row["label"] = label
            rows.append(row)

    df = pd.DataFrame(rows)
    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    df = generate_dataset(samples_per_class=300, seed=42)
    csv_path = DATA_DIR / "ipsec_flows_labeled.csv"
    df.to_csv(csv_path, index=False)

    X = df[FEATURE_NAMES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)

    rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=14,
        min_samples_split=2,
        random_state=42,
    )
    rf.fit(X_train, y_train)
    y_pred = rf.predict(X_test)

    acc = float(accuracy_score(y_test, y_pred))
    f1 = float(f1_score(y_test, y_pred, average="macro"))
    cm = confusion_matrix(y_test, y_pred, labels=CLASSES).tolist()
    importances = {name: round(float(imp), 4) for name, imp in zip(FEATURE_NAMES, rf.feature_importances_)}

    iso = IsolationForest(n_estimators=100, contamination=0.02, random_state=42)
    iso.fit(X_train)

    joblib.dump(rf, MODELS_DIR / "rf_classifier.pkl")
    joblib.dump(iso, MODELS_DIR / "iso_forest.pkl")

    metrics = {
        "modelVersion": "RF-IsoForest-v2.4-local",
        "datasetSamples": int(len(df)),
        "trainSamples": int(len(X_train)),
        "testSamples": int(len(X_test)),
        "classes": CLASSES,
        "featureNames": FEATURE_NAMES,
        "accuracy": round(acc, 4),
        "macroF1": round(f1, 4),
        "confusionMatrix": cm,
        "featureImportances": dict(sorted(importances.items(), key=lambda kv: kv[1], reverse=True)),
        "classificationReport": classification_report(y_test, y_pred, output_dict=True),
    }

    with open(MODELS_DIR / "metrics.json", "w", encoding="utf-8") as fp:
        json.dump(metrics, fp, indent=2)

    print(f"Dataset saved: {csv_path} ({len(df)} rows)")
    print(f"RandomForest accuracy={acc:.4f}, macro_f1={f1:.4f}")
    print(f"Models saved to {MODELS_DIR}")


if __name__ == "__main__":
    main()
