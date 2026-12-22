"""
Layer 3: Real-Data AI Threat Detection Engine (ToN_IoT).

Strict anti-leakage pipeline:
  - Drops testbed host identifiers (IPs, ports, DNS queries, URIs, user agents, raw timestamps).
  - Fits all imputers/scalers/encoders strictly on the training split.
  - Unsupervised models (IsolationForest, LocalOutlierFactor) are trained strictly on
    NORMAL traffic (label == 0) to reflect genuine zero-day threat detection.
  - Supervised models (RandomForest, HistGradientBoosting) establish upper-bound
    detection accuracy across all real attack families (incl. MITM, DoS, DDoS,
    injection, ransomware, backdoor, scanning, password, XSS).
  - ZERO synthetic baseline distributions, ZERO hardcoded latency offsets.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import OneHotEncoder, RobustScaler

# ---------------------------------------------------------------------------
# Network Flow Dataset (ToN_IoT train_test_network.csv)
# ---------------------------------------------------------------------------
NETWORK_DROP_COLS = [
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "dns_query",
    "ssl_subject",
    "ssl_issuer",
    "http_uri",
    "http_user_agent",
    "http_orig_mime_types",
    "http_resp_mime_types",
    "weird_addl",
    "weird_name",
    "ssl_cipher",
]

NETWORK_CAT_COLS = ["proto", "service", "conn_state", "ssl_version", "http_method", "http_version"]
NETWORK_BOOL_COLS = [
    "dns_AA",
    "dns_RD",
    "dns_RA",
    "dns_rejected",
    "ssl_resumed",
    "ssl_established",
    "weird_notice",
]
NETWORK_NUM_COLS = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "missed_bytes",
    "src_pkts",
    "src_ip_bytes",
    "dst_pkts",
    "dst_ip_bytes",
    "dns_qclass",
    "dns_qtype",
    "dns_rcode",
    "http_trans_depth",
    "http_request_body_len",
    "http_response_body_len",
    "http_status_code",
]


def prepare_network_features(df: pd.DataFrame) -> Tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    """
    Cleans raw ToN_IoT Zeek network flows and engineers transmission-behavior
    features (packet rates, byte asymmetry, header overhead ratios).
    """
    work = df.copy()
    y_bin = work["label"].astype(int).to_numpy()
    y_type = work["type"].astype(str).to_numpy()

    # Convert '-' placeholders safely
    for col in NETWORK_NUM_COLS:
        work[col] = pd.to_numeric(work[col].replace("-", "0"), errors="coerce").fillna(0.0)
    for col in NETWORK_BOOL_COLS:
        work[col] = work[col].astype(str).str.strip().map({"T": 1.0, "F": 0.0, "true": 1.0, "false": 0.0}).fillna(-1.0)
    for col in NETWORK_CAT_COLS:
        work[col] = work[col].astype(str).str.strip().replace("-", "none").fillna("none")

    # Engineered network transmission physics features
    eps = 1e-6
    dur = np.maximum(work["duration"].to_numpy(dtype=float), 0.0)
    src_b = np.maximum(work["src_bytes"].to_numpy(dtype=float), 0.0)
    dst_b = np.maximum(work["dst_bytes"].to_numpy(dtype=float), 0.0)
    src_p = np.maximum(work["src_pkts"].to_numpy(dtype=float), 0.0)
    dst_p = np.maximum(work["dst_pkts"].to_numpy(dtype=float), 0.0)
    tot_b = src_b + dst_b
    tot_p = src_p + dst_p

    work["total_bytes"] = tot_b
    work["total_pkts"] = tot_p
    work["byte_ratio"] = (src_b + 1.0) / (dst_b + 1.0)
    work["pkt_ratio"] = (src_p + 1.0) / (dst_p + 1.0)
    work["bytes_per_pkt"] = tot_b / (tot_p + eps)
    work["pkts_per_sec"] = tot_p / (dur + 1e-3)
    work["bytes_per_sec"] = tot_b / (dur + 1e-3)
    work["src_avg_pkt_size"] = work["src_ip_bytes"] / (src_p + eps)
    work["dst_avg_pkt_size"] = work["dst_ip_bytes"] / (dst_p + eps)
    work["missed_byte_ratio"] = work["missed_bytes"] / (tot_b + 1.0)

    # Log1p transform heavy-tailed numeric counters
    num_all = NETWORK_NUM_COLS + [
        "total_bytes",
        "total_pkts",
        "byte_ratio",
        "pkt_ratio",
        "bytes_per_pkt",
        "pkts_per_sec",
        "bytes_per_sec",
        "src_avg_pkt_size",
        "dst_avg_pkt_size",
        "missed_byte_ratio",
    ]
    for col in num_all:
        work[col] = np.log1p(np.clip(work[col].to_numpy(dtype=float), 0.0, 1e12))

    # Keep only top-frequent categories so encoding stays compact & edge-friendly
    feat_cols = num_all + NETWORK_BOOL_COLS + NETWORK_CAT_COLS
    return work[feat_cols], y_bin, y_type


def build_network_preprocessor() -> ColumnTransformer:
    num_all = NETWORK_NUM_COLS + [
        "total_bytes",
        "total_pkts",
        "byte_ratio",
        "pkt_ratio",
        "bytes_per_pkt",
        "pkts_per_sec",
        "bytes_per_sec",
        "src_avg_pkt_size",
        "dst_avg_pkt_size",
        "missed_byte_ratio",
    ] + NETWORK_BOOL_COLS
    return ColumnTransformer(
        transformers=[
            ("num", RobustScaler(), num_all),
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False, max_categories=12),
                NETWORK_CAT_COLS,
            ),
        ]
    )


# ---------------------------------------------------------------------------
# IoT GPS Tracker & Cold-Chain Fridge Sensor Telemetry
# ---------------------------------------------------------------------------
def prepare_gps_features(df: pd.DataFrame) -> Tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    """
    Domain features for Transportation & Logistics GPS tracker telemetry.
    Raw ts/date/time are NOT included as features to prevent temporal leakage.
    Uses planar step deltas (ToN_IoT GPS coordinates include values > 90 deg).
    """
    work = df.sort_values("ts").reset_index(drop=True)
    y_bin = work["label"].astype(int).to_numpy()
    y_type = work["type"].astype(str).to_numpy()

    lat = work["latitude"].astype(float)
    lon = work["longitude"].astype(float)
    dt = work["ts"].astype(float).diff().fillna(0.0).clip(lower=0.0, upper=300.0)
    dlat = lat.diff().fillna(0.0)
    dlon = lon.diff().fillna(0.0)
    step = np.sqrt(dlat**2 + dlon**2)
    speed = step / (dt + 1.0)

    out = pd.DataFrame(
        {
            "latitude": lat,
            "longitude": lon,
            "dlat": dlat,
            "dlon": dlon,
            "planar_step": step,
            "implied_speed": speed,
            "lat_roll_std5": lat.rolling(5, min_periods=1).std().fillna(0.0),
            "lon_roll_std5": lon.rolling(5, min_periods=1).std().fillna(0.0),
            "step_roll_mean5": step.rolling(5, min_periods=1).mean().fillna(0.0),
            "dt_clipped": dt,
        }
    )
    return out, y_bin, y_type


def prepare_fridge_features(df: pd.DataFrame) -> Tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    """
    Domain features for Cold-Chain Cargo Refrigeration IoT telemetry.
    Raw ts/date/time are NOT included as features.
    """
    work = df.sort_values("ts").reset_index(drop=True)
    y_bin = work["label"].astype(int).to_numpy()
    y_type = work["type"].astype(str).to_numpy()

    temp = work["fridge_temperature"].astype(float)
    cond_high = (work["temp_condition"].astype(str).str.strip().str.lower() == "high").astype(float)
    dtemp = temp.diff().fillna(0.0)
    dt = work["ts"].astype(float).diff().fillna(0.0).clip(lower=0.0, upper=300.0)

    out = pd.DataFrame(
        {
            "fridge_temperature": temp,
            "cond_high": cond_high,
            "dtemp": dtemp,
            "abs_dtemp": dtemp.abs(),
            "temp_roll_mean5": temp.rolling(5, min_periods=1).mean().fillna(temp),
            "temp_roll_std5": temp.rolling(5, min_periods=1).std().fillna(0.0),
            "dt_clipped": dt,
        }
    )
    return out, y_bin, y_type


# ---------------------------------------------------------------------------
# Evaluation & Timing Utilities (REAL Wall-Clock Timing Only)
# ---------------------------------------------------------------------------
def measure_binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: np.ndarray,
    y_type: np.ndarray | None = None,
) -> Dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    res: Dict[str, Any] = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_binary": float(f1_score(y_true, y_pred, zero_division=0)),
        "f1_weighted": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "f1_macro": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_scores)) if len(np.unique(y_true)) > 1 else 0.0,
        "pr_auc": float(average_precision_score(y_true, y_scores)) if len(np.unique(y_true)) > 1 else 0.0,
        "fpr": fpr,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }
    if y_type is not None:
        per_attack = {}
        for cls in sorted(np.unique(y_type)):
            mask = y_type == cls
            if cls == "normal":
                per_attack[cls] = {
                    "count": int(mask.sum()),
                    "specificity": float((y_pred[mask] == 0).mean()),
                }
            else:
                per_attack[cls] = {
                    "count": int(mask.sum()),
                    "detection_rate": float((y_pred[mask] == 1).mean()),
                }
        res["per_class_detection"] = per_attack
    return res


def benchmark_single_sample_latency_ms(
    predict_fn, X_sample: np.ndarray, n_warmup: int = 20, n_trials: int = 300
) -> Dict[str, float]:
    n = min(n_trials, len(X_sample))
    for i in range(min(n_warmup, len(X_sample))):
        predict_fn(X_sample[i : i + 1])
    latencies = []
    for i in range(n):
        row = X_sample[i : i + 1]
        t0 = time.perf_counter()
        predict_fn(row)
        latencies.append((time.perf_counter() - t0) * 1000.0)
    arr = np.array(latencies)
    return {
        "mean_ms": float(arr.mean()),
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
    }


def make_unsupervised_scorer(name: str, model, X_train_norm: np.ndarray, target_fpr: float = 0.05):
    """
    Fits an unsupervised anomaly detector strictly on NORMAL traffic and
    calibrates threshold from the normal training distribution quantile
    (higher returned score == more anomalous).
    """
    model.fit(X_train_norm)
    norm_scores = -model.score_samples(X_train_norm)
    threshold = float(np.quantile(norm_scores, 1.0 - target_fpr))
    return model, threshold
