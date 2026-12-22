"""
Real Public Dataset AI Evaluation Suite (ToN_IoT).
Evaluates ALL THREE downloaded ToN_IoT datasets:
  1. train_test_network.csv       (211,043 flows, 9 attack classes incl. MITM)
  2. Train_Test_IoT_GPS_Tracker.csv (58,960 fleet GPS tracker telemetry rows)
  3. Train_Test_IoT_Fridge.csv    (59,944 cold-chain refrigeration telemetry rows)

Saves trained best models (for live pipeline use) and complete JSON metrics
including ROC curve points and feature importances for publication plots.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import roc_curve
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.ai_threat_engine import (
    benchmark_single_sample_latency_ms,
    build_network_preprocessor,
    make_unsupervised_scorer,
    measure_binary_metrics,
    prepare_fridge_features,
    prepare_gps_features,
    prepare_network_features,
)


def _downsample_curve(fpr: np.ndarray, tpr: np.ndarray, n_pts: int = 80) -> Dict[str, list]:
    idx = np.linspace(0, len(fpr) - 1, min(n_pts, len(fpr))).astype(int)
    return {"fpr": [float(fpr[i]) for i in idx], "tpr": [float(tpr[i]) for i in idx]}


def eval_network_dataset(data_dir: str, model_dir: str) -> Dict[str, Any]:
    path = os.path.join(data_dir, "train_test_network.csv")
    print(f"[AI] Loading {path} ...")
    df = pd.read_csv(path, low_memory=False)
    X_df, y_bin, y_type = prepare_network_features(df)

    # Stratified split on multi-class attack type so rare MITM (1,043 rows) is balanced!
    X_tr_df, X_te_df, y_tr, y_te, t_tr, t_te = train_test_split(
        X_df, y_bin, y_type, test_size=0.30, random_state=42, stratify=y_type
    )

    prep = build_network_preprocessor()
    t0 = time.perf_counter()
    X_tr = prep.fit_transform(X_tr_df)
    X_te = prep.transform(X_te_df)
    prep_sec = time.perf_counter() - t0
    feat_names = list(prep.get_feature_names_out())

    X_tr_norm = X_tr[y_tr == 0]
    models_out: Dict[str, Any] = {}
    roc_curves: Dict[str, Any] = {}

    # 1. Isolation Forest (UNSUPERVISED — trained strictly on NORMAL traffic)
    print(f"[AI-Net] Training IsolationForest on {len(X_tr_norm):,} normal flows...")
    t0 = time.perf_counter()
    iso = IsolationForest(n_estimators=200, max_samples=512, contamination="auto", random_state=42, n_jobs=-1)
    iso, iso_thr = make_unsupervised_scorer("iforest", iso, X_tr_norm, target_fpr=0.05)
    iso_train_s = time.perf_counter() - t0
    iso_scores = -iso.score_samples(X_te)
    iso_pred = (iso_scores >= iso_thr).astype(int)
    iso_metrics = measure_binary_metrics(y_te, iso_pred, iso_scores, t_te)
    iso_metrics["threshold_calibrated_fpr5"] = iso_thr
    iso_metrics["train_time_s"] = float(iso_train_s)
    iso_metrics["inference_latency"] = benchmark_single_sample_latency_ms(
        lambda row: iso.score_samples(row), X_te[:400]
    )
    iso_metrics["paradigm"] = "Unsupervised (normal-only)"
    models_out["IsolationForest"] = iso_metrics
    f, t, _ = roc_curve(y_te, iso_scores)
    roc_curves["IsolationForest"] = _downsample_curve(f, t)

    # 2. Local Outlier Factor (novelty=True, UNSUPERVISED baseline on normal subsample)
    print("[AI-Net] Training LocalOutlierFactor (novelty=True) on 5,000 normal subsample...")
    rng = np.random.default_rng(42)
    sub_idx = rng.choice(len(X_tr_norm), size=min(5000, len(X_tr_norm)), replace=False)
    t0 = time.perf_counter()
    lof = LocalOutlierFactor(n_neighbors=35, novelty=True, n_jobs=-1)
    lof, lof_thr = make_unsupervised_scorer("lof", lof, X_tr_norm[sub_idx], target_fpr=0.05)
    lof_train_s = time.perf_counter() - t0
    # Evaluate on balanced/stratified 15k subset to keep LOF eval fast while keeping all MITM
    te_mitm = np.where(t_te == "mitm")[0]
    te_other = np.where(t_te != "mitm")[0]
    te_sub = np.concatenate([te_mitm, rng.choice(te_other, size=min(15000, len(te_other)), replace=False)])
    lof_scores = -lof.score_samples(X_te[te_sub])
    lof_pred = (lof_scores >= lof_thr).astype(int)
    lof_metrics = measure_binary_metrics(y_te[te_sub], lof_pred, lof_scores, t_te[te_sub])
    lof_metrics["threshold_calibrated_fpr5"] = lof_thr
    lof_metrics["train_time_s"] = float(lof_train_s)
    lof_metrics["eval_subset_size"] = int(len(te_sub))
    lof_metrics["inference_latency"] = benchmark_single_sample_latency_ms(
        lambda row: lof.score_samples(row), X_te[:300], n_trials=150
    )
    lof_metrics["paradigm"] = "Unsupervised (normal-only)"
    models_out["LocalOutlierFactor"] = lof_metrics
    f, t, _ = roc_curve(y_te[te_sub], lof_scores)
    roc_curves["LocalOutlierFactor"] = _downsample_curve(f, t)

    # 3. RandomForest (SUPERVISED upper bound)
    print("[AI-Net] Training RandomForestClassifier...")
    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=150, max_depth=24, min_samples_leaf=2, random_state=42, n_jobs=-1
    )
    rf.fit(X_tr, y_tr)
    rf_train_s = time.perf_counter() - t0
    rf_scores = rf.predict_proba(X_te)[:, 1]
    rf_pred = (rf_scores >= 0.5).astype(int)
    rf_metrics = measure_binary_metrics(y_te, rf_pred, rf_scores, t_te)
    rf_metrics["train_time_s"] = float(rf_train_s)
    rf_metrics["inference_latency"] = benchmark_single_sample_latency_ms(
        lambda row: rf.predict_proba(row), X_te[:400]
    )
    rf_metrics["paradigm"] = "Supervised"
    models_out["RandomForest"] = rf_metrics
    f, t, _ = roc_curve(y_te, rf_scores)
    roc_curves["RandomForest"] = _downsample_curve(f, t)

    # Top feature importances from RF
    imps = rf.feature_importances_
    top_idx = np.argsort(imps)[::-1][:12]
    top_features = [{"feature": feat_names[i], "importance": float(imps[i])} for i in top_idx]

    # 4. HistGradientBoosting (SUPERVISED fast edge-friendly model)
    print("[AI-Net] Training HistGradientBoostingClassifier...")
    t0 = time.perf_counter()
    hgb = HistGradientBoostingClassifier(
        max_iter=200, max_depth=10, learning_rate=0.08, random_state=42
    )
    hgb.fit(X_tr, y_tr)
    hgb_train_s = time.perf_counter() - t0
    hgb_scores = hgb.predict_proba(X_te)[:, 1]
    hgb_pred = (hgb_scores >= 0.5).astype(int)
    hgb_metrics = measure_binary_metrics(y_te, hgb_pred, hgb_scores, t_te)
    hgb_metrics["train_time_s"] = float(hgb_train_s)
    hgb_metrics["inference_latency"] = benchmark_single_sample_latency_ms(
        lambda row: hgb.predict_proba(row), X_te[:400]
    )
    hgb_metrics["paradigm"] = "Supervised"
    models_out["HistGradientBoosting"] = hgb_metrics
    f, t, _ = roc_curve(y_te, hgb_scores)
    roc_curves["HistGradientBoosting"] = _downsample_curve(f, t)

    # Save live pipeline bundle (preprocessor + IForest + HGB + sample test rows)
    os.makedirs(model_dir, exist_ok=True)
    bundle_path = os.path.join(model_dir, "network_ids_bundle.joblib")
    joblib.dump(
        {
            "preprocessor": prep,
            "iforest": iso,
            "iforest_threshold": iso_thr,
            "hgb": hgb,
            "feature_columns": list(X_df.columns),
        },
        bundle_path,
    )
    # Save small real test sample for main_pipeline.py live attack replay
    sample_indices = []
    for cls in ["normal", "mitm", "ddos", "injection", "dos"]:
        c_idx = np.where(t_te == cls)[0]
        if len(c_idx) > 0:
            sample_indices.extend(c_idx[:5].tolist())
    replay_df = X_te_df.iloc[sample_indices].copy()
    replay_df["label"] = y_te[sample_indices]
    replay_df["type"] = t_te[sample_indices]
    replay_df.to_csv(os.path.join(model_dir, "live_network_replay.csv"), index=False)

    return {
        "dataset": "ToN_IoT train_test_network.csv",
        "total_rows": int(len(df)),
        "train_rows": int(len(X_tr)),
        "test_rows": int(len(X_te)),
        "num_features_after_encoding": int(X_tr.shape[1]),
        "preprocess_time_s": float(prep_sec),
        "test_class_counts": {str(k): int(v) for k, v in pd.Series(t_te).value_counts().items()},
        "models": models_out,
        "roc_curves": roc_curves,
        "top_features_rf": top_features,
    }


def eval_iot_sensor_dataset(csv_name: str, prep_fn, data_dir: str, tag: str) -> Dict[str, Any]:
    path = os.path.join(data_dir, csv_name)
    print(f"[AI-{tag}] Loading {path} ...")
    df = pd.read_csv(path, low_memory=False)
    X_df, y_bin, y_type = prep_fn(df)

    X_tr_df, X_te_df, y_tr, y_te, t_tr, t_te = train_test_split(
        X_df, y_bin, y_type, test_size=0.30, random_state=42, stratify=y_type
    )
    scaler = RobustScaler()
    X_tr = scaler.fit_transform(X_tr_df)
    X_te = scaler.transform(X_te_df)
    X_tr_norm = X_tr[y_tr == 0]

    models_out: Dict[str, Any] = {}

    # IsolationForest (normal-only)
    iso = IsolationForest(n_estimators=200, max_samples=512, contamination="auto", random_state=42, n_jobs=-1)
    t0 = time.perf_counter()
    iso, iso_thr = make_unsupervised_scorer("iforest", iso, X_tr_norm, target_fpr=0.05)
    t_s = time.perf_counter() - t0
    sc = -iso.score_samples(X_te)
    pr = (sc >= iso_thr).astype(int)
    m = measure_binary_metrics(y_te, pr, sc, t_te)
    m["train_time_s"] = float(t_s)
    m["inference_latency"] = benchmark_single_sample_latency_ms(lambda row: iso.score_samples(row), X_te[:400])
    m["paradigm"] = "Unsupervised (normal-only)"
    models_out["IsolationForest"] = m

    # RandomForest
    rf = RandomForestClassifier(n_estimators=120, max_depth=18, min_samples_leaf=2, random_state=42, n_jobs=-1)
    t0 = time.perf_counter()
    rf.fit(X_tr, y_tr)
    t_s = time.perf_counter() - t0
    sc = rf.predict_proba(X_te)[:, 1]
    pr = (sc >= 0.5).astype(int)
    m = measure_binary_metrics(y_te, pr, sc, t_te)
    m["train_time_s"] = float(t_s)
    m["inference_latency"] = benchmark_single_sample_latency_ms(lambda row: rf.predict_proba(row), X_te[:400])
    m["paradigm"] = "Supervised"
    models_out["RandomForest"] = m

    # HistGradientBoosting
    hgb = HistGradientBoostingClassifier(max_iter=150, max_depth=8, learning_rate=0.08, random_state=42)
    t0 = time.perf_counter()
    hgb.fit(X_tr, y_tr)
    t_s = time.perf_counter() - t0
    sc = hgb.predict_proba(X_te)[:, 1]
    pr = (sc >= 0.5).astype(int)
    m = measure_binary_metrics(y_te, pr, sc, t_te)
    m["train_time_s"] = float(t_s)
    m["inference_latency"] = benchmark_single_sample_latency_ms(lambda row: hgb.predict_proba(row), X_te[:400])
    m["paradigm"] = "Supervised"
    models_out["HistGradientBoosting"] = m

    return {
        "dataset": f"ToN_IoT {csv_name}",
        "total_rows": int(len(df)),
        "train_rows": int(len(X_tr)),
        "test_rows": int(len(X_te)),
        "features": list(X_df.columns),
        "test_class_counts": {str(k): int(v) for k, v in pd.Series(t_te).value_counts().items()},
        "models": models_out,
    }


def run_ai_benchmarks(data_dir: str, out_dir: str, model_dir: str) -> Dict[str, Any]:
    os.makedirs(out_dir, exist_ok=True)
    results = {
        "network_ids": eval_network_dataset(data_dir, model_dir),
        "gps_tracker_iot": eval_iot_sensor_dataset(
            "Train_Test_IoT_GPS_Tracker.csv", prepare_gps_features, data_dir, "GPS"
        ),
        "cold_chain_fridge_iot": eval_iot_sensor_dataset(
            "Train_Test_IoT_Fridge.csv", prepare_fridge_features, data_dir, "Fridge"
        ),
    }
    out_path = os.path.join(out_dir, "ai_benchmarks.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"[AI] Saved real evaluation results -> {out_path}")
    return results


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run_ai_benchmarks(
        os.path.join(root, "data"),
        os.path.join(root, "results", "tables"),
        os.path.join(root, "results", "models"),
    )
