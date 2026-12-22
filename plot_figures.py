"""
Publication-Grade Figure Generator (300 DPI).
Reads STRICTLY from real empirical JSON outputs in results/tables/.
ZERO hardcoded numbers.
"""

from __future__ import annotations

import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def _style():
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.size": 10,
        "axes.edgecolor": "#333333",
        "axes.linewidth": 0.9,
        "figure.dpi": 300,
    })


def generate_all_figures(tables_dir: str, fig_dir: str) -> None:
    _style()
    os.makedirs(fig_dir, exist_ok=True)

    with open(os.path.join(tables_dir, "crypto_benchmarks.json"), "r", encoding="utf-8") as f:
        crypto = json.load(f)
    with open(os.path.join(tables_dir, "blockchain_benchmarks.json"), "r", encoding="utf-8") as f:
        chain = json.load(f)
    with open(os.path.join(tables_dir, "ai_benchmarks.json"), "r", encoding="utf-8") as f:
        ai = json.load(f)
    with open(os.path.join(tables_dir, "pipeline_run.json"), "r", encoding="utf-8") as f:
        pipe = json.load(f)

    # ------------------------------------------------------------------
    # Fig 1: KEM / Key Exchange Latency Comparison (Log Scale)
    # ------------------------------------------------------------------
    kems = crypto["kem_comparison"]
    labels = [k["algorithm"].replace(" (FIPS 203)", "").replace(" (OAEP)", "") for k in kems]
    kg = [k["keygen"]["mean_ms"] for k in kems]
    enc = [k["encap_or_enc"]["mean_ms"] for k in kems]
    dec = [k["decap_or_dec"]["mean_ms"] for k in kems]

    x = np.arange(len(labels))
    w = 0.25
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    ax.bar(x - w, kg, w, label="KeyGen", color="#1f77b4", edgecolor="black", linewidth=0.5)
    ax.bar(x, enc, w, label="Encap / Encrypt", color="#2ca02c", edgecolor="black", linewidth=0.5)
    ax.bar(x + w, dec, w, label="Decap / Decrypt", color="#ff7f0e", edgecolor="black", linewidth=0.5)
    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15, ha="right")
    ax.set_ylabel("Mean Execution Time (ms, log scale)")
    ax.set_title("Layer 1: Key Exchange Latency — Classical vs. NIST FIPS 203 & Hybrid PQ", fontweight="bold")
    ax.legend(frameon=True)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    plt.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig1_pqc_kem_latency.png"))
    plt.close(fig)

    # ------------------------------------------------------------------
    # Fig 2: EVM Gas Cost Comparison (Raw On-Chain Keys vs SHA-256 Hash Anchors)
    # ------------------------------------------------------------------
    leg = chain["legacy_raw_key"]
    imp = chain["improved_hash_anchored"]
    ops = ["registerNode\n(vs KEM-768)", "registerNode\n(vs KEM+DSA)", "updatePQCKey\n(vs Hybrid+DSA)", "rekeyAndReactivate\n(vs KEM-1024)"]
    raw_gas = [
        leg["register_raw_mlkem768_1184B"]["gas_used"],
        leg["register_raw_kem_plus_dsa_3136B"]["gas_used"],
        leg["update_raw_hybrid_plus_dsa_3168B"]["gas_used"],
        leg["rekey_raw_mlkem1024_1568B"]["gas_used"],
    ]
    hash_gas = [
        imp["register_hash_anchored"]["gas_used"],
        imp["register_hash_anchored"]["gas_used"],
        imp["update_hash_anchored"]["gas_used"],
        imp["rekey_and_escalate"]["gas_used"],
    ]
    x = np.arange(len(ops))
    w = 0.36
    fig, ax = plt.subplots(figsize=(9, 4.8))
    b1 = ax.bar(x - w / 2, [g / 1000 for g in raw_gas], w, label="Legacy Raw Key Storage", color="#d95f02", edgecolor="black", linewidth=0.5)
    b2 = ax.bar(x + w / 2, [g / 1000 for g in hash_gas], w, label="Proposed Hash-Anchored (bytes32)", color="#1b9e77", edgecolor="black", linewidth=0.5)
    for bar in b1:
        h = bar.get_height()
        ax.annotate(f"{h:,.0f}k", (bar.get_x() + bar.get_width() / 2, h), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8)
    for bar in b2:
        h = bar.get_height()
        ax.annotate(f"{h:,.0f}k", (bar.get_x() + bar.get_width() / 2, h), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(ops)
    ax.set_ylabel("Gas Consumed (thousands, real PyEVM)")
    ax.set_title("Layer 2: Real EVM Gas Cost — Raw On-Chain PQC Keys vs. SHA-256 Anchors", fontweight="bold")
    ax.legend(frameon=True)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    plt.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig2_evm_gas_comparison.png"))
    plt.close(fig)

    # ------------------------------------------------------------------
    # Fig 3: AI Intrusion Detection — ROC Curves & Per-Attack Detection (ToN_IoT Network)
    # ------------------------------------------------------------------
    net = ai["network_ids"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8))

    palette = {
        "IsolationForest": "#7570b3",
        "LocalOutlierFactor": "#e7298a",
        "RandomForest": "#1b9e77",
        "HistGradientBoosting": "#d95f02",
    }
    for mname, curve in net["roc_curves"].items():
        auc = net["models"][mname]["roc_auc"]
        ax1.plot(curve["fpr"], curve["tpr"], lw=1.8, color=palette.get(mname, "#333"), label=f"{mname} (AUC={auc:.3f})")
    ax1.plot([0, 1], [0, 1], "k--", lw=0.8, alpha=0.6)
    ax1.set_xlabel("False Positive Rate")
    ax1.set_ylabel("True Positive Rate")
    ax1.set_title("ROC Curves — ToN_IoT Network Flows", fontweight="bold")
    ax1.legend(loc="lower right", fontsize=8.5, frameon=True)
    ax1.grid(linestyle="--", alpha=0.4)

    # Per-attack detection rate comparison (IsolationForest vs HistGradientBoosting)
    attacks = [k for k in sorted(net["models"]["HistGradientBoosting"]["per_class_detection"].keys()) if k != "normal"]
    iso_dr = [net["models"]["IsolationForest"]["per_class_detection"][a]["detection_rate"] for a in attacks]
    hgb_dr = [net["models"]["HistGradientBoosting"]["per_class_detection"][a]["detection_rate"] for a in attacks]
    xa = np.arange(len(attacks))
    w = 0.36
    ax2.bar(xa - w / 2, iso_dr, w, label="IsolationForest (Unsup.)", color="#7570b3", edgecolor="black", linewidth=0.4)
    ax2.bar(xa + w / 2, hgb_dr, w, label="HistGradientBoosting (Sup.)", color="#d95f02", edgecolor="black", linewidth=0.4)
    ax2.set_xticks(xa)
    ax2.set_xticklabels(attacks, rotation=25, ha="right")
    ax2.set_ylim(0, 1.15)
    ax2.set_ylabel("Detection Rate (Recall)")
    ax2.set_title("Per-Attack Detection Rate (ToN_IoT Network)", fontweight="bold")
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, 1.01), ncol=2, fontsize=8.5, frameon=True)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)

    plt.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig3_ai_network_roc_and_attacks.png"), bbox_inches="tight")
    plt.close(fig)

    # ------------------------------------------------------------------
    # Fig 4: Multi-Dataset AI Performance Summary (Network, GPS Tracker, Cold-Chain Fridge)
    # ------------------------------------------------------------------
    ds_keys = [
        ("network_ids", "ToN_IoT\nNetwork Flows"),
        ("gps_tracker_iot", "ToN_IoT\nGPS Tracker"),
        ("cold_chain_fridge_iot", "ToN_IoT\nCold-Chain Fridge"),
    ]
    model_names = ["IsolationForest", "RandomForest", "HistGradientBoosting"]
    colors_m = ["#7570b3", "#1b9e77", "#d95f02"]
    x = np.arange(len(ds_keys))
    w = 0.25
    fig, ax = plt.subplots(figsize=(8.8, 4.9))
    for i, mn in enumerate(model_names):
        f1s = [ai[dk]["models"][mn]["f1_weighted"] for dk, _ in ds_keys]
        bars = ax.bar(x + (i - 1) * w, f1s, w, label=mn, color=colors_m[i], edgecolor="black", linewidth=0.5)
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{h:.3f}", (bar.get_x() + bar.get_width() / 2, h), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels([dl for _, dl in ds_keys])
    ax.set_ylim(0, 1.14)
    ax.set_ylabel("Weighted F1-Score")
    ax.set_title("Layer 3: Real-Data Weighted F1-Score Across Transportation & Logistics Datasets", fontweight="bold")
    ax.legend(frameon=True, loc="upper center", bbox_to_anchor=(0.5, -0.15), ncol=3)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    plt.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig4_ai_multidataset_f1.png"), bbox_inches="tight")
    plt.close(fig)

    # ------------------------------------------------------------------
    # Fig 5: Live End-to-End Self-Healing Latency Breakdown (Real Wall-Clock)
    # ------------------------------------------------------------------
    heal_events = [e for e in pipe["lifecycle_events"] if "total_self_healing_ms" in e]
    if heal_events:
        fig, ax = plt.subplots(figsize=(9.8, 4.6))
        ev_labels = [f"{e['true_flow_type'].upper()}\n({e['escalated_from']} → {e['escalated_to']})" for e in heal_events]
        ai_t = np.array([e["ai_inference_ms"] for e in heal_events])
        sus_t = np.array([e["suspend_tx"]["latency_ms"] for e in heal_events])
        kg_t = np.array([e["truck_keygen_ms"] for e in heal_events])
        rek_t = np.array([e["rekey_tx"]["latency_ms"] for e in heal_events])
        hs_t = np.array([e["rehandshake_ms"] for e in heal_events])

        y = np.arange(len(heal_events))
        ax.barh(y, ai_t, color="#7570b3", label="AI Inference")
        ax.barh(y, sus_t, left=ai_t, color="#e7298a", label="EVM Suspend Tx")
        ax.barh(y, kg_t, left=ai_t + sus_t, color="#66a61e", label="PQC KeyGen")
        ax.barh(y, rek_t, left=ai_t + sus_t + kg_t, color="#e6ab02", label="EVM Rekey+Escalate Tx")
        ax.barh(y, hs_t, left=ai_t + sus_t + kg_t + rek_t, color="#1f77b4", label="TCP PQC Re-Handshake")
        for i, e in enumerate(heal_events):
            tot = e["total_self_healing_ms"]
            ax.annotate(f"{tot:.1f} ms total", (tot, i), xytext=(6, 0), textcoords="offset points", va="center", fontsize=9, fontweight="bold")
        ax.set_yticks(y)
        ax.set_yticklabels(ev_labels)
        ax.set_xlabel("Real Measured Wall-Clock Latency (ms)")
        ax.set_title("End-to-End Self-Healing Latency (Real TCP + PyEVM + PQC + AI)", fontweight="bold")
        ax.set_xlim(0, max(e["total_self_healing_ms"] for e in heal_events) * 1.25)
        ax.legend(loc="upper center", bbox_to_anchor=(0.45, -0.20), ncol=3, fontsize=8.5, frameon=True)
        ax.grid(axis="x", linestyle="--", alpha=0.5)
        plt.tight_layout()
        fig.savefig(os.path.join(fig_dir, "fig5_self_healing_breakdown.png"), bbox_inches="tight")
        plt.close(fig)

    # ------------------------------------------------------------------
    # Fig 6: Top-10 Network Flow Feature Importances (RandomForest)
    # ------------------------------------------------------------------
    top_f = net["top_features_rf"][:10][::-1]
    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    names = [f["feature"].replace("num__", "").replace("cat__", "") for f in top_f]
    vals = [f["importance"] for f in top_f]
    ax.barh(names, vals, color="#2b5c8f", edgecolor="black", linewidth=0.4)
    ax.set_xlabel("Gini Feature Importance (RandomForest)")
    ax.set_title("Top-10 Behavioral Features — ToN_IoT Network Flow IDS", fontweight="bold")
    ax.grid(axis="x", linestyle="--", alpha=0.5)
    plt.tight_layout()
    fig.savefig(os.path.join(fig_dir, "fig6_rf_feature_importances.png"))
    plt.close(fig)

    print(f"[PLOTS] Generated 6 publication-grade 300-DPI figures in {fig_dir}")


if __name__ == "__main__":
    root = os.path.dirname(os.path.abspath(__file__))
    generate_all_figures(
        os.path.join(root, "results", "tables"),
        os.path.join(root, "results", "figures"),
    )
