"""
Master Reproducible Experiment Orchestrator for BQA-IoT-Logistics.
Runs all real benchmarks, live end-to-end TCP/PQC/EVM/AI pipeline, and plots.
"""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from benchmarks.bench_ai import run_ai_benchmarks
from benchmarks.bench_blockchain import run_blockchain_benchmarks
from benchmarks.bench_crypto import run_crypto_benchmarks
from main_pipeline import run_live_pipeline
from plot_figures import generate_all_figures


def main():
    t0 = time.perf_counter()
    root = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.path.join(root, "data")
    tables_dir = os.path.join(root, "results", "tables")
    models_dir = os.path.join(root, "results", "models")
    fig_dir = os.path.join(root, "results", "figures")

    print("\n[1/5] Running Real Cryptography & PQC Benchmarks...")
    run_crypto_benchmarks(tables_dir)

    print("\n[2/5] Running Real PyEVM Smart-Contract Benchmarks & Security Guards...")
    run_blockchain_benchmarks(tables_dir)

    print("\n[3/5] Running Real Public ToN_IoT AI Benchmarks (Network + GPS + Cold-Chain)...")
    run_ai_benchmarks(data_dir, tables_dir, models_dir)

    print("\n[4/5] Running Live End-to-End TCP + PQC + EVM + AI Logistics Pipeline...")
    run_live_pipeline()

    print("\n[5/5] Generating 300-DPI Publication Figures...")
    generate_all_figures(tables_dir, fig_dir)

    elapsed = time.perf_counter() - t0
    print(f"\n[COMPLETE] All experiments and figures finished in {elapsed:.1f} seconds.")


if __name__ == "__main__":
    main()
