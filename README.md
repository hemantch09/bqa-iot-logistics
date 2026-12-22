# BQA-IoT-Logistics

**Hash-Anchored Post-Quantum Transport and Dual-Stage Intrusion Response for Transportation and Logistics IoT Networks**

Author: **Hemant Narottam Chaudhari** ([ORCID: 0009-0007-2176-5503](https://orcid.org/0009-0007-2176-5503))  
Department of Computer Science and Engineering - AIML, G H Raisoni College of Engineering and Management, Pune, Maharashtra, India  
Contact: `hemantch09@gmail.com`

---

## Overview

This repository provides the reproducible implementation, smart contracts, benchmark suite, empirical JSON tables, publication figures, and Elsevier *Internet of Things* manuscript sources for a three-layer crypto-agile security framework tailored to transportation and logistics IoT networks:

1. **Layer 1 (Transport):** Native NIST FIPS 203 (`ML-KEM-768`, `ML-KEM-1024`), FIPS 204 (`ML-DSA-65`, `ML-DSA-87`), and hybrid `X25519+ML-KEM-768` authenticated handshakes over TCP bound via `HKDF-SHA256` to `AES-256-GCM` framing with monotonic sequence replay protection (`src/pqc_transport.py`).
2. **Layer 2 (Blockchain DPKI):** `LogisticsDPKIRegistry.sol` (Solidity `0.8.20`) storing fixed `bytes32` SHA-256 key digests, device roles, cryptographic profiles, epoch counters, strike counters, and telemetry batch Merkle roots on an in-process PyEVM chain (`src/blockchain_dpki.py`). Benchmarked directly against raw-key storage (`LegacyRawKeyRegistry.sol`).
3. **Layer 3 (Hybrid AI & Policy):** Anti-leakage evaluation across three public **ToN_IoT** datasets (329,947 combined records: network flows, GPS tracker, cold-chain refrigeration) combining `HistGradientBoostingClassifier` with a normal-only `IsolationForest` calibrated to a 5% false-positive rate (`src/ai_threat_engine.py`, `src/policy_controller.py`).

## Repository Layout

```text
bqa_iot_logistics/
├── contracts/
│   ├── LogisticsDPKIRegistry.sol      # Hash-anchored crypto-agile DPKI contract
│   └── LegacyRawKeyRegistry.sol       # Raw-key baseline for gas comparison
├── data/
│   ├── DATASET_CARD.md                # Citations, URLs, SHA-256 checksums, anti-leakage policy
│   └── download_datasets.py           # Fetches and verifies public ToN_IoT CSV files
├── src/
│   ├── pqc_transport.py               # FIPS 203/204 + Hybrid KEM + AES-256-GCM TCP channel
│   ├── blockchain_dpki.py             # solc 0.8.20 + PyEVM/Web3 client
│   ├── ai_threat_engine.py            # ToN_IoT preprocessing & metrics utilities
│   └── policy_controller.py           # Autonomous crypto-agility state machine
├── benchmarks/
│   ├── bench_crypto.py                # KEM, signature, handshake, AES-GCM benchmarks
│   ├── bench_blockchain.py            # PyEVM gas comparison & 6 security guard tests
│   └── bench_ai.py                    # Network, GPS tracker, and cold-chain ML eval
├── results/
│   ├── tables/                        # Measured JSON outputs
│   └── figures/                       # 7 publication-grade 300-DPI PNG figures
├── manuscript/                        # Generic IEEEtran LaTeX + BibTeX + Markdown + DOCX
├── elsevier_iot_submission/           # Elsevier Internet of Things submission package
├── main_pipeline.py                   # Live TCP + PyEVM + hybrid AI escalation demo
├── plot_figures.py                    # Regenerates figures strictly from JSON outputs
├── run_all.py                         # One-command reproducible orchestrator
├── ANALYSIS_AND_REPORT.md             # Full empirical report
└── requirements.txt
```

## Quick Start

```bash
python -m venv venv
# Windows: .\venv\Scripts\activate
# Linux/macOS: source venv/bin/activate
pip install -r requirements.txt

# 1. Download and SHA-256 verify the three public ToN_IoT CSV datasets
python data/download_datasets.py

# 2. Run all benchmarks, live TCP+PyEVM pipeline, and regenerate figures
python run_all.py
```

## Citation

If you use this codebase or the benchmark artifacts, please cite the underlying ToN_IoT dataset:

> Alsaedi, A., Moustafa, N., Tari, Z., Mahmood, A., & Anwar, A. (2020). TON_IoT Telemetry Dataset: A New Generation Dataset of IoT and IIoT for Data-Driven Intrusion Detection Systems. *IEEE Access*, 8, 165130-165150. https://doi.org/10.1109/ACCESS.2020.3022862

## License

MIT License (smart contracts and source code). Public ToN_IoT datasets remain subject to UNSW Canberra's dataset terms.
