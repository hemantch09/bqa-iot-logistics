# BQA-IoT-Logistics — Analysis, Redesign & Empirical Benchmark Report

**Application Domain:** Transportation & Logistics IoT Networks (Fleet Vehicle GPS Tracking, Cold-Chain Cargo Refrigeration, Warehouse Gateways & Fleet Control Centers)

---

## 1. Critical Analysis of Previous PoC (`crypto_agile_project/`)

| Dimension | Original PoC (`crypto_agile_project/`) | Improved Solution (`bqa_iot_logistics/`) |
|---|---|---|
| **PQC Library** | `liboqs-python` crashed on import (`RuntimeError: No oqs shared libraries found`); `except ImportError` missed it; silent `os.urandom()` fallback | Native **FIPS 203 (`ML-KEM-768`, `ML-KEM-1024`)**, **FIPS 204 (`ML-DSA-65`, `ML-DSA-87`)**, and **Hybrid `X25519+ML-KEM-768`** via `cryptography 50.0.0` (OpenSSL/Rust C backend). Zero fallbacks. |
| **Mutual Authentication** | Unauthenticated KEM only (`sig_alg` unused; never verified `shared_secret_sender == shared_secret_receiver`) | Full **mutually authenticated handshake** binding `ML-DSA` signatures, on-chain DPKI verification, nonces, epoch, profile, and `HKDF-SHA256` transcript hash. Rogue MITM key rejected. |
| **Transport Channel** | None (no sockets, no symmetric encryption, no replay protection) | Real **TCP loopback socket transport** using **AES-256-GCM** directional keys, monotonic sequence AAD, and strict anti-replay rejection. |
| **Blockchain Layer** | In-memory Python dict with hardcoded tx hashes (`0xa1b2c3...`), fake gas (`85420`, `28910`, `56380`), fixed `+12.0/+8.1/+11.8 ms` offsets | Real **Solidity `0.8.20` (`py-solc-x`)** compiled and executed on an in-process **PyEVM (`web3` + `eth-tester`)**. Real tx hashes, real receipts, real gas accounting, real wall-clock latency. |
| **Smart Contract Design** | Raw multi-KB public keys stored in EVM storage; `rekeyAndReactivateNode` could overwrite unregistered/revoked nodes; `Revoked` unreachable | **Hash-anchored (`bytes32` SHA-256)** ML-KEM + ML-DSA keys (**85–94% gas savings**), `CryptoProfile` escalation enum, strict state-machine guards (**6/6 revert tests pass**), auto-revocation on max strikes, Merkle-root logistics audit anchoring. |
| **AI Dataset & Training** | Synthetic Gaussian/exponential arrays (`np.random.normal`), fixed `+1.22 ms` latency offset, no train/test split, no real metrics | **Three real public ToN_IoT datasets** (329,947 total rows) with strict anti-leakage preprocessing, normal-only unsupervised evaluation, supervised comparison, per-attack recall (incl. MITM), and real single-sample wall-clock latency. |
| **Policy Controller** | Binary `is_anomaly` trigger only | **Dual-stage hybrid fusion** (`HistGradientBoosting` + calibrated `IsolationForest`) driving `ALLOW`, `ROUTINE_REKEY`, `SUSPEND_AND_ESCALATE`, and `PERMANENT_REVOKE` transitions. |
| **Figures & Reproducibility** | Hardcoded arrays pasted inside the `.docx` manuscript | Standalone `plot_figures.py` generating 6 × 300-DPI PNGs strictly from measured JSON outputs in `results/tables/`. |

---

## 2. Public Datasets Used (ToN_IoT, UNSW Canberra)

Citation: Alsaedi, A., Moustafa, N., Tari, Z., Mahmood, A., & Anwar, A. (2020). *TON_IoT Telemetry Dataset: A New Generation Dataset of IoT and IIoT for Data-Driven Cybersecurity Applications.* IEEE Access, 8, 165130–165150. DOI: `10.1109/ACCESS.2020.3022862`.

Full checksums, URLs, and anti-leakage policy are documented in [`data/DATASET_CARD.md`](data/DATASET_CARD.md):
- **`train_test_network.csv`**: 211,043 Zeek network flows (50,000 normal; 161,043 attacks across 9 classes including **1,043 `mitm` flows**) — primary transmission-layer IDS dataset.
- **`Train_Test_IoT_GPS_Tracker.csv`**: 58,960 fleet GPS tracker records (35,000 normal; 23,960 attacks across 7 classes) — vehicle telemetry anomaly detection & live TCP payload stream.
- **`Train_Test_IoT_Fridge.csv`**: 59,944 cold-chain cargo refrigeration records (35,000 normal; 24,944 attacks across 6 classes) — cargo temperature telemetry evaluation.

---

## 3. Empirical Results (100% Real Measurements)

*Testbed: Windows 11 (`10.0.22631`), AMD Ryzen 5 5625U, 7.4 GB RAM, `cryptography 50.0.0`, `scikit-learn 1.9.0`, `web3 7.16.0`, `eth-tester`/`py-evm`, `solc 0.8.20 (optimize=true, runs=200)`.*

### 3.1 Layer 1 — Cryptographic & Handshake Performance (`results/tables/crypto_benchmarks.json`)

| Algorithm | KeyGen (ms) | Encap / Enc (ms) | Decap / Dec (ms) | PK Size (B) | CT Size (B) |
|---|---:|---:|---:|---:|---:|
| RSA-3072 (OAEP-SHA256) | 153.569 | 0.116 | 2.288 | 422 | 384 |
| ECDH-P256 | 0.019 | 0.074 | 0.057 | 33 | 33 |
| X25519 | 0.033 | 0.063 | 0.033 | 32 | 32 |
| **ML-KEM-768 (FIPS 203, Cat-3)** | **0.182** | **0.061** | **0.063** | 1,184 | 1,088 |
| **Hybrid X25519+ML-KEM-768** | **0.221** | **0.136** | **0.099** | 1,216 | 1,120 |
| **ML-KEM-1024 (FIPS 203, Cat-5)** | **0.251** | **0.084** | **0.083** | 1,568 | 1,568 |

- **Speedup vs. RSA-3072:** `ML-KEM-768` is **~844× faster at KeyGen** and **~36.4× faster at Decapsulation** (measured real native C/Rust speed).
- **Digital Signatures (FIPS 204):**

| Algorithm | KeyGen (ms) | Sign (ms) | Verify (ms) | PK Size (B) | Sig Size (B) |
|---|---:|---:|---:|---:|---:|
| ECDSA-P256 | 0.020 | 0.036 | 0.071 | 33 | 71 |
| ML-DSA-44 (Cat-2) | 0.107 | 0.563 | 0.112 | 1,312 | 2,420 |
| ML-DSA-65 (Cat-3) | 0.188 | 0.947 | 0.179 | 1,952 | 3,309 |
| ML-DSA-87 (Cat-5) | 0.278 | 1.126 | 0.289 | 2,592 | 4,627 |

- **Authenticated Handshakes (50 trials each):** `STANDARD_CAT3` **2.52 ms** (26,162 B JSON wire) | `HYBRID_PQ_CAT3` **3.25 ms** (26,290 B) | `HIGH_ASSURANCE_CAT5` **3.34 ms** (35,722 B). *(Note: binary CBOR/TLS framing would cut wire size ~2× compared to hex-encoded JSON.)*
- **AES-256-GCM Record Layer:** 128 B GPS frame in **1.63 µs** (627 Mbps), 512 B manifest in **1.54 µs** (2,657 Mbps), 4 KB batch in **2.43 µs** (13,484 Mbps).

### 3.2 Layer 2 — Real EVM Gas Cost & Security Guards (`results/tables/blockchain_benchmarks.json`)

| Operation | Legacy Raw Key Storage (Gas) | Proposed Hash-Anchored `bytes32` (Gas) | Gas Savings |
|---|---:|---:|---:|
| `registerNode` (vs. raw ML-KEM-768, 1,184 B) | 945,740 | **139,347** | **85.27%** |
| `registerNode` (vs. raw KEM+DSA, 3,136 B) | 2,351,215 | **139,347** | **94.07%** |
| `updatePQCKey` (vs. raw Hybrid+DSA, 3,168 B) | 647,573 | **50,614** | **92.18%** |
| `rekeyAndReactivateNode` (vs. raw KEM-1024, 1,568 B) | 524,650 | **58,878** | **88.78%** |
| `flagAnomalyAndSuspend` | 49,697 | **61,098** *(tracks threatCount & auto-revoke)* | — |
| `recordAuditDigest` (50-frame Merkle root) | N/A | **160,037** | new feature |
| `revokeNode` | N/A | **40,503** | new feature |

- **Smart-Contract Security Guard Tests:** **6 / 6 passed** (unauthorized suspend, duplicate registration, reactivating unregistered/revoked/active nodes, and zero key hash all cleanly reverted).

### 3.3 Layer 3 — Real Public ToN_IoT AI Evaluation (`results/tables/ai_benchmarks.json`)

#### Network Transmission IDS (`train_test_network.csv`, 63,313 held-out test flows, 66 features)

| Model | Paradigm | Accuracy | Precision | Recall | Weighted F1 | Macro F1 | ROC-AUC | FPR | MITM Recall | Mean Latency (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| IsolationForest | Unsupervised (normal-only) | 0.4444 | 0.9470 | 0.2880 | 0.4430 | 0.4444 | 0.9148 | 0.0519 | 54.95% | 13.14 |
| LocalOutlierFactor* | Unsupervised (normal-only) | 0.7321 | 0.9764 | 0.6664 | 0.7526 | 0.7078 | 0.9034 | 0.0527 | 19.17% | 1.32 |
| RandomForest | Supervised | 0.9982 | 0.9985 | 0.9992 | 0.9982 | 0.9976 | 0.9999 | 0.0047 | 97.12% | 28.27 |
| **HistGradientBoosting** | Supervised | **0.9985** | **0.9987** | **0.9993** | **0.9985** | **0.9979** | **0.9999** | **0.0041** | **97.76%** | **2.99** |

*\*LOF evaluated on stratified 15,313-flow subset preserving all 313 held-out `mitm` flows.*

**Key Scientific Finding:** `IsolationForest` alone achieves high precision (`94.7%`) and strong zero-day recall on `injection` (`93.9%`), `password` (`74.8%`), and `mitm` (`55.0%`), but misses stealthier classes (`backdoor`, `dos`, `ransomware`, `scanning`) at a strict 5% FPR threshold. Pairing supervised `HistGradientBoosting` (fast `2.99 ms`, `99.85%` F1) with normal-only `IsolationForest` (zero-day safety net) gives **defense-in-depth** — empirically proven in the live pipeline where `IsolationForest` caught a real `mitm` flow missed by `HGB` (`P=0.3182`, `IForest=0.5980 > 0.5545`)!

#### IoT Device Telemetry Datasets (Transportation & Logistics)

| Dataset | Model | Accuracy | Weighted F1 | ROC-AUC | FPR | Mean Latency (ms) |
|---|---|---:|---:|---:|---:|---:|
| GPS Tracker (`17,688` test rows) | IsolationForest (Unsup.) | 0.9068 | 0.9061 | 0.9772 | 0.0506 | 13.92 |
| GPS Tracker (`17,688` test rows) | RandomForest (Sup.) | 0.9985 | 0.9985 | 1.0000 | 0.0010 | 28.33 |
| GPS Tracker (`17,688` test rows) | **HistGradientBoosting (Sup.)** | **0.9992** | **0.9992** | **1.0000** | **0.0007** | **2.32** |
| Cold-Chain Fridge (`17,984` test rows) | IsolationForest (Unsup.) | 0.7409 | 0.7191 | 0.8087 | 0.0519 | 18.30 |
| Cold-Chain Fridge (`17,984` test rows) | RandomForest (Sup.) | 0.8451 | 0.8406 | 0.8298 | 0.0457 | 28.52 |
| Cold-Chain Fridge (`17,984` test rows) | **HistGradientBoosting (Sup.)** | **0.8454** | **0.8408** | **0.8315** | **0.0454** | **0.98** |

*Observation:* Single-feature temperature telemetry (`Fridge`) yields lower separability (`84.1%` F1) than GPS motion or Zeek network flows — confirming the value of **network-layer transmission monitoring** alongside device telemetry.

### 3.4 Live End-to-End Pipeline Execution (`results/tables/pipeline_run.json`)

- **Deployment:** `LogisticsDPKIRegistry` deployed at `0xF2E246BB76DF876Cef8b38ae84130F4F55De395b` (`gas=1,251,608`, `42.75 ms`).
- **Node Registration:** `FLEET-CENTER` (`139,371` gas) & `TRUCK-042` (`139,359` gas) under `STANDARD_CAT3`.
- **Security Validations:**
  - Replay attack on `AES-256-GCM` TCP frame: **REJECTED** (`replay_rejected=True`).
  - Rogue unanchored MITM key handshake: **REJECTED** by on-chain DPKI verification (`mitm_rogue_key_rejected=True`).
  - Merkle root of 5 real GPS frames anchored on-chain (`160,037` gas).
- **Autonomous Crypto-Agile Lifecycle (real held-out ToN_IoT flows):**
  1. **`normal`** (`HGB=0.0000`, `IForest=0.4746`) → **`ALLOW`**.
  2. **`mitm`** (`HGB=0.3182`, `IForest=0.5980 > 0.5545`) → **`SUSPEND_AND_ESCALATE [IForest-ZeroDay]`** → `STANDARD_CAT3 → HYBRID_PQ_CAT3` (`Epoch 2`, **total real self-healing: `163.25 ms`**).
  3. **`ddos`** (`HGB=0.9869`, `IForest=0.5931`) → **`SUSPEND_AND_ESCALATE [HGB+IForest]`** → `HYBRID_PQ_CAT3 → HIGH_ASSURANCE_CAT5` (`Epoch 3`, **total real self-healing: `184.89 ms`**).
  4. **`injection`** (strike 3, `HGB=0.9983`, `IForest=0.5933`) → **`PERMANENT_REVOKE [HGB+IForest]`** → Node `REVOKED` (`gas=45,054`), **`reconnect_blocked=True`**.

*Note on latency vs. public chains:* Self-healing latencies (163–185 ms) reflect local in-process PyEVM execution; on public L1 blockchains, confirmation adds seconds, so production Transportation & Logistics deployments should target an L2 rollup or permissioned IBFT/Raft chain (e.g., Hyperledger Besu / Arbitrum / zk-Rollup).

---

## 4. Generated Figures (`results/figures/`)

1. `fig1_pqc_kem_latency.png` — Classical vs. FIPS 203 & Hybrid PQ key-exchange latency (log scale).
2. `fig2_evm_gas_comparison.png` — Real PyEVM gas savings (raw keys vs. SHA-256 hash anchors).
3. `fig3_ai_network_roc_and_attacks.png` — ROC curves & per-attack recall on ToN_IoT Network Flows.
4. `fig4_ai_multidataset_f1.png` — Weighted F1 across Network, GPS Tracker, and Cold-Chain Fridge datasets.
5. `fig5_self_healing_breakdown.png` — Real wall-clock self-healing latency breakdown.
6. `fig6_rf_feature_importances.png` — Top-10 behavioral network flow features (RandomForest Gini).

---

## 5. How to Reproduce

```powershell
& "d:\paper\2026\BQA_PRO\crypto_agile_project\venv\Scripts\python.exe" "d:\paper\2026\BQA_PRO\bqa_iot_logistics\run_all.py"
```

All outputs regenerate deterministically from scratch in ~93 seconds.
