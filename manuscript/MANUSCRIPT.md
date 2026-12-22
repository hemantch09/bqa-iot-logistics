# Hash-Anchored Post-Quantum Transport and Dual-Stage Intrusion Response for Transportation and Logistics IoT Networks

**Authors:** Hemant Narottam Chaudhari\*  
**Affiliation:** Department of Computer Science and Engineering - AIML, G H Raisoni College of Engineering and Management, Pune, Maharashtra, India  
**Corresponding Author:** [hemantch09@gmail.com](mailto:hemantch09@gmail.com) | ORCID: [https://orcid.org/0009-0007-2176-5503](https://orcid.org/0009-0007-2176-5503)  
**Artifact Repository:** [https://github.com/hemantch09/bqa-iot-logistics](https://github.com/hemantch09/bqa-iot-logistics)

---

## Abstract

Connected freight fleets, refrigerated cargo units, and warehouse gateways exchange continuous telemetry over heterogeneous networks that remain exposed to both classical interception and long-horizon quantum adversaries. Conventional transport security relies on RSA or elliptic-curve key agreement anchored by centralized certificate authorities, leaving deployments susceptible to harvest-now-decrypt-later collection and single-point revocation failures. Storing finalized post-quantum public keys directly inside smart contracts introduces another practical bottleneck because module-lattice keys occupy 1.18 KB to 2.59 KB each, which drives prohibitive on-chain write costs. This paper presents a three-layer crypto-agile security framework tailored to transportation and logistics Internet of Things (IoT) networks. At the transport layer, endpoints perform mutually authenticated key establishment using native NIST FIPS 203 (ML-KEM-768 and ML-KEM-1024), FIPS 204 (ML-DSA-65 and ML-DSA-87), and hybrid X25519+ML-KEM-768 profiles bound to HKDF-SHA256 session keys and AES-256-GCM framing with monotonic sequence replay protection. At the trust layer, a Solidity 0.8.20 smart contract anchors SHA-256 digests (`bytes32`) of active ML-KEM and ML-DSA keys alongside role metadata, cryptographic profile identifiers, epoch counters, strike counters, and Merkle roots of telemetry batches. At the monitoring layer, a dual-stage detector combines supervised gradient boosting with a normal-only Isolation Forest calibrated to a 5% false-positive rate to drive automated suspension, profile escalation, and permanent revocation. Experiments executed on a local Windows testbed using OpenSSL/Rust-backed cryptography, an in-process Ethereum Virtual Machine (PyEVM), loopback TCP sockets, and three public ToN_IoT datasets (329,947 combined records) validate each component independently and end to end. ML-KEM-768 key generation finishes in 0.182 ms (844 times faster than RSA-3072) with 0.063 ms decapsulation (36.4 times faster). Digest anchoring reduces `registerNode` gas consumption by 85.27% relative to raw ML-KEM-768 storage and by 94.07% relative to combined raw ML-KEM-768 and ML-DSA-65 storage. On 63,313 held-out ToN_IoT network flows stripped of host identifiers, histogram gradient boosting reaches 0.9985 weighted F1 and 97.76% man-in-the-middle (MITM) recall at 2.99 ms mean latency. The unsupervised Isolation Forest reaches 0.9148 ROC-AUC but only 28.80% overall recall at 5.19% false positives, directly motivating the dual-stage design. During live TCP evaluation, the unsupervised stage catches a held-out MITM flow scored at 0.3182 by gradient boosting, escalating the active session from standard Category 3 to hybrid protection in 163.25 ms, escalating to Category 5 upon a subsequent DDoS flow in 184.89 ms, and permanently revoking the compromised device on a third attack flow.

**Index Terms:** Post-quantum cryptography, ML-KEM, ML-DSA, decentralized PKI, smart contracts, intrusion detection, crypto-agility, transportation IoT, logistics security, ToN_IoT.

---

## 1. Introduction

Commercial transportation and cold-chain logistics depend on continuous sensor telemetry from vehicle GPS trackers, refrigerated container controllers, roadside units, and regional dispatch gateways. A compromise along this communication path affects both cargo integrity and operational safety. Modified location feeds misroute high-value freight, falsified temperature records conceal spoilage, and hijacked credentials allow lateral movement into fleet management infrastructure.

Two structural risks complicate long-term protection of these deployments. First, Shor's algorithm shows that a sufficiently large fault-tolerant quantum computer solves integer factorization and discrete logarithms in polynomial time [1]. Freight corridors and industrial gateways often remain in service for a decade or longer, so encrypted telemetry captured today can be stored and decrypted years later once capable quantum hardware matures. Second, public-key trust in legacy deployments concentrates authority inside centralized certificate authorities (CAs), whose compromise or misissuance disrupts entire fleets until manual revocation lists propagate [2].

In August 2024, the National Institute of Standards and Technology (NIST) finalized FIPS 203 for key encapsulation (ML-KEM) [3] and FIPS 204 for digital signatures (ML-DSA) [4]. Replacing RSA or ECDH with module-lattice primitives addresses quantum key recovery, yet practical integration into blockchain-assisted IoT architectures exposes three open engineering problems:

1. **On-chain storage inflation:** ML-KEM-768 public keys require 1,184 bytes and ML-DSA-65 public keys require 1,952 bytes, compared with 32 to 33 bytes for X25519 or compressed P-256 keys. Writing raw post-quantum keys into Ethereum Virtual Machine (EVM) storage slots produces severe gas overhead during device onboarding and key rotation.
2. **Unauthenticated or rigid handshakes:** Prototype frameworks frequently evaluate bare KEM encapsulation without binding peer signatures, session nonces, or on-chain identity state, which leaves endpoints exposed to active man-in-the-middle (MITM) substitution. Static algorithm selection also prevents escalating security levels when active intrusion indicators appear, despite long-standing recommendations for operational crypto-agility [5], [6].
3. **Unrealistic anomaly evaluation:** Intrusion detection studies in this intersection often train unsupervised models on synthetic Gaussian vectors, retain testbed timestamps or IP addresses that leak class labels, or omit per-attack recall on minority threats such as MITM. As Sommer and Paxson observed [7], closed-world accuracy obscures operational trade-offs when detectors meet skewed real traffic.

This study designs, implements, and empirically evaluates a three-layer crypto-agile security framework for transportation and logistics IoT networks. Unlike conceptual proposals or simulated ledgers, every cryptographic primitive, smart-contract transaction, socket frame, and classifier score reported here is produced by executable code on real public datasets. The work makes four concrete contributions:

- **Mutually authenticated agile transport:** We implement an authenticated key-exchange protocol over TCP supporting three NIST-aligned profiles (ML-KEM-768 with ML-DSA-65, hybrid X25519+ML-KEM-768 with ML-DSA-65, and ML-KEM-1024 with ML-DSA-87) bound via HKDF-SHA256 to AES-256-GCM framing with sequence-based replay rejection.
- **Hash-anchored DPKI smart contract:** We design and compile `LogisticsDPKIRegistry.sol` (Solidity 0.8.20) storing `bytes32` SHA-256 key digests, device roles, active cryptographic profiles, epoch counters, strike counters, and Merkle roots of encrypted telemetry batches. We quantify gas savings directly against an equivalent raw-key baseline contract on PyEVM and verify six negative state-machine guard tests.
- **Anti-leakage multi-dataset AI evaluation:** We evaluate supervised and unsupervised detectors across three public ToN_IoT datasets [8] covering network transmission flows (211,043 records), fleet GPS trackers (58,960 records), and cold-chain refrigeration sensors (59,944 records), reporting per-attack recall, ROC-AUC, false-positive rate (FPR), and single-sample wall-clock latency after dropping identifiers and timestamps.
- **Hybrid threat-driven escalation:** We integrate supervised histogram gradient boosting with a normal-only Isolation Forest into a live policy controller that executes autonomous suspension, profile escalation, key rotation, and strike-based permanent revocation over real TCP and PyEVM channels.

The remainder of this paper separates design specifications from locally measured results and discusses deployment constraints clearly. Section 2 reviews related work. Section 3 formalizes the threat model, protocol, contract state machine, and detection pipeline. Section 4 details the experimental setup and datasets. Section 5 reports measured results. Section 6 analyzes limitations and threats to validity. Section 7 concludes.

---

## 2. Background and Related Work

### 2.1 Post-Quantum Standards and Crypto-Agility

NIST FIPS 203 derives ML-KEM from CRYSTALS-Kyber [9], grounding chosen-ciphertext security in the Module Learning With Errors (MLWE) problem over polynomial rings. NIST FIPS 204 derives ML-DSA from CRYSTALS-Dilithium [10], relying on Module-LWE and Module Short Integer Solution assumptions. Both standards offer three security categories, with ML-KEM-768 and ML-DSA-65 targeting NIST Category 3 and ML-KEM-1024 and ML-DSA-87 targeting Category 5.

Migration toward lattice schemes introduces transitional risk if implementation bugs or future cryptanalytic advances weaken a newly standardized algorithm. Hybrid key exchange combines a classical elliptic-curve share such as X25519 with an ML-KEM share so session confidentiality survives unless both primitives fail. Ott and Peikert [5] argued that cryptographic agility must extend beyond algorithm identifiers to include operational replacement workflows, while Paul and Niethammer [6] examined agility requirements in long-lived industrial automation environments. Zero-trust architectures similarly assume continuous verification rather than static perimeter trust [11].

### 2.2 Blockchain-Based Public Key Infrastructure

Early blockchain PKI designs sought to deter rogue CA issuance through transparent logs and financial incentives. Matsumoto and Reischuk introduced IKP [12] to automate misbehavior reporting and monetary penalties for CAs. Axon and Goldsmith proposed PB-PKI [2] to preserve entity privacy while recording certificate integrity on a ledger. Yakubov et al. [13] implemented an Ethereum-based framework for X.509 certificate issuance and revocation lists. These systems addressed centralized trust fragility, yet they targeted classical RSA or ECDSA keys occupying tens or hundreds of bytes rather than multi-kilobyte post-quantum public keys.

### 2.3 Post-Quantum Blockchain in IoT and Transportation

Recent work has begun combining lattice cryptography with distributed ledgers for vehicular and industrial systems. Bagchi et al. [14] proposed a Ring-LWE aggregate signature scheme anchored on a public blockchain for Internet of Drones authentication. Chaudhary et al. [15] designed a module-lattice post-quantum authentication framework supported by blockchain for autonomous truck platooning. Castiglione et al. [16] investigated integrating post-quantum signatures and blockchain validation on resource-constrained IoT hardware. Wang and Ismail [17] surveyed architectural challenges across post-quantum blockchain and IoT deployments, identifying key-size inflation, ledger throughput, and integration overhead as recurring bottlenecks.

Across these studies, two gaps persist. First, cryptographic authentication and blockchain registration are typically treated independently of real-time network intrusion detection, leaving compromised but cryptographically valid endpoints active until manual revocation occurs. Second, adaptive switching between standard, hybrid, and higher-category post-quantum parameter sets in response to measured flow anomalies has received limited empirical evaluation on real public IoT datasets.

### 2.4 Data-Driven Intrusion Detection for IoT

Public benchmark datasets enable reproducible intrusion detection research. The ToN_IoT suite released by Alsaedi et al. [8] captures telemetry from heterogeneous IoT devices, operating systems, and Zeek network flows across benign operation and nine attack categories including MITM, DoS, DDoS, injection, password attacks, ransomware, scanning, backdoor, and XSS.

Tree-based ensembles remain strong tabular baselines for network flows. Random Forests [18] aggregate decorrelated decision trees with low variance, while gradient boosting machines [19] fit sequential additive models that achieve compact inference latency via histogram binning. Unsupervised detectors avoid dependence on labeled attack signatures: Isolation Forest [20] isolates outliers through random axis-aligned partitions, and Local Outlier Factor (LOF) [21] compares local neighborhood densities. Both unsupervised approaches face a practical tension between zero-day coverage and false-positive rate in multi-modal traffic, a limitation examined empirically in Section 5.

---

## 3. System Architecture and Design

Figure 1 illustrates the proposed three-layer architecture. Layer 1 establishes quantum-resistant, mutually authenticated transport sessions between field endpoints (vehicle GPS trackers, cold-chain reefers, warehouse gateways) and regional fleet control centers. Layer 2 maintains an immutable, hash-anchored Decentralized PKI (DPKI) registry and telemetry audit ledger on an EVM-compatible smart contract. Layer 3 extracts behavioral features from network flows and sensor streams, evaluates them through a dual-stage hybrid detector, and executes automated smart-contract transitions under a deterministic strike policy.

![Figure 1: Three-layer crypto-agile architecture for transportation and logistics IoT](../results/figures/fig0_architecture.png)

### 3.1 Threat Model and System Assumptions

We consider an active network adversary operating alongside a potential future quantum adversary. On the communication channel, the adversary can eavesdrop on, delay, replay, reorder, inject, or modify packets between endpoints and gateways. The adversary may harvest encrypted transcripts for offline quantum decryption using Shor's algorithm [1] and may attempt to substitute rogue public keys during session establishment.

We assume the underlying symmetric cipher (AES-256-GCM) and hash function (SHA-256) remain secure against Grover-speedup brute force at 256-bit parameters. We assume the smart-contract `admin` and `aiMonitorAddress` keys are protected inside hardened control-plane infrastructure, since compromise of the AI monitor key would permit unauthorized node suspension. Physical side-channel tampering against embedded sensors and Byzantine collusion among blockchain validators lie outside the scope of the local prototype.

### 3.2 Layer 1: Agile Post-Quantum Authenticated Transport

To support runtime algorithm replacement without redesigning packet framing, Layer 1 defines three explicit cryptographic profiles enumerated identically in Python (`CryptoProfile`) and Solidity:

- **Profile 0 (`STANDARD_CAT3`):** ML-KEM-768 (1,184 B public key, 1,088 B ciphertext) paired with ML-DSA-65 (1,952 B public key, 3,309 B signature).
- **Profile 1 (`HYBRID_PQ_CAT3`):** Hybrid KEM concatenating X25519 (32 B) and ML-KEM-768 (1,184 B) public keys (1,216 B total), paired with ML-DSA-65. The hybrid shared secret binds classical and lattice secrets together with the full ciphertext:

  $$K_{\mathrm{hyb}} = \mathrm{SHA\text{-}256}(ss_{\mathrm{X25519}} \,\|\, ss_{\mathrm{ML\text{-}KEM}} \,\|\, ct_{\mathrm{X25519}} \,\|\, ct_{\mathrm{ML\text{-}KEM}})$$

- **Profile 2 (`HIGH_ASSURANCE_CAT5`):** ML-KEM-1024 (1,568 B public key, 1,568 B ciphertext) paired with ML-DSA-87 (2,592 B public key, 4,627 B signature).

Every session establishment executes a mutually authenticated handshake rather than raw KEM exchange. Given client nonce $n_c$, server nonce $n_s$, protocol profile $p$, and active ledger epoch $e$:

1. The server constructs a canonical payload $M_s = (id_s, addr_s, p, e, n_c, n_s, pk^{\mathrm{kem}}_s, pk^{\mathrm{sig}}_s)$ and signs it using its ML-DSA private key: $\sigma_s = \mathrm{Sign}(sk^{\mathrm{sig}}_s, M_s)$.
2. Before verifying $\sigma_s$, the client queries the Layer 2 contract via `verifyKeyHashes(addr_s, H(pk_s^kem), H(pk_s^sig))`, where $H(\cdot)$ denotes SHA-256. Any mismatch or non-`Active` status aborts the handshake immediately.
3. Upon passing on-chain verification and $\mathrm{Verify}(pk^{\mathrm{sig}}_s, M_s, \sigma_s)$, the client encapsulates $(ct, ss) \leftarrow \mathrm{Encap}_p(pk^{\mathrm{kem}}_s)$ and computes the transcript digest:

   $$T = H(M_s \,\|\, \sigma_s \,\|\, ct \,\|\, addr_c)$$

4. The client signs $T$ with its own ML-DSA key ($\sigma_c = \mathrm{Sign}(sk^{\mathrm{sig}}_c, T)$) and transmits `ClientFinish`. The server checks the client's on-chain key hashes, verifies $\sigma_c$, and decapsulates $ss = \mathrm{Decap}_p(sk^{\mathrm{kem}}_s, ct)$.
5. Both peers derive directional AES-256-GCM keys and 4-byte IV prefixes via HKDF-SHA256 using $T$ as salt and domain string `BQA-IoT-Logistics-v2|p|e` as info, outputting 72 bytes ($k_{c \to s} \,\|\, k_{s \to c} \,\|\, iv_{c \to s} \,\|\, iv_{s \to c}$).

Each encrypted TCP frame prepends a 16-byte header containing a monotonic 64-bit sequence counter $seq$, epoch $e$, and profile identifier $p$. The 12-byte GCM nonce concatenates the directional 4-byte prefix with $seq$, while `e|p|seq` serves as Additional Authenticated Data (AAD). Receiving endpoints enforce exact sequence equality ($seq = seq_{\mathrm{expected}}$), rejecting replayed, out-of-order, or cross-epoch frames before releasing plaintext.

### 3.3 Layer 2: Hash-Anchored Crypto-Agile DPKI Contract

Storing raw ML-KEM and ML-DSA keys in Solidity `bytes` mappings requires multiple 32-byte storage slots (`SSTORE`) per registration and rotation. Instead, `LogisticsDPKIRegistry.sol` stores only two fixed-size `bytes32` SHA-256 digests (`kemKeyHash` and `sigKeyHash`) per node alongside `NodeRole`, `NodeStatus`, `CryptoProfile`, `epoch`, `lastUpdated`, and `threatCount`. Full public keys remain off-chain inside handshake messages (or an auxiliary content-addressed directory) and are cryptographically bound to the ledger through their digests.

Each registered device follows a strict four-state finite state machine: `Unregistered`, `Active`, `Suspended`, and `Revoked`. Every transition enforces explicit caller and state preconditions:

- `registerNode(kemHash, sigHash, role, profile)` requires `Unregistered` status and non-zero digests, initializes `epoch = 1` and `threatCount = 0`, and sets status to `Active`.
- `updatePQCKey(newKemHash, newSigHash, newProfile)` permits routine key rotation strictly by the `Active` node owner.
- `flagAnomalyAndSuspend(node, severity, reason)` is restricted to `onlyAIMonitor` on `Active` nodes. It increments `threatCount`. If `threatCount >= maxStrikes`, it transitions directly to `Revoked`. Otherwise, it sets status to `Suspended`.
- `rekeyAndReactivateNode(node, newKemHash, newSigHash, escalatedProfile)` is restricted to `onlyAIMonitor` and requires `Suspended` status strictly, preventing accidental or malicious reactivation of `Unregistered`, `Active`, or `Revoked` identities. It writes updated digests, records the escalated `CryptoProfile`, increments `epoch`, and restores `Active` status.
- `revokeNode(node, reason)` permits `admin` or `aiMonitorAddress` to transition an `Active` or `Suspended` node permanently to `Revoked`.

For logistics chain-of-custody verification, `recordAuditDigest(batchId, merkleRoot, batchSize)` stores the binary SHA-256 Merkle root computed over encrypted telemetry frames. Any downstream auditor can prove inclusion of an individual GPS or temperature reading without revealing sibling payloads or exceeding compact fixed-size on-chain storage.

### 3.4 Layer 3: Dual-Stage Detection and Policy Controller

Given an encoded network flow vector $x \in \mathbb{R}^d$, Layer 3 evaluates two complementary models:

1. **Stage A (Supervised Classifier):** A Histogram Gradient Boosting (`HistGradientBoostingClassifier`) model outputs calibrated attack probability $p_{\mathrm{sup}}(x) \in [0, 1]$ trained on labeled attack classes to catch high-volume and known protocol exploits at low latency.
2. **Stage B (Unsupervised Zero-Day Detector):** An `IsolationForest` trained exclusively on benign flows (`label == 0`) produces anomaly score $s_{\mathrm{iso}}(x) = -\text{score\_samples}(x)$, where larger values denote shorter isolation paths and stronger deviation from normal behavior. Its decision threshold $\tau_{\mathrm{iso}}$ is calibrated on the training benign distribution at the $(1 - \alpha)$ quantile with target false-positive rate $\alpha = 0.05$.

Let $a_{\mathrm{iso}} = \mathbb{1}[s_{\mathrm{iso}}(x) \ge \tau_{\mathrm{iso}}]$. The fused risk score is defined as:

$$r(x) = \max\!\left(p_{\mathrm{sup}}(x),\; \beta \cdot a_{\mathrm{iso}}\right)$$

where $\beta = 0.85$ maps an unsupervised threshold breach above the critical policy threshold $\theta_{\mathrm{crit}} = 0.70$. Algorithm 1 summarizes the autonomous escalation loop triggered when a flow arrives.

**Algorithm 1: Autonomous Threat-Driven Crypto-Agility Loop**  
**Input:** Flow vector $x$, node address $u$, current profile $p$, ledger client $\mathcal{L}$, max strikes $M$  
**Output:** Policy action and updated session state  
1. Compute $p_{\mathrm{sup}} \leftarrow \mathrm{HGB}(x)$ and $s_{\mathrm{iso}} \leftarrow -\mathrm{IForest}(x)$.  
2. Set $a_{\mathrm{iso}} \leftarrow (s_{\mathrm{iso}} \ge \tau_{\mathrm{iso}})$ and $r \leftarrow \max(p_{\mathrm{sup}}, 0.85 \cdot a_{\mathrm{iso}})$.  
3. Read $(status, threatCount) \leftarrow \mathcal{L}.\mathrm{nodes}(u)$.  
4. **if** $r < \theta_{\mathrm{susp}}$ **then** return `ALLOW` (continue current epoch).  
5. **else if** $\theta_{\mathrm{susp}} \le r < \theta_{\mathrm{crit}}$ **then** rotate ephemeral keys via $\mathcal{L}.\mathrm{updatePQCKey}$ and return `ROUTINE_REKEY`.  
6. **else if** $threatCount + 1 \ge M$ **then** execute $\mathcal{L}.\mathrm{flagAnomalyAndSuspend}(u)$ (auto-transitions to `Revoked`), terminate socket, and return `PERMANENT_REVOKE`.  
7. **else** execute $\mathcal{L}.\mathrm{flagAnomalyAndSuspend}(u)$, compute $p' = \min(p + 1, 2)$, regenerate ML-KEM and ML-DSA key pairs under $p'$, invoke $\mathcal{L}.\mathrm{rekeyAndReactivateNode}(u, H(pk'^{\mathrm{kem}}), H(pk'^{\mathrm{sig}}), p')$, complete a fresh authenticated TCP handshake, and return `SUSPEND_AND_ESCALATE`.

---

## 4. Experimental Methodology and Datasets

### 4.1 Testbed Configuration

All experiments executed on a single Windows 11 host (`10.0.22631`) equipped with an AMD Ryzen 5 5625U processor and 7.4 GB RAM. Software dependencies comprised Python 3.13, `cryptography 50.0.0` (OpenSSL/Rust native backend providing FIPS 203 and FIPS 204 primitives), `scikit-learn 1.9.0`, `web3 7.16.0`, `eth-tester` with `PyEVMBackend`, and `solc 0.8.20` with optimizer enabled (`runs=200`). Using native OpenSSL/Rust bindings removes uncompiled `liboqs` build failures encountered in earlier prototypes and guarantees constant-time C/Rust cryptographic execution without random-byte fallbacks.

### 4.2 Public Datasets and Anti-Leakage Preprocessing

Experiments draw on three public files from the UNSW Canberra ToN_IoT suite [8], summarized in Table 1. Each file's SHA-256 checksum and source URL are logged in `data/DATASET_CARD.md`.

**Table 1: Public ToN_IoT Datasets Evaluated**

| Dataset File | Domain Role | Total Rows | Normal | Attack Rows | Attack Classes |
|---|---|---:|---:|---:|---|
| `train_test_network.csv` | Network flow IDS | 211,043 | 50,000 | 161,043 | backdoor, ddos, dos, injection, mitm (1,043), password, ransomware, scanning, xss |
| `Train_Test_IoT_GPS_Tracker.csv` | Fleet vehicle GPS telemetry | 58,960 | 35,000 | 23,960 | backdoor, ddos, injection, password, ransomware, scanning, xss |
| `Train_Test_IoT_Fridge.csv` | Cold-chain cargo refrigeration | 59,944 | 35,000 | 24,944 | backdoor, ddos, injection, password, ransomware, xss |

Strict anti-leakage controls were applied before splitting:

- **Network flows:** Host and testbed artifacts (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `dns_query`, `ssl_subject`, `ssl_issuer`, `ssl_cipher`, `http_uri`, `http_user_agent`, `http_orig_mime_types`, `http_resp_mime_types`, `weird_name`, `weird_addl`) were removed so classifiers rely on transmission behavior rather than lab addressing. Ten derived physical flow features were added: `total_bytes`, `total_pkts`, `byte_ratio`, `pkt_ratio`, `bytes_per_pkt`, `pkts_per_sec`, `bytes_per_sec`, `src_avg_pkt_size`, `dst_avg_pkt_size`, and `missed_byte_ratio`. Heavy-tailed numeric variables were transformed with $\log(1 + x)$ and scaled with `RobustScaler` fit strictly on training data. Categorical indicators (`proto`, `service`, `conn_state`, `ssl_version`, `http_method`, `http_version`) were one-hot encoded with `max_categories=12`, producing 66 encoded features.
- **IoT device telemetry:** Raw timestamps (`ts`, `date`, `time`) were dropped from feature vectors to prevent trivial time-window memorization. Inspection of `Train_Test_IoT_GPS_Tracker.csv` revealed simulated coordinates exceeding $\pm 90^{\circ}$ latitude (for example, `latitude = 116.52`). Rather than applying WGS84 Haversine formulas to non-geodetic numbers, we extracted planar step deltas ($\Delta lat$, $\Delta lon$, step magnitude, implied step speed, clipped inter-arrival time, and 5-sample rolling dispersion). For cold-chain refrigeration data, we extracted temperature deltas, absolute change, condition state indicator, clipped inter-arrival time, and 5-sample rolling mean and standard deviation.

All datasets used stratified 70/30 train/test splits (`random_state=42`). Stratifying `train_test_network.csv` by attack subtype kept 313 held-out `mitm` flows in the 63,313-row test split. Unsupervised models (`IsolationForest` and `LocalOutlierFactor` with `novelty=True`) saw only benign training records (`label == 0`).

### 4.3 Benchmark Protocols

- **Cryptography:** Each key-exchange scheme ran warm-up iterations followed by 200 timed trials (25 trials for slow RSA-3072 key generation). Signature benchmarks ran 150 trials per ML-DSA variant and 200 trials for ECDSA-P256. Mutually authenticated handshakes ran 50 trials per profile. AES-256-GCM framing ran 500 trials across 128 B (GPS), 512 B (cargo manifest), and 4 KB (batch) payloads.
- **Smart contracts:** Both `LogisticsDPKIRegistry.sol` and an equivalent raw-key baseline (`LegacyRawKeyRegistry.sol`) were compiled with `solc 0.8.20` and deployed on fresh PyEVM instances. Every transaction recorded real `gasUsed`, transaction hash, block number, and wall-clock latency. Six negative assertions tested access-control and state-machine invariants.
- **End-to-end pipeline:** Two PQC endpoints (`FLEET-CENTER` and `TRUCK-042`) registered digests on PyEVM, exchanged real ToN_IoT GPS frames over loopback TCP (`127.0.0.1`), underwent intentional frame replay and rogue-key MITM checks, and processed four held-out ToN_IoT network flow samples (`normal`, `mitm`, `ddos`, `injection`).

---

## 5. Experimental Results and Analysis

### 5.1 Layer 1: Cryptographic Primitives, Handshakes, and Framing

Table 2 compares classical key-exchange baselines against NIST FIPS 203 and hybrid profiles. ML-KEM-768 key generation takes 0.182 ms on average, which is 844 times faster than RSA-3072 (153.569 ms). Its decapsulation completes in 0.063 ms, 36.4 times faster than RSA-3072 decryption (2.288 ms), and remains close to classical ECDH-P256 (0.057 ms). Adding X25519 in `Hybrid X25519+ML-KEM-768` adds only 32 bytes to public keys and ciphertexts while raising decapsulation latency modestly from 0.063 ms to 0.099 ms. Figure 2 visualizes these execution times on a logarithmic scale.

**Table 2: Key Exchange Latency and Artifact Sizes (Real Measurements)**

| Algorithm | KeyGen (ms) | Encap / Enc (ms) | Decap / Dec (ms) | PK Size (B) | CT Size (B) | Trials |
|---|---:|---:|---:|---:|---:|---:|
| RSA-3072 (OAEP-SHA256) | 153.569 ± 54.142 | 0.116 ± 0.010 | 2.288 ± 0.053 | 422 | 384 | 25 |
| ECDH-P256 | 0.019 ± 0.003 | 0.074 ± 0.006 | 0.057 ± 0.003 | 33 | 33 | 200 |
| X25519 | 0.033 ± 0.001 | 0.063 ± 0.001 | 0.033 ± 0.001 | 32 | 32 | 200 |
| ML-KEM-768 (FIPS 203) | 0.182 ± 0.030 | 0.061 ± 0.012 | 0.063 ± 0.010 | 1,184 | 1,088 | 200 |
| Hybrid X25519+ML-KEM-768 | 0.221 ± 0.013 | 0.136 ± 0.008 | 0.099 ± 0.005 | 1,216 | 1,120 | 200 |
| ML-KEM-1024 (FIPS 203) | 0.251 ± 0.016 | 0.084 ± 0.005 | 0.083 ± 0.005 | 1,568 | 1,568 | 200 |

![Figure 2: Key exchange latency comparison across classical, NIST FIPS 203, and hybrid PQ schemes](../results/figures/fig1_pqc_kem_latency.png)

Table 3 reports signature timings. Rejection sampling inside ML-DSA introduces higher variance during signing (0.947 ± 0.588 ms for ML-DSA-65 and 1.126 ± 0.714 ms for ML-DSA-87) than ECDSA-P256 (0.036 ms), yet verification stays under 0.30 ms across every parameter set. Public keys and signatures are substantially larger than ECDSA (1,952 B and 3,309 B for ML-DSA-65 versus 33 B and 71 B for ECDSA-P256), reinforcing the need to keep raw keys off blockchain storage.

**Table 3: Digital Signature Latency and Artifact Sizes**

| Algorithm | KeyGen (ms) | Sign (ms) | Verify (ms) | PK Size (B) | Sig Size (B) | Trials |
|---|---:|---:|---:|---:|---:|---:|
| ECDSA-P256 | 0.020 ± 0.003 | 0.036 ± 0.004 | 0.071 ± 0.007 | 33 | 71 | 200 |
| ML-DSA-44 (FIPS 204) | 0.107 ± 0.004 | 0.563 ± 0.366 | 0.112 ± 0.003 | 1,312 | 2,420 | 150 |
| ML-DSA-65 (FIPS 204) | 0.188 ± 0.046 | 0.947 ± 0.588 | 0.179 ± 0.019 | 1,952 | 3,309 | 150 |
| ML-DSA-87 (FIPS 204) | 0.278 ± 0.045 | 1.126 ± 0.714 | 0.289 ± 0.042 | 2,592 | 4,627 | 150 |

Combined mutually authenticated handshakes (50 trials per profile) finish in **2.524 ± 0.948 ms** for `STANDARD_CAT3` (26,162 B JSON wire encoding), **3.246 ± 1.367 ms** for `HYBRID_PQ_CAT3` (26,290 B), and **3.344 ± 0.857 ms** for `HIGH_ASSURANCE_CAT5` (35,722 B). Hex-encoded JSON roughly doubles payload size relative to raw binary or CBOR framing, so constrained cellular or LPWAN links should adopt binary serialization in production. Once keys are established, AES-256-GCM symmetric transport adds negligible overhead: 128 B GPS payloads encrypt in **0.00163 ms** (627.0 Mbps), 512 B manifests in **0.00154 ms** (2,657.0 Mbps), and 4 KB batches in **0.00243 ms** (13,483.7 Mbps).

### 5.2 Layer 2: Real EVM Gas Costs and State-Machine Verification

Table 4 and Figure 3 contrast `LegacyRawKeyRegistry.sol` against the hash-anchored `LogisticsDPKIRegistry.sol` compiled under identical `solc 0.8.20` settings. Writing a raw 1,184 B ML-KEM-768 key consumes 945,740 gas on registration, and writing concatenated ML-KEM-768 and ML-DSA-65 keys (3,136 B) consumes 2,351,215 gas. Anchoring both SHA-256 digests (`bytes32` each) alongside role and profile metadata drops registration to **139,347 gas**, cutting consumption by **85.27%** versus raw ML-KEM-768 and **94.07%** versus combined raw keys. Routine key updates drop by **92.18%** (50,614 vs. 647,573 gas), and emergency rekeying with profile escalation drops by **88.78%** (58,878 vs. 524,650 gas).

**Table 4: Real PyEVM Gas Consumption and Contract Latency (`solc 0.8.20`, `runs=200`)**

| Contract Operation | Legacy Raw-Key Gas | Proposed Hash-Anchored Gas | Savings | Proposed PyEVM Latency (ms) |
|---|---:|---:|---:|---:|
| Deployment | 663,074 | 1,251,608 | (extra logic) | 49.87 |
| `registerNode` (vs. KEM-768, 1,184 B) | 945,740 | 139,347 | 85.27% | 61.55 |
| `registerNode` (vs. KEM+DSA, 3,136 B) | 2,351,215 | 139,347 | 94.07% | 61.55 |
| `updatePQCKey` (vs. Hybrid+DSA, 3,168 B) | 647,573 | 50,614 | 92.18% | 74.24 |
| `flagAnomalyAndSuspend` | 49,697 | 61,098 | strike tracking | 79.27 |
| `rekeyAndReactivateNode` (vs. KEM-1024, 1,568 B) | 524,650 | 58,878 | 88.78% | 82.36 |
| `recordAuditDigest` (50-frame Merkle root) | N/A | 160,037 | new feature | 69.42 |
| `revokeNode` | N/A | 40,503 | new feature | 50.03 |

![Figure 3: Real PyEVM gas comparison between raw on-chain PQC keys and SHA-256 digest anchoring](../results/figures/fig2_evm_gas_comparison.png)

Contract deployment carries higher one-time cost (1,251,608 vs. 663,074 gas) because of strike counters, profile enums, revocation logic, and audit anchoring. That difference is recovered after a single device registers raw combined keys. All six negative security tests reverted cleanly on PyEVM: unauthorized `flagAnomalyAndSuspend` calls, duplicate registrations, zero-hash registrations, and reactivation attempts targeting `Unregistered`, `Active`, or `Revoked` identities.

### 5.3 Layer 3: Real Public ToN_IoT Intrusion Detection Evaluation

Table 5 presents binary classification performance on the 63,313-row held-out ToN_IoT network test split. Supervised `HistGradientBoosting` reaches **0.9985 accuracy**, **0.9985 weighted F1**, **0.9979 macro F1**, **0.9999 ROC-AUC**, **0.41% FPR**, and **97.76% MITM recall** at **2.99 ms** mean single-sample latency (9.5 times faster than `RandomForest` at 28.27 ms).

**Table 5: ToN_IoT Network Flow IDS Performance (63,313 Held-Out Flows, 66 Encoded Features)**

| Model | Paradigm | Accuracy | Precision | Recall | Weighted F1 | Macro F1 | ROC-AUC | FPR | MITM Recall | Latency (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| IsolationForest | Unsupervised | 0.4444 | 0.9470 | 0.2880 | 0.4430 | 0.4444 | 0.9148 | 0.0519 | 54.95% | 13.14 |
| LocalOutlierFactor* | Unsupervised | 0.7321 | 0.9764 | 0.6664 | 0.7526 | 0.7078 | 0.9034 | 0.0527 | 19.17% | 1.32 |
| RandomForest | Supervised | 0.9982 | 0.9985 | 0.9992 | 0.9982 | 0.9976 | 0.9999 | 0.0047 | 97.12% | 28.27 |
| HistGradientBoosting | Supervised | 0.9985 | 0.9987 | 0.9993 | 0.9985 | 0.9979 | 0.9999 | 0.0041 | 97.76% | 2.99 |

*\*Evaluated on a 15,313-flow stratified subset retaining all 313 held-out `mitm` records.*

The unsupervised results expose a nuance often overlooked in prototype papers. Although `IsolationForest` achieves high ROC-AUC (0.9148) and strong precision (0.9470), enforcing a practical 5% FPR threshold yields only 28.80% overall recall. As Figure 4 (right panel) shows, `IsolationForest` detects 93.92% of `injection`, 74.77% of `password`, and 54.95% of `mitm` flows without seeing attack labels, yet misses nearly all `backdoor` (0.63%), `dos` (0.85%), `ransomware` (0.38%), and `scanning` (0.23%) flows because those traffic profiles overlap normal short-lived connections in isolation-tree projections. `LocalOutlierFactor` shows the inverse pattern, flagging 100.00% of `ransomware`, 99.64% of `backdoor`, 97.13% of `dos`, and 92.14% of `scanning`, while missing most `injection` (3.91%) and `mitm` (19.17%). This complementarity confirms why relying on a single unsupervised model leaves blind spots, whereas pairing supervised gradient boosting with an unsupervised zero-day branch balances precision, speed, and novel-threat coverage.

![Figure 4: ROC curves and per-attack detection rates on ToN_IoT network flows](../results/figures/fig3_ai_network_roc_and_attacks.png)

Feature-importance inspection (Figure 5) shows that the engineered packet-ratio feature (`pkt_ratio`, 0.106) ranks first, followed by transport protocol indicators (`proto_udp`, 0.077 and `proto_tcp`, 0.073), packet rate (`pkts_per_sec`, 0.067), source IP bytes (0.066), total packets (0.065), and average source packet size (0.049). Behavioral transmission metrics therefore drive detection after removing IP addresses and ports.

![Figure 5: Top-10 behavioral network features ranked by RandomForest Gini importance](../results/figures/fig6_rf_feature_importances.png)

Table 6 and Figure 6 extend the evaluation to domain-specific IoT device telemetry. On fleet GPS tracker data (17,688 test rows), `HistGradientBoosting` reaches 0.9992 weighted F1 (0.07% FPR, 2.32 ms) and normal-only `IsolationForest` achieves 0.9061 weighted F1 (0.9772 ROC-AUC). On cold-chain refrigeration data (17,984 test rows), weighted F1 drops sharply to 0.8408 for `HistGradientBoosting` and 0.7191 for `IsolationForest`. A single temperature sensor provides far less discriminative signal than multi-field network flow headers or two-dimensional trajectory steps, demonstrating that cold-chain security requires monitoring network transmission flows in parallel with cargo telemetry.

**Table 6: ToN_IoT Device Telemetry Evaluation (GPS Tracker and Cold-Chain Fridge)**

| Dataset (Test Rows) | Model | Accuracy | Weighted F1 | ROC-AUC | FPR | Latency (ms) |
|---|---|---:|---:|---:|---:|---:|
| GPS Tracker (17,688) | IsolationForest (Unsup.) | 0.9068 | 0.9061 | 0.9772 | 0.0506 | 13.92 |
| GPS Tracker (17,688) | RandomForest (Sup.) | 0.9985 | 0.9985 | 1.0000 | 0.0010 | 28.33 |
| GPS Tracker (17,688) | HistGradientBoosting (Sup.) | 0.9992 | 0.9992 | 1.0000 | 0.0007 | 2.32 |
| Cold-Chain Fridge (17,984) | IsolationForest (Unsup.) | 0.7409 | 0.7191 | 0.8087 | 0.0519 | 18.30 |
| Cold-Chain Fridge (17,984) | RandomForest (Sup.) | 0.8451 | 0.8406 | 0.8298 | 0.0457 | 28.52 |
| Cold-Chain Fridge (17,984) | HistGradientBoosting (Sup.) | 0.8454 | 0.8408 | 0.8315 | 0.0454 | 0.98 |

![Figure 6: Weighted F1-score comparison across three public ToN_IoT transportation and logistics datasets](../results/figures/fig4_ai_multidataset_f1.png)

### 5.4 Live End-to-End Integration and Self-Healing Breakdown

Running `main_pipeline.py` exercised all three layers simultaneously against live PyEVM state and loopback TCP sockets:

- **Contract and onboarding:** `LogisticsDPKIRegistry` deployed at `0xF2E246BB76DF876Cef8b38ae84130F4F55De395b` (1,251,608 gas, 42.75 ms). `FLEET-CENTER` (139,371 gas) and `TRUCK-042` (139,359 gas) registered under `STANDARD_CAT3`.
- **Normal transport and attack checks:** Initial Epoch 1 mutual TCP handshake finished in 14.42 ms, delivering five real ToN_IoT GPS frames encrypted with AES-256-GCM. An intentionally replayed encrypted frame raised a sequence-mismatch rejection (`replay_rejected=True`). Anchoring the 5-frame batch Merkle root consumed 160,037 gas (48.12 ms). Presenting a rogue unanchored key pair during `ServerHello` aborted immediately during on-chain DPKI verification (`mitm_rogue_key_rejected=True`).
- **Autonomous escalation sequence (real held-out flows):**
  1. `normal`: $p_{\mathrm{sup}} = 0.00003$, $s_{\mathrm{iso}} = 0.4746$ (below threshold $\tau_{\mathrm{iso}} = 0.5545$) yielded `ALLOW`. Cold first-call OpenMP/thread-pool initialization took 1,385.05 ms, while steady-state dual inference took 19.86 to 22.02 ms.
  2. `mitm`: Supervised gradient boosting alone returned $p_{\mathrm{sup}} = 0.3182$ (below $\theta_{\mathrm{susp}} = 0.40$), which would have missed this minority-class flow. However, the unsupervised Isolation Forest produced $s_{\mathrm{iso}} = 0.5980 > 0.5545$, firing `SUSPEND_AND_ESCALATE [IForest-ZeroDay]`. Suspension (63,120 gas, 72.00 ms), `HYBRID_PQ_CAT3` key generation (0.89 ms), reactivation to Epoch 2 (58,878 gas, 59.84 ms), and TCP re-handshake (9.00 ms) finished in **163.25 ms** total measured wall-clock time.
  3. `ddos`: Both stages agreed ($p_{\mathrm{sup}} = 0.9869$, $s_{\mathrm{iso}} = 0.5931$), escalating `HYBRID_PQ_CAT3` to `HIGH_ASSURANCE_CAT5` (Epoch 3). Suspension (46,044 gas, 70.75 ms), key generation (0.77 ms), reactivation (58,878 gas, 81.68 ms), and TCP re-handshake (11.84 ms) completed in **184.89 ms**.
  4. `injection` (strike 3): Both stages agreed ($p_{\mathrm{sup}} = 0.9983$, $s_{\mathrm{iso}} = 0.5933$). Because `threatCount` reached `maxStrikes = 3`, the contract executed `PERMANENT_REVOKE` (45,054 gas, 76.69 ms), transitioning `TRUCK-042` to `REVOKED`. A subsequent TCP reconnect attempt was rejected (`reconnect_blocked=True`).

Figure 7 illustrates how on-chain transactions dominate total self-healing latency (approximately 80% of elapsed time on PyEVM), whereas post-quantum key generation contributes less than 1 ms.

![Figure 7: Real measured end-to-end self-healing latency breakdown on loopback TCP and PyEVM](../results/figures/fig5_self_healing_breakdown.png)

---

## 6. Discussion, Limitations, and Threats to Validity

Several distinctions separate these locally validated measurements from production logistics deployments:

1. **Blockchain consensus latency:** Measured self-healing times (163 to 185 ms) reflect an in-process PyEVM chain without network gossip or consensus delay. On Ethereum mainnet (12 s slot times) or congested Layer 2 sequencers, transaction finality would dominate response time by orders of magnitude. Real-time fleet operations should pair off-chain immediate socket suspension with asynchronous settlement on a permissioned IBFT/Raft consortium ledger or low-latency Layer 2 rollup.
2. **Hardware class and energy:** Benchmarks ran on a desktop-class AMD Ryzen 5 CPU rather than ARM Cortex-M4 or ESP32-class vehicle trackers. While prior embedded studies confirm lattice schemes are feasible on modern microcontrollers [16], ML-DSA-87 signing variance, stack RAM usage, and battery energy per handshake require dedicated hardware profiling.
3. **Wire serialization overhead:** The prototype transmits handshake payloads as hex-encoded JSON (26.2 KB to 35.7 KB). Over narrowband cellular IoT (NB-IoT) or LoRaWAN links, raw binary framing (CBOR or TLS 1.3 record format) would reduce byte overhead substantially and lessen fragmentation risk.
4. **Dataset realism and coordinate artifacts:** Although ToN_IoT provides real labeled attacks, it originates from a controlled cyber-range testbed whose traffic distribution differs from production highways and ports [7]. In particular, `Train_Test_IoT_GPS_Tracker.csv` contains synthetic coordinate values exceeding $\pm 90^{\circ}$. Supervised accuracy above 99.8% on stratified splits can also degrade under temporal drift or previously unseen attack families. Evaluating against longitudinal fleet traces and unseen-attack holdouts (leave-one-attack-out validation) remains necessary future work.
5. **Dual-stage false-positive budget:** Enabling an unsupervised OR-gate (`IsolationForest` calibrated at 5% FPR) catches minority zero-day attacks such as the held-out `mitm` flow, yet in high-rate production streams a 5% per-flow alarm rate would cause excessive re-keying unless alerts are aggregated over sliding windows (for example, requiring $k$ anomalous flows within $W$ seconds before invoking on-chain suspension).

---

## 7. Conclusion and Future Work

This paper presented and evaluated a three-layer crypto-agile security framework for transportation and logistics IoT networks integrating standardized post-quantum cryptography, hash-anchored smart-contract PKI, and dual-stage intrusion detection. Local benchmarks demonstrate that native FIPS 203 and FIPS 204 primitives execute fast enough for frequent key rotation, outperforming RSA-3072 by roughly 844 times in key generation and 36.4 times in decapsulation. Replacing raw on-chain PQC key storage with `bytes32` SHA-256 digests cuts EVM registration gas by 85.27% to 94.07% while preserving strict state-machine guards and tamper-evident Merkle audit anchoring. Evaluation on 329,947 public ToN_IoT records confirms high supervised accuracy on network flows (0.9985 weighted F1) and GPS trackers (0.9992 weighted F1), reveals the limits of single-sensor cold-chain telemetry (0.8408 weighted F1), and demonstrates experimentally how pairing supervised gradient boosting with an unsupervised Isolation Forest detects minority MITM flows that either stage alone might miss.

Future work will focus on three extensions: porting the authenticated handshake to binary CBOR/TLS framing and benchmarking power and RAM on ARM Cortex-M and RISC-V trackers, deploying the contract on a multi-node Hyperledger Besu or zk-rollup testbed to measure true consensus latency and sliding-window alarm aggregation, and validating zero-knowledge proofs so gateways can attest to anomaly thresholds on-chain without disclosing sensitive fleet telemetry features.

---

## Data and Code Availability

All smart contracts, Python modules, checksum-verified dataset manifests (`data/DATASET_CARD.md`), download scripts (`data/download_datasets.py`), JSON benchmark outputs (`results/tables/`), and plotting scripts are publicly available at [https://github.com/hemantch09/bqa-iot-logistics](https://github.com/hemantch09/bqa-iot-logistics). Executing `run_all.py` reproduces every benchmark, live pipeline trace, and figure reported in this manuscript.

---

## References

[1] P. W. Shor, "Algorithms for quantum computation: discrete logarithms and factoring," in *Proc. 35th Annu. Symp. Found. Comput. Sci. (FOCS)*, 1994, pp. 124--134. DOI: [10.1109/SFCS.1994.365700](https://doi.org/10.1109/SFCS.1994.365700)

[2] L. Axon and M. Goldsmith, "PB-PKI: A privacy-aware blockchain-based PKI," in *Proc. 14th Int. Joint Conf. e-Business and Telecommunications (ICETE), Vol. 4: SECRYPT*, 2017, pp. 311--318. DOI: [10.5220/0006419203110318](https://doi.org/10.5220/0006419203110318)

[3] National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard," FIPS PUB 203, Aug. 2024. DOI: [10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)

[4] National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature Standard," FIPS PUB 204, Aug. 2024. DOI: [10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204)

[5] D. Ott and C. Peikert, "Identifying research challenges in post quantum cryptography migration and cryptographic agility," Computing Community Consortium Workshop Report, arXiv:1909.07353, 2019. URL: https://arxiv.org/abs/1909.07353

[6] S. Paul and M. Niethammer, "On the importance of cryptographic agility for industrial automation," *at - Automatisierungstechnik*, vol. 67, no. 5, pp. 402--416, 2019. DOI: [10.1515/auto-2019-0019](https://doi.org/10.1515/auto-2019-0019)

[7] R. Sommer and V. Paxson, "Outside the closed world: on using machine learning for network intrusion detection," in *Proc. IEEE Symp. Security and Privacy (S&P)*, 2010, pp. 305--316. DOI: [10.1109/SP.2010.25](https://doi.org/10.1109/SP.2010.25)

[8] A. Alsaedi, N. Moustafa, Z. Tari, A. N. Mahmood, and A. Anwar, "TON_IoT telemetry dataset: a new generation dataset of IoT and IIoT for data-driven intrusion detection systems," *IEEE Access*, vol. 8, pp. 165130--165150, 2020. DOI: [10.1109/ACCESS.2020.3022862](https://doi.org/10.1109/ACCESS.2020.3022862)

[9] J. W. Bos et al., "CRYSTALS - Kyber: a CCA-secure module-lattice-based KEM," in *Proc. IEEE Eur. Symp. Security and Privacy (EuroS&P)*, 2018, pp. 353--367. DOI: [10.1109/EuroSP.2018.00032](https://doi.org/10.1109/EuroSP.2018.00032)

[10] L. Ducas et al., "CRYSTALS-Dilithium: a lattice-based digital signature scheme," *IACR Trans. Cryptogr. Hardw. Embed. Syst. (TCHES)*, vol. 2018, no. 1, pp. 238--268, 2018. DOI: [10.46586/tches.v2018.i1.238-268](https://doi.org/10.46586/tches.v2018.i1.238-268)

[11] S. Rose, O. Borchert, S. Mitchell, and S. Connelly, "Zero Trust Architecture," NIST Special Publication 800-207, Aug. 2020. DOI: [10.6028/NIST.SP.800-207](https://doi.org/10.6028/NIST.SP.800-207)

[12] S. Matsumoto and R. M. Reischuk, "IKP: turning a PKI around with decentralized automated incentives," in *Proc. IEEE Symp. Security and Privacy (S&P)*, 2017, pp. 410--426. DOI: [10.1109/SP.2017.57](https://doi.org/10.1109/SP.2017.57)

[13] A. Yakubov, W. Shbair, A. Wallbom, D. Sanda, and R. State, "A blockchain-based PKI management framework," in *Proc. IEEE/IFIP NOMS*, 2018, pp. 1--6. DOI: [10.1109/NOMS.2018.8406325](https://doi.org/10.1109/NOMS.2018.8406325)

[14] P. Bagchi, R. Maheshwari, B. Bera, A. K. Das, Y. Park, P. Lorenz, and D. K. Y. Yau, "Public blockchain-envisioned security scheme using post quantum lattice-based aggregate signature for Internet of Drones applications," *IEEE Trans. Veh. Technol.*, vol. 72, no. 8, pp. 10393--10408, 2023. DOI: [10.1109/TVT.2023.3260579](https://doi.org/10.1109/TVT.2023.3260579)

[15] D. Chaudhary, P. Santhi, M. S. P. Durgarao, A. Padmavathi, M. M. Hassan, and B. F. Alkhamees, "Module lattice-based post quantum secure blockchain empowered authentication framework for autonomous truck platooning," *IEEE Access*, vol. 12, pp. 105219--105233, 2024. DOI: [10.1109/ACCESS.2024.3434691](https://doi.org/10.1109/ACCESS.2024.3434691)

[16] A. Castiglione, J. G. Esposito, V. Loia, M. Nappi, C. Pero, and M. Polsinelli, "Integrating post-quantum cryptography and blockchain to secure low-cost IoT devices," *IEEE Trans. Ind. Informat.*, vol. 21, no. 2, pp. 1674--1683, 2025. DOI: [10.1109/TII.2024.3485796](https://doi.org/10.1109/TII.2024.3485796)

[17] Y. Wang and E. S. Ismail, "A review on the advances, applications, and future prospects of post-quantum cryptography in blockchain and IoT," *IEEE Access*, vol. 13, pp. 112962--112977, 2025. DOI: [10.1109/ACCESS.2025.3584473](https://doi.org/10.1109/ACCESS.2025.3584473)

[18] L. Breiman, "Random forests," *Mach. Learn.*, vol. 45, no. 1, pp. 5--32, 2001. DOI: [10.1023/A:1010933404324](https://doi.org/10.1023/A:1010933404324)

[19] J. H. Friedman, "Greedy function approximation: a gradient boosting machine," *Ann. Statist.*, vol. 29, no. 5, pp. 1189--1232, 2001. DOI: [10.1214/aos/1013203451](https://doi.org/10.1214/aos/1013203451)

[20] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation forest," in *Proc. 8th IEEE Int. Conf. Data Mining (ICDM)*, 2008, pp. 413--422. DOI: [10.1109/ICDM.2008.17](https://doi.org/10.1109/ICDM.2008.17)

[21] M. M. Breunig, H.-P. Kriegel, R. T. Ng, and J. Sander, "LOF: identifying density-based local outliers," in *Proc. ACM SIGMOD Int. Conf. Management of Data*, 2000, pp. 93--104. DOI: [10.1145/342009.335388](https://doi.org/10.1145/342009.335388)
