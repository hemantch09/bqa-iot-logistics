# Hash-Anchored Post-Quantum Transport and Dual-Stage Intrusion Response for Transportation and Logistics IoT Networks

**Hemant Narottam Chaudhari**\*

Department of Computer Science and Engineering - AIML, G H Raisoni College of Engineering and Management, Pune, Maharashtra, India

\*Corresponding author. E-mail: [hemantch09@gmail.com](mailto:hemantch09@gmail.com) | ORCID: [https://orcid.org/0009-0007-2176-5503](https://orcid.org/0009-0007-2176-5503)

---

## Highlights

- Native FIPS 203/204 and hybrid X25519+ML-KEM-768 secure live TCP IoT streams.
- Hash-anchored smart contracts cut PQC registration gas by 85.27% to 94.07%.
- Anti-leakage ToN_IoT evaluation spans network, GPS tracker, and fridge data.
- Dual-stage AI catches a held-out MITM flow missed by gradient boosting alone.
- Autonomous PyEVM policy escalates profiles and revokes repeat attackers.

---

## Abstract

Connected freight fleets, refrigerated containers, and warehouse gateways transmit continuous telemetry across networks exposed to classical interception and future quantum decryption. Legacy security relies on RSA or elliptic-curve key agreement backed by centralized certificate authorities, creating single-point revocation risk and vulnerability to harvest-now-decrypt-later attacks. Writing finalized module-lattice public keys directly into smart contracts also incurs severe gas overhead because ML-KEM and ML-DSA keys span 1.18 KB to 2.59 KB each. This paper presents a three-layer crypto-agile security framework for transportation and logistics Internet of Things (IoT) networks. The transport layer performs mutually authenticated key establishment over TCP using native NIST FIPS 203 (ML-KEM-768, ML-KEM-1024), FIPS 204 (ML-DSA-65, ML-DSA-87), and hybrid X25519+ML-KEM-768 profiles bound via HKDF-SHA256 to AES-256-GCM framing with replay rejection. The trust layer deploys a Solidity 0.8.20 contract anchoring `bytes32` SHA-256 key digests with roles, profiles, epochs, strikes, and Merkle roots. The monitoring layer fuses supervised histogram gradient boosting with a normal-only Isolation Forest calibrated to a 5% false-positive rate to drive automated suspension, profile escalation, and revocation. Local experiments on an in-process Ethereum Virtual Machine (PyEVM), loopback TCP, and three public ToN_IoT datasets (329,947 records) validate each layer. ML-KEM-768 finishes key generation in 0.182 ms (844 times faster than RSA-3072). Digest anchoring reduces registration gas by 85.27% to 94.07%. On 63,313 held-out network flows, gradient boosting achieves 0.9985 weighted F1 and 97.76% MITM recall at 2.99 ms latency, while Isolation Forest catches a held-out MITM flow scored at 0.3182 by gradient boosting alone.

**Keywords:** Post-quantum cryptography, Decentralized PKI, Smart contracts, Intrusion detection, Crypto-agility, Logistics IoT

---

## 1. Introduction

Commercial transportation and cold-chain logistics rely on continuous telemetry from vehicle GPS trackers, refrigerated cargo controllers, roadside units, and regional dispatch gateways. Tampering along these links degrades both cargo integrity and operational safety. Altered coordinates misroute freight, falsified temperature logs conceal spoilage, and stolen device keys enable lateral movement into fleet control planes.

Two structural risks complicate long-term security for these deployments. First, Shor's algorithm shows that a large fault-tolerant quantum computer solves integer factorization and discrete logarithms in polynomial time [1]. Vehicles and warehouse gateways commonly operate for ten years or more, so encrypted packets captured today can be stored and decrypted years later once capable quantum hardware arrives. Second, legacy public-key infrastructure concentrates trust inside centralized certificate authorities (CAs), whose compromise or misissuance affects every dependent device until revocation lists propagate [2].

In August 2024, the National Institute of Standards and Technology (NIST) finalized FIPS 203 for key encapsulation (ML-KEM) [3] and FIPS 204 for digital signatures (ML-DSA) [4]. Substituting lattice primitives addresses quantum key recovery, yet integrating them into blockchain-assisted IoT architectures exposes three concrete engineering problems:

1. **On-chain storage inflation:** ML-KEM-768 public keys occupy 1,184 bytes and ML-DSA-65 public keys occupy 1,952 bytes, compared with 32 to 33 bytes for X25519 or compressed P-256 keys. Writing raw post-quantum keys into Ethereum Virtual Machine (EVM) storage slots produces high gas costs during onboarding and rotation.
2. **Unauthenticated or rigid handshakes:** Prototype frameworks frequently evaluate bare KEM encapsulation without binding peer signatures, nonces, or on-chain identity status, leaving sessions open to active man-in-the-middle (MITM) substitution. Fixed algorithm selection also prevents escalating security levels when attack indicators appear, contrary to operational crypto-agility guidance [5], [6].
3. **Unrealistic anomaly evaluation:** Intrusion detection studies in this space often train on synthetic Gaussian vectors, keep testbed IP addresses or timestamps that leak labels, or omit recall on rare classes such as MITM. As Sommer and Paxson noted [7], closed-world accuracy hides practical trade-offs on skewed traffic.

This article designs, implements, and empirically evaluates a three-layer crypto-agile framework tailored to transportation and logistics IoT networks. Every cryptographic operation, smart-contract transaction, socket frame, and classifier score reported here comes from executable code running on public datasets rather than simulation stubs. The paper contributes four verified components:

- **Mutually authenticated agile transport:** A TCP protocol supporting three NIST-aligned profiles (ML-KEM-768 with ML-DSA-65, hybrid X25519+ML-KEM-768 with ML-DSA-65, and ML-KEM-1024 with ML-DSA-87) bound via HKDF-SHA256 to AES-256-GCM frames with monotonic sequence replay protection.
- **Hash-anchored DPKI smart contract:** `LogisticsDPKIRegistry.sol` (Solidity 0.8.20) stores `bytes32` SHA-256 key digests, roles, active cryptographic profiles, epochs, strike counters, and batch Merkle roots. We benchmark gas savings directly against a raw-key baseline contract on PyEVM and verify six negative state-machine guard tests.
- **Anti-leakage multi-dataset AI evaluation:** We evaluate supervised and unsupervised detectors on three public ToN_IoT datasets [8] covering network flows (211,043 rows), fleet GPS trackers (58,960 rows), and cold-chain refrigerators (59,944 rows), reporting per-attack recall, ROC-AUC, false-positive rate (FPR), and single-sample latency after dropping identifiers and timestamps.
- **Dual-stage threat-driven escalation:** We combine histogram gradient boosting with a normal-only Isolation Forest inside an automated policy controller that performs on-chain suspension, profile escalation, key rotation, and strike-based revocation over live TCP and PyEVM channels.

The remainder of this paper separates design specifications from locally measured results and states deployment constraints explicitly. Section 2 reviews related work. Section 3 details the threat model, protocol, contract state machine, and detection loop. Section 4 describes the testbed and datasets. Section 5 reports measured results. Section 6 discusses limitations and threats to validity. Section 7 concludes.

---

## 2. Background and Related Work

### 2.1 Post-Quantum Standards and Crypto-Agility

NIST FIPS 203 derives ML-KEM from CRYSTALS-Kyber [9], basing chosen-ciphertext security on the Module Learning With Errors (MLWE) problem over polynomial rings. NIST FIPS 204 derives ML-DSA from CRYSTALS-Dilithium [10], relying on Module-LWE and Module Short Integer Solution assumptions. Both standards specify three parameter tiers, with ML-KEM-768 and ML-DSA-65 targeting NIST Category 3 and ML-KEM-1024 and ML-DSA-87 targeting Category 5.

Transitioning to lattice primitives introduces operational risk if an implementation flaw or future cryptanalytic result weakens a single algorithm. Hybrid key exchange pairs a classical share such as X25519 with an ML-KEM share so session confidentiality holds unless both break. Ott and Peikert [5] argued that crypto-agility requires operational replacement workflows beyond algorithm identifiers, while Paul and Niethammer [6] examined agility needs for long-lived industrial automation systems. Zero-trust architectures similarly mandate continuous verification instead of implicit network trust [11].

### 2.2 Blockchain-Based Public Key Infrastructure

Early blockchain PKI proposals aimed to deter rogue CA issuance through public logs and automated incentives. Matsumoto and Reischuk introduced IKP [12] to report misbehavior and impose financial penalties on CAs. Axon and Goldsmith proposed PB-PKI [2] to preserve entity privacy while anchoring certificate integrity on a ledger. Yakubov et al. [13] built an Ethereum-based framework for X.509 certificate issuance and revocation management. Although effective against single-CA fragility, those designs targeted classical keys of tens or hundreds of bytes rather than multi-kilobyte lattice keys.

### 2.3 Post-Quantum Blockchain in IoT and Transportation

Recent work combines lattice cryptography with distributed ledgers for mobile and industrial deployments. Bagchi et al. [14] proposed a Ring-LWE aggregate signature scheme anchored on a public blockchain for Internet of Drones authentication. Chaudhary et al. [15] introduced a module-lattice post-quantum authentication framework supported by blockchain for autonomous truck platooning. Castiglione et al. [16] evaluated post-quantum signatures and blockchain validation on low-cost IoT hardware. Wang and Ismail [17] surveyed post-quantum blockchain and IoT integration, identifying public-key size inflation, ledger throughput, and system complexity as persistent obstacles.

Two gaps remain in this body of work. First, authentication and on-chain identity management rarely connect directly to real-time network intrusion detection, leaving compromised but cryptographically valid devices active until manual revocation. Second, adaptive switching across standard, hybrid, and higher-category post-quantum profiles driven by measured flow anomalies has seen little empirical testing on public IoT datasets.

### 2.4 Data-Driven Intrusion Detection for IoT

Public datasets support reproducible evaluation of network defenders. The ToN_IoT collection by Alsaedi et al. [8] provides device telemetry, operating-system logs, and Zeek network flows spanning normal operation and nine attack families: backdoor, DDoS, DoS, injection, MITM, password attacks, ransomware, scanning, and XSS.

Tree ensembles perform well on tabular network records. Random Forests [18] reduce variance through bagged randomized splits, while gradient boosting machines [19] construct sequential additive trees that run fast with histogram binning. Unsupervised detectors avoid reliance on labeled attack data. Isolation Forest [20] isolates anomalies through random axis-aligned partitions, and Local Outlier Factor (LOF) [21] measures local neighborhood density ratios. In skewed multi-attack traffic, however, unsupervised detectors confront a sharp trade-off between zero-day recall and false-positive rate, which Section 5 quantifies directly.

---

## 3. System Architecture and Design

Fig. 1 presents the three-layer architecture. Layer 1 establishes quantum-resistant, mutually authenticated sessions between field endpoints (vehicle GPS trackers, cold-chain reefers, warehouse gateways) and regional fleet control centers. Layer 2 maintains an immutable, hash-anchored Decentralized PKI (DPKI) registry and telemetry audit ledger on an EVM-compatible smart contract. Layer 3 extracts behavioral features from network flows and sensor streams, evaluates them with a dual-stage hybrid detector, and executes automated smart-contract transitions under a deterministic strike policy.

![Fig. 1. Three-layer crypto-agile architecture for transportation and logistics IoT networks.](../results/figures/fig0_architecture.png)

### 3.1 Threat Model and Assumptions

The threat model combines an active classical network adversary with a future quantum adversary. On the wire, the adversary can eavesdrop on, delay, replay, reorder, inject, or tamper with traffic between endpoints and gateways. The adversary may archive ciphertexts for offline decryption using Shor's algorithm [1] and attempt active key substitution during session setup.

AES-256-GCM and SHA-256 are assumed secure against Grover-speedup search at 256-bit parameters. The smart-contract `admin` and `aiMonitorAddress` private keys are assumed to reside inside protected control-plane hosts, since compromise of the monitor key would allow unauthorized suspension calls. Physical side-channel extraction on embedded sensors and Byzantine collusion among blockchain validators fall outside the scope of this local prototype.

### 3.2 Layer 1: Agile Post-Quantum Authenticated Transport

To allow runtime profile switching without altering packet framing, Layer 1 defines three cryptographic profiles mirrored across Python (`CryptoProfile`) and Solidity:

- **Profile 0 (`STANDARD_CAT3`):** ML-KEM-768 (1,184 B public key, 1,088 B ciphertext) with ML-DSA-65 (1,952 B public key, 3,309 B signature).
- **Profile 1 (`HYBRID_PQ_CAT3`):** Hybrid KEM concatenating X25519 (32 B) and ML-KEM-768 (1,184 B) shares (1,216 B public key), paired with ML-DSA-65. The combined shared secret binds classical and lattice outputs with the full ciphertext:

  $$K_{\mathrm{hyb}} = \mathrm{SHA\text{-}256}(ss_{\mathrm{X25519}} \,\|\, ss_{\mathrm{ML\text{-}KEM}} \,\|\, ct_{\mathrm{X25519}} \,\|\, ct_{\mathrm{ML\text{-}KEM}})$$

- **Profile 2 (`HIGH_ASSURANCE_CAT5`):** ML-KEM-1024 (1,568 B public key, 1,568 B ciphertext) with ML-DSA-87 (2,592 B public key, 4,627 B signature).

Session setup performs mutual authentication instead of unauthenticated KEM exchange. Given client nonce $n_c$, server nonce $n_s$, profile $p$, and active ledger epoch $e$:

1. The server forms a canonical payload $M_s = (id_s, addr_s, p, e, n_c, n_s, pk^{\mathrm{kem}}_s, pk^{\mathrm{sig}}_s)$ and signs it with its ML-DSA private key: $\sigma_s = \mathrm{Sign}(sk^{\mathrm{sig}}_s, M_s)$.
2. Before checking $\sigma_s$, the client calls `verifyKeyHashes(addr_s, H(pk_s^kem), H(pk_s^sig))` on Layer 2, where $H(\cdot)$ is SHA-256. Any mismatch or non-`Active` status aborts the handshake.
3. After on-chain verification and $\mathrm{Verify}(pk^{\mathrm{sig}}_s, M_s, \sigma_s)$ pass, the client encapsulates $(ct, ss) \leftarrow \mathrm{Encap}_p(pk^{\mathrm{kem}}_s)$ and computes the transcript digest:

   $$T = H(M_s \,\|\, \sigma_s \,\|\, ct \,\|\, addr_c)$$

4. The client signs $T$ ($\sigma_c = \mathrm{Sign}(sk^{\mathrm{sig}}_c, T)$) and returns `ClientFinish`. The server verifies the client's on-chain key hashes, checks $\sigma_c$, and decapsulates $ss = \mathrm{Decap}_p(sk^{\mathrm{kem}}_s, ct)$.
5. Both endpoints derive 72 bytes of directional AES-256-GCM keys and 4-byte IV prefixes ($k_{c \to s} \,\|\, k_{s \to c} \,\|\, iv_{c \to s} \,\|\, iv_{s \to c}$) via HKDF-SHA256 using $T$ as salt and domain string `BQA-IoT-Logistics-v2|p|e` as info.

Each TCP record prepends a 16-byte header holding a monotonic 64-bit sequence number $seq$, epoch $e$, and profile $p$. The 12-byte GCM nonce concatenates the 4-byte directional prefix with $seq$, and `e|p|seq` serves as Additional Authenticated Data (AAD). Receivers require exact sequence equality ($seq = seq_{\mathrm{expected}}$), rejecting replayed, reordered, or cross-epoch frames before decryption.

### 3.3 Layer 2: Hash-Anchored Crypto-Agile DPKI Contract

Storing raw ML-KEM and ML-DSA keys in Solidity `bytes` mappings consumes dozens of 32-byte `SSTORE` slots per write. `LogisticsDPKIRegistry.sol` instead stores two fixed `bytes32` SHA-256 digests (`kemKeyHash` and `sigKeyHash`) alongside `NodeRole`, `NodeStatus`, `CryptoProfile`, `epoch`, `lastUpdated`, and `threatCount`. Full public keys travel off-chain during handshakes (or reside in an auxiliary content-addressed directory) while remaining bound to the ledger through their hashes.

Devices follow a four-state machine (`Unregistered`, `Active`, `Suspended`, `Revoked`) with strict preconditions:

- `registerNode(kemHash, sigHash, role, profile)` requires `Unregistered` status and non-zero digests, initializes `epoch = 1` and `threatCount = 0`, and sets `Active`.
- `updatePQCKey(newKemHash, newSigHash, newProfile)` allows routine rotation solely by the `Active` node owner.
- `flagAnomalyAndSuspend(node, severity, reason)` requires `onlyAIMonitor` on an `Active` node and increments `threatCount`. If `threatCount >= maxStrikes`, it sets `Revoked` directly. Otherwise it sets `Suspended`.
- `rekeyAndReactivateNode(node, newKemHash, newSigHash, escalatedProfile)` requires `onlyAIMonitor` and `Suspended` status strictly, blocking reactivation of `Unregistered`, `Active`, or `Revoked` entries. It updates digests, applies the escalated profile, increments `epoch`, and restores `Active`.
- `revokeNode(node, reason)` permits `admin` or `aiMonitorAddress` to revoke an `Active` or `Suspended` node permanently.

For chain-of-custody auditing, `recordAuditDigest(batchId, merkleRoot, batchSize)` records the binary SHA-256 Merkle root over encrypted telemetry frames. Any auditor can later prove inclusion of an individual reading without disclosing sibling payloads or writing full records on-chain.

### 3.4 Layer 3: Dual-Stage Detection and Policy Controller

For an encoded flow vector $x \in \mathbb{R}^d$, Layer 3 runs two complementary detectors:

1. **Stage A (Supervised):** `HistGradientBoostingClassifier` outputs attack probability $p_{\mathrm{sup}}(x) \in [0, 1]$ trained on labeled attacks for high precision and low latency on known patterns.
2. **Stage B (Unsupervised):** `IsolationForest` trained strictly on normal records (`label == 0`) yields $s_{\mathrm{iso}}(x) = -\text{score\_samples}(x)$, calibrated at the $(1 - \alpha)$ quantile $\tau_{\mathrm{iso}}$ of benign training scores ($\alpha = 0.05$).

Defining $a_{\mathrm{iso}} = \mathbb{1}[s_{\mathrm{iso}}(x) \ge \tau_{\mathrm{iso}}]$, the fused risk score is:

$$r(x) = \max\!\left(p_{\mathrm{sup}}(x),\; \beta \cdot a_{\mathrm{iso}}\right)$$

with $\beta = 0.85$ placed above critical threshold $\theta_{\mathrm{crit}} = 0.70$. Algorithm 1 details the response loop.

**Algorithm 1: Autonomous Threat-Driven Crypto-Agility Loop**  
**Input:** Flow vector $x$, node address $u$, current profile $p$, ledger client $\mathcal{L}$, max strikes $M$  
**Output:** Policy action and updated session state  
1. Compute $p_{\mathrm{sup}} \leftarrow \mathrm{HGB}(x)$ and $s_{\mathrm{iso}} \leftarrow -\mathrm{IForest}(x)$.  
2. Set $a_{\mathrm{iso}} \leftarrow (s_{\mathrm{iso}} \ge \tau_{\mathrm{iso}})$ and $r \leftarrow \max(p_{\mathrm{sup}}, 0.85 \cdot a_{\mathrm{iso}})$.  
3. Read $(status, threatCount) \leftarrow \mathcal{L}.\mathrm{nodes}(u)$.  
4. **if** $r < \theta_{\mathrm{susp}}$ **then** return `ALLOW` (keep active epoch).  
5. **else if** $\theta_{\mathrm{susp}} \le r < \theta_{\mathrm{crit}}$ **then** rotate keys via $\mathcal{L}.\mathrm{updatePQCKey}$ and return `ROUTINE_REKEY`.  
6. **else if** $threatCount + 1 \ge M$ **then** execute $\mathcal{L}.\mathrm{flagAnomalyAndSuspend}(u)$ (auto-revokes), close socket, and return `PERMANENT_REVOKE`.  
7. **else** execute $\mathcal{L}.\mathrm{flagAnomalyAndSuspend}(u)$, set $p' = \min(p + 1, 2)$, generate ML-KEM and ML-DSA keys under $p'$, call $\mathcal{L}.\mathrm{rekeyAndReactivateNode}(u, H(pk'^{\mathrm{kem}}), H(pk'^{\mathrm{sig}}), p')$, run a fresh authenticated TCP handshake, and return `SUSPEND_AND_ESCALATE`.

---

## 4. Experimental Methodology and Datasets

### 4.1 Testbed Configuration

All runs executed on a Windows 11 host (`10.0.22631`) with an AMD Ryzen 5 5625U processor and 7.4 GB RAM. Software versions were Python 3.13, `cryptography 50.0.0` (OpenSSL/Rust native backend providing FIPS 203 and FIPS 204), `scikit-learn 1.9.0`, `web3 7.16.0`, `eth-tester` with `PyEVMBackend`, and `solc 0.8.20` (`optimize=true`, `runs=200`). Native OpenSSL/Rust bindings avoid uncompiled `liboqs` build errors and execute constant-time compiled code with no random-byte fallback.

### 4.2 Public Datasets and Anti-Leakage Preprocessing

Table 1 lists the three public UNSW Canberra ToN_IoT files evaluated [8]. SHA-256 checksums and source URLs appear in `data/DATASET_CARD.md`.

**Table 1: Public ToN_IoT Datasets Evaluated**

| Dataset File | Domain Role | Total Rows | Normal | Attack Rows | Attack Classes |
|---|---|---:|---:|---:|---|
| `train_test_network.csv` | Network flow IDS | 211,043 | 50,000 | 161,043 | backdoor, ddos, dos, injection, mitm (1,043), password, ransomware, scanning, xss |
| `Train_Test_IoT_GPS_Tracker.csv` | Fleet vehicle GPS telemetry | 58,960 | 35,000 | 23,960 | backdoor, ddos, injection, password, ransomware, scanning, xss |
| `Train_Test_IoT_Fridge.csv` | Cold-chain cargo refrigeration | 59,944 | 35,000 | 24,944 | backdoor, ddos, injection, password, ransomware, xss |

Strict anti-leakage controls were applied before splitting:

- **Network flows:** Lab identifiers (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `dns_query`, `ssl_subject`, `ssl_issuer`, `ssl_cipher`, `http_uri`, `http_user_agent`, `http_orig_mime_types`, `http_resp_mime_types`, `weird_name`, `weird_addl`) were dropped. Ten behavioral flow features (`total_bytes`, `total_pkts`, `byte_ratio`, `pkt_ratio`, `bytes_per_pkt`, `pkts_per_sec`, `bytes_per_sec`, `src_avg_pkt_size`, `dst_avg_pkt_size`, `missed_byte_ratio`) were engineered, log-transformed via $\log(1 + x)$, and scaled with `RobustScaler` fit strictly on training data. Six categorical fields were one-hot encoded (`max_categories=12`), yielding 66 features.
- **IoT device telemetry:** Raw timestamps (`ts`, `date`, `time`) were removed to prevent time-window memorization. Inspection of `Train_Test_IoT_GPS_Tracker.csv` revealed simulated coordinates exceeding $\pm 90^{\circ}$ latitude (such as `latitude = 116.52`). Planar step deltas ($\Delta lat$, $\Delta lon$, step magnitude, implied step speed, clipped inter-arrival time, and 5-sample rolling dispersion) were therefore extracted instead of assuming WGS84 Haversine geometry. Cold-chain refrigeration features comprised temperature delta, absolute delta, condition flag, clipped inter-arrival time, and 5-sample rolling mean and standard deviation.

Stratified 70/30 splits (`random_state=42`) preserved 313 held-out `mitm` flows in the 63,313-row network test set. Unsupervised detectors (`IsolationForest` and `LocalOutlierFactor` with `novelty=True`) saw benign training rows exclusively.

### 4.3 Benchmark Protocols

Key-exchange benchmarks executed warm-ups plus 200 timed trials (25 for RSA-3072). Signatures ran 150 trials per ML-DSA tier and 200 for ECDSA-P256. Authenticated handshakes ran 50 trials per profile. AES-256-GCM ran 500 trials per payload size (128 B, 512 B, and 4 KB). Both `LogisticsDPKIRegistry.sol` and the raw-key baseline `LegacyRawKeyRegistry.sol` were compiled with `solc 0.8.20` on fresh PyEVM chains, recording exact `gasUsed`, transaction hashes, block numbers, and wall-clock latency alongside six negative guard tests. The live pipeline registered `FLEET-CENTER` and `TRUCK-042`, exchanged real ToN_IoT GPS frames over loopback TCP (`127.0.0.1`), tested frame replay and rogue-key MITM injection, and evaluated four held-out network flow records (`normal`, `mitm`, `ddos`, `injection`).

---

## 5. Experimental Results and Analysis

### 5.1 Layer 1: Cryptographic Primitives, Handshakes, and Framing

Table 2 and Fig. 2 compare classical key exchange against NIST FIPS 203 and hybrid profiles. ML-KEM-768 generates keys in 0.182 ms (844 times faster than RSA-3072 at 153.569 ms) and decapsulates in 0.063 ms (36.4 times faster than RSA-3072 at 2.288 ms), remaining close to ECDH-P256 (0.057 ms). Adding X25519 in `Hybrid X25519+ML-KEM-768` adds 32 bytes to public keys and ciphertexts while raising decapsulation time to 0.099 ms.

**Table 2: Key Exchange Latency (ms, Mean ± SD) and Artifact Sizes (Bytes)**

| Algorithm | KeyGen (ms) | Encap / Enc (ms) | Decap / Dec (ms) | PK Size (B) | CT Size (B) | Trials |
|---|---:|---:|---:|---:|---:|---:|
| RSA-3072 (OAEP-SHA256) | 153.569 ± 54.142 | 0.116 ± 0.010 | 2.288 ± 0.053 | 422 | 384 | 25 |
| ECDH-P256 | 0.019 ± 0.003 | 0.074 ± 0.006 | 0.057 ± 0.003 | 33 | 33 | 200 |
| X25519 | 0.033 ± 0.001 | 0.063 ± 0.001 | 0.033 ± 0.001 | 32 | 32 | 200 |
| ML-KEM-768 (FIPS 203) | 0.182 ± 0.030 | 0.061 ± 0.012 | 0.063 ± 0.010 | 1,184 | 1,088 | 200 |
| Hybrid X25519+ML-KEM-768 | 0.221 ± 0.013 | 0.136 ± 0.008 | 0.099 ± 0.005 | 1,216 | 1,120 | 200 |
| ML-KEM-1024 (FIPS 203) | 0.251 ± 0.016 | 0.084 ± 0.005 | 0.083 ± 0.005 | 1,568 | 1,568 | 200 |

![Fig. 2. Mean key-exchange latency (log scale) comparing classical, NIST FIPS 203, and hybrid PQ schemes.](../results/figures/fig1_pqc_kem_latency.png)

Table 3 shows signature timings. Rejection sampling causes wider variance in ML-DSA signing (0.947 ± 0.588 ms for ML-DSA-65 and 1.126 ± 0.714 ms for ML-DSA-87) than ECDSA-P256 (0.036 ms), yet verification stays under 0.30 ms across every tier. Artifact sizes remain much larger than ECDSA (1,952 B public key and 3,309 B signature for ML-DSA-65 versus 33 B and 71 B).

**Table 3: Digital Signature Latency (ms, Mean ± SD) and Artifact Sizes (Bytes)**

| Algorithm | KeyGen (ms) | Sign (ms) | Verify (ms) | PK Size (B) | Sig Size (B) | Trials |
|---|---:|---:|---:|---:|---:|---:|
| ECDSA-P256 | 0.020 ± 0.003 | 0.036 ± 0.004 | 0.071 ± 0.007 | 33 | 71 | 200 |
| ML-DSA-44 (FIPS 204) | 0.107 ± 0.004 | 0.563 ± 0.366 | 0.112 ± 0.003 | 1,312 | 2,420 | 150 |
| ML-DSA-65 (FIPS 204) | 0.188 ± 0.046 | 0.947 ± 0.588 | 0.179 ± 0.019 | 1,952 | 3,309 | 150 |
| ML-DSA-87 (FIPS 204) | 0.278 ± 0.045 | 1.126 ± 0.714 | 0.289 ± 0.042 | 2,592 | 4,627 | 150 |

Full mutually authenticated handshakes finish in **2.524 ± 0.948 ms** for `STANDARD_CAT3` (26,162 B JSON wire size), **3.246 ± 1.367 ms** for `HYBRID_PQ_CAT3` (26,290 B), and **3.344 ± 0.857 ms** for `HIGH_ASSURANCE_CAT5` (35,722 B). Hex-encoded JSON roughly doubles raw binary byte counts, so constrained cellular links should apply CBOR or binary TLS framing in deployment. AES-256-GCM symmetric encryption adds minimal cost: 128 B GPS frames encrypt in **0.00163 ms** (627.0 Mbps), 512 B manifests in **0.00154 ms** (2,657.0 Mbps), and 4 KB batches in **0.00243 ms** (13,483.7 Mbps).

### 5.2 Layer 2: Real EVM Gas Costs and State-Machine Verification

Table 4 and Fig. 3 contrast `LegacyRawKeyRegistry.sol` with hash-anchored `LogisticsDPKIRegistry.sol`. Storing raw ML-KEM-768 keys (1,184 B) consumes 945,740 gas on registration, while combined raw ML-KEM-768 and ML-DSA-65 keys (3,136 B) consume 2,351,215 gas. Anchoring both SHA-256 digests (`bytes32`) lowers registration to **139,347 gas**, saving **85.27%** versus raw ML-KEM-768 and **94.07%** versus combined keys. Routine updates drop by **92.18%** (50,614 vs. 647,573 gas), and emergency rekeying drops by **88.78%** (58,878 vs. 524,650 gas).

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

![Fig. 3. Real PyEVM gas consumption comparing raw on-chain PQC keys against SHA-256 digest anchoring.](../results/figures/fig2_evm_gas_comparison.png)

Higher one-time deployment gas (1,251,608 vs. 663,074) reflects added strike counters, profile enums, revocation logic, and audit anchoring, and is recovered after a single device registers combined raw keys. All six negative guard tests reverted on PyEVM: unauthorized `flagAnomalyAndSuspend`, duplicate registration, zero-hash registration, and reactivation targeting `Unregistered`, `Active`, or `Revoked` nodes.

### 5.3 Layer 3: Public ToN_IoT Intrusion Detection Evaluation

Table 5 reports binary metrics on the 63,313-row held-out ToN_IoT network split. Supervised `HistGradientBoosting` achieves **0.9985 accuracy**, **0.9985 weighted F1**, **0.9979 macro F1**, **0.9999 ROC-AUC**, **0.41% FPR**, and **97.76% MITM recall** at **2.99 ms** mean latency (9.5 times faster than `RandomForest`).

**Table 5: ToN_IoT Network Flow IDS Performance (63,313 Held-Out Flows, 66 Features)**

| Model | Paradigm | Accuracy | Precision | Recall | Weighted F1 | Macro F1 | ROC-AUC | FPR | MITM Recall | Latency (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| IsolationForest | Unsupervised | 0.4444 | 0.9470 | 0.2880 | 0.4430 | 0.4444 | 0.9148 | 0.0519 | 54.95% | 13.14 |
| LocalOutlierFactor* | Unsupervised | 0.7321 | 0.9764 | 0.6664 | 0.7526 | 0.7078 | 0.9034 | 0.0527 | 19.17% | 1.32 |
| RandomForest | Supervised | 0.9982 | 0.9985 | 0.9992 | 0.9982 | 0.9976 | 0.9999 | 0.0047 | 97.12% | 28.27 |
| HistGradientBoosting | Supervised | 0.9985 | 0.9987 | 0.9993 | 0.9985 | 0.9979 | 0.9999 | 0.0041 | 97.76% | 2.99 |

*\*Evaluated on a 15,313-flow stratified subset retaining all 313 held-out `mitm` flows.*

The unsupervised results highlight a practical caveat. Despite high ROC-AUC (0.9148) and precision (0.9470), `IsolationForest` achieves only 28.80% overall recall at 5% FPR. As Fig. 4 shows, it detects 93.92% of `injection`, 74.77% of `password`, and 54.95% of `mitm` flows zero-day, while missing nearly all `backdoor` (0.63%), `dos` (0.85%), `ransomware` (0.38%), and `scanning` (0.23%). `LocalOutlierFactor` reverses that pattern, catching 100.00% of `ransomware`, 99.64% of `backdoor`, 97.13% of `dos`, and 92.14% of `scanning`, while missing `injection` (3.91%) and `mitm` (19.17%). Pairing supervised boosting with an unsupervised branch therefore balances precision, speed, and novel-threat coverage.

![Fig. 4. ROC curves and per-attack detection rates on held-out ToN_IoT network flows.](../results/figures/fig3_ai_network_roc_and_attacks.png)

In Fig. 5, engineered `pkt_ratio` (0.106) ranks highest by Gini importance, followed by `proto_udp` (0.077), `proto_tcp` (0.073), `pkts_per_sec` (0.067), `src_ip_bytes` (0.066), `total_pkts` (0.065), and `src_avg_pkt_size` (0.049), confirming that behavioral traffic ratios drive classification after dropping identifiers.

![Fig. 5. Top-10 behavioral network features ranked by RandomForest Gini importance.](../results/figures/fig6_rf_feature_importances.png)

Table 6 and Fig. 6 evaluate device telemetry. Fleet GPS tracker rows (17,688 test samples) reach 0.9992 weighted F1 with `HistGradientBoosting` (0.07% FPR, 2.32 ms) and 0.9061 with `IsolationForest`. Cold-chain refrigeration data (17,984 test samples) drops to 0.8408 and 0.7191 respectively because a single temperature reading conveys far less attack signal than multi-field network headers, showing why cold-chain gateways need network flow monitoring alongside cargo sensors.

**Table 6: ToN_IoT Device Telemetry Evaluation (GPS Tracker and Cold-Chain Fridge)**

| Dataset (Test Rows) | Model | Accuracy | Weighted F1 | ROC-AUC | FPR | Latency (ms) |
|---|---|---:|---:|---:|---:|---:|
| GPS Tracker (17,688) | IsolationForest (Unsup.) | 0.9068 | 0.9061 | 0.9772 | 0.0506 | 13.92 |
| GPS Tracker (17,688) | RandomForest (Sup.) | 0.9985 | 0.9985 | 1.0000 | 0.0010 | 28.33 |
| GPS Tracker (17,688) | HistGradientBoosting (Sup.) | 0.9992 | 0.9992 | 1.0000 | 0.0007 | 2.32 |
| Cold-Chain Fridge (17,984) | IsolationForest (Unsup.) | 0.7409 | 0.7191 | 0.8087 | 0.0519 | 18.30 |
| Cold-Chain Fridge (17,984) | RandomForest (Sup.) | 0.8451 | 0.8406 | 0.8298 | 0.0457 | 28.52 |
| Cold-Chain Fridge (17,984) | HistGradientBoosting (Sup.) | 0.8454 | 0.8408 | 0.8315 | 0.0454 | 0.98 |

![Fig. 6. Weighted F1-score comparison across three public ToN_IoT transportation and logistics datasets.](../results/figures/fig4_ai_multidataset_f1.png)

### 5.4 Live End-to-End Integration and Self-Healing Breakdown

Running `main_pipeline.py` exercised all three layers concurrently on PyEVM and loopback TCP:

- **Onboarding and checks:** `LogisticsDPKIRegistry` deployed at `0xF2E246BB76DF876Cef8b38ae84130F4F55De395b` (1,251,608 gas, 42.75 ms). `FLEET-CENTER` (139,371 gas) and `TRUCK-042` (139,359 gas) registered under `STANDARD_CAT3`. The Epoch 1 mutual TCP handshake finished in 14.42 ms and delivered five real ToN_IoT GPS frames encrypted with AES-256-GCM. Frame replay was rejected (`replay_rejected=True`), a 5-frame Merkle root was anchored (160,037 gas, 48.12 ms), and a rogue unanchored MITM key handshake aborted on-chain (`mitm_rogue_key_rejected=True`).
- **Held-out escalation sequence:**
  1. `normal`: $p_{\mathrm{sup}} = 0.00003$, $s_{\mathrm{iso}} = 0.4746$ (below $\tau_{\mathrm{iso}} = 0.5545$) returned `ALLOW`. Cold first-call thread-pool initialization took 1,385.05 ms, while steady-state dual inference ran in 19.86 to 22.02 ms.
  2. `mitm`: Supervised boosting alone gave $p_{\mathrm{sup}} = 0.3182$ (below $\theta_{\mathrm{susp}} = 0.40$), missing this minority flow. The unsupervised branch returned $s_{\mathrm{iso}} = 0.5980 > 0.5545$, firing `SUSPEND_AND_ESCALATE [IForest-ZeroDay]`. Suspension (63,120 gas, 72.00 ms), `HYBRID_PQ_CAT3` key generation (0.89 ms), reactivation to Epoch 2 (58,878 gas, 59.84 ms), and TCP re-handshake (9.00 ms) finished in **163.25 ms** total.
  3. `ddos`: Both stages triggered ($p_{\mathrm{sup}} = 0.9869$, $s_{\mathrm{iso}} = 0.5931$), escalating `HYBRID_PQ_CAT3` to `HIGH_ASSURANCE_CAT5` (Epoch 3). Suspension (46,044 gas, 70.75 ms), key generation (0.77 ms), reactivation (58,878 gas, 81.68 ms), and TCP re-handshake (11.84 ms) totaled **184.89 ms**.
  4. `injection` (strike 3): Both stages triggered ($p_{\mathrm{sup}} = 0.9983$, $s_{\mathrm{iso}} = 0.5933$). Reaching `maxStrikes = 3` invoked `PERMANENT_REVOKE` (45,054 gas, 76.69 ms), moving `TRUCK-042` to `REVOKED` and blocking reconnect (`reconnect_blocked=True`).

Fig. 7 shows that on-chain transactions account for roughly 80% of local self-healing elapsed time, whereas post-quantum key generation contributes less than 1 ms.

![Fig. 7. Real measured end-to-end self-healing latency breakdown on loopback TCP and PyEVM.](../results/figures/fig5_self_healing_breakdown.png)

---

## 6. Discussion, Limitations, and Threats to Validity

Five boundaries distinguish these local findings from production logistics deployments:

1. **Consensus latency:** Self-healing latencies (163 to 185 ms) reflect an in-process PyEVM chain without network gossip or consensus delay. Public Layer 1 blockchains introduce multi-second finality, so operational fleets should pair immediate off-chain socket suspension with asynchronous settlement on a permissioned IBFT/Raft ledger or low-latency Layer 2 rollup.
2. **Embedded hardware profiling:** All timings come from a desktop AMD Ryzen 5 CPU rather than ARM Cortex-M4 or ESP32-class trackers. Prior embedded work confirms lattice primitives run on microcontrollers [16], yet ML-DSA-87 signing variance, stack RAM usage, and energy per handshake still require target-hardware measurements.
3. **Wire serialization overhead:** Hex-encoded JSON inflates handshakes to 26.2 KB to 35.7 KB. Over narrowband cellular IoT (NB-IoT) or LoRaWAN links, compact binary CBOR or TLS 1.3 record encoding is necessary to reduce fragmentation.
4. **Dataset realism and coordinate artifacts:** ToN_IoT comes from a controlled cyber range whose distributions differ from live highway corridors [7], and `Train_Test_IoT_GPS_Tracker.csv` includes synthetic coordinates beyond $\pm 90^{\circ}$. Stratified accuracy above 99.8% can drop under temporal drift or unseen attacks, so leave-one-attack-out validation on real fleet traces remains open work.
5. **False-positive aggregation:** An unsupervised OR-gate calibrated at 5% FPR detects minority zero-day flows such as the held-out `mitm` sample, yet high-rate streams require sliding-window aggregation ($k$ alerts inside $W$ seconds) before writing suspension transactions on-chain.

---

## 7. Conclusion and Future Work

This article presented and evaluated a three-layer crypto-agile security framework for transportation and logistics IoT networks combining standardized post-quantum cryptography, hash-anchored smart-contract PKI, and dual-stage intrusion detection. Native FIPS 203 and FIPS 204 primitives support rapid re-keying, with ML-KEM-768 completing key generation 844 times faster and decapsulation 36.4 times faster than RSA-3072. Anchoring `bytes32` SHA-256 key digests cuts EVM registration gas by 85.27% to 94.07% while enforcing strict state-machine guards and telemetry Merkle auditing. Evaluation across 329,947 public ToN_IoT records confirms strong supervised accuracy on network flows (0.9985 weighted F1) and GPS trackers (0.9992 weighted F1), documents the lower separability of single-sensor cold-chain telemetry (0.8408 weighted F1), and demonstrates experimentally that pairing gradient boosting with a normal-only Isolation Forest captures a minority MITM flow missed by supervised scoring alone.

Future work will adopt binary CBOR framing on ARM Cortex-M and RISC-V trackers, deploy the registry across a multi-node Hyperledger Besu or zk-rollup testbed with sliding-window alarm aggregation, and integrate zero-knowledge proofs for privacy-preserving anomaly attestation.

---

## CRediT Authorship Contribution Statement

**Hemant Narottam Chaudhari:** Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Writing - original draft, Writing - review and editing, Visualization.

## Declaration of Competing Interest

The author declares that there are no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper.

## Funding

This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

## Declaration of Generative AI and AI-Assisted Technologies in the Manuscript Preparation Process

During the preparation of this work, the author used an AI coding and writing assistant to refactor experimental Python/Solidity scripts, audit benchmark consistency, format tables and LaTeX/DOCX layouts, and improve prose clarity. After using this tool, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.

## Data Availability

Public ToN_IoT datasets are available from the UNSW Canberra Cyber Range Lab ([https://research.unsw.edu.au/projects/toniot-datasets](https://research.unsw.edu.au/projects/toniot-datasets)) and mirrored sources documented with SHA-256 checksums in `data/DATASET_CARD.md`. All Solidity contracts, Python source modules, dataset download scripts, JSON benchmark outputs, and plotting scripts are publicly available at [https://github.com/hemantch09/bqa-iot-logistics](https://github.com/hemantch09/bqa-iot-logistics) (`run_all.py`).

## Acknowledgments

The author thanks the Department of Computer Science and Engineering - AIML, G H Raisoni College of Engineering and Management, Pune, Maharashtra, India, for institutional support, and the UNSW Canberra Cyber Range Lab for publicly releasing the ToN_IoT datasets.

---

## References

[1] P.W. Shor, Algorithms for quantum computation: discrete logarithms and factoring, in: Proc. 35th Annu. Symp. Found. Comput. Sci. (FOCS), 1994, pp. 124--134. [https://doi.org/10.1109/SFCS.1994.365700](https://doi.org/10.1109/SFCS.1994.365700)

[2] L. Axon, M. Goldsmith, PB-PKI: A privacy-aware blockchain-based PKI, in: Proc. 14th Int. Joint Conf. e-Business and Telecommunications (ICETE), Vol. 4: SECRYPT, 2017, pp. 311--318. [https://doi.org/10.5220/0006419203110318](https://doi.org/10.5220/0006419203110318)

[3] National Institute of Standards and Technology, Module-Lattice-Based Key-Encapsulation Mechanism Standard, FIPS PUB 203, U.S. Department of Commerce, Aug. 2024. [https://doi.org/10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)

[4] National Institute of Standards and Technology, Module-Lattice-Based Digital Signature Standard, FIPS PUB 204, U.S. Department of Commerce, Aug. 2024. [https://doi.org/10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204)

[5] D. Ott, C. Peikert, Identifying research challenges in post quantum cryptography migration and cryptographic agility, Computing Community Consortium Workshop Report, arXiv:1909.07353, 2019. [https://arxiv.org/abs/1909.07353](https://arxiv.org/abs/1909.07353)

[6] S. Paul, M. Niethammer, On the importance of cryptographic agility for industrial automation, at - Automatisierungstechnik 67 (5) (2019) 402--416. [https://doi.org/10.1515/auto-2019-0019](https://doi.org/10.1515/auto-2019-0019)

[7] R. Sommer, V. Paxson, Outside the closed world: on using machine learning for network intrusion detection, in: Proc. IEEE Symp. Security and Privacy (S&P), 2010, pp. 305--316. [https://doi.org/10.1109/SP.2010.25](https://doi.org/10.1109/SP.2010.25)

[8] A. Alsaedi, N. Moustafa, Z. Tari, A.N. Mahmood, A. Anwar, TON_IoT telemetry dataset: a new generation dataset of IoT and IIoT for data-driven intrusion detection systems, IEEE Access 8 (2020) 165130--165150. [https://doi.org/10.1109/ACCESS.2020.3022862](https://doi.org/10.1109/ACCESS.2020.3022862)

[9] J.W. Bos, L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, J.M. Schanck, P. Schwabe, G. Seiler, D. Stehlé, CRYSTALS - Kyber: a CCA-secure module-lattice-based KEM, in: Proc. IEEE Eur. Symp. Security and Privacy (EuroS&P), 2018, pp. 353--367. [https://doi.org/10.1109/EuroSP.2018.00032](https://doi.org/10.1109/EuroSP.2018.00032)

[10] L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, P. Schwabe, G. Seiler, D. Stehlé, CRYSTALS-Dilithium: a lattice-based digital signature scheme, IACR Trans. Cryptogr. Hardw. Embed. Syst. 2018 (1) (2018) 238--268. [https://doi.org/10.46586/tches.v2018.i1.238-268](https://doi.org/10.46586/tches.v2018.i1.238-268)

[11] S. Rose, O. Borchert, S. Mitchell, S. Connelly, Zero Trust Architecture, NIST Special Publication 800-207, Aug. 2020. [https://doi.org/10.6028/NIST.SP.800-207](https://doi.org/10.6028/NIST.SP.800-207)

[12] S. Matsumoto, R.M. Reischuk, IKP: turning a PKI around with decentralized automated incentives, in: Proc. IEEE Symp. Security and Privacy (S&P), 2017, pp. 410--426. [https://doi.org/10.1109/SP.2017.57](https://doi.org/10.1109/SP.2017.57)

[13] A. Yakubov, W. Shbair, A. Wallbom, D. Sanda, R. State, A blockchain-based PKI management framework, in: Proc. IEEE/IFIP NOMS, 2018, pp. 1--6. [https://doi.org/10.1109/NOMS.2018.8406325](https://doi.org/10.1109/NOMS.2018.8406325)

[14] P. Bagchi, R. Maheshwari, B. Bera, A.K. Das, Y. Park, P. Lorenz, D.K.Y. Yau, Public blockchain-envisioned security scheme using post quantum lattice-based aggregate signature for Internet of Drones applications, IEEE Trans. Veh. Technol. 72 (8) (2023) 10393--10408. [https://doi.org/10.1109/TVT.2023.3260579](https://doi.org/10.1109/TVT.2023.3260579)

[15] D. Chaudhary, P. Santhi, M.S.P. Durgarao, A. Padmavathi, M.M. Hassan, B.F. Alkhamees, Module lattice-based post quantum secure blockchain empowered authentication framework for autonomous truck platooning, IEEE Access 12 (2024) 105219--105233. [https://doi.org/10.1109/ACCESS.2024.3434691](https://doi.org/10.1109/ACCESS.2024.3434691)

[16] A. Castiglione, J.G. Esposito, V. Loia, M. Nappi, C. Pero, M. Polsinelli, Integrating post-quantum cryptography and blockchain to secure low-cost IoT devices, IEEE Trans. Ind. Informat. 21 (2) (2025) 1674--1683. [https://doi.org/10.1109/TII.2024.3485796](https://doi.org/10.1109/TII.2024.3485796)

[17] Y. Wang, E.S. Ismail, A review on the advances, applications, and future prospects of post-quantum cryptography in blockchain and IoT, IEEE Access 13 (2025) 112962--112977. [https://doi.org/10.1109/ACCESS.2025.3584473](https://doi.org/10.1109/ACCESS.2025.3584473)

[18] L. Breiman, Random forests, Mach. Learn. 45 (1) (2001) 5--32. [https://doi.org/10.1023/A:1010933404324](https://doi.org/10.1023/A:1010933404324)

[19] J.H. Friedman, Greedy function approximation: a gradient boosting machine, Ann. Statist. 29 (5) (2001) 1189--1232. [https://doi.org/10.1214/aos/1013203451](https://doi.org/10.1214/aos/1013203451)

[20] F.T. Liu, K.M. Ting, Z.-H. Zhou, Isolation forest, in: Proc. 8th IEEE Int. Conf. Data Mining (ICDM), 2008, pp. 413--422. [https://doi.org/10.1109/ICDM.2008.17](https://doi.org/10.1109/ICDM.2008.17)

[21] M.M. Breunig, H.-P. Kriegel, R.T. Ng, J. Sander, LOF: identifying density-based local outliers, in: Proc. ACM SIGMOD Int. Conf. Management of Data, 2000, pp. 93--104. [https://doi.org/10.1145/342009.335388](https://doi.org/10.1145/342009.335388)
