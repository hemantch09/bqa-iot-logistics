# Dataset Card — Public ToN_IoT Datasets (Transportation & Logistics IoT)

## Primary Source & Citation
Alsaedi, A., Moustafa, N., Tari, Z., Mahmood, A., & Anwar, A. (2020).
*TON_IoT Telemetry Dataset: A New Generation Dataset of IoT and IIoT for Data-Driven Cybersecurity Applications.*
IEEE Access, 8, 165130–165150. DOI: `10.1109/ACCESS.2020.3022862`
Official portal: https://research.unsw.edu.au/projects/toniot-datasets

## Files Used (Verified SHA-256 Checksums)

| File | Domain Role | Rows | Cols | Size (bytes) | SHA-256 | Source URL |
|---|---|---:|---:|---:|---|---|
| `train_test_network.csv` | Network-layer transmission IDS (incl. MITM, DoS, DDoS, injection, scanning, ransomware, backdoor, password, XSS) | 211,043 | 44 | 29,902,775 | `26ddc513552de36de6428b2e578efaed2b57504c716dfba847cc0109a64e1974` | https://huggingface.co/datasets/codymlewis/TON_IoT_network/resolve/main/train_test_network.csv |
| `Train_Test_IoT_GPS_Tracker.csv` | Fleet vehicle GPS tracker telemetry for Transportation & Logistics streaming & device anomaly detection | 58,960 | 7 | 3,814,166 | `3589a16ad6a449b636a988c6131c838843c7fb18bc96d4c2303f95f8aab10d37` | https://raw.githubusercontent.com/Ferrag/DDoS-attacks-dataset/main/Train_Test_IoT_GPS_Tracker.csv |
| `Train_Test_IoT_Fridge.csv` | Cold-chain cargo refrigeration telemetry (temp & threshold state) | 59,944 | 7 | 3,233,746 | `86e676e6ceca71f96fbe67a044e39254cc6324b1e760bcb22d2c10a086a35bde` | https://raw.githubusercontent.com/Ferrag/DDoS-attacks-dataset/main/Train_Test_IoT_Fridge.csv |

## Class Distributions
- **`train_test_network.csv`**: `normal`: 50,000 | `backdoor`: 20,000 | `ddos`: 20,000 | `dos`: 20,000 | `injection`: 20,000 | `password`: 20,000 | `ransomware`: 20,000 | `scanning`: 20,000 | `xss`: 20,000 | `mitm`: 1,043
- **`Train_Test_IoT_GPS_Tracker.csv`**: `normal`: 35,000 | `ddos`: 5,000 | `backdoor`: 5,000 | `injection`: 5,000 | `password`: 5,000 | `ransomware`: 2,833 | `xss`: 577 | `scanning`: 550
- **`Train_Test_IoT_Fridge.csv`**: `normal`: 35,000 | `ddos`: 5,000 | `backdoor`: 5,000 | `injection`: 5,000 | `password`: 5,000 | `ransomware`: 2,902 | `xss`: 2,042

## Anti-Leakage Preprocessing Policy
1. **Network dataset (`train_test_network.csv`)**: Identifiers and high-cardinality testbed artifacts (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `dns_query`, `ssl_subject`, `ssl_issuer`, `http_uri`, `http_user_agent`, `http_orig_mime_types`, `http_resp_mime_types`, `weird_addl`) are **dropped** before training so models learn behavioral transmission patterns rather than lab host IDs.
2. **IoT telemetry datasets (`GPS_Tracker`, `Fridge`)**: Raw timestamps (`ts`, `date`, `time`) are **dropped** from model inputs (preventing trivial time-window memorization). For GPS tracker data, note that coordinates in ToN_IoT include simulated values exceeding ±90° latitude, so planar step deltas (`Δlat`, `Δlon`, `planar_step`) and rolling dispersion stats are used rather than assuming WGS84 geodesic coordinates.
3. **Train/Test Separation**: All scalers, imputers, and encoders are fitted **exclusively** on the training split. Unsupervised models (`IsolationForest`, `OneClassSVM`) are trained **strictly on normal-class samples** (`label == 0`) to reflect a genuine zero-day setting.
