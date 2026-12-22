"""Downloads and SHA-256 verifies the three public ToN_IoT CSV datasets."""

from __future__ import annotations

import hashlib
import os
import urllib.request

DATASETS = [
    (
        "train_test_network.csv",
        "https://huggingface.co/datasets/codymlewis/TON_IoT_network/resolve/main/train_test_network.csv",
        "26ddc513552de36de6428b2e578efaed2b57504c716dfba847cc0109a64e1974",
    ),
    (
        "Train_Test_IoT_GPS_Tracker.csv",
        "https://raw.githubusercontent.com/Ferrag/DDoS-attacks-dataset/main/Train_Test_IoT_GPS_Tracker.csv",
        "3589a16ad6a449b636a988c6131c838843c7fb18bc96d4c2303f95f8aab10d37",
    ),
    (
        "Train_Test_IoT_Fridge.csv",
        "https://raw.githubusercontent.com/Ferrag/DDoS-attacks-dataset/main/Train_Test_IoT_Fridge.csv",
        "86e676e6ceca71f96fbe67a044e39254cc6324b1e760bcb22d2c10a086a35bde",
    ),
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    out_dir = os.path.dirname(os.path.abspath(__file__))
    for name, url, expected_sha in DATASETS:
        dest = os.path.join(out_dir, name)
        if os.path.exists(dest) and sha256_file(dest) == expected_sha:
            print(f"[OK] Already present and verified: {name}")
            continue
        print(f"[DL] Downloading {name} ...")
        urllib.request.urlretrieve(url, dest)
        actual = sha256_file(dest)
        if actual != expected_sha:
            raise RuntimeError(f"SHA-256 mismatch for {name}: expected {expected_sha}, got {actual}")
        print(f"[OK] Verified {name} ({os.path.getsize(dest):,} bytes)")


if __name__ == "__main__":
    main()
