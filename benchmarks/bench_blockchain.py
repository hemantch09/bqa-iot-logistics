"""
Real Blockchain EVM Smart Contract Benchmark Suite (solc 0.8.20 + PyEVM).
Compares:
  1. LegacyRawKeyRegistry.sol  — stores full raw ML-KEM-768 (1184 B) / ML-DSA-65 (1952 B) keys
  2. LogisticsDPKIRegistry.sol — stores SHA-256 hash anchors (bytes32 + bytes32) + CryptoProfile

Also runs negative security assertions verifying every state-machine guard reverts cleanly.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict

from web3 import Web3
from web3.providers.eth_tester import EthereumTesterProvider

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.blockchain_dpki import BlockchainDPKIClient, NodeRole, compile_contract
from src.pqc_transport import CryptoProfile, PQCIdentity, compute_merkle_root, sha256_bytes32


def _expect_revert(fn, desc: str) -> Dict[str, Any]:
    try:
        fn()
        return {"test": desc, "reverted": False, "error": "DID NOT REVERT"}
    except Exception as exc:
        return {"test": desc, "reverted": True, "error": str(exc)[:120]}


def run_blockchain_benchmarks(out_dir: str) -> Dict[str, Any]:
    os.makedirs(out_dir, exist_ok=True)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    contracts_dir = os.path.join(root, "contracts")

    # Real PQC identities for realistic byte payloads
    node_v1 = PQCIdentity("TRUCK-042", "0x0", CryptoProfile.STANDARD_CAT3)
    node_v2 = PQCIdentity("TRUCK-042", "0x0", CryptoProfile.HYBRID_PQ_CAT3)
    node_v3 = PQCIdentity("TRUCK-042", "0x0", CryptoProfile.HIGH_ASSURANCE_CAT5)

    # 1. Benchmark LegacyRawKeyRegistry.sol (storing full raw bytes on-chain)
    print("[EVM] Benchmarking LegacyRawKeyRegistry.sol (raw on-chain PQC keys)...")
    w3_leg = Web3(EthereumTesterProvider())
    leg_accs = list(w3_leg.eth.accounts)
    leg_abi, leg_bin = compile_contract(
        os.path.join(contracts_dir, "LegacyRawKeyRegistry.sol"), "LegacyRawKeyRegistry"
    )
    t0 = time.perf_counter()
    leg_tx = w3_leg.eth.contract(abi=leg_abi, bytecode=leg_bin).constructor().transact({"from": leg_accs[0]})
    leg_dep = w3_leg.eth.wait_for_transaction_receipt(leg_tx)
    leg_dep_ms = (time.perf_counter() - t0) * 1000.0
    leg_c = w3_leg.eth.contract(address=leg_dep["contractAddress"], abi=leg_abi)

    def leg_call(call, sender):
        t = time.perf_counter()
        txh = call.transact({"from": sender})
        rcp = w3_leg.eth.wait_for_transaction_receipt(txh)
        return {"tx_hash": rcp["transactionHash"].hex(), "gas_used": rcp["gasUsed"], "latency_ms": (time.perf_counter() - t) * 1000.0}

    # Test raw ML-KEM-768 (1184 B)
    leg_reg_kem = leg_call(leg_c.functions.registerNode(node_v1.kem_pk_bytes), leg_accs[2])
    leg_upd_kem = leg_call(leg_c.functions.updatePQCKey(node_v2.kem_pk_bytes), leg_accs[2])
    leg_sus_kem = leg_call(leg_c.functions.flagAnomalyAndSuspend(leg_accs[2], "MITM"), leg_accs[0])
    leg_rek_kem = leg_call(leg_c.functions.rekeyAndReactivateNode(leg_accs[2], node_v3.kem_pk_bytes), leg_accs[0])

    # Test raw ML-KEM-768 + ML-DSA-65 combined (3136 B)
    combined_v1 = node_v1.kem_pk_bytes + node_v1.sig_pk_bytes
    combined_v2 = node_v2.kem_pk_bytes + node_v2.sig_pk_bytes
    leg_reg_combo = leg_call(leg_c.functions.registerNode(combined_v1), leg_accs[3])
    leg_upd_combo = leg_call(leg_c.functions.updatePQCKey(combined_v2), leg_accs[3])

    legacy_metrics = {
        "deploy": {"gas_used": leg_dep["gasUsed"], "latency_ms": leg_dep_ms, "tx_hash": leg_dep["transactionHash"].hex()},
        "register_raw_mlkem768_1184B": leg_reg_kem,
        "update_raw_hybrid_1216B": leg_upd_kem,
        "suspend": leg_sus_kem,
        "rekey_raw_mlkem1024_1568B": leg_rek_kem,
        "register_raw_kem_plus_dsa_3136B": leg_reg_combo,
        "update_raw_hybrid_plus_dsa_3168B": leg_upd_combo,
    }

    # 2. Benchmark Improved LogisticsDPKIRegistry.sol (hash-anchored bytes32 + crypto-agility)
    print("[EVM] Benchmarking LogisticsDPKIRegistry.sol (hash-anchored bytes32)...")
    dpki = BlockchainDPKIClient(contracts_dir=contracts_dir, max_strikes=3)
    new_dep = dpki.deploy_logistics_registry()

    truck_acc = dpki.accounts[2]
    reefer_acc = dpki.accounts[3]
    rsu_acc = dpki.accounts[4]

    new_reg = dpki.register_node(
        truck_acc, node_v1.kem_key_hash, node_v1.sig_key_hash, NodeRole.VEHICLE_TRACKER, CryptoProfile.STANDARD_CAT3
    )
    new_upd = dpki.update_pqc_key(
        truck_acc, node_v2.kem_key_hash, node_v2.sig_key_hash, CryptoProfile.HYBRID_PQ_CAT3
    )
    new_sus = dpki.flag_anomaly_and_suspend(truck_acc, 3, "MITM flow anomaly detected")
    new_rek = dpki.rekey_and_reactivate_node(
        truck_acc, node_v3.kem_key_hash, node_v3.sig_key_hash, CryptoProfile.HIGH_ASSURANCE_CAT5
    )

    # Anchor telemetry batch Merkle root
    leaves = [f"TRUCK-042|frame={i}|lat=116.5|lon=132.1".encode() for i in range(50)]
    mroot = compute_merkle_root(leaves)
    batch_id = sha256_bytes32(b"BATCH-001")
    new_audit = dpki.record_audit_digest(truck_acc, batch_id, mroot, len(leaves))

    # Register second node & test permanent revocation
    dpki.register_node(
        reefer_acc, node_v1.kem_key_hash, node_v1.sig_key_hash, NodeRole.COLD_CHAIN_SENSOR, CryptoProfile.STANDARD_CAT3
    )
    new_revoke = dpki.revoke_node(reefer_acc, "Compromised cold-chain gateway")

    # 3. Security Guard Tests (Negative Assertions)
    print("[EVM] Running smart-contract security guard tests...")
    security_tests = [
        _expect_revert(
            lambda: dpki.contract.functions.flagAnomalyAndSuspend(truck_acc, 3, "spoof").transact({"from": rsu_acc}),
            "Unauthorized caller blocked from flagAnomalyAndSuspend",
        ),
        _expect_revert(
            lambda: dpki.register_node(
                truck_acc, node_v1.kem_key_hash, node_v1.sig_key_hash, NodeRole.VEHICLE_TRACKER, CryptoProfile.STANDARD_CAT3
            ),
            "Duplicate node registration blocked",
        ),
        _expect_revert(
            lambda: dpki.rekey_and_reactivate_node(
                rsu_acc, node_v3.kem_key_hash, node_v3.sig_key_hash, CryptoProfile.HIGH_ASSURANCE_CAT5
            ),
            "Reactivating unregistered node blocked",
        ),
        _expect_revert(
            lambda: dpki.rekey_and_reactivate_node(
                reefer_acc, node_v3.kem_key_hash, node_v3.sig_key_hash, CryptoProfile.HIGH_ASSURANCE_CAT5
            ),
            "Reactivating permanently revoked node blocked",
        ),
        _expect_revert(
            lambda: dpki.rekey_and_reactivate_node(
                truck_acc, node_v3.kem_key_hash, node_v3.sig_key_hash, CryptoProfile.HIGH_ASSURANCE_CAT5
            ),
            "Reactivating already-Active node blocked",
        ),
        _expect_revert(
            lambda: dpki.register_node(
                rsu_acc, bytes(32), node_v1.sig_key_hash, NodeRole.ROADSIDE_UNIT, CryptoProfile.STANDARD_CAT3
            ),
            "Zero key hash registration blocked",
        ),
    ]

    # Gas savings calculation
    reg_saving_vs_kem = (1.0 - new_reg["gas_used"] / leg_reg_kem["gas_used"]) * 100.0
    reg_saving_vs_combo = (1.0 - new_reg["gas_used"] / leg_reg_combo["gas_used"]) * 100.0
    upd_saving_vs_combo = (1.0 - new_upd["gas_used"] / leg_upd_combo["gas_used"]) * 100.0
    rekey_saving_vs_kem = (1.0 - new_rek["gas_used"] / leg_rek_kem["gas_used"]) * 100.0

    summary = {
        "evm_backend": "PyEVM (eth-tester) + solc 0.8.20 (optimize=true, runs=200)",
        "legacy_raw_key": legacy_metrics,
        "improved_hash_anchored": {
            "deploy": new_dep,
            "register_hash_anchored": new_reg,
            "update_hash_anchored": new_upd,
            "suspend": new_sus,
            "rekey_and_escalate": new_rek,
            "record_audit_digest_50_frames": new_audit,
            "revoke_node": new_revoke,
        },
        "gas_savings_pct": {
            "register_vs_raw_mlkem768": float(reg_saving_vs_kem),
            "register_vs_raw_kem_plus_dsa": float(reg_saving_vs_combo),
            "update_vs_raw_hybrid_plus_dsa": float(upd_saving_vs_combo),
            "rekey_vs_raw_mlkem1024": float(rekey_saving_vs_kem),
        },
        "security_guard_tests": security_tests,
        "all_guards_passed": all(t["reverted"] for t in security_tests),
    }

    out_path = os.path.join(out_dir, "blockchain_benchmarks.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"[EVM] Saved real benchmarks -> {out_path} | Guards passed: {summary['all_guards_passed']}")
    return summary


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run_blockchain_benchmarks(os.path.join(root, "results", "tables"))
