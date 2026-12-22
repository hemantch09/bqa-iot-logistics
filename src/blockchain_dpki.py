"""
Layer 2: Real Local Ethereum Virtual Machine (PyEVM via web3 + eth-tester)
         executing compiled Solidity 0.8.20 smart contracts via py-solc-x.

ZERO hardcoded transaction hashes, ZERO fake gas numbers, ZERO fake latency offsets.
Every transaction produces a real EVM receipt, real tx hash, real gasUsed, and
real measured wall-clock execution time.
"""

from __future__ import annotations

import os
import time
from enum import IntEnum
from typing import Any, Dict, Tuple

import solcx
from web3 import Web3
from web3.providers.eth_tester import EthereumTesterProvider

from .pqc_transport import CryptoProfile


class NodeStatus(IntEnum):
    UNREGISTERED = 0
    ACTIVE = 1
    SUSPENDED = 2
    REVOKED = 3


class NodeRole(IntEnum):
    VEHICLE_TRACKER = 0
    COLD_CHAIN_SENSOR = 1
    ROADSIDE_UNIT = 2
    WAREHOUSE_GATEWAY = 3
    FLEET_CENTER = 4


def compile_contract(
    sol_path: str,
    contract_name: str,
    solc_version: str = "0.8.20",
    optimize: bool = True,
) -> Tuple[list, str]:
    """Compiles a Solidity contract using py-solc-x and returns (abi, bytecode)."""
    installed = [str(v) for v in solcx.get_installed_solc_versions()]
    if solc_version not in installed:
        solcx.install_solc(solc_version)
    with open(sol_path, "r", encoding="utf-8") as f:
        source = f.read()
    compiled = solcx.compile_source(
        source,
        solc_version=solc_version,
        optimize=optimize,
        optimize_runs=200,
        output_values=["abi", "bin"],
    )
    key = f"<stdin>:{contract_name}"
    if key not in compiled:
        available = list(compiled.keys())
        raise KeyError(f"Contract {contract_name} not found; available={available}")
    iface = compiled[key]
    return iface["abi"], iface["bin"]


class BlockchainDPKIClient:
    """
    Real Web3 client interfacing with LogisticsDPKIRegistry.sol on an
    in-process PyEVM chain (or an external RPC URL if provided).
    """

    def __init__(
        self,
        contracts_dir: str,
        max_strikes: int = 3,
        rpc_url: str | None = None,
    ):
        self.contracts_dir = contracts_dir
        if rpc_url:
            self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        else:
            self.w3 = Web3(EthereumTesterProvider())
        assert self.w3.is_connected(), "Failed to connect to EVM provider"

        self.accounts = list(self.w3.eth.accounts)
        self.admin_account = self.accounts[0]
        self.ai_monitor_account = self.accounts[1]
        self.contract = None
        self.contract_address = ""
        self.deploy_receipt: Dict[str, Any] = {}
        self.max_strikes = max_strikes

    def deploy_logistics_registry(self) -> Dict[str, Any]:
        sol_path = os.path.join(self.contracts_dir, "LogisticsDPKIRegistry.sol")
        abi, bytecode = compile_contract(sol_path, "LogisticsDPKIRegistry")
        factory = self.w3.eth.contract(abi=abi, bytecode=bytecode)

        t0 = time.perf_counter()
        tx_hash = factory.constructor(self.ai_monitor_account, self.max_strikes).transact(
            {"from": self.admin_account}
        )
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        self.contract_address = receipt["contractAddress"]
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=abi)
        self.deploy_receipt = {
            "tx_hash": receipt["transactionHash"].hex(),
            "block_number": receipt["blockNumber"],
            "gas_used": receipt["gasUsed"],
            "contract_address": self.contract_address,
            "latency_ms": latency_ms,
        }
        return self.deploy_receipt

    def _transact(self, fn_call, sender: str) -> Dict[str, Any]:
        t0 = time.perf_counter()
        tx_hash = fn_call.transact({"from": sender})
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "tx_hash": receipt["transactionHash"].hex(),
            "block_number": receipt["blockNumber"],
            "gas_used": receipt["gasUsed"],
            "status": receipt["status"],
            "latency_ms": latency_ms,
        }

    def register_node(
        self,
        node_account: str,
        kem_key_hash: bytes,
        sig_key_hash: bytes,
        role: NodeRole,
        profile: CryptoProfile,
    ) -> Dict[str, Any]:
        return self._transact(
            self.contract.functions.registerNode(
                kem_key_hash, sig_key_hash, int(role), int(profile)
            ),
            sender=node_account,
        )

    def update_pqc_key(
        self,
        node_account: str,
        new_kem_key_hash: bytes,
        new_sig_key_hash: bytes,
        new_profile: CryptoProfile,
    ) -> Dict[str, Any]:
        return self._transact(
            self.contract.functions.updatePQCKey(
                new_kem_key_hash, new_sig_key_hash, int(new_profile)
            ),
            sender=node_account,
        )

    def flag_anomaly_and_suspend(
        self, node_account: str, severity: int, reason: str
    ) -> Dict[str, Any]:
        res = self._transact(
            self.contract.functions.flagAnomalyAndSuspend(node_account, severity, reason),
            sender=self.ai_monitor_account,
        )
        info = self.get_node_info(node_account)
        res["node_status"] = info["status"]
        res["threat_count"] = info["threat_count"]
        return res

    def rekey_and_reactivate_node(
        self,
        node_account: str,
        new_kem_key_hash: bytes,
        new_sig_key_hash: bytes,
        escalated_profile: CryptoProfile,
    ) -> Dict[str, Any]:
        res = self._transact(
            self.contract.functions.rekeyAndReactivateNode(
                node_account, new_kem_key_hash, new_sig_key_hash, int(escalated_profile)
            ),
            sender=self.ai_monitor_account,
        )
        info = self.get_node_info(node_account)
        res["epoch"] = info["epoch"]
        res["profile"] = info["profile"]
        res["node_status"] = info["status"]
        return res

    def revoke_node(self, node_account: str, reason: str) -> Dict[str, Any]:
        res = self._transact(
            self.contract.functions.revokeNode(node_account, reason),
            sender=self.ai_monitor_account,
        )
        res["node_status"] = self.get_node_info(node_account)["status"]
        return res

    def record_audit_digest(
        self, submitter: str, batch_id: bytes, merkle_root: bytes, batch_size: int
    ) -> Dict[str, Any]:
        return self._transact(
            self.contract.functions.recordAuditDigest(batch_id, merkle_root, batch_size),
            sender=submitter,
        )

    def verify_key_hashes(
        self, node_account: str, kem_key_hash: bytes, sig_key_hash: bytes
    ) -> bool:
        return bool(
            self.contract.functions.verifyKeyHashes(
                node_account, kem_key_hash, sig_key_hash
            ).call()
        )

    def get_node_info(self, node_account: str) -> Dict[str, Any]:
        raw = self.contract.functions.nodes(node_account).call()
        return {
            "kem_key_hash": raw[0].hex(),
            "sig_key_hash": raw[1].hex(),
            "role": NodeRole(raw[2]).name,
            "status": NodeStatus(raw[3]).name,
            "profile": CryptoProfile(raw[4]).name,
            "epoch": raw[5],
            "last_updated": raw[6],
            "threat_count": raw[7],
        }
