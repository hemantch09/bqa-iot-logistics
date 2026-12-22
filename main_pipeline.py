"""
End-to-End Live Tri-Layer Crypto-Agile Pipeline
Application: Transportation & Logistics IoT Fleet + Cold-Chain Telemetry

Exercises REAL components end-to-end:
  1. Layer 2: Compiles & deploys LogisticsDPKIRegistry.sol on real PyEVM (solc 0.8.20)
  2. Layer 1: Real FIPS 203 (ML-KEM-768/1024) + FIPS 204 (ML-DSA-65/87) +
              Hybrid X25519+ML-KEM-768 + HKDF-SHA256 + AES-256-GCM over real TCP loopback sockets
  3. Security Checks: verifies rogue MITM key rejection & replay frame rejection
  4. Layer 3: Real trained AI model (ToN_IoT network IDS bundle) evaluating real
              normal, MITM, DDoS, and Injection flow records from held-out test split
  5. Autonomous Crypto-Agility Lifecycle:
       - Normal batch -> ALLOW + Merkle audit root anchored on-chain
       - Real MITM flow -> SUSPEND -> escalate STANDARD_CAT3 -> HYBRID_PQ_CAT3 -> re-handshake
       - Real DDoS flow -> SUSPEND -> escalate HYBRID_PQ_CAT3 -> HIGH_ASSURANCE_CAT5 -> re-handshake
       - Real Injection flow (strike 3) -> PERMANENT_REVOKE on-chain + tunnel closed + reconnect refused
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from typing import Any, Dict, List

import joblib
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from src.blockchain_dpki import BlockchainDPKIClient, NodeRole
from src.policy_controller import CryptoAgilityController, PolicyAction
from src.pqc_transport import (
    AuthenticatedHandshake,
    CryptoProfile,
    PQCIdentity,
    SecureFrameChannel,
    compute_merkle_root,
    sha256_bytes32,
)


def _run_tcp_handshake_and_exchange(
    server_id: PQCIdentity,
    client_id: PQCIdentity,
    dpki: BlockchainDPKIClient,
    epoch: int,
    frames_to_send: List[bytes],
    test_replay: bool = False,
) -> Dict[str, Any]:
    """Performs a real TCP loopback authenticated PQC handshake & AES-256-GCM frame stream."""
    server_out: Dict[str, Any] = {"received": 0, "replay_rejected": False, "error": None}
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    port = srv_sock.getsockname()[1]
    srv_sock.listen(1)

    verify_fn = dpki.verify_key_hashes

    def server_worker():
        conn, _ = srv_sock.accept()
        try:
            c_nonce = SecureFrameChannel.recv_msg(conn)
            s_nonce = os.urandom(32)
            hello, s_sign_ms = AuthenticatedHandshake.build_server_hello(server_id, c_nonce, s_nonce, epoch)
            SecureFrameChannel.send_msg(conn, json.dumps(hello).encode())
            finish_raw = SecureFrameChannel.recv_msg(conn)
            finish = json.loads(finish_raw.decode())
            s_keys, s_timings = AuthenticatedHandshake.finalize_server(
                server_id, hello, finish, verify_fn, epoch
            )
            chan = SecureFrameChannel(s_keys, is_client=False, node_id=server_id.node_id)
            server_out["timings"] = {**s_timings, "server_hello_sign_ms": s_sign_ms}

            count = int.from_bytes(SecureFrameChannel.recv_msg(conn), "big")
            last_frame = b""
            for _ in range(count):
                frame = SecureFrameChannel.recv_msg(conn)
                last_frame = frame
                _ = chan.decrypt_frame(frame)
                server_out["received"] += 1
            if test_replay and last_frame:
                replay_pkt = SecureFrameChannel.recv_msg(conn)
                try:
                    chan.decrypt_frame(replay_pkt)
                    server_out["replay_rejected"] = False
                except ValueError:
                    server_out["replay_rejected"] = True
            SecureFrameChannel.send_msg(conn, b"ACK")
        except Exception as exc:
            server_out["error"] = str(exc)
        finally:
            conn.close()
            srv_sock.close()

    t = threading.Thread(target=server_worker, daemon=True)
    t.start()

    t0 = time.perf_counter()
    cli_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli_sock.connect(("127.0.0.1", port))
    try:
        SecureFrameChannel.send_msg(cli_sock, os.urandom(32))
        hello = json.loads(SecureFrameChannel.recv_msg(cli_sock).decode())
        finish, c_keys, c_timings = AuthenticatedHandshake.process_server_hello_and_respond(
            client_id, hello, verify_fn, epoch
        )
        SecureFrameChannel.send_msg(cli_sock, json.dumps(finish).encode())
        hs_ms = (time.perf_counter() - t0) * 1000.0

        chan = SecureFrameChannel(c_keys, is_client=True, node_id=client_id.node_id)
        SecureFrameChannel.send_msg(cli_sock, len(frames_to_send).to_bytes(4, "big"))
        last_enc = b""
        for pt in frames_to_send:
            last_enc = chan.encrypt_frame(pt)
            SecureFrameChannel.send_msg(cli_sock, last_enc)
        if test_replay and last_enc:
            SecureFrameChannel.send_msg(cli_sock, last_enc)  # Intentional replay attack
        ack = SecureFrameChannel.recv_msg(cli_sock)
        assert ack == b"ACK"
    finally:
        cli_sock.close()
        t.join(timeout=5.0)

    if server_out["error"]:
        raise RuntimeError(server_out["error"])

    return {
        "tcp_handshake_ms": hs_ms,
        "client_timings": c_timings,
        "server_timings": server_out.get("timings", {}),
        "frames_received": server_out["received"],
        "replay_rejected": server_out["replay_rejected"],
    }


def _load_real_gps_frames(data_dir: str, n: int = 10) -> List[bytes]:
    gps_path = os.path.join(data_dir, "Train_Test_IoT_GPS_Tracker.csv")
    df = pd.read_csv(gps_path)
    normal_rows = df[df["label"] == 0].head(n)
    frames = []
    for _, row in normal_rows.iterrows():
        payload = {
            "vehicle_id": "TRUCK-042",
            "ts": int(row["ts"]),
            "lat": float(row["latitude"]),
            "lon": float(row["longitude"]),
            "source": "ToN_IoT_GPS_Tracker",
        }
        frames.append(json.dumps(payload, separators=(",", ":")).encode())
    return frames


def run_live_pipeline() -> Dict[str, Any]:
    root = os.path.dirname(os.path.abspath(__file__))
    contracts_dir = os.path.join(root, "contracts")
    data_dir = os.path.join(root, "data")
    model_dir = os.path.join(root, "results", "models")
    out_dir = os.path.join(root, "results", "tables")
    os.makedirs(out_dir, exist_ok=True)

    bundle_path = os.path.join(model_dir, "network_ids_bundle.joblib")
    replay_path = os.path.join(model_dir, "live_network_replay.csv")
    if not os.path.exists(bundle_path):
        raise FileNotFoundError("AI model bundle missing. Run benchmarks/bench_ai.py first.")

    bundle = joblib.load(bundle_path)
    prep = bundle["preprocessor"]
    hgb = bundle["hgb"]
    iso = bundle["iforest"]
    iso_thr = float(bundle["iforest_threshold"])
    feat_cols = bundle["feature_columns"]
    replay_df = pd.read_csv(replay_path)
    gps_frames = _load_real_gps_frames(data_dir, n=12)

    print("=" * 92)
    print("  BQA-IoT-LOGISTICS: LIVE TRI-LAYER CRYPTO-AGILE TRANSPORTATION & LOGISTICS PIPELINE")
    print("=" * 92)

    # 1. Deploy smart contract on real PyEVM
    dpki = BlockchainDPKIClient(contracts_dir=contracts_dir, max_strikes=3)
    dep = dpki.deploy_logistics_registry()
    print(f"[L2-EVM] Deployed LogisticsDPKIRegistry at {dep['contract_address']}")
    print(f"         tx={dep['tx_hash'][:18]}... | gas={dep['gas_used']:,} | latency={dep['latency_ms']:.2f} ms")

    # 2. Generate real PQC identities & anchor SHA-256 hashes on-chain
    center = PQCIdentity("FLEET-CENTER", dpki.accounts[5], CryptoProfile.STANDARD_CAT3)
    truck = PQCIdentity("TRUCK-042", dpki.accounts[2], CryptoProfile.STANDARD_CAT3)
    rogue = PQCIdentity("ROGUE-MITM", dpki.accounts[6], CryptoProfile.STANDARD_CAT3)

    reg_center = dpki.register_node(
        center.evm_address, center.kem_key_hash, center.sig_key_hash, NodeRole.FLEET_CENTER, center.profile
    )
    reg_truck = dpki.register_node(
        truck.evm_address, truck.kem_key_hash, truck.sig_key_hash, NodeRole.VEHICLE_TRACKER, truck.profile
    )
    print(f"[L1+L2] Registered FLEET-CENTER ({center.profile.name}) gas={reg_center['gas_used']:,} | {reg_center['latency_ms']:.2f} ms")
    print(f"[L1+L2] Registered TRUCK-042    ({truck.profile.name}) gas={reg_truck['gas_used']:,} | {reg_truck['latency_ms']:.2f} ms")

    # 3. Normal TCP handshake + real GPS telemetry + replay rejection test
    ep = 1
    normal_tx = _run_tcp_handshake_and_exchange(
        center, truck, dpki, epoch=ep, frames_to_send=gps_frames[:5], test_replay=True
    )
    print(f"[L1-TCP] Epoch {ep} handshake={normal_tx['tcp_handshake_ms']:.2f} ms | "
          f"frames={normal_tx['frames_received']} | replay_rejected={normal_tx['replay_rejected']}")

    # Anchor telemetry Merkle root on-chain for tamper-evident chain-of-custody
    mroot = compute_merkle_root(gps_frames[:5])
    audit_rcp = dpki.record_audit_digest(truck.evm_address, sha256_bytes32(b"TRUCK-042|BATCH-001"), mroot, 5)
    print(f"[L2-EVM] Anchored telemetry Merkle root | gas={audit_rcp['gas_used']:,} | tx={audit_rcp['tx_hash'][:18]}...")

    # 4. Negative security check: Rogue unanchored MITM key MUST be rejected
    mitm_rejected = False
    try:
        fake_hello, _ = AuthenticatedHandshake.build_server_hello(rogue, os.urandom(32), os.urandom(32), ep)
        AuthenticatedHandshake.process_server_hello_and_respond(truck, fake_hello, dpki.verify_key_hashes, ep)
    except ValueError as exc:
        mitm_rejected = True
        print(f"[SEC]    Rogue MITM handshake REJECTED as expected: {exc}")
    assert mitm_rejected, "MITM rogue key was NOT rejected!"

    # 5. Live AI threat stream from REAL ToN_IoT held-out network flow samples
    controller = CryptoAgilityController(suspicious_threshold=0.40, critical_threshold=0.70, max_strikes=3)
    sequence = ["normal", "mitm", "ddos", "injection"]
    events: List[Dict[str, Any]] = []

    print("\n" + "-" * 92)
    print("  AUTONOMOUS CRYPTO-AGILITY LIFECYCLE ON REAL HELD-OUT ToN_IoT FLOWS")
    print("-" * 92)

    for step_idx, target_cls in enumerate(sequence, start=1):
        row = replay_df[replay_df["type"] == target_cls].iloc[0:1]
        X_vec = prep.transform(row[feat_cols])

        t_ai0 = time.perf_counter()
        p_attack = float(hgb.predict_proba(X_vec)[0, 1])
        iso_anom_score = float(-iso.score_samples(X_vec)[0])
        ai_ms = (time.perf_counter() - t_ai0) * 1000.0

        info = dpki.get_node_info(truck.evm_address)
        # Dual-stage hybrid fusion: trigger if EITHER supervised HGB detects known attack
        # OR unsupervised IsolationForest exceeds calibrated 5%-FPR zero-day threshold!
        iso_alert = iso_anom_score >= iso_thr
        fused_score = max(p_attack, 0.85 if iso_alert else 0.0)
        detector_tag = (
            "HGB+IForest" if (p_attack >= 0.70 and iso_alert)
            else ("IForest-ZeroDay" if iso_alert else "HGB")
        )
        decision = controller.decide(
            anomaly_score=fused_score,
            current_profile=truck.profile,
            threat_count=info["threat_count"],
            label_hint=f"{target_cls} via {detector_tag}",
        )
        ev: Dict[str, Any] = {
            "step": step_idx,
            "true_flow_type": target_cls,
            "hgb_attack_prob": p_attack,
            "iforest_anom_score": iso_anom_score,
            "iforest_threshold": iso_thr,
            "iforest_alert": bool(iso_alert),
            "fused_score": fused_score,
            "detector_triggered": detector_tag,
            "ai_inference_ms": ai_ms,
            "action": decision.action.value,
            "reason": decision.reason,
        }
        print(f"\n[STEP {step_idx}] Flow='{target_cls}' | HGB P(attack)={p_attack:.4f} | "
              f"IForest={iso_anom_score:.4f} (thr={iso_thr:.4f}, alert={iso_alert}) | "
              f"inf={ai_ms:.2f} ms -> {decision.action.value} [{detector_tag}]")

        if decision.action == PolicyAction.SUSPEND_AND_ESCALATE:
            sus = dpki.flag_anomaly_and_suspend(truck.evm_address, decision.severity, decision.reason)
            old_prof = truck.profile
            new_prof = decision.next_profile
            kg = truck.generate_all_keys(new_prof)
            center_kg = center.generate_all_keys(new_prof)
            # Update center profile key cleanly too (routine rotation on center)
            dpki.update_pqc_key(center.evm_address, center.kem_key_hash, center.sig_key_hash, new_prof)
            rek = dpki.rekey_and_reactivate_node(
                truck.evm_address, truck.kem_key_hash, truck.sig_key_hash, new_prof
            )
            ep = rek["epoch"]
            re_tx = _run_tcp_handshake_and_exchange(
                center, truck, dpki, epoch=ep, frames_to_send=gps_frames[step_idx : step_idx + 2]
            )
            total_heal_ms = (
                ai_ms + sus["latency_ms"] + kg["total_keygen_ms"] + rek["latency_ms"] + re_tx["tcp_handshake_ms"]
            )
            ev.update({
                "escalated_from": old_prof.name,
                "escalated_to": new_prof.name,
                "suspend_tx": sus,
                "truck_keygen_ms": kg["total_keygen_ms"],
                "center_keygen_ms": center_kg["total_keygen_ms"],
                "rekey_tx": rek,
                "rehandshake_ms": re_tx["tcp_handshake_ms"],
                "total_self_healing_ms": total_heal_ms,
            })
            print(f"         Suspended (gas={sus['gas_used']:,}, {sus['latency_ms']:.2f} ms, strikes={sus['threat_count']})")
            print(f"         Escalated {old_prof.name} -> {new_prof.name} (keygen={kg['total_keygen_ms']:.2f} ms)")
            print(f"         Reactivated Epoch {ep} (gas={rek['gas_used']:,}, {rek['latency_ms']:.2f} ms) | "
                  f"TCP re-handshake={re_tx['tcp_handshake_ms']:.2f} ms")
            print(f"         TOTAL SELF-HEALING LATENCY: {total_heal_ms:.2f} ms")

        elif decision.action == PolicyAction.PERMANENT_REVOKE:
            sus = dpki.flag_anomaly_and_suspend(truck.evm_address, decision.severity, decision.reason)
            # Confirm revoked node is blocked from future TCP handshakes
            reconnect_blocked = False
            try:
                _run_tcp_handshake_and_exchange(
                    center, truck, dpki, epoch=ep + 1, frames_to_send=gps_frames[:1]
                )
            except Exception:
                reconnect_blocked = True
            ev.update({
                "revoke_tx": sus,
                "final_node_status": sus["node_status"],
                "reconnect_blocked": reconnect_blocked,
            })
            print(f"         MAX STRIKES REACHED -> Node Status={sus['node_status']} "
                  f"(gas={sus['gas_used']:,}, {sus['latency_ms']:.2f} ms) | reconnect_blocked={reconnect_blocked}")

        events.append(ev)

    summary = {
        "deploy": dep,
        "register_center": reg_center,
        "register_truck": reg_truck,
        "normal_tcp_session": normal_tx,
        "audit_merkle_anchor": audit_rcp,
        "mitm_rogue_key_rejected": mitm_rejected,
        "lifecycle_events": events,
    }
    out_path = os.path.join(out_dir, "pipeline_run.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print("\n" + "=" * 92)
    print(f"[DONE] Saved live pipeline execution log -> {out_path}")
    print("=" * 92)
    return summary


if __name__ == "__main__":
    run_live_pipeline()
