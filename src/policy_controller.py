"""
Layer 3 Autonomous Crypto-Agility Policy Controller.

Translates calibrated AI anomaly scores (higher == more anomalous) and
device threat history into deterministic Layer 2 EVM smart-contract calls
and Layer 1 PQC profile escalations:

  - NORMAL:                continue current encrypted session
  - SUSPICIOUS (medium):   routine ephemeral key rotation (updatePQCKey)
  - CRITICAL (high):       flagAnomalyAndSuspend -> escalate PQC profile
                           (Cat-3 -> Hybrid -> Cat-5) -> rekeyAndReactivateNode
  - MAX_STRIKES reached:   permanent revokeNode on-chain & terminate tunnel
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .pqc_transport import CryptoProfile


class PolicyAction(str, Enum):
    ALLOW = "ALLOW"
    ROUTINE_REKEY = "ROUTINE_REKEY"
    SUSPEND_AND_ESCALATE = "SUSPEND_AND_ESCALATE"
    PERMANENT_REVOKE = "PERMANENT_REVOKE"


@dataclass
class ThreatDecision:
    action: PolicyAction
    anomaly_score: float
    severity: int  # 0=normal, 1=low, 2=medium, 3=high, 4=critical
    next_profile: CryptoProfile
    reason: str


class CryptoAgilityController:
    def __init__(
        self,
        suspicious_threshold: float,
        critical_threshold: float,
        max_strikes: int = 3,
    ):
        self.suspicious_threshold = suspicious_threshold
        self.critical_threshold = critical_threshold
        self.max_strikes = max_strikes

    @staticmethod
    def escalate_profile(current: CryptoProfile) -> CryptoProfile:
        if current == CryptoProfile.STANDARD_CAT3:
            return CryptoProfile.HYBRID_PQ_CAT3
        if current == CryptoProfile.HYBRID_PQ_CAT3:
            return CryptoProfile.HIGH_ASSURANCE_CAT5
        return CryptoProfile.HIGH_ASSURANCE_CAT5

    def decide(
        self,
        anomaly_score: float,
        current_profile: CryptoProfile,
        threat_count: int,
        label_hint: str = "unknown",
    ) -> ThreatDecision:
        if anomaly_score >= self.critical_threshold:
            if threat_count + 1 >= self.max_strikes:
                return ThreatDecision(
                    action=PolicyAction.PERMANENT_REVOKE,
                    anomaly_score=anomaly_score,
                    severity=4,
                    next_profile=current_profile,
                    reason=f"Critical anomaly ({label_hint}, score={anomaly_score:.4f}); max strikes reached",
                )
            next_prof = self.escalate_profile(current_profile)
            return ThreatDecision(
                action=PolicyAction.SUSPEND_AND_ESCALATE,
                anomaly_score=anomaly_score,
                severity=3,
                next_profile=next_prof,
                reason=f"Critical anomaly ({label_hint}, score={anomaly_score:.4f}); escalate {current_profile.name}->{next_prof.name}",
            )

        if anomaly_score >= self.suspicious_threshold:
            return ThreatDecision(
                action=PolicyAction.ROUTINE_REKEY,
                anomaly_score=anomaly_score,
                severity=2,
                next_profile=current_profile,
                reason=f"Elevated anomaly ({label_hint}, score={anomaly_score:.4f}); routine PQC key rotation",
            )

        return ThreatDecision(
            action=PolicyAction.ALLOW,
            anomaly_score=anomaly_score,
            severity=0,
            next_profile=current_profile,
            reason="Telemetry within normal operational baseline",
        )
