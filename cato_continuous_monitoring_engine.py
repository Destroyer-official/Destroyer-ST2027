#!/usr/bin/env python3
"""Local evidence monitoring only. No deployment authority is integrated."""

import datetime
import json
import logging
import threading
import time
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent
REPORTS_DIR = REPO_ROOT / "compliance_reports"


logger = logging.getLogger("cATO_Engine")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] [cATO] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class CatoAuthorizationState(Enum):
    """Continuous Authority to Operate authorization states."""
    SELF_ASSESSMENT_COMPLETE = "SELF_ASSESSMENT_COMPLETE"
    AUTHORIZATION_SUSPENDED_FAIL_CLOSED = "AUTHORIZATION_SUSPENDED_FAIL_CLOSED"


class CatoContinuousMonitoringEngine:
    """Report local evidence separately from operational approval."""

    _instance: Optional["CatoContinuousMonitoringEngine"] = None
    _lock = threading.Lock()

    @classmethod
    def get_instance(cls) -> "CatoContinuousMonitoringEngine":
        """Thread-safe singleton accessor."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def __init__(self):
        self._state_lock = threading.RLock()
        self.state = CatoAuthorizationState.AUTHORIZATION_SUSPENDED_FAIL_CLOSED
        self.current_score: float = 100.0
        self.last_evaluation_time: float = time.time()
        self.evaluation_count: int = 0
        self.gate_statuses: Dict[str, Dict[str, Any]] = {}
        self.active_anomalies: List[Dict[str, Any]] = []
        self.oscal_sar_path = REPORTS_DIR / "oscal_sar_cato.json"
        self.oscal_sig_path = REPORTS_DIR / "oscal_sar_cato.json.mldsa87.sig"
        self.cbom_path = REPORTS_DIR / "cyclonedx_cbom.json"
        
        # Initial boot evaluation
        self.evaluate_all_gates(generate_artifacts=False)

    def evaluate_all_gates(self, generate_artifacts: bool = False) -> Dict[str, Any]:
        """Never sign evidence. Explicit requests can export an unsigned assessment."""
        with self._state_lock:
            self.state = CatoAuthorizationState.AUTHORIZATION_SUSPENDED_FAIL_CLOSED
            self.current_score = 0.0
            self.gate_statuses = {}
            self.evaluation_count += 1
            self.last_evaluation_time = time.time()
            try:
                from scripts.verify_ato_deployment_package import AODecisionEngine
                decision = AODecisionEngine(verbose=False).evaluate_all_and_package_evidence(
                    write_report=generate_artifacts
                )
                summary = decision["evaluation_summary"]
                rows = decision["gate_evaluations"]
                expected = {f"G{i}" for i in range(1, 11)}
                if (not isinstance(rows, list) or len(rows) != len(expected)
                        or {row["gate_id"] for row in rows} != expected):
                    raise ValueError("Incomplete or duplicate gate inventory")
                passed = sum(row["status"] == "PASS" for row in rows)
                if (type(summary["total_gates"]) is not int or summary["total_gates"] != len(expected)
                        or type(summary["passed_gates"]) is not int or summary["passed_gates"] != passed
                        or summary["all_gates_passed"] is not (passed == len(expected))):
                    raise ValueError("Inconsistent gate totals")
                self.gate_statuses = {row["gate_id"]: dict(row) for row in rows}
                self.current_score = 100.0 * passed / len(expected)
                if passed == len(expected):
                    self.state = CatoAuthorizationState.SELF_ASSESSMENT_COMPLETE
            except Exception:
                logger.exception("Self-assessment unavailable")
            return self.get_telemetry_snapshot()

    def is_authorized(self) -> Tuple[bool, str]:
        """Repository evidence cannot supply an independent authorization decision."""
        return False, "No external authorization decision is available."

    def record_security_anomaly(self, source: str, anomaly_type: str, severity: str, details: str) -> None:
        """
        Record a runtime security anomaly and trigger Active Cyber Defense containment if severe.
        """
        with self._state_lock:
            record = {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "source": source,
                "type": anomaly_type,
                "severity": severity,
                "details": details
            }
            self.active_anomalies.append(record)
            if len(self.active_anomalies) > 50:
                self.active_anomalies.pop(0)

            logger.warning(f"Active Cyber Defense Anomaly Recorded [{severity}]: {anomaly_type} from {source} - {details}")

            # Severe anomaly triggers automated defensive response
            if severity.upper() in ("CRITICAL", "HIGH"):
                try:
                    from tactical_cloaking_router import toggle_tactical_cloak, tactical_cloak_enabled
                    if not tactical_cloak_enabled():
                        toggle_tactical_cloak()
                        logger.warning("Active Cyber Defense triggered PLAYBOOK_FORCE_TACTICAL_CLOAK due to high-severity anomaly.")
                except Exception as ex:
                    logger.error(f"Failed to engage tactical cloak playbook: {ex}")

                self.state = CatoAuthorizationState.AUTHORIZATION_SUSPENDED_FAIL_CLOSED

    def get_telemetry_snapshot(self) -> Dict[str, Any]:
        """Return a structured real-time snapshot of the cATO posture."""
        with self._state_lock:
            # Historical evidence is never a live health measurement.
            return {
                "cato_state": self.state.value,
                "continuous_score_percentage": self.current_score,
                "evaluations_executed": self.evaluation_count,
                "last_evaluated_utc": datetime.datetime.fromtimestamp(self.last_evaluation_time, datetime.timezone.utc).isoformat(),
                "authorized": False,
                "pillars": {
                    "pillar_1_continuous_monitoring": {
                        "status": "UNKNOWN", "active_probes_passed": None, "audit_integrity": "UNKNOWN",
                    },
                    "pillar_2_active_cyber_defense": {
                        "status": "UNKNOWN", "registered_playbooks": None,
                        "anomalies_recorded": len(self.active_anomalies),
                    },
                    "pillar_3_secure_software_supply_chain": {
                        "crypto_assets_cataloged": None, "artifact_signature": "UNKNOWN",
                    },
                },
                "gates": {key: dict(row) for key, row in self.gate_statuses.items()},
                "recent_anomalies": list(self.active_anomalies[-5:])
            }

    def get_cbom_summary(self) -> Dict[str, Any]:
        """Read and return CycloneDX 1.6 Cryptographic Bill of Materials details."""
        if not self.cbom_path.exists():
            return {"status": "NOT_FOUND", "components": []}

        try:
            with open(self.cbom_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            comps = []
            for c in data.get("components", []):
                crypto = c.get("cryptoProperties", {})
                comps.append({
                    "name": c.get("name", "Unknown"),
                    "version": c.get("version", "1.0"),
                    "algorithm": crypto.get("algorithmProperties", {}).get("name", "N/A"),
                    "quantum_security_level": crypto.get("algorithmProperties", {}).get("securityLevel", 5),
                    "quantum_safe": crypto.get("algorithmProperties", {}).get("quantumSafe", True),
                    "asset_type": crypto.get("assetType", "algorithm")
                })

            return {
                "bomFormat": data.get("bomFormat", "CycloneDX"),
                "specVersion": data.get("specVersion", "1.6"),
                "total_assets": len(comps),
                "components": comps
            }
        except Exception as e:
            logger.error(f"Error reading CBOM: {e}")
            return {"status": "ERROR", "error": str(e), "components": []}


def get_cato_engine() -> CatoContinuousMonitoringEngine:
    """Convenience helper to obtain the global cATO continuous monitoring engine."""
    return CatoContinuousMonitoringEngine.get_instance()


if __name__ == "__main__":
    print("=" * 80)
    print("  DoD Continuous Authority to Operate (cATO) Runtime Engine")
    print("=" * 80)
    engine = get_cato_engine()
    print(f"Initial State: {engine.state.value}")
    print(f"Continuous Score: {engine.current_score:.1f}%")
    
    print("\nRechecking local evidence...")
    snapshot = engine.evaluate_all_gates()
    print(json.dumps(snapshot, indent=2))
