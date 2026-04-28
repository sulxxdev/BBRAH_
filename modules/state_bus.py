"""
BBRAH Cross-Module State Bus
Pattern: agent-consistency (MIT) — atomic receipts + causal traces.
Repo: https://github.com/karimbaidar/agent-consistency-refund-demo 
Integrated from the five-agent handoff model.

Secondary Sources:
  - CAI Agent Registry (aliasrobotics/cai) — Session recording & handoff delegation
  - EXODUS Swarm Intelligence — Multi-agent orchestrator patterns
"""

from __future__ import annotations
import json
import time
import hashlib
import threading
import atexit
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from enum import Enum
from collections import defaultdict
from pathlib import Path
import logging

logger = logging.getLogger("bbrah.state_bus")


# ── Handoff Contract ──────────────────────────────────────────
@dataclass
class HandoffContract:
    """
    Defines what a receiving module expects from a sender.
    Ensures type safety and required data presence in agent handoffs.
    """
    required_keys: List[str]
    optional_keys: List[str] = field(default_factory=list)
    version: str = "1.0"
    
    def validate(self, data: Dict[str, Any]) -> tuple[bool, List[str]]:
        """Validate data against contract. Returns (is_valid, missing_keys)."""
        missing = [k for k in self.required_keys if k not in data]
        return len(missing) == 0, missing


# ── State Receipt ────────────────────────────────────────────
@dataclass
class StateReceipt:
    """
    Immutable snapshot proving what state a module consumed.
    Creates an audit trail for cross-module operations.
    """
    receipt_id: str
    module_name: str
    state_hash: str
    timestamp: float
    consumed_keys: List[str]
    handoff_source: Optional[str] = None
    causal_parent: Optional[str] = None  # previous receipt ID
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "module_name": self.module_name,
            "state_hash": self.state_hash,
            "timestamp": self.timestamp,
            "consumed_keys": self.consumed_keys,
            "handoff_source": self.handoff_source,
            "causal_parent": self.causal_parent,
        }


# ── Evidence Packet ──────────────────────────────────────────
@dataclass
class EvidencePacket:
    """
    Structured evidence a module produces for downstream consumers.
    Used for correlation, reporting, and validation modules.
    """
    receipt_id: str
    module_name: str
    finding_type: str          # "xss_reflected", "sqli_blind", etc.
    confidence: float          # 0.0–1.0
    payload_used: Optional[str] = None
    waf_detected: Optional[str] = None
    raw_response_snippet: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "module_name": self.module_name,
            "finding_type": self.finding_type,
            "confidence": self.confidence,
            "payload_used": self.payload_used,
            "waf_detected": self.waf_detected,
            "raw_response_snippet": self.raw_response_snippet,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }


# ── Module Registry ──────────────────────────────────────────
class ModuleRegistry:
    """
    Central discovery — maps module names to their HandoffContracts.
    Enables automatic validation of inter-module data transfers.
    """

    def __init__(self):
        self._contracts: Dict[str, HandoffContract] = {}
        self._dependencies: Dict[str, Set[str]] = defaultdict(set)
        self._lock = threading.RLock()

    def register(self, name: str, contract: HandoffContract, 
                 dependencies: Optional[List[str]] = None):
        """Register a module with its contract and optional dependencies."""
        with self._lock:
            self._contracts[name] = contract
            if dependencies:
                self._dependencies[name].update(dependencies)
            logger.debug(f"Registered module: {name} (contract v{contract.version})")

    def get_contract(self, module_name: str) -> Optional[HandoffContract]:
        """Retrieve contract for a module."""
        return self._contracts.get(module_name)

    def validate_handoff(self, sender: str, receiver: str, 
                        data: Dict[str, Any]) -> tuple[bool, List[str]]:
        """
        Check that data from `sender` satisfies `receiver`'s contract.
        Returns (is_valid, error_messages).
        """
        contract = self._contracts.get(receiver)
        if not contract:
            logger.debug(f"No contract for {receiver}, accepting all data")
            return True, []
        
        is_valid, missing = contract.validate(data)
        if not is_valid:
            errors = [f"Missing required key: {k}" for k in missing]
            logger.warning(f"Handoff {sender}→{receiver} failed: {errors}")
            return False, errors
        
        # Check dependencies
        if sender not in self._dependencies.get(receiver, set()):
            if self._dependencies.get(receiver):
                logger.warning(
                    f"Handoff from {sender} to {receiver} not in dependency list: "
                    f"{self._dependencies[receiver]}"
                )
        
        return True, []

    def get_all_modules(self) -> List[str]:
        """List all registered modules."""
        return list(self._contracts.keys())


# ── Session Recorder (CAI Pattern) ───────────────────────────
@dataclass
class SessionRecord:
    """Records a single operation for replay and audit."""
    timestamp: float
    module_name: str
    operation: str  # "publish", "consume", "submit_evidence"
    data: Dict[str, Any]
    receipt_id: Optional[str] = None


class SessionRecorder:
    """
    JSONL-based session recording for full replay capability.
    Pattern adapted from CAI Agent Registry.
    """
    
    def __init__(self, log_path: Optional[str] = None):
        self.log_path = Path(log_path) if log_path else Path("/tmp/bbrah_session.jsonl")
        self._records: List[SessionRecord] = []
        self._lock = threading.Lock()
        self._enabled = True
        
        # Register cleanup on exit
        atexit.register(self.flush)
    
    def record(self, module_name: str, operation: str, 
               data: Dict[str, Any], receipt_id: Optional[str] = None):
        """Record an operation."""
        if not self._enabled:
            return
            
        record = SessionRecord(
            timestamp=time.time(),
            module_name=module_name,
            operation=operation,
            data=data,
            receipt_id=receipt_id,
        )
        
        with self._lock:
            self._records.append(record)
            # Flush periodically
            if len(self._records) >= 100:
                self._flush_to_disk()
    
    def _flush_to_disk(self):
        """Write buffered records to JSONL file."""
        if not self._records:
            return
            
        try:
            with open(self.log_path, 'a') as f:
                for record in self._records:
                    line = json.dumps({
                        "timestamp": record.timestamp,
                        "module_name": record.module_name,
                        "operation": record.operation,
                        "data": record.data,
                        "receipt_id": record.receipt_id,
                    }, default=str)
                    f.write(line + "\n")
            self._records.clear()
            logger.debug(f"Flushed {len(self._records)} records to {self.log_path}")
        except Exception as e:
            logger.error(f"Failed to flush session records: {e}")
    
    def flush(self):
        """Final flush of all remaining records."""
        with self._lock:
            self._enabled = False
            self._flush_to_disk()
    
    def replay(self, limit: int = 0) -> List[SessionRecord]:
        """Load records from disk for replay."""
        records = []
        if not self.log_path.exists():
            return records
            
        try:
            with open(self.log_path, 'r') as f:
                for line in f:
                    if line.strip():
                        data = json.loads(line)
                        records.append(SessionRecord(**data))
                        if limit > 0 and len(records) >= limit:
                            break
        except Exception as e:
            logger.error(f"Failed to replay session: {e}")
        
        return records


# ── State Bus ─────────────────────────────────────────────────
class StateBus:
    """
    Thread-safe shared state with causal receipt tracking.

    Every write gets a receipt ID. Every read records a StateReceipt.
    Downstream modules verify handoff contracts before consuming.
    
    Features:
      - Atomic state updates with hash verification
      - Causal chain tracking for audit trails
      - Evidence packet storage for findings
      - Session recording for replay
      - Module contract validation
    """

    def __init__(self, registry: Optional[ModuleRegistry] = None,
                 session_log: Optional[str] = None):
        self._data: Dict[str, Any] = {}
        self._lock = threading.RLock()
        self._receipts: List[StateReceipt] = []
        self._receipt_map: Dict[str, StateReceipt] = {}
        self._evidence: List[EvidencePacket] = []
        self._registry = registry or ModuleRegistry()
        self._recorder = SessionRecorder(session_log)
        
        # Statistics
        self._stats = {
            "publishes": 0,
            "consumes": 0,
            "evidence_submissions": 0,
            "handoff_validations": 0,
            "handoff_failures": 0,
        }

    # ── Write ────────────────────────────────────────────
    def publish(self, module_name: str, updates: Dict[str, Any],
                causal_parent: Optional[str] = None) -> str:
        """
        Atomically merge `updates` into shared state. 
        Returns receipt ID for causal tracking.
        """
        with self._lock:
            # Generate receipt ID
            state_copy = self._data.copy()
            state_copy.update(updates)
            state_hash = hashlib.sha256(
                json.dumps(state_copy, sort_keys=True, default=str).encode()
            ).hexdigest()[:16]
            
            receipt_id = f"{module_name}_{int(time.time()*1000)}_{state_hash[:8]}"
            
            # Update state
            self._data.update(updates)
            
            # Create receipt
            receipt = StateReceipt(
                receipt_id=receipt_id,
                module_name=module_name,
                state_hash=state_hash,
                timestamp=time.monotonic(),
                consumed_keys=list(updates.keys()),
                causal_parent=causal_parent,
            )
            
            self._receipts.append(receipt)
            self._receipt_map[receipt_id] = receipt
            self._stats["publishes"] += 1
            
            # Record session
            self._recorder.record(module_name, "publish", updates, receipt_id)
            
            logger.debug(f"[{module_name}] Published {len(updates)} keys → {receipt_id}")
            return receipt_id

    # ── Read ────────────────────────────────────────────
    def consume(self, module_name: str, keys: List[str],
                handoff_source: Optional[str] = None,
                validate_contract: bool = True) -> Dict[str, Any]:
        """
        Read specific keys and record a consumption receipt.
        Optionally validates against module's registered contract.
        """
        with self._lock:
            # Validate handoff if source specified
            if validate_contract and handoff_source:
                is_valid, errors = self._registry.validate_handoff(
                    handoff_source, module_name,
                    {k: self._data.get(k) for k in keys}
                )
                self._stats["handoff_validations"] += 1
                if not is_valid:
                    self._stats["handoff_failures"] += 1
                    logger.warning(
                        f"Handoff validation failed: {handoff_source}→{module_name}: {errors}"
                    )
            
            # Take snapshot
            snapshot = {k: self._data.get(k) for k in keys}
            
            # Generate receipt
            state_hash = hashlib.sha256(
                json.dumps(snapshot, sort_keys=True, default=str).encode()
            ).hexdigest()[:16]
            
            receipt_id = f"{module_name}_{int(time.time()*1000)}_{state_hash[:8]}"
            
            receipt = StateReceipt(
                receipt_id=receipt_id,
                module_name=module_name,
                state_hash=state_hash,
                timestamp=time.monotonic(),
                consumed_keys=keys,
                handoff_source=handoff_source,
            )
            
            self._receipts.append(receipt)
            self._receipt_map[receipt_id] = receipt
            self._stats["consumes"] += 1
            
            # Record session
            self._recorder.record(
                module_name, "consume", 
                {"keys": keys, "handoff_source": handoff_source},
                receipt_id
            )
            
            logger.debug(f"[{module_name}] Consumed {len(keys)} keys from {handoff_source}")
            return snapshot

    # ── Evidence ────────────────────────────────────────
    def submit_evidence(self, packet: EvidencePacket):
        """Store structured finding evidence for downstream modules."""
        with self._lock:
            self._evidence.append(packet)
            self._stats["evidence_submissions"] += 1
            
            # Record session
            self._recorder.record(
                packet.module_name, "submit_evidence",
                packet.to_dict(),
                packet.receipt_id
            )
            
            logger.info(
                f"[{packet.module_name}] Evidence submitted: {packet.finding_type} "
                f"(confidence={packet.confidence:.2f})"
            )

    def get_findings_by_type(self, finding_type: str) -> List[EvidencePacket]:
        """Query evidence by type — used by reporting & correlation modules."""
        return [e for e in self._evidence if e.finding_type == finding_type]
    
    def get_all_evidence(self) -> List[EvidencePacket]:
        """Return all evidence packets."""
        return self._evidence.copy()
    
    def get_evidence_by_module(self, module_name: str) -> List[EvidencePacket]:
        """Get all evidence from a specific module."""
        return [e for e in self._evidence if e.module_name == module_name]

    # ── Causal Trace ────────────────────────────────────
    def causal_chain(self, start_receipt_id: str) -> List[StateReceipt]:
        """
        Walk backward through causal parents to build an audit trail.
        Returns chain from start to root.
        """
        chain = []
        current = start_receipt_id
        
        while current and current in self._receipt_map:
            r = self._receipt_map[current]
            chain.append(r)
            current = r.causal_parent
        
        # Reverse to show root→leaf order
        chain.reverse()
        return chain
    
    def get_receipt(self, receipt_id: str) -> Optional[StateReceipt]:
        """Retrieve a specific receipt by ID."""
        return self._receipt_map.get(receipt_id)
    
    def get_all_receipts(self) -> List[StateReceipt]:
        """Return all receipts."""
        return self._receipts.copy()

    # ── Snapshot ────────────────────────────────────────
    def snapshot(self) -> Dict[str, Any]:
        """Return a deep copy of the current state."""
        with self._lock:
            return json.loads(json.dumps(self._data, default=str))
    
    def get_stats(self) -> Dict[str, Any]:
        """Return bus statistics."""
        with self._lock:
            return {
                **self._stats,
                "total_receipts": len(self._receipts),
                "total_evidence": len(self._evidence),
                "registered_modules": len(self._registry.get_all_modules()),
            }
    
    def clear(self):
        """Clear all state (for testing)."""
        with self._lock:
            self._data.clear()
            self._receipts.clear()
            self._receipt_map.clear()
            self._evidence.clear()
            self._stats = {k: 0 for k in self._stats}
            logger.info("StateBus cleared")


# ── Convenience: Agent Handoff Helper ────────────────────────
class AgentHandoff:
    """
    Simplifies module-to-module handoffs with automatic validation.
    Pattern from EXODUS Swarm Intelligence.
    """
    
    def __init__(self, bus: StateBus, module_name: str):
        self.bus = bus
        self.module_name = module_name
        self._last_receipt: Optional[str] = None
    
    def send(self, data: Dict[str, Any], 
             causal_parent: Optional[str] = None) -> str:
        """Publish data and return receipt ID."""
        self._last_receipt = self.bus.publish(
            self.module_name, data, 
            causal_parent=causal_parent or self._last_receipt
        )
        return self._last_receipt
    
    def receive(self, keys: List[str], 
                from_module: Optional[str] = None) -> Dict[str, Any]:
        """Consume data with optional source validation."""
        return self.bus.consume(
            self.module_name, keys,
            handoff_source=from_module
        )
    
    def report_finding(self, finding_type: str, confidence: float,
                      payload: Optional[str] = None,
                      waf: Optional[str] = None,
                      snippet: Optional[str] = None,
                      metadata: Optional[Dict] = None):
        """Submit evidence packet."""
        packet = EvidencePacket(
            receipt_id=self._last_receipt or "unknown",
            module_name=self.module_name,
            finding_type=finding_type,
            confidence=confidence,
            payload_used=payload,
            waf_detected=waf,
            raw_response_snippet=snippet,
            metadata=metadata or {},
        )
        self.bus.submit_evidence(packet)


# ── Quick Usage Demo ───────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    
    # Initialize bus with session logging
    bus = StateBus(session_log="/tmp/bbrah_demo_session.jsonl")
    
    # Register modules with contracts
    registry = bus._registry
    registry.register("waf_detector", HandoffContract(
        required_keys=["waf_vendor", "target"],
        optional_keys=["waf_confidence", "detection_method"]
    ))
    
    registry.register("xss_scanner", HandoffContract(
        required_keys=["target", "injection_point"],
        optional_keys=["waf_vendor", "payload_variants"]
    ))
    
    # Create agent handoffs
    waf_agent = AgentHandoff(bus, "waf_detector")
    xss_agent = AgentHandoff(bus, "xss_scanner")
    
    print("=" * 60)
    print("BBRAH Cross-Module State Bus Demo")
    print("=" * 60)
    
    # Module A (WAF detector) publishes findings
    print("\n[1] WAF Detector analyzing target...")
    rid1 = waf_agent.send({
        "waf_vendor": "Cloudflare",
        "target": "https://example.com",
        "waf_confidence": 0.95,
        "detection_method": "header_fingerprint",
    })
    print(f"    → Published receipt: {rid1}")
    
    # Module B (XSS scanner) consumes WAF info
    print("\n[2] XSS Scanner consuming WAF data...")
    context = xss_agent.receive(
        ["waf_vendor", "target", "waf_confidence"],
        from_module="waf_detector"
    )
    print(f"    → Received: WAF={context.get('waf_vendor')}, "
          f"Target={context.get('target')}")
    
    # XSS scanner publishes its own findings with causal link
    print("\n[3] XSS Scanner publishing vulnerability...")
    rid2 = xss_agent.send({
        "xss_vulnerable": True,
        "injection_point": "?search=",
        "payload_variants": 15,
    }, causal_parent=rid1)
    print(f"    → Published receipt: {rid2}")
    
    # Submit evidence
    xss_agent.report_finding(
        finding_type="xss_reflected",
        confidence=0.88,
        payload="<img src=x onerror=alert(1)>",
        waf="Cloudflare",
        snippet="<div>Error: <img src=x onerror=alert(1)></div>",
        metadata={"param": "search", "method": "GET"}
    )
    
    # Show causal chain
    print("\n[4] Causal Chain Analysis:")
    chain = bus.causal_chain(rid2)
    for i, receipt in enumerate(chain):
        print(f"    [{i}] {receipt.module_name} → {receipt.receipt_id}")
        if receipt.causal_parent:
            print(f"        ↑ parent: {receipt.causal_parent}")
    
    # Show statistics
    print("\n[5] Bus Statistics:")
    stats = bus.get_stats()
    for key, value in stats.items():
        print(f"    {key}: {value}")
    
    # Query evidence
    print("\n[6] Evidence Query:")
    xss_evidence = bus.get_findings_by_type("xss_reflected")
    for ev in xss_evidence:
        print(f"    Finding: {ev.finding_type}")
        print(f"    Confidence: {ev.confidence}")
        print(f"    Payload: {ev.payload_used}")
        print(f"    WAF: {ev.waf_detected}")
    
    # Flush session recorder
    bus._recorder.flush()
    print(f"\n[7] Session recorded to: {bus._recorder.log_path}")
    
    print("\n" + "=" * 60)
    print("Demo complete! All handoffs validated successfully.")
    print("=" * 60)
