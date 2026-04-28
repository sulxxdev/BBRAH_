"""Scan State Persistence for workflow commands."""
import json
import time
from pathlib import Path
from dataclasses import asdict

STATE_DIR = Path("output/scan_states")
STATE_DIR.mkdir(parents=True, exist_ok=True)

def save_state(domain: str, knowledge: "TargetKnowledge", phase: str):
    """Save current scan state to a JSON file."""
    state = {
        "domain": domain,
        "phase": phase,
        "timestamp": time.time(),
        "findings": knowledge.findings,
        "endpoints": knowledge.endpoints,
        "parameters": knowledge.parameters,
        "forms": knowledge.forms,
        "reflected_params": knowledge.reflected_params,
        "waf": knowledge.waf_detected,
        "api_endpoints": knowledge.api_endpoints,
    }
    fname = f"{domain.replace('.', '_')}_state.json"
    with open(STATE_DIR / fname, "w") as f:
        json.dump(state, f, indent=2, default=str)

def load_state(domain: str) -> dict:
    """Load saved state and return knowledge data."""
    fname = f"{domain.replace('.', '_')}_state.json"
    path = STATE_DIR / fname
    if path.exists():
        with open(path) as f:
            return json.load(f)
    return None
