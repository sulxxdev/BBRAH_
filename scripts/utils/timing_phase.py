"""
Phase wrapper: Web Timing Side-Channel Attacks
Integrates modules.timing_attack into phase_runner.
"""
import os, sys
os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import asyncio, json

async def run(domain: str, parameters: list = None, endpoints: list = None):
    from modules.timing_attack import hunt_timing_attacks
    result = await hunt_timing_attacks(domain, parameters, endpoints)
    return {
        "findings": result.get("findings", []),
        "meta": {
            "tested": result.get("tested", 0),
            "baseline": result.get("baseline", {}),
        },
    }

PHASE_DEF = {
    "id": "timing_attack",
    "name": "Web Timing Side-Channel Attacks",
    "code": """
from modules.timing_attack import hunt_timing_attacks
result = await hunt_timing_attacks("{domain}", {parameters_json}, {endpoints_json})
findings = result.get("findings", [])
meta = {{"tested": result.get("tested", 0), "baseline": result.get("baseline", {{}})}}
""",
}

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(run(target))
    print(json.dumps(result, indent=2, default=str))
