"""
BBRAH Profile System — YAML Workspace + Scan Profiles
=======================================================
Sources:
  - NightOwl nightowl.yaml: mode (semi/full), threads, timeout, scope, rate_limit
    (NightOwl, MIT, 2026) — config --init + config --validate pattern
    
  - reconx workspace structure: workspaces/domain/phase{1-6}_output.json
    (reconx, MIT, 2026) — per-target workspace with phase isolation
    
  - Blue Whale scan profiles: --profile aggressive for deeper testing
    (arif39x/blue.whale, 2026) — aggressive/balanced/stealth presets
    
  - SABER workspace commands: open|list|export with session persistence
    (zakirkun/saber-ai, MIT, 2026) — workspace lifecycle management
    
  - SecureAPI configs/default.yaml: suites, jwt_algorithms, test_users, timeout
    (jessmail/secure-api-analyzer, MIT, 2026) — YAML config with payload banks
"""

import os
import yaml
import json
import shutil
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ═══════════════════════════════════════════════════════════════
# 1. PROFILE CONFIGURATION MODEL
# ═══════════════════════════════════════════════════════════════

@dataclass
class ScanProfile:
    """A named scan profile with preset parameters."""
    name: str
    rps: int = 5                # requests per second
    timeout: int = 30           # request timeout
    concurrency: int = 10       # parallel workers
    retries: int = 3
    delay_min: float = 0.0      # minimum delay between requests
    follow_redirects: bool = False
    verify_ssl: bool = True
    user_agent: str = "BBRAH/1.0"
    waf_bypass_level: int = 1   # obfuscation level 1-5
    exploit_mode: str = "semi"  # manual|semi|auto

    @classmethod
    def presets(cls) -> Dict[str, "ScanProfile"]:
        """Pre-configured scan profiles — pattern from NightOwl + Blue Whale."""
        return {
            "stealth": cls(
                name="stealth", rps=1, timeout=60, concurrency=3,
                retries=5, delay_min=2.0, waf_bypass_level=1, exploit_mode="manual",
            ),
            "balanced": cls(
                name="balanced", rps=5, timeout=30, concurrency=10,
                retries=3, delay_min=0.5, waf_bypass_level=2, exploit_mode="semi",
            ),
            "aggressive": cls(
                name="aggressive", rps=20, timeout=15, concurrency=30,
                retries=1, delay_min=0.0, waf_bypass_level=5, exploit_mode="auto",
            ),
            "api": cls(
                name="api", rps=10, timeout=20, concurrency=15,
                retries=2, delay_min=0.2, waf_bypass_level=2, exploit_mode="semi",
                user_agent="BBRAH-API/1.0",
            ),
        }


# ═══════════════════════════════════════════════════════════════
# 2. WORKSPACE MANAGER (reconx + SABER pattern)
# ═══════════════════════════════════════════════════════════════

@dataclass
class Workspace:
    """Per-target workspace with phase isolation and resume support."""
    target: str
    base_dir: Path
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    phases: Dict[str, Any] = field(default_factory=lambda: {
        "recon": {"status": "pending"},
        "enum": {"status": "pending"},
        "analyze": {"status": "pending"},
        "inject": {"status": "pending"},
        "exploit": {"status": "pending"},
        "report": {"status": "pending"},
    })

    @property
    def phase_dir(self) -> Path:
        return self.base_dir / "phases"

    @property
    def raw_dir(self) -> Path:
        return self.base_dir / "raw"

    @property
    def logs_dir(self) -> Path:
        return self.base_dir / "logs"

    @property
    def exploits_dir(self) -> Path:
        return self.base_dir / "exploits"

    def ensure_dirs(self):
        for d in [self.phase_dir, self.raw_dir, self.logs_dir, self.exploits_dir]:
            d.mkdir(parents=True, exist_ok=True)

    def save_phase(self, phase: str, data: Any):
        filepath = self.phase_dir / f"{phase}_output.json"
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
        self.phases[phase]["status"] = "completed"
        self.phases[phase]["file"] = str(filepath)

    def load_phase(self, phase: str) -> Optional[Any]:
        filepath = self.phase_dir / f"{phase}_output.json"
        if filepath.exists():
            with open(filepath) as f:
                return json.load(f)
        return None

    def is_phase_done(self, phase: str) -> bool:
        return self.phases.get(phase, {}).get("status") == "completed"

    def status_summary(self) -> Dict[str, str]:
        return {p: d["status"] for p, d in self.phases.items()}


class ProfileManager:
    """
    Central profile and workspace management for BBRAH.

    Features (from NightOwl + reconx + SABER):
      - YAML-based config with scan profiles
      - Per-target workspace directories
      - Phase isolation with resume support
      - Profile presets: stealth, balanced, aggressive, api
      - Scope management for authorized targets
    """

    CONFIG_DIR = Path.home() / ".config" / "bbrah"
    WORKSPACES_DIR = Path.cwd() / "bbrah_workspaces"

    def __init__(self, config_path: Optional[Path] = None):
        self.config_path = Path(config_path) if config_path else self.CONFIG_DIR / "config.yaml"
        self.workspaces_dir = self.WORKSPACES_DIR
        self.config: Dict[str, Any] = {}
        self._workspaces: Dict[str, Workspace] = {}

    # ── Config Management (NightOwl pattern) ──────────────
    def init_config(self) -> Path:
        """Generate a default config file. Pattern: nightowl config --init."""
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        default_config = {
            "bbrah_version": "1.0.0",
            "profiles": {
                name: {
                    "rps": p.rps,
                    "timeout": p.timeout,
                    "concurrency": p.concurrency,
                    "retries": p.retries,
                    "delay_min": p.delay_min,
                    "follow_redirects": p.follow_redirects,
                    "verify_ssl": p.verify_ssl,
                    "user_agent": p.user_agent,
                    "waf_bypass_level": p.waf_bypass_level,
                    "exploit_mode": p.exploit_mode,
                }
                for name, p in ScanProfile.presets().items()
            },
            "default_profile": "balanced",
            "scope": {
                "allowed_hosts": [],
                "allowed_networks": [],
                "excluded_hosts": [],
            },
            "modules": {
                "sqli": {"enabled": True, "dbms": ["mysql", "postgresql", "mssql"]},
                "xss": {"enabled": True, "csp_bypass": True},
                "ssrf": {"enabled": True, "cloud_metadata": True, "obfuscation_level": 2},
                "jwt": {"enabled": True, "attacks": ["none", "rs-to-hs", "jwk", "blank", "null"]},
                "idor": {"enabled": True, "test_user_roles": ["user", "admin"]},
                "nosql": {"enabled": True},
                "race": {"enabled": True, "concurrent_requests": 10},
                "bizlogic": {"enabled": True},
            },
            "notifications": {
                "discord_webhook_url": "",
                "telegram_bot_token": "",
                "telegram_chat_id": "",
                "notify_on": ["critical", "high"],
            },
            "reporting": {
                "default_format": "html",
                "include_poc": True,
                "include_curl": True,
                "cvss_scoring": True,
            },
        }

        with open(self.config_path, "w") as f:
            yaml.dump(default_config, f, default_flow_style=False, sort_keys=False)
        return self.config_path

    def load_config(self) -> Dict[str, Any]:
        if self.config_path.exists():
            with open(self.config_path) as f:
                self.config = yaml.safe_load(f) or {}
        return self.config

    def validate_config(self) -> List[str]:
        """Validate config. Pattern: nightowl config --validate."""
        errors = []
        cfg = self.load_config()
        scope = cfg.get("scope", {})
        hosts = scope.get("allowed_hosts", [])
        if not hosts:
            errors.append("WARNING: No allowed hosts configured. "
                          "Add targets to scope.allowed_hosts.")
        return errors

    # ── Profile Resolution ────────────────────────────────
    def get_profile(self, name: str = "balanced") -> ScanProfile:
        """Resolve a profile by name from config or presets."""
        cfg = self.load_config()
        profiles = cfg.get("profiles", {})
        if name in profiles:
            # Merge preset with custom config
            preset = ScanProfile.presets().get(name, ScanProfile(name="custom"))
            custom = profiles[name]
            return ScanProfile(**{**preset.__dict__, **custom})
        presets = ScanProfile.presets()
        return presets.get(name, presets["balanced"])

    # ── Workspace Management (reconx + SABER pattern) ─────
    def create_workspace(self, target: str) -> Workspace:
        """Create a per-target workspace directory structure."""
        safe_name = target.replace("://", "_").replace("/", "_").replace(":", "_")
        ws_dir = self.workspaces_dir / safe_name

        ws = Workspace(target=target, base_dir=ws_dir)
        ws.ensure_dirs()

        # Save workspace manifest
        manifest = {
            "target": target,
            "created_at": ws.created_at,
            "phases": ws.phases,
        }
        with open(ws_dir / "manifest.json", "w") as f:
            json.dump(manifest, f, indent=2)

        self._workspaces[target] = ws
        return ws

    def get_workspace(self, target: str) -> Optional[Workspace]:
        if target in self._workspaces:
            return self._workspaces[target]
        safe_name = target.replace("://", "_").replace("/", "_").replace(":", "_")
        ws_dir = self.workspaces_dir / safe_name
        manifest_file = ws_dir / "manifest.json"
        if manifest_file.exists():
            with open(manifest_file) as f:
                manifest = json.load(f)
            ws = Workspace(target=target, base_dir=ws_dir, created_at=manifest["created_at"])
            ws.phases = manifest.get("phases", ws.phases)
            ws.ensure_dirs()
            self._workspaces[target] = ws
            return ws
        return None

    def list_workspaces(self) -> List[Dict[str, Any]]:
        """List all existing workspaces. Pattern: saber workspace list."""
        results = []
        if self.workspaces_dir.exists():
            for ws_dir in sorted(self.workspaces_dir.iterdir()):
                manifest = ws_dir / "manifest.json"
                if manifest.exists():
                    with open(manifest) as f:
                        data = json.load(f)
                    results.append({
                        "target": data["target"],
                        "created_at": data["created_at"],
                        "phases": data.get("phases", {}),
                    })
        return results

    def export_workspace(self, target: str, output_path: str):
        """Export workspace as archive. Pattern: saber workspace export."""
        ws = self.get_workspace(target)
        if not ws:
            raise FileNotFoundError(f"No workspace for target: {target}")
        archive_name = output_path or f"bbrah_export_{target.replace('://', '_')}.zip"
        shutil.make_archive(
            archive_name.replace(".zip", ""),
            "zip",
            ws.base_dir,
        )

    # ── Scope Validation (NightOwl scope manager) ─────────
    def is_in_scope(self, url: str) -> bool:
        """Check if a URL is within authorized scope."""
        from urllib.parse import urlparse
        cfg = self.load_config()
        scope = cfg.get("scope", {})
        hostname = urlparse(url).hostname or ""

        excluded = scope.get("excluded_hosts", [])
        for ex in excluded:
            if ex in hostname or (ex.startswith("*") and hostname.endswith(ex[1:])):
                return False

        allowed = scope.get("allowed_hosts", [])
        if not allowed:
            return True  # No restrictions set
        for al in allowed:
            if al in hostname or (al.startswith("*") and hostname.endswith(al[1:])):
                return True
        return False


# ── Quick demo ─────────────────────────────────────────────────
if __name__ == "__main__":
    pm = ProfileManager()

    # Initialize config
    config_path = pm.init_config()
    print(f"Config: {config_path}")

    # Create workspace
    ws = pm.create_workspace("https://example.com")
    print(f"Workspace: {ws.base_dir}")
    print(f"Phases: {ws.status_summary()}")

    # List all
    for w in pm.list_workspaces():
        print(f"  Target: {w['target']}, Created: {w['created_at']}")

    # Profile resolution
    profile = pm.get_profile("aggressive")
    print(f"Profile: {profile}")
