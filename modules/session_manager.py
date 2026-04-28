"""
BBRAH Session Manager
Creates and manages persistent bug‑hunting sessions.
Each session is a JSON file under sessions/.
"""

import json
import os
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any, List

SESSIONS_DIR = Path("sessions")
SESSIONS_DIR.mkdir(exist_ok=True)

class Session:
    def __init__(self, session_id: str, target: str, session_type: str):
        self.session_id = session_id
        self.target = target
        self.session_type = session_type
        self.created_at = time.time()
        self.updated_at = time.time()
        self.current_phase = "init"
        self.data: Dict[str, Any] = {
            "subdomains": [],
            "technologies": [],
            "endpoints": [],
            "params": [],
            "forms": [],
            "findings": [],
            "cloud_findings": [],
            "dorks": [],
        }
        self.completed_phases: List[str] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "target": self.target,
            "session_type": self.session_type,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "current_phase": self.current_phase,
            "data": self.data,
            "completed_phases": self.completed_phases,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Session":
        s = cls(d["session_id"], d["target"], d["session_type"])
        s.created_at = d["created_at"]
        s.updated_at = d["updated_at"]
        s.current_phase = d["current_phase"]
        s.data = d["data"]
        s.completed_phases = d.get("completed_phases", [])
        return s


class SessionManager:
    def __init__(self):
        self.sessions: Dict[str, Session] = {}

    def create_session(self, target: str, session_type: str) -> Session:
        sid = f"{session_type}_{target.replace('.','_')}_{uuid.uuid4().hex[:8]}"
        session = Session(sid, target, session_type)
        self._save(session)
        return session

    def load_latest(self, session_type: Optional[str] = None) -> Optional[Session]:
        """Load the most recent session, optionally filtered by type."""
        if not SESSIONS_DIR.exists():
            return None
            
        files = sorted(SESSIONS_DIR.glob("*.json"), key=os.path.getmtime, reverse=True)
        for f in files:
            try:
                with open(f) as fp:
                    data = json.load(fp)
                if session_type and data.get("session_type") != session_type:
                    continue
                return Session.from_dict(data)
            except Exception:
                continue
        return None

    def load_session(self, session_id: str) -> Optional[Session]:
        path = SESSIONS_DIR / f"{session_id}.json"
        if not path.exists():
            return None
        try:
            with open(path) as f:
                data = json.load(f)
            return Session.from_dict(data)
        except Exception:
            return None

    def _save(self, session: Session):
        session.updated_at = time.time()
        path = SESSIONS_DIR / f"{session.session_id}.json"
        with open(path, "w") as f:
            json.dump(session.to_dict(), f, indent=2, default=str)

    def update_phase(self, session: Session, phase: str, new_data: Optional[Dict[str, Any]] = None):
        session.current_phase = phase
        if new_data:
            session.data.update(new_data)
        if phase not in session.completed_phases:
            session.completed_phases.append(phase)
        self._save(session)

    def list_sessions(self) -> List[Dict[str, str]]:
        sessions = []
        if not SESSIONS_DIR.exists():
            return sessions
            
        for f in sorted(SESSIONS_DIR.glob("*.json"), key=os.path.getmtime, reverse=True):
            try:
                with open(f) as fp:
                    data = json.load(fp)
                sessions.append({
                    "id": data["session_id"],
                    "type": data["session_type"],
                    "target": data["target"],
                    "phase": data["current_phase"],
                    "updated": datetime.fromtimestamp(data["updated_at"]).isoformat()
                })
            except Exception:
                continue
        return sessions
