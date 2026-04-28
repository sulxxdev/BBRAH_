"""
TOR Manager v1.0 - Circuit Rotation & Identity Management
Manage TOR connections with Stem controller.
"""
import socket
import time
import logging
from typing import Optional, Tuple, Callable
from contextlib import contextmanager
import requests

logger = logging.getLogger(__name__)


class TorManager:
    """
    Manage TOR connections with Stem controller.
    Handles circuit rotation, IP verification, and graceful fallback.
    """

    def __init__(
        self,
        control_port: int = 9051,
        socks_port: int = 9050,
        password: Optional[str] = None,
        auto_start: bool = False,
    ):
        self.control_port = control_port
        self.socks_port = socks_port
        self.password = password
        self.controller = None
        self._stem_available = False

        try:
            from stem import Signal
            from stem.control import Controller
            self.Signal = Signal
            self.Controller = Controller
            self._stem_available = True
        except ImportError:
            logger.warning("stem library not installed. Circuit rotation disabled.")
            self._stem_available = False

        self.proxies = {
            "http": f"socks5://127.0.0.1:{socks_port}",
            "https": f"socks5://127.0.0.1:{socks_port}",
        }

        if auto_start:
            self.connect()

    def connect(self) -> bool:
        """Establish connection to TOR control port."""
        if not self._stem_available:
            return False

        try:
            self.controller = self.Controller.from_port(port=self.control_port)
            if self.password:
                self.controller.authenticate(password=self.password)
            else:
                self.controller.authenticate()
            logger.info("Connected to TOR control port")
            return True
        except Exception as e:
            logger.error(f"Failed to connect to TOR control port: {e}")
            return False

    def get_current_ip(self) -> Optional[str]:
        """Get current TOR exit node IP."""
        try:
            resp = requests.get("https://check.torproject.org/", proxies=self.proxies, timeout=10)
            if "Congratulations" in resp.text:
                # Extract IP
                import re
                match = re.search(r"Your IP address appears to be: <b>([^<]+)</b>", resp.text)
                if match:
                    return match.group(1)
            resp = requests.get("https://api.ipify.org", proxies=self.proxies, timeout=10)
            return resp.text.strip()
        except Exception as e:
            logger.debug(f"Failed to get TOR IP: {e}")
            return None

    def renew_circuit(self) -> bool:
        """Request a new TOR circuit (new exit node)."""
        if not self._stem_available or not self.controller:
            logger.warning("Cannot renew circuit: stem not available")
            return False

        try:
            self.controller.signal(self.Signal.NEWNYM)
            time.sleep(2)  # Wait for circuit establishment
            new_ip = self.get_current_ip()
            logger.info(f"TOR circuit renewed. New IP: {new_ip}")
            return True
        except Exception as e:
            logger.error(f"Failed to renew TOR circuit: {e}")
            return False

    def ensure_tor_running(self) -> bool:
        """Check if TOR is reachable on SOCKS port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex(("127.0.0.1", self.socks_port))
            sock.close()
            return result == 0
        except Exception:
            return False

    @property
    def is_ready(self) -> bool:
        return self.ensure_tor_running()

    def close(self):
        if self.controller:
            self.controller.close()

    @contextmanager
    def rotated_session(self, requests_per_circuit: int = 20):
        """Context manager that auto-rotates circuits every N requests."""
        if not self.connect():
            logger.warning("Using direct connection (TOR unavailable)")
            yield self
            return

        request_count = 0
        try:
            for _ in range(requests_per_circuit):
                yield self
                request_count += 1
                if request_count >= requests_per_circuit:
                    self.renew_circuit()
                    request_count = 0
        finally:
            self.close()
