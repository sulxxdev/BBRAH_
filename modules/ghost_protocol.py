"""
Ghost Protocol v1.0 — Stealth extension for Monster Bug Bounty Agent v3.0.
Evades AI WAFs through TLS impersonation (JA3/HTTP2), Gaussian jitter,
browser header rotation, CSS honeypot detection, and TOR circuit cycling.
"""

import asyncio
import logging
import random
import re
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass

from bs4 import BeautifulSoup
from curl_cffi import requests as curl_requests
from curl_cffi.requests import Session

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# 1. TOR Manager (Auto-start, Circuit Rotation)
# ----------------------------------------------------------------------
class TorManager:
    """Manage TOR daemon and circuit renewal."""

    def __init__(self, tor_binary: str = "tor", socks_port: int = 9050, control_port: int = 9051):
        self.tor_binary = tor_binary
        self.socks_port = socks_port
        self.control_port = control_port
        self.process: Optional[subprocess.Popen] = None
        self._circuit_counter = 0
        self._started_by_us = False

    def is_running(self) -> bool:
        """Check if TOR is already running on the SOCKS port."""
        try:
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            result = s.connect_ex(('127.0.0.1', self.socks_port))
            s.close()
            return result == 0
        except Exception:
            return False

    def start(self) -> bool:
        """Launch TOR daemon if not already running."""
        if self.is_running():
            logger.info(f"TOR already running on port {self.socks_port}")
            return True

        # Try to find tor binary
        tor_path = None
        for candidate in [self.tor_binary, "/usr/bin/tor", "/usr/local/bin/tor", "C:\\Program Files\\Tor\\tor.exe"]:
            try:
                subprocess.run([candidate, "--version"], capture_output=True, timeout=5)
                tor_path = candidate
                break
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue

        if not tor_path:
            logger.error("TOR binary not found. Please install tor or provide path via --tor-binary")
            logger.info("Ubuntu: sudo apt install tor | macOS: brew install tor | Windows: Tor Expert Bundle")
            return False

        try:
            self.process = subprocess.Popen(
                [tor_path, "--SocksPort", str(self.socks_port), "--ControlPort", str(self.control_port)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._started_by_us = True
            time.sleep(3)  # Allow TOR to bootstrap
            if self.is_running():
                logger.info(f"TOR started on SOCKS5 port {self.socks_port}")
                return True
            else:
                logger.error("TOR process started but not listening on port")
                return False
        except FileNotFoundError:
            logger.error(f"TOR binary not found at {tor_path}")
            return False
        except Exception as e:
            logger.error(f"Failed to start TOR: {e}")
            return False

    def stop(self):
        """Terminate TOR daemon if we started it."""
        if self.process and self._started_by_us:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
            logger.info("TOR stopped")
        elif self.process:
            logger.debug("TOR was already running, not stopping")

    def rotate_circuit(self) -> bool:
        """Signal TOR to build a new circuit (requires ControlPort)."""
        try:
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(('127.0.0.1', self.control_port))
            s.send(b'AUTHENTICATE\r\n')
            resp = s.recv(1024)
            if b'250 OK' not in resp and b'OK' not in resp.upper():
                logger.debug("TOR control auth skipped (maybe password protected or no auth required)")
                # Try without auth anyway
            s.send(b'SIGNAL NEWNYM\r\n')
            resp = s.recv(1024)
            s.close()
            if b'250' in resp or b'OK' in resp.upper():
                self._circuit_counter += 1
                logger.debug(f"TOR circuit rotated (#{self._circuit_counter})")
                return True
            else:
                logger.debug(f"TOR circuit rotation response: {resp}")
                return False
        except Exception as e:
            logger.debug(f"Circuit rotation failed: {e}")
            return False


# ----------------------------------------------------------------------
# 2. Ghost Session (JA3/HTTP2 Impersonation)
# ----------------------------------------------------------------------
class GhostSession:
    """
    curl_cffi session with exact browser TLS fingerprint.
    Proxies all traffic through TOR automatically.
    """

    IMPERSONATES = {
        "chrome120": "chrome120",
        "chrome124": "chrome124",
        "safari": "safari15_5",
        "firefox": "firefox116",
        "edge": "edge101",
        "realworld": "chrome110",
    }

    def __init__(
        self,
        impersonate: str = "chrome124",
        tor_proxy: bool = False,
        tor_port: int = 9050,
    ):
        self.impersonate = impersonate
        self.proxies = {}
        if tor_proxy:
            self.proxies = {
                "http": f"socks5://127.0.0.1:{tor_port}",
                "https": f"socks5://127.0.0.1:{tor_port}",
            }
        
        imp_value = self.IMPERSONATES.get(impersonate, "chrome124")
        self.session = Session(impersonate=imp_value, proxies=self.proxies if tor_proxy else None)
        self.tor_manager: Optional[TorManager] = None
        if tor_proxy:
            self.tor_manager = TorManager(socks_port=tor_port)

    def __enter__(self):
        if self.tor_manager:
            self.tor_manager.start()
        return self

    def __exit__(self, *args):
        if self.tor_manager:
            self.tor_manager.stop()

    def request(self, method: str, url: str, **kwargs) -> curl_requests.Response:
        """Wrapper that uses curl_cffi with impersonation."""
        return self.session.request(method, url, **kwargs)

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs):
        return self.request("POST", url, **kwargs)

    def rotate_circuit_if_needed(self, request_count: int, interval: int = 10):
        """Rotate TOR circuit every N requests."""
        if self.tor_manager and request_count % interval == 0:
            self.tor_manager.rotate_circuit()


# ----------------------------------------------------------------------
# 3. Jitter Engine (Gaussian Human Timing)
# ----------------------------------------------------------------------
class JitterEngine:
    """
    Gaussian jitter with session‑based slowdown (heat factor).
    Simulates human browsing patterns with increasing caution over time.
    """

    def __init__(self, base_delay: float = 1.5, heat_factor: float = 1.2, min_delay: float = 0.2):
        self.session_start = time.time()
        self.base_delay = base_delay
        self.heat_factor = heat_factor
        self.min_delay = min_delay
        self.request_count = 0

    def human_delay(self, base: Optional[float] = None, profile: str = "stealth") -> float:
        """
        Sleep for a human‑like duration.
        Returns the actual delay used.
        
        Profiles:
        - fast: 0.2-0.5s
        - stealth: 1-3s
        - paranoid: 3-10s
        """
        profile_delays = {
            "fast": (0.2, 0.5),
            "stealth": (1.0, 3.0),
            "paranoid": (3.0, 10.0),
        }
        
        if base is None:
            min_d, max_d = profile_delays.get(profile, (1.0, 3.0))
            base = random.uniform(min_d, max_d)

        elapsed_hours = (time.time() - self.session_start) / 3600.0
        slowdown = min(2.0, 1.0 + elapsed_hours * self.heat_factor)  # Max 2x slower
        
        # Gaussian jitter: ±20% standard deviation
        jitter = random.gauss(0, base * 0.2)
        delay = base * slowdown + jitter
        delay = max(self.min_delay, delay)  # Minimum delay
        
        time.sleep(delay)
        self.request_count += 1
        return delay

    def get_stats(self) -> Dict:
        """Return jitter statistics."""
        return {
            "session_duration": time.time() - self.session_start,
            "request_count": self.request_count,
            "avg_delay": self.base_delay,
        }


# ----------------------------------------------------------------------
# 4. Header Rotator (Client Hints + Intra‑site Referers)
# ----------------------------------------------------------------------
class HeaderRotator:
    """
    Rotate full browser headers including Sec-CH-UA and Sec-CH-UA-Platform.
    Maintains consistency within a session while varying between sessions.
    """

    POOLS = {
        "chrome124": {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Sec-CH-UA": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
            "Sec-CH-UA-Mobile": "?0",
            "Sec-CH-UA-Platform": '"Windows"',
            "Accept-Language": "en-US,en;q=0.9",
        },
        "chrome120": {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Sec-CH-UA": '"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"',
            "Sec-CH-UA-Mobile": "?0",
            "Sec-CH-UA-Platform": '"Windows"',
            "Accept-Language": "en-US,en;q=0.9",
        },
        "safari": {
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
            "Accept-Language": "en-US,en;q=0.9",
        },
        "firefox": {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
            "Accept-Language": "en-US,en;q=0.5",
        },
        "edge": {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
            "Sec-CH-UA": '"Chromium";v="120", "Microsoft Edge";v="120", "Not-A.Brand";v="99"',
            "Sec-CH-UA-Mobile": "?0",
            "Sec-CH-UA-Platform": '"Windows"',
            "Accept-Language": "en-US,en;q=0.9",
        },
    }

    def __init__(self, pool_name: str = "chrome124"):
        self.pool_name = pool_name
        self.base_pool = self.POOLS.get(pool_name, self.POOLS["chrome124"])

    def get_headers(self, referer_url: Optional[str] = None) -> Dict[str, str]:
        """Return headers with intra‑site referer variation."""
        headers = self.base_pool.copy()
        
        # Add realistic defaults
        headers.setdefault("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
        headers.setdefault("Accept-Encoding", "gzip, deflate, br")
        headers.setdefault("Connection", "keep-alive")
        headers.setdefault("Upgrade-Insecure-Requests", "1")
        headers.setdefault("DNT", "1")
        
        # Intra‑site referer (simulate natural navigation)
        if referer_url:
            parsed = referer_url.rstrip("/")
            variants = [
                parsed,
                parsed + "/",
                parsed + "/search",
                parsed + "/home",
                parsed + "/products",
            ]
            headers["Referer"] = random.choice(variants)
        
        return headers

    def rotate_pool(self) -> str:
        """Switch to a different browser profile."""
        pools = list(self.POOLS.keys())
        current_idx = pools.index(self.pool_name) if self.pool_name in pools else 0
        new_idx = (current_idx + 1) % len(pools)
        self.pool_name = pools[new_idx]
        self.base_pool = self.POOLS[self.pool_name]
        return self.pool_name


# ----------------------------------------------------------------------
# 5. Honeypot Detector (CSS‑aware link filtering)
# ----------------------------------------------------------------------
class HoneypotDetector:
    """
    Detect and skip links hidden via CSS (display:none, visibility:hidden, etc.)
    and traps (white text on white background).
    """

    @staticmethod
    def is_honeypot(tag) -> bool:
        """Check if an <a> tag is likely a honeypot."""
        # Check inline style and parent styles
        styles = []
        for elem in tag.parents:
            style_attr = elem.get("style", "")
            if style_attr:
                styles.append(style_attr)
        styles.append(tag.get("style", ""))
        combined = "; ".join(styles).lower()

        # Hide via display/visibility/opacity/height
        if re.search(r"display\s*:\s*none", combined):
            return True
        if re.search(r"visibility\s*:\s*hidden", combined):
            return True
        if re.search(r"opacity\s*:\s*0(\.0)?", combined):
            return True
        if re.search(r"height\s*:\s*0", combined):
            return True
        if re.search(r"width\s*:\s*0", combined):
            return True
        if re.search(r"position\s*:\s*absolute", combined) and re.search(r"left\s*:\s*-", combined):
            return True

        # Color camouflage (white on white / transparent)
        color_match = re.search(r"color\s*:\s*(#[0-9a-fA-F]{3,6}|rgb\([^)]+\)|white|transparent)", combined)
        bg_match = re.search(r"background(?:-color)?\s*:\s*(#[0-9a-fA-F]{3,6}|rgb\([^)]+\)|white|transparent)", combined)
        if color_match and bg_match:
            color_val = color_match.group(1).lower()
            bg_val = bg_match.group(1).lower()
            if color_val == bg_val or ("fff" in color_val and "fff" in bg_val):
                return True

        # Hidden via aria-hidden or invisible class names
        if tag.get("aria-hidden") == "true":
            return True
        hidden_classes = ["hidden", "invisible", "honeypot", "trap", "spam"]
        class_attr = tag.get("class", [])
        if isinstance(class_attr, str):
            class_attr = class_attr.split()
        for cls in class_attr:
            if any(h in cls.lower() for h in hidden_classes):
                return True

        return False

    @classmethod
    def extract_safe_links(cls, html: str, base_url: str) -> List[str]:
        """Return absolute URLs from <a> tags that are not honeypots."""
        soup = BeautifulSoup(html, "html.parser")
        safe = []
        seen = set()
        
        for a in soup.find_all("a", href=True):
            if cls.is_honeypot(a):
                continue
            
            href = a["href"]
            
            # Skip javascript:, mailto:, tel:, etc.
            if href.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            
            # Build absolute URL
            from urllib.parse import urljoin, urlparse
            full_url = urljoin(base_url, href)
            
            # Validate URL
            parsed = urlparse(full_url)
            if not parsed.scheme or not parsed.netloc:
                continue
            
            # Avoid duplicates
            if full_url not in seen:
                seen.add(full_url)
                safe.append(full_url)
        
        return safe


# ----------------------------------------------------------------------
# 6. Full Ghost Protocol Integration
# ----------------------------------------------------------------------
@dataclass
class GhostStats:
    """Statistics for Ghost Protocol session."""
    requests_made: int = 0
    circuits_rotated: int = 0
    honeypots_avoided: int = 0
    avg_delay: float = 0.0
    errors: int = 0


class GhostProtocol:
    """
    One‑stop stealth wrapper for the entire agent.
    Provides async methods for stealthy HTTP requests with full anti-detection.
    """

    def __init__(
        self,
        profile: str = "stealth",
        tor: bool = True,
        impersonate: str = "chrome124",
        base_delay: Optional[float] = None,
        tor_port: int = 9050,
        tor_binary: Optional[str] = None,
    ):
        self.profile = profile
        self.tor_enabled = tor
        self.stats = GhostStats()

        # Initialize components
        tor_kwargs = {"socks_port": tor_port}
        if tor_binary:
            tor_kwargs["tor_binary"] = tor_binary
            
        self.tor_manager = TorManager(**tor_kwargs) if tor else None
        self.session = GhostSession(impersonate=impersonate, tor_proxy=tor, tor_port=tor_port)
        
        # Set delays based on profile
        if base_delay is None:
            profile_delays = {"fast": 0.3, "stealth": 1.5, "paranoid": 5.0}
            base_delay = profile_delays.get(profile, 1.5)
        
        self.jitter = JitterEngine(base_delay=base_delay)
        self.header_rotator = HeaderRotator(pool_name=impersonate)

        self.request_counter = 0
        self.current_referer: Optional[str] = None

    async def __aenter__(self):
        """Async context manager entry."""
        if self.tor_enabled and self.session.tor_manager:
            if not self.session.tor_manager.start():
                logger.warning("TOR not available, continuing without proxy")
                self.tor_enabled = False
        return self

    async def __aexit__(self, *args):
        """Async context manager exit."""
        if self.session.tor_manager:
            self.session.tor_manager.stop()

    async def stealth_get(self, url: str, headers: Optional[Dict] = None, 
                         timeout: int = 30, **kwargs) -> Optional[curl_requests.Response]:
        """
        Perform a stealthy GET request with full ghost stack:
        - jitter delay
        - rotated headers
        - TOR circuit cycling
        - impersonated TLS fingerprint
        """
        # Apply human delay (skip for testing)
        if self.profile != "test":
            self.jitter.human_delay(profile=self.profile)
        
        # Build headers
        req_headers = self.header_rotator.get_headers(self.current_referer or url)
        if headers:
            req_headers.update(headers)
        
        try:
            resp = self.session.get(url, headers=req_headers, timeout=timeout, **kwargs)
            self.current_referer = url
            self.request_counter += 1
            self.stats.requests_made += 1
            
            # Rotate circuit periodically
            if self.session.tor_manager:
                self.session.rotate_circuit_if_needed(self.request_counter)
                if self.request_counter % 10 == 0:
                    self.stats.circuits_rotated += 1
            
            return resp
        except Exception as e:
            self.stats.errors += 1
            logger.error(f"Ghost GET failed {url}: {e}")
            return None

    async def stealth_post(self, url: str, data: Optional[Dict] = None,
                          json_data: Optional[Dict] = None, headers: Optional[Dict] = None,
                          timeout: int = 30, **kwargs) -> Optional[curl_requests.Response]:
        """Perform a stealthy POST request."""
        self.jitter.human_delay(profile=self.profile)
        
        req_headers = self.header_rotator.get_headers(self.current_referer or url)
        if headers:
            req_headers.update(headers)
        
        try:
            if json_data:
                resp = self.session.post(url, json=json_data, headers=req_headers, timeout=timeout, **kwargs)
            else:
                resp = self.session.post(url, data=data, headers=req_headers, timeout=timeout, **kwargs)
            
            self.current_referer = url
            self.request_counter += 1
            self.stats.requests_made += 1
            
            if self.session.tor_manager:
                self.session.rotate_circuit_if_needed(self.request_counter)
            
            return resp
        except Exception as e:
            self.stats.errors += 1
            logger.error(f"Ghost POST failed {url}: {e}")
            return None

    def safe_links_from_response(self, html: str, base_url: str) -> List[str]:
        """Extract non-honeypot links from HTML response."""
        links = HoneypotDetector.extract_safe_links(html, base_url)
        # Track how many were filtered (approximate)
        soup = BeautifulSoup(html, "html.parser")
        total_links = len(soup.find_all("a", href=True))
        filtered = total_links - len(links)
        self.stats.honeypots_avoided += filtered
        return links

    def get_stats(self) -> GhostStats:
        """Return current session statistics."""
        self.stats.avg_delay = self.jitter.base_delay
        return self.stats

    def shutdown(self):
        """Clean shutdown of all components."""
        if self.session.tor_manager:
            self.session.tor_manager.stop()


# ----------------------------------------------------------------------
# 7. Stealth Test Function (for CLI testing)
# ----------------------------------------------------------------------
async def test_stealth_mode(target: str = "https://httpbin.org", profile: str = "stealth",
                           tor: bool = False, impersonate: str = "chrome124") -> Dict:
    """
    Test stealth mode without running a full bug hunt.
    Returns detailed results about TLS fingerprint, headers, and connectivity.
    """
    results = {
        "target": target,
        "profile": profile,
        "tor_enabled": tor,
        "impersonate": impersonate,
        "tests": {},
        "success": False,
    }

    print(f"\n👻 Ghost Protocol Stealth Test")
    print(f"   Target: {target}")
    print(f"   Profile: {profile}")
    print(f"   Browser: {impersonate}")
    print(f"   TOR: {'Enabled' if tor else 'Disabled'}\n")

    async with GhostProtocol(profile=profile, tor=tor, impersonate=impersonate) as ghost:
        # Test 1: Basic connectivity
        print("📡 Test 1: Basic Connectivity...")
        resp = await ghost.stealth_get(f"{target}/get")
        if resp and resp.status_code == 200:
            results["tests"]["connectivity"] = "PASS"
            print("   ✅ Connectivity OK")
        else:
            results["tests"]["connectivity"] = "FAIL"
            print("   ❌ Connectivity FAILED")
            return results

        # Test 2: Header inspection
        print("\n🎭 Test 2: Header Inspection...")
        try:
            data = resp.json()
            headers_received = data.get("headers", {})
            
            # Check for expected browser headers
            ua = headers_received.get("User-Agent", "")
            has_sec_ch = "Sec-Ch-Ua" in headers_received or "sec-ch-ua" in str(headers_received)
            
            results["tests"]["headers"] = {
                "user_agent": ua,
                "has_client_hints": has_sec_ch,
                "all_headers": headers_received,
            }
            
            if "Chrome" in ua or "Firefox" in ua or "Safari" in ua:
                print(f"   ✅ User-Agent: {ua[:60]}...")
                print(f"   ✅ Client Hints: {'Present' if has_sec_ch else 'Missing'}")
                results["tests"]["headers_status"] = "PASS"
            else:
                print(f"   ⚠️  Suspicious User-Agent: {ua}")
                results["tests"]["headers_status"] = "WARN"
        except Exception as e:
            results["tests"]["headers"] = str(e)
            results["tests"]["headers_status"] = "FAIL"
            print(f"   ❌ Header inspection failed: {e}")

        # Test 3: TLS Fingerprint (via external service if available)
        print("\n🔐 Test 3: TLS Fingerprint Check...")
        try:
            # Try to check TLS fingerprint via external service
            tls_resp = await ghost.stealth_get("https://tls.peet.ws/api/all", timeout=15)
            if tls_resp and tls_resp.status_code == 200:
                tls_data = tls_resp.json()
                ja3 = tls_data.get("ja3", {}).get("text", "Unknown")
                results["tests"]["tls_fingerprint"] = ja3
                results["tests"]["tls_status"] = "PASS"
                print(f"   ✅ JA3: {ja3}")
            else:
                results["tests"]["tls_status"] = "SKIP"
                print("   ⚠️  TLS fingerprint service unavailable")
        except Exception as e:
            results["tests"]["tls_status"] = "SKIP"
            print(f"   ⚠️  TLS check skipped: {e}")

        # Test 4: IP rotation (if TOR enabled)
        if tor:
            print("\n🔄 Test 4: TOR Circuit Test...")
            try:
                ip1_resp = await ghost.stealth_get("https://httpbin.org/ip")
                ip1 = ip1_resp.json().get("origin", "") if ip1_resp else ""
                
                # Force circuit rotation
                if ghost.session.tor_manager:
                    ghost.session.tor_manager.rotate_circuit()
                    await asyncio.sleep(2)
                
                ip2_resp = await ghost.stealth_get("https://httpbin.org/ip")
                ip2 = ip2_resp.json().get("origin", "") if ip2_resp else ""
                
                if ip1 and ip2 and ip1 != ip2:
                    results["tests"]["tor_rotation"] = "PASS"
                    print(f"   ✅ IP changed: {ip1[:20]}... → {ip2[:20]}...")
                elif ip1 and ip2:
                    results["tests"]["tor_rotation"] = "PARTIAL"
                    print(f"   ⚠️  Same IP (may need more time): {ip1}")
                else:
                    results["tests"]["tor_rotation"] = "FAIL"
                    print("   ❌ Could not verify IP rotation")
            except Exception as e:
                results["tests"]["tor_rotation"] = "FAIL"
                print(f"   ❌ TOR test failed: {e}")

        # Test 5: Honeypot detection
        print("\n🍯 Test 5: Honeypot Detection...")
        test_html = """
        <html>
        <body>
            <a href="/visible">Visible Link</a>
            <a href="/hidden" style="display:none">Hidden Link</a>
            <a href="/camo" style="color:#fff;background:#fff">Camouflage Link</a>
            <a href="/visible2">Another Visible</a>
        </body>
        </html>
        """
        safe_links = ghost.safe_links_from_response(test_html, "https://example.com")
        if len(safe_links) == 2:
            results["tests"]["honeypot_detection"] = "PASS"
            print(f"   ✅ Correctly filtered honeypots (found {len(safe_links)} safe links)")
        else:
            results["tests"]["honeypot_detection"] = "FAIL"
            print(f"   ❌ Honeypot detection failed (found {len(safe_links)} links, expected 2)")

        # Final stats
        stats = ghost.get_stats()
        results["stats"] = {
            "requests_made": stats.requests_made,
            "errors": stats.errors,
            "honeypots_avoided": stats.honeypots_avoided,
        }
        
        print(f"\n📊 Session Stats:")
        print(f"   Requests: {stats.requests_made}")
        print(f"   Errors: {stats.errors}")
        print(f"   Honeypots Avoided: {stats.honeypots_avoided}")

        results["success"] = all(v in ["PASS", "WARN", "SKIP", "PARTIAL"] 
                                for k, v in results["tests"].items() 
                                if isinstance(v, str) and k.endswith("_status"))
        
        if results["success"]:
            print("\n✅ Ghost Protocol Ready for Bug Hunting!")
        else:
            print("\n⚠️  Some tests had issues. Review results above.")

    return results


# ----------------------------------------------------------------------
# Main entry point for standalone testing
# ----------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Ghost Protocol Stealth Tester")
    parser.add_argument("--target", default="https://httpbin.org", help="Test target URL")
    parser.add_argument("--profile", default="stealth", choices=["fast", "stealth", "paranoid"])
    parser.add_argument("--tor", action="store_true", help="Enable TOR routing")
    parser.add_argument("--browser", default="chrome124", 
                       choices=["chrome120", "chrome124", "safari", "firefox", "edge"])
    
    args = parser.parse_args()
    
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    
    asyncio.run(test_stealth_mode(
        target=args.target,
        profile=args.profile,
        tor=args.tor,
        impersonate=args.browser
    ))
