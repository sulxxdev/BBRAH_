"""
JARM WAF Adapter v1.0 — TLS fingerprint-based WAF detection and adaptive timing
Part of Meta-Automation Suite for Monster Bug Bounty Agent v3.5 Ghost Edition
"""

import asyncio
import logging
import socket
import struct
from typing import Tuple, Optional, Dict

logger = logging.getLogger(__name__)

# Known aggressive WAF JARM fingerprints (simplified patterns)
AGGRESSIVE_WAFS = {
    'cloudflare': ['cloudflare', 'cf'],
    'akamai': ['akamai', 'akm'],
    'imperva': ['imperva', 'incapsula'],
    'fastly': ['fastly'],
    'sucuri': ['sucuri'],
    'wordfence': ['wordfence'],
}


class JARMScanner:
    """
    Simplified JARM scanner for TLS fingerprinting.
    Detects WAF presence and aggression level.
    """

    @staticmethod
    def _build_client_hello(server_name: str) -> bytes:
        """Build a TLS 1.2 ClientHello packet."""
        # Simplified ClientHello for fingerprinting
        server_name = server_name.encode('utf-8')
        
        # TLS Record Layer
        record_type = b'\x16'  # Handshake
        version = b'\x03\x01'  # TLS 1.0
        
        # Handshake Protocol
        handshake_type = b'\x01'  # ClientHello
        handshake_length = struct.pack('>I', 0)[1:]  # 3 bytes
        
        # TLS Version in ClientHello
        tls_version = b'\x03\x03'  # TLS 1.2
        
        # Random (32 bytes)
        random_bytes = b'\x00' * 28 + b'\x5a' * 4
        
        # Session ID (empty)
        session_id_length = b'\x00'
        
        # Cipher Suites
        cipher_suites = (
            b'\x00\x1c'  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            b'\x00\x2f'  # TLS_RSA_WITH_AES_128_CBC_SHA
            b'\x00\x0a'  # TLS_RSA_WITH_3DES_EDE_CBC_SHA
        )
        cipher_length = struct.pack('>H', len(cipher_suites))
        
        # Compression Methods (none)
        compression_length = b'\x01\x00'
        
        # Extensions (SNI)
        extensions = b'\x00\x00'  # Empty for simplicity
        
        # Build SNI extension
        sni_extension = (
            b'\x00\x00' +  # Extension type: server_name
            struct.pack('>H', len(server_name) + 5) +  # Extension length
            struct.pack('>H', len(server_name) + 3) +  # Server name list length
            b'\x00' +  # Name type: host_name
            struct.pack('>H', len(server_name)) +  # Name length
            server_name
        )
        
        # Assemble handshake
        handshake = (
            handshake_type +
            b'\x00\x00' +  # Placeholder for length
            tls_version +
            random_bytes +
            session_id_length +
            cipher_length + cipher_suites +
            compression_length +
            struct.pack('>H', len(sni_extension)) +
            sni_extension
        )
        
        # Update handshake length
        handshake = handshake[:1] + struct.pack('>I', len(handshake) - 4)[1:] + handshake[4:]
        
        # Assemble full record
        record = record_type + version + struct.pack('>H', len(handshake)) + handshake
        
        return record

    @staticmethod
    async def scan_async(host: str, port: int = 443, timeout: float = 5.0) -> Tuple[str, str, str]:
        """
        Perform async JARM scan.
        Returns: (jarm_hash, detected_waf, aggression_level)
        """
        try:
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(
                None,
                lambda: JARMScanner._scan_sync(host, port, timeout)
            )
        except Exception as e:
            logger.debug(f"JARM scan failed for {host}:{port}: {e}")
            return ('', 'unknown', 'normal')

    @staticmethod
    def _scan_sync(host: str, port: int, timeout: float) -> Tuple[str, str, str]:
        """Synchronous JARM scan implementation."""
        try:
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            
            # Send ClientHello
            client_hello = JARMScanner._build_client_hello(host)
            sock.sendall(client_hello)
            
            # Receive ServerHello
            response = b''
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if len(response) > 5:
                    # Check if we have complete record
                    record_length = struct.unpack('>H', response[3:5])[0] + 5
                    if len(response) >= record_length:
                        break
            
            sock.close()
            
            # Analyze response for WAF signatures
            jarm_hash = JARMScanner._extract_fingerprint(response)
            waf_detected, aggression = JARMScanner._detect_waf(jarm_hash, response)
            
            logger.debug(f"JARM scan {host}:{port} → hash={jarm_hash}, waf={waf_detected}, aggression={aggression}")
            return (jarm_hash, waf_detected, aggression)
            
        except socket.timeout:
            logger.debug(f"JARM scan timeout for {host}:{port}")
            return ('timeout', 'unknown', 'normal')
        except Exception as e:
            logger.debug(f"JARM scan error for {host}:{port}: {e}")
            return ('error', 'unknown', 'normal')

    @staticmethod
    def _extract_fingerprint(response: bytes) -> str:
        """Extract simplified fingerprint from TLS response."""
        if len(response) < 5:
            return 'invalid'
        
        # Extract TLS version from ServerHello
        if len(response) > 10:
            tls_version = response[9:11].hex()
        else:
            tls_version = 'unknown'
        
        # Simple hash based on response characteristics
        fingerprint = f"{tls_version}_{len(response)}_{response[:10].hex()}"
        return fingerprint[:32]  # Limit length

    @staticmethod
    def _detect_waf(jarm_hash: str, response: bytes) -> Tuple[str, str]:
        """Detect WAF from fingerprint and response patterns."""
        response_str = response.decode('utf-8', errors='ignore').lower()
        
        for waf_name, patterns in AGGRESSIVE_WAFS.items():
            for pattern in patterns:
                if pattern in response_str or pattern in jarm_hash.lower():
                    # These WAFs are known to be aggressive
                    return (waf_name, 'aggressive')
        
        # Check for generic WAF indicators
        waf_indicators = [
            'access denied', 'blocked', 'forbidden', 'unauthorized',
            'security check', 'captcha', 'challenge'
        ]
        
        for indicator in waf_indicators:
            if indicator in response_str:
                return ('generic-waf', 'moderate')
        
        return ('none', 'normal')


class JARMAdapter:
    """
    Adapts scanning strategy based on JARM WAF detection.
    Switches between burst mode (aggressive WAF) and gaussian jitter (normal).
    """

    def __init__(self):
        self.scanner = JARMScanner()
        self.waf_cache: Dict[str, Tuple[str, str]] = {}  # host -> (waf_type, aggression)

    async def detect_waf(self, target: str, port: int = 443) -> Tuple[str, str]:
        """
        Detect WAF for a target.
        Returns: (waf_type, aggression_level)
        """
        # Check cache first
        if target in self.waf_cache:
            return self.waf_cache[target]
        
        # Perform JARM scan
        jarm_hash, waf_type, aggression = await self.scanner.scan_async(target, port)
        
        # Cache result
        self.waf_cache[target] = (waf_type, aggression)
        
        return (waf_type, aggression)

    def get_timing_strategy(self, aggression: str) -> Dict:
        """
        Get timing strategy based on WAF aggression.
        Returns dict with delay parameters.
        """
        strategies = {
            'aggressive': {
                'mode': 'burst',
                'description': 'Burst mode: 3 fast requests then 30s silence',
                'burst_count': 3,
                'burst_delay': 0.1,  # 100ms between burst requests
                'silence_period': 30,  # 30 seconds after burst
            },
            'moderate': {
                'mode': 'cautious',
                'description': 'Cautious mode: moderate delays with variance',
                'base_delay': 3.0,
                'variance': 0.5,
            },
            'normal': {
                'mode': 'gaussian',
                'description': 'Gaussian jitter: natural human timing',
                'base_delay': 1.5,
                'variance': 0.2,
            }
        }
        
        return strategies.get(aggression, strategies['normal'])


async def run_jarm_detection(target: str, port: int = 443) -> Dict:
    """
    Standalone function to run JARM WAF detection.
    Usage: result = await run_jarm_detection('target.com')
    """
    adapter = JARMAdapter()
    waf_type, aggression = await adapter.detect_waf(target, port)
    strategy = adapter.get_timing_strategy(aggression)
    
    return {
        'target': target,
        'port': port,
        'waf_type': waf_type,
        'aggression': aggression,
        'recommended_strategy': strategy,
    }


# Example usage in jitter engine:
# waf_info = await run_jarm_detection(target)
# if waf_info['aggression'] == 'aggressive':
#     # Use burst mode: 3 fast requests, then sleep 30s
#     for i in range(3):
#         await make_request()
#         await asyncio.sleep(0.1)
#     await asyncio.sleep(30)
# else:
#     # Use normal gaussian jitter
#     await asyncio.sleep(random.gauss(1.5, 0.3))
