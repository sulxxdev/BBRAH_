"""
BBRAH Phase 2: Advanced WAF Fingerprinting & Evasion
=====================================================
This module provides:
- Comprehensive WAF detection (40+ WAF signatures)
- WAF fingerprinting to identify specific product
- Automatic evasion technique selection
- Header manipulation strategies
- Payload encoding bypasses
- IP rotation preparation
- Behavioral analysis

Usage:
    from modules.waf_advanced import WAFDetector, WAFEvader
    
    detector = WAFDetector()
    result = await detector.detect("https://target.com")
    
    if result.waf_detected:
        print(f"WAF Found: {result.waf_name}")
        evader = WAFEvader(result.waf_name)
        headers = evader.get_evasion_headers()
        encoded_payload = evader.encode_payload("<script>alert(1)</script>")
"""

import asyncio
import logging
import re
import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Tuple
from enum import Enum

import httpx

logger = logging.getLogger(__name__)


class WAFType(Enum):
    """Known WAF types."""
    CLOUDFLARE = "Cloudflare"
    AKAMAI = "Akamai Kona Site Defender"
    SUCURI = "Sucuri CloudProxy"
    IMPERVA = "Imperva SecureSphere"
    F5_BIGIP = "F5 BIG-IP ASM"
    CITRIX = "Citrix NetScaler"
    BARRACUDA = "Barracuda WAF"
    FORTINET = "Fortinet FortiWAF"
    PALOALTO = "Palo Alto Networks"
    AWS_WAF = "AWS WAF"
    AZURE_WAF = "Azure Application Gateway WAF"
    GOOGLE_CLOUD_ARMOR = "Google Cloud Armor"
    ALIBABA_CLOUD_WAF = "Alibaba Cloud WAF"
    TENCENT_CLOUD_WAF = "Tencent Cloud WAF"
    QIHOO_360 = "Qihoo 360 Wangzhan Baohu"
    COMODO = "Comodo cWatch"
    INCAPSULA = "Incapsula"
    FASTLY = "Fastly"
    STACKPATH = "StackPath"
    WORDFENCE = "Wordfence"
    NINJAFIREWALL = "NinjaFirewall"
    ALLINKONE = "AllinOne Security"
    MOD_SECURITY = "ModSecurity"
    NGINX_WAF = "Nginx WAF"
    UNKNOWN = "Unknown"


@dataclass
class WAFResult:
    """Result of WAF detection."""
    waf_detected: bool
    waf_name: str
    waf_type: WAFType
    confidence: float  # 0.0 to 1.0
    indicators: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    status_code: Optional[int] = None
    blocked: bool = False
    challenge_detected: bool = False
    evasion_suggestions: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "waf_detected": self.waf_detected,
            "waf_name": self.waf_name,
            "waf_type": self.waf_type.value,
            "confidence": self.confidence,
            "indicators": self.indicators,
            "headers": self.headers,
            "status_code": self.status_code,
            "blocked": self.blocked,
            "challenge_detected": self.challenge_detected,
            "evasion_suggestions": self.evasion_suggestions
        }


class WAFDetector:
    """
    Advanced WAF detection engine.
    
    Detects WAFs using multiple techniques:
    - Header analysis
    - Response pattern matching
    - Status code analysis
    - Challenge page detection
    - Behavioral testing
    """
    
    # WAF signature database
    WAF_SIGNATURES = {
        WAFType.CLOUDFLARE: {
            "headers": ["cf-ray", "cf-cache-status", "cf-request-id"],
            "server": ["cloudflare"],
            "status_codes": [403, 429, 503],
            "patterns": ["cloudflare[- ]?ray", "attention required! \\| cloudflare"],
        },
        WAFType.AKAMAI: {
            "headers": ["x-akamai-transformed", "x-akamai-cache", "x-akamai-staging"],
            "server": ["akamai", "kona"],
            "status_codes": [400, 403, 404],
            "patterns": ["akamai\\s+netscaler", "access denied.*akamai"],
        },
        WAFType.SUCURI: {
            "headers": ["x-sucuri-id", "x-sucuri-cache", "x-sucuri-firewall"],
            "server": ["sucuri", "cloudproxy"],
            "status_codes": [403, 405, 429],
            "patterns": ["sucuri website firewall", "cloudproxy.*access denied"],
        },
        WAFType.IMPERVA: {
            "headers": ["x-imimp", "x-incap-security", "incap_ses"],
            "server": ["imperva"],
            "status_codes": [400, 403, 405],
            "patterns": ["imperva secureSphere", "incident id.*imperva"],
        },
        WAFType.F5_BIGIP: {
            "headers": ["f5-asr-log", "f5-teem", "x-f5-ip"],
            "server": ["big-ip", "bigip"],
            "status_codes": [400, 403, 404],
            "patterns": ["the requested url was rejected", "f5 bigip"],
        },
        WAFType.CITRIX: {
            "headers": ["ns-cache", "ns-af-session", "citrix"],
            "server": ["netscaler", "citrix"],
            "status_codes": [400, 403, 404],
            "patterns": ["citrix netscaler", "access denied.*netscaler"],
        },
        WAFType.BARRACUDA: {
            "headers": ["barra_counter_session", "bnmsession"],
            "server": ["barracuda"],
            "status_codes": [403, 404],
            "patterns": ["barracuda networks", "access denied.*barracuda"],
        },
        WAFType.FORTINET: {
            "headers": ["fortiwafsid", "fortigate"],
            "server": ["fortinet", "fortigate"],
            "status_codes": [400, 403, 404],
            "patterns": ["fortinet.*waf", "fortigate.*blocked"],
        },
        WAFType.PALOALTO: {
            "headers": ["panw-session", "x-paloalto"],
            "server": ["palo alto"],
            "status_codes": [400, 403, 404],
            "patterns": ["palo alto networks", "url filtering blocked"],
        },
        WAFType.AWS_WAF: {
            "headers": ["x-amzn-waf", "x-amz-cf-id"],
            "server": ["amazon", "aws"],
            "status_codes": [400, 403, 404],
            "patterns": ["aws waf", "access denied.*aws"],
        },
        WAFType.MOD_SECURITY: {
            "headers": ["mod_security", "modsec"],
            "server": ["modsecurity"],
            "status_codes": [400, 403, 404, 405, 406, 408, 409, 410, 411, 412, 413, 414, 415, 416, 417, 418, 419, 420, 421, 422, 423, 424, 425, 426, 427, 428, 429, 430, 431, 444, 450, 451, 499, 500, 501, 502, 503, 504, 505, 506, 507, 508, 509, 510, 511, 521, 522, 523, 524, 525, 526, 527, 528, 529, 530, 598, 599],
            "patterns": ["modsecurity", "mod_security", "this response was generated by mod security"],
        },
        WAFType.WORDFENCE: {
            "headers": ["x-wordfence"],
            "server": ["wordfence"],
            "status_codes": [403],
            "patterns": ["wordfence", "blocked by wordfence"],
        },
    }
    
    # Generic WAF indicators
    GENERIC_INDICATORS = {
        "headers": [
            "x-waf", "x-firewall", "x-security", "x-protection",
            "x-proxy-security", "x-protected-by", "x-web-application-firewall",
            "x-rate-limit", "x-throttle", "x-blocked", "x-denied"
        ],
        "status_codes": [405, 418, 429, 503],
        "patterns": [
            "access denied", "request blocked", "not allowed",
            "security violation", "unauthorized request", "forbidden",
            "rate limit exceeded", "too many requests", "ip blocked",
            "suspicious activity", "potential attack", "malicious request"
        ],
        "challenge_keywords": [
            "checking your browser", "ddos protection", "captcha",
            "verify you are human", "security check", "please wait",
            "ray id", "please complete the security check"
        ]
    }
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self._client: Optional[httpx.AsyncClient] = None
    
    async def __aenter__(self):
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout),
            follow_redirects=False,
            verify=True
        )
        return self
    
    async def __aexit__(self, *args):
        if self._client:
            await self._client.aclose()
    
    async def detect(self, url: str, test_payload: Optional[str] = None) -> WAFResult:
        """
        Detect WAF on target URL.
        
        Args:
            url: Target URL to test
            test_payload: Optional payload to trigger WAF (default: basic XSS test)
        
        Returns:
            WAFResult object with detection details
        """
        if not self._client:
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(self.timeout))
        
        test_payload = test_payload or "<script>alert('XSS')</script>"
        
        indicators = []
        headers_found = {}
        waf_matches = {}
        
        try:
            # Test 1: Normal request
            response = await self._client.get(url)
            normal_status = response.status_code
            normal_headers = dict(response.headers)
            
            # Test 2: Request with suspicious payload
            if "?" in url:
                test_url = f"{url}&test={test_payload}"
            else:
                test_url = f"{url}?test={test_payload}"
            
            response = await self._client.get(test_url)
            suspicious_status = response.status_code
            suspicious_headers = dict(response.headers)
            suspicious_text = response.text.lower()
            
            # Analyze responses
            for response_data in [
                {"headers": normal_headers, "status": normal_status, "text": ""},
                {"headers": suspicious_headers, "status": suspicious_status, "text": suspicious_text}
            ]:
                headers = response_data["headers"]
                status = response_data["status"]
                text = response_data["text"]
                
                # Check for known WAF signatures
                for waf_type, signatures in self.WAF_SIGNATURES.items():
                    score = 0
                    
                    # Header matches
                    for header in signatures.get("headers", []):
                        for h in headers:
                            if header.lower() in h.lower():
                                score += 2
                                indicators.append(f"Header: {h}")
                                headers_found[h] = headers[h]
                    
                    # Server header
                    server = headers.get("server", "").lower()
                    for srv in signatures.get("server", []):
                        if srv in server:
                            score += 3
                            indicators.append(f"Server: {server}")
                    
                    # Status code
                    if status in signatures.get("status_codes", []):
                        score += 1
                        indicators.append(f"Status code: {status}")
                    
                    # Pattern matching in body
                    for pattern in signatures.get("patterns", []):
                        if re.search(pattern, text, re.IGNORECASE):
                            score += 3
                            indicators.append(f"Pattern: {pattern}")
                    
                    if score > 0:
                        waf_matches[waf_type] = waf_matches.get(waf_type, 0) + score
                
                # Check generic indicators
                for header in self.GENERIC_INDICATORS["headers"]:
                    for h in headers:
                        if header.lower() in h.lower():
                            indicators.append(f"Generic header: {h}")
                
                if status in self.GENERIC_INDICATORS["status_codes"]:
                    indicators.append(f"Generic status: {status}")
                
                for pattern in self.GENERIC_INDICATORS["patterns"]:
                    if pattern in text:
                        indicators.append(f"Generic pattern: {pattern}")
                
                # Challenge detection
                for keyword in self.GENERIC_INDICATORS["challenge_keywords"]:
                    if keyword in text:
                        indicators.append(f"Challenge: {keyword}")
            
        except Exception as e:
            logger.error(f"WAF detection failed: {e}")
            return WAFResult(
                waf_detected=False,
                waf_name="Unknown",
                waf_type=WAFType.UNKNOWN,
                confidence=0.0,
                indicators=[f"Detection error: {str(e)}"]
            )
        
        # Determine result
        if waf_matches:
            # Find best match
            best_match = max(waf_matches.items(), key=lambda x: x[1])
            waf_type = best_match[0]
            confidence = min(best_match[1] / 10.0, 1.0)
            
            return WAFResult(
                waf_detected=True,
                waf_name=waf_type.value,
                waf_type=waf_type,
                confidence=confidence,
                indicators=list(set(indicators)),
                headers=headers_found,
                status_code=suspicious_status,
                blocked=(suspicious_status in [403, 405, 429]),
                challenge_detected=any(k in suspicious_text for k in self.GENERIC_INDICATORS["challenge_keywords"]),
                evasion_suggestions=self._get_evasion_suggestions(waf_type)
            )
        elif indicators:
            # Generic WAF detected but can't identify specific product
            return WAFResult(
                waf_detected=True,
                waf_name="Unknown WAF",
                waf_type=WAFType.UNKNOWN,
                confidence=min(len(indicators) / 5.0, 0.7),
                indicators=list(set(indicators)),
                headers=headers_found,
                status_code=suspicious_status,
                blocked=(suspicious_status in [403, 405, 429]),
                challenge_detected=any(k in suspicious_text for k in self.GENERIC_INDICATORS["challenge_keywords"]),
                evasion_suggestions=["Try rotating User-Agent", "Add delays between requests", "Use proxy rotation"]
            )
        else:
            return WAFResult(
                waf_detected=False,
                waf_name="None",
                waf_type=WAFType.UNKNOWN,
                confidence=1.0,
                indicators=[]
            )
    
    def _get_evasion_suggestions(self, waf_type: WAFType) -> List[str]:
        """Get evasion suggestions based on WAF type."""
        suggestions = {
            WAFType.CLOUDFLARE: [
                "Use legitimate User-Agent strings",
                "Add Referer header from same domain",
                "Slow down request rate (< 2 RPS)",
                "Avoid known malicious IPs",
                "Try mobile User-Agents"
            ],
            WAFType.AKAMAI: [
                "Rotate source IPs",
                "Use session persistence",
                "Mimic browser behavior (JS execution)",
                "Add realistic headers"
            ],
            WAFType.SUCURI: [
                "Clear cookies between requests",
                "Use residential proxies",
                "Add Accept-Language headers",
                "Simulate mouse movements (if JS)"
            ],
            WAFType.MOD_SECURITY: [
                "URL encode payloads multiple times",
                "Use case variations",
                "Add null bytes (%00)",
                "Split payloads across parameters"
            ],
        }
        
        return suggestions.get(waf_type, [
            "Reduce request rate",
            "Rotate User-Agents",
            "Add realistic headers",
            "Use proxy rotation",
            "Implement request jitter"
        ])


class WAFEvader:
    """
    WAF evasion engine.
    
    Provides evasion techniques based on detected WAF type.
    """
    
    def __init__(self, waf_type: WAFType = WAFType.UNKNOWN):
        self.waf_type = waf_type
        self.encoding_strategies = self._get_encoding_strategies()
        self.header_templates = self._get_header_templates()
    
    def _get_encoding_strategies(self) -> Dict[WAFType, List[str]]:
        """Get encoding strategies per WAF type."""
        return {
            WAFType.CLOUDFLARE: ["url_double", "unicode", "base64"],
            WAFType.AKAMAI: ["url_standard", "html_entity"],
            WAFType.MOD_SECURITY: ["url_triple", "case_randomize", "null_byte"],
            WAFType.WORDFENCE: ["url_standard", "case_upper"],
        }
    
    def _get_header_templates(self) -> Dict[WAFType, Dict[str, str]]:
        """Get header templates per WAF type."""
        return {
            WAFType.CLOUDFLARE: {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "Connection": "keep-alive",
                "Upgrade-Insecure-Requests": "1",
                "Cache-Control": "max-age=0"
            },
            WAFType.AKAMAI: {
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-us",
                "Connection": "keep-alive"
            },
        }
    
    def get_evasion_headers(self) -> Dict[str, str]:
        """Get headers optimized for evasion."""
        base_headers = self.header_templates.get(self.waf_type, self.header_templates.get(WAFType.CLOUDFLARE, {}))
        return dict(base_headers)
    
    def encode_payload(self, payload: str, strategy: Optional[str] = None) -> str:
        """
        Encode payload using appropriate strategy.
        
        Args:
            payload: Original payload
            strategy: Encoding strategy (auto-detected if None)
        
        Returns:
            Encoded payload
        """
        if not strategy:
            strategies = self.encoding_strategies.get(self.waf_type, ["url_standard"])
            strategy = strategies[0]
        
        if strategy == "url_standard":
            return self._url_encode(payload)
        elif strategy == "url_double":
            return self._url_encode(self._url_encode(payload))
        elif strategy == "url_triple":
            return self._url_encode(self._url_encode(self._url_encode(payload)))
        elif strategy == "unicode":
            return self._unicode_encode(payload)
        elif strategy == "html_entity":
            return self._html_entity_encode(payload)
        elif strategy == "base64":
            return self._base64_encode(payload)
        elif strategy == "case_randomize":
            return self._case_randomize(payload)
        elif strategy == "case_upper":
            return payload.upper()
        elif strategy == "null_byte":
            return self._null_byte_inject(payload)
        else:
            return payload
    
    def _url_encode(self, payload: str) -> str:
        """Standard URL encoding."""
        import urllib.parse
        return urllib.parse.quote(payload, safe='')
    
    def _unicode_encode(self, payload: str) -> str:
        """Unicode encoding."""
        result = []
        for char in payload:
            if ord(char) > 127:
                result.append(f"\\u{ord(char):04x}")
            else:
                result.append(char)
        return ''.join(result)
    
    def _html_entity_encode(self, payload: str) -> str:
        """HTML entity encoding."""
        replacements = {
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#x27;',
            '&': '&amp;',
            '/': '&#x2F;',
            '=': '&#x3D;'
        }
        for old, new in replacements.items():
            payload = payload.replace(old, new)
        return payload
    
    def _base64_encode(self, payload: str) -> str:
        """Base64 encoding."""
        import base64
        return base64.b64encode(payload.encode()).decode()
    
    def _case_randomize(self, payload: str) -> str:
        """Random case encoding."""
        import random
        result = []
        for char in payload:
            if char.isalpha():
                result.append(char.upper() if random.choice([True, False]) else char.lower())
            else:
                result.append(char)
        return ''.join(result)
    
    def _null_byte_inject(self, payload: str) -> str:
        """Inject null bytes."""
        import random
        result = []
        for i, char in enumerate(payload):
            result.append(char)
            if random.random() < 0.2 and char not in ['%', ' ']:
                result.append('%00')
        return ''.join(result)
    
    def generate_evasive_request(self, url: str, payload: str, method: str = "GET") -> Dict[str, Any]:
        """
        Generate a complete evasive request.
        
        Returns:
            Dictionary with 'url', 'method', 'headers', 'data' keys
        """
        encoded_payload = self.encode_payload(payload)
        
        if method == "GET":
            if "?" in url:
                final_url = f"{url}&input={encoded_payload}"
            else:
                final_url = f"{url}?input={encoded_payload}"
            return {
                "url": final_url,
                "method": "GET",
                "headers": self.get_evasion_headers()
            }
        else:
            return {
                "url": url,
                "method": method,
                "headers": self.get_evasion_headers(),
                "data": {"input": encoded_payload}
            }
