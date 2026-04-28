"""
BBRAH AI HTML Analyzer (Gemini Free Tier)
Pattern: KramScan (MIT) + Deep Eye (MIT) multi-provider abstraction.
Repos: https://github.com/shaikhakramshakil/kramscan , https://github.com/zakirkun/deep-eye 

Gemini free tier: 1,500 requests/day, rate limit 15 RPM.
Model: gemini-1.5-flash (free), or gemini-2.5-flash if available.
"""

import json
import time
import hashlib
import re
import os
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from functools import lru_cache

# Attempt to import google.generativeai, handle missing dependency gracefully
try:
    import google.generativeai as genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False
    # Mock genai for syntax checking if not installed
    class MockGenAI:
        class types:
            class GenerationConfig:
                def __init__(self, **kwargs): pass
        class GenerativeModel:
            def __init__(self, *args, **kwargs): pass
            def generate_content(self, *args, **kwargs): 
                raise ImportError("google-generativeai not installed")
    genai = MockGenAI()


# ═══════════════════════════════════════════════════════════════
# 1. AI PROVIDER ABSTRACTION (Deep Eye pattern)
# ═══════════════════════════════════════════════════════════════

@dataclass
class AIProviderConfig:
    """Multi-provider config — supports Gemini, OpenAI, Anthropic."""
    provider: str = "gemini"         # gemini | openai | anthropic | ollama
    model: str = "gemini-1.5-flash"  # free tier model
    api_key: str = ""
    max_tokens: int = 2048
    temperature: float = 0.3
    max_retries: int = 3
    retry_delay: float = 2.0


class AIProviderRouter:
    """
    Routes analysis requests to the configured AI provider.
    Graceful failover if primary provider is unavailable.
    """

    def __init__(self, config: AIProviderConfig):
        self.config = config
        self._client = None
        self._setup_client()

    def _setup_client(self):
        """Initialize the AI client based on provider."""
        if not GENAI_AVAILABLE:
            raise ImportError(
                "google-generativeai library not installed. "
                "Install with: pip install google-generativeai"
            )
        
        if self.config.provider == "gemini":
            if not self.config.api_key:
                raise ValueError("API key required for Gemini provider")
            genai.configure(api_key=self.config.api_key)
            self._client = genai.GenerativeModel(self.config.model)
        elif self.config.provider == "openai":
            # Stub for OpenAI integration
            raise NotImplementedError("OpenAI provider not yet implemented in this version")
        elif self.config.provider == "anthropic":
            # Stub for Anthropic integration
            raise NotImplementedError("Anthropic provider not yet implemented in this version")
        elif self.config.provider == "ollama":
            # Stub for Ollama integration
            raise NotImplementedError("Ollama provider not yet implemented in this version")
        else:
            raise ValueError(f"Unknown provider: {self.config.provider}")

    def analyze(self, prompt: str, context: Optional[str] = None) -> str:
        """Send prompt to AI, with retry logic."""
        if not self._client:
            raise RuntimeError("AI client not initialized")
            
        full_prompt = prompt
        if context:
            full_prompt = f"Context:\n{context}\n\nTask:\n{prompt}"

        for attempt in range(self.config.max_retries):
            try:
                response = self._client.generate_content(
                    full_prompt,
                    generation_config=genai.types.GenerationConfig(
                        max_output_tokens=self.config.max_tokens,
                        temperature=self.config.temperature,
                    )
                )
                return response.text
            except Exception as e:
                error_str = str(e)
                if "429" in error_str or "RESOURCE_EXHAUSTED" in error_str:
                    wait = self.config.retry_delay * (2 ** attempt)
                    print(f"[AI] Rate limited. Waiting {wait:.1f}s...")
                    time.sleep(wait)
                    continue
                if attempt == self.config.max_retries - 1:
                    print(f"[AI] Final attempt failed: {error_str}")
                    raise
                print(f"[AI] Retry {attempt+1}/{self.config.max_retries} after error: {error_str}")
                time.sleep(self.config.retry_delay)
        return ""


# ═══════════════════════════════════════════════════════════════
# 2. HTML PREPROCESSOR (token budget optimization)
# ═══════════════════════════════════════════════════════════════

class HTMLPreprocessor:
    """Extract security-relevant portions to stay within Gemini token budget."""

    MAX_CHARS = 12000  # conservative for free tier

    @staticmethod
    def extract_security_relevant(html: str) -> str:
        """Keep only security-relevant HTML portions."""
        if not html:
            return ""
            
        # 1. Remove large text blocks (keep structure, remove content)
        html = re.sub(r'<p[^>]*>[\s\S]{500,}?</p>', '<p>[TEXT_BLOCK_REMOVED]</p>', html, flags=re.IGNORECASE)
        html = re.sub(r'<div[^>]*>[\s\S]{1000,}?</div>', '<div>[LARGE_BLOCK_REMOVED]</div>', html, flags=re.IGNORECASE)

        # 2. Keep all scripts, forms, inputs, links, meta, iframes
        relevant_tags = r'<(script|form|input|a|meta|link|iframe|object|embed|source|base|button|select|textarea)[\s\S]*?(?:>|/>)'
        relevant_blocks = re.findall(relevant_tags, html, re.IGNORECASE)

        # 3. Keep comments (may contain sensitive info, dev notes, TODOs)
        comments = re.findall(r'<!--[\s\S]*?-->', html)

        # 4. Keep inline event handlers (onerror, onload, onclick, etc.)
        event_handlers = re.findall(r'\s+on\w+\s*=\s*["\'][^"\']*["\']', html, re.IGNORECASE)

        # 5. Keep style tags (potential CSS injection points)
        style_tags = re.findall(r'<style[\s\S]*?</style>', html, re.IGNORECASE)

        # Combine all relevant parts
        result_parts = []
        result_parts.extend(relevant_blocks)
        result_parts.extend(comments)
        result_parts.extend(event_handlers)
        result_parts.extend(style_tags)
        
        result = "\n".join(result_parts)
        
        if len(result) > HTMLPreprocessor.MAX_CHARS:
            result = result[:HTMLPreprocessor.MAX_CHARS] + "\n...[TRUNCATED_TO_MAX_CHARS]..."
            
        return result


# ═══════════════════════════════════════════════════════════════
# 3. PROMPT ENGINEERING TEMPLATES
# ═══════════════════════════════════════════════════════════════

class AnalysisPrompts:
    """Structured prompts for different vulnerability classes."""

    XSS_ANALYSIS = """You are a senior web security expert. Analyze the following HTML for XSS vulnerabilities.

Steps:
1. Identify ALL locations where user input could be reflected
2. For each reflection point, determine the injection context (HTML body, attribute, JavaScript, CSS, URL)
3. Note any existing sanitization or encoding you observe
4. List the escaping characters required to break out of each context
5. Suggest 2-3 specific, context-tailored XSS payloads that would work

Output JSON format:
{
  "reflection_points": [
    {
      "location": "line/position description",
      "context": "html|attribute|script|css|url",
      "sanitization_observed": "what filtering is visible",
      "escape_needed": "characters required",
      "suggested_payloads": ["payload1", "payload2"]
    }
  ],
  "overall_risk": "low|medium|high|critical",
  "waf_indicators": ["any WAF headers or behaviors noticed"]
}"""

    SQLI_ANALYSIS = """You are a senior web security expert. Analyze the following HTML/response for SQL injection vectors.

Steps:
1. Identify forms, API endpoints, and parameters visible
2. Determine likely database type from any error messages or stack traces
3. Note any input validation patterns
4. Suggest 2-3 context-aware SQLi payloads per injection point
5. Identify WAF bypass techniques relevant to the observed protection

Output JSON format:
{
  "injection_points": [
    {
      "parameter": "param name",
      "location": "where in the page",
      "database_hint": "mysql|postgresql|mssql|oracle|unknown",
      "validation_observed": "what input checks are visible",
      "suggested_payloads": ["payload1", "payload2"],
      "bypass_technique": "encoding|comment|case|whitespace"
    }
  ],
  "overall_risk": "low|medium|high|critical",
  "error_leakage": "any DB errors visible in response"
}"""

    GENERAL_SECURITY = """Analyze the following HTML snippet for security issues.
Identify: insecure forms, missing security headers hints, exposed tokens/secrets,
vulnerable JavaScript patterns, dangerous DOM sinks, and outdated library references.

Output JSON format:
{
  "findings": [
    {
      "type": "insecure_form|exposed_secret|dom_sink|etc",
      "severity": "low|medium|high|critical",
      "description": "detailed description",
      "recommendation": "how to fix"
    }
  ]
}"""


# ═══════════════════════════════════════════════════════════════
# 4. MAIN ANALYZER
# ═══════════════════════════════════════════════════════════════

@dataclass
class AnalysisResult:
    """Structured result from AI HTML analysis."""
    target_url: str
    analysis_type: str          # "xss" | "sqli" | "general"
    raw_response: dict
    parsed_findings: List[Dict[str, Any]]
    token_usage: Dict[str, int]
    analysis_time: float
    success: bool = True
    error_message: Optional[str] = None


class GeminiHTMLAnalyzer:
    """
    Main analyzer: preprocess → prompt → parse → cache results.
    Integrates with BBRAH StateBus for cross-module evidence sharing.
    """

    _response_cache: Dict[str, AnalysisResult] = {}

    def __init__(self, ai_config: AIProviderConfig, state_bus=None):
        if not GENAI_AVAILABLE:
            print("[WARNING] google-generativeai not installed. AI analysis will fail.")
        self.router = AIProviderRouter(ai_config)
        self.preprocessor = HTMLPreprocessor()
        self.state_bus = state_bus

    def analyze(self, target_url: str, html_content: str,
                analysis_type: str = "general") -> AnalysisResult:
        """Run AI analysis on HTML content."""

        # Check cache first
        cache_key = hashlib.md5(
            f"{target_url}:{analysis_type}:{html_content[:500]}".encode()
        ).hexdigest()
        
        if cache_key in self._response_cache:
            print(f"[AI] Cache hit for {target_url} ({analysis_type})")
            return self._response_cache[cache_key]

        print(f"[AI] Analyzing {target_url} for {analysis_type}...")

        # Preprocess
        relevant_html = self.preprocessor.extract_security_relevant(html_content)
        if not relevant_html.strip():
            return AnalysisResult(
                target_url=target_url,
                analysis_type=analysis_type,
                raw_response={"text": ""},
                parsed_findings=[],
                token_usage={"estimated_input_chars": 0},
                analysis_time=0.0,
                success=False,
                error_message="No security-relevant HTML content found after preprocessing"
            )

        # Select prompt
        prompt_map = {
            "xss": AnalysisPrompts.XSS_ANALYSIS,
            "sqli": AnalysisPrompts.SQLI_ANALYSIS,
            "general": AnalysisPrompts.GENERAL_SECURITY,
        }
        prompt = prompt_map.get(analysis_type, AnalysisPrompts.GENERAL_SECURITY)

        # Call AI
        start = time.monotonic()
        try:
            raw_response = self.router.analyze(prompt, context=relevant_html)
            elapsed = time.monotonic() - start
        except Exception as e:
            elapsed = time.monotonic() - start
            return AnalysisResult(
                target_url=target_url,
                analysis_type=analysis_type,
                raw_response={"error": str(e)},
                parsed_findings=[],
                token_usage={"estimated_input_chars": len(relevant_html)},
                analysis_time=elapsed,
                success=False,
                error_message=str(e)
            )

        # Parse JSON from response
        parsed = self._parse_response(raw_response)

        result = AnalysisResult(
            target_url=target_url,
            analysis_type=analysis_type,
            raw_response={"text": raw_response[:1000] + "..." if len(raw_response) > 1000 else raw_response},
            parsed_findings=parsed,
            token_usage={"estimated_input_chars": len(relevant_html)},
            analysis_time=elapsed,
            success=True
        )

        # Cache
        self._response_cache[cache_key] = result

        # Publish to state bus if available
        if self.state_bus:
            self._publish_to_bus(result)

        print(f"[AI] Analysis complete in {elapsed:.2f}s, found {len(parsed)} findings")
        return result

    def _parse_response(self, text: str) -> List[Dict[str, Any]]:
        """Extract JSON from AI response — handles markdown code fences."""
        if not text:
            return []
            
        # Try to extract JSON from markdown code fences
        json_match = re.search(r'```(?:json)?\s*([\s\S]*?)\s*```', text)
        if json_match:
            try:
                data = json.loads(json_match.group(1))
                # Normalize to list of findings
                if isinstance(data, dict):
                    if "findings" in data:
                        return data["findings"]
                    elif "reflection_points" in data:
                        return [{"type": "xss_reflection", **pt} for pt in data["reflection_points"]]
                    elif "injection_points" in data:
                        return [{"type": "sqli_injection", **pt} for pt in data["injection_points"]]
                    return [data]
                elif isinstance(data, list):
                    return data
            except json.JSONDecodeError as e:
                print(f"[AI] JSON parse error in code fence: {e}")
        
        # Try raw parse
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                if "findings" in data:
                    return data["findings"]
                return [data]
            elif isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass
            
        # Fallback: return raw text as a single finding
        return [{"raw_analysis": text, "type": "ai_analysis", "severity": "info"}]

    def _publish_to_bus(self, result: AnalysisResult):
        """Share findings with other BBRAH modules via StateBus."""
        if not self.state_bus:
            return
            
        self.state_bus.publish("gemini_analyzer", {
            f"ai_analysis_{result.analysis_type}": {
                "target": result.target_url,
                "findings": result.parsed_findings,
                "timestamp": time.time(),
                "success": result.success,
            }
        })

    @classmethod
    def get_cached(cls, url: str, analysis_type: str) -> Optional[AnalysisResult]:
        """Retrieve cached analysis."""
        for key, result in cls._response_cache.items():
            if result.target_url == url and result.analysis_type == analysis_type:
                return result
        return None

    def clear_cache(self):
        """Clear the response cache."""
        self._response_cache.clear()
        print("[AI] Cache cleared")


# ── Quick demo ─────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("BBRAH AI HTML Analyzer (Gemini Free Tier) - Demo Mode")
    print("=" * 60)
    
    if not GENAI_AVAILABLE:
        print("\n[ERROR] google-generativeai not installed.")
        print("Install with: pip install google-generativeai")
        print("\nRunning in mock mode to demonstrate structure...")
        
        # Mock demo
        sample_html = """
        <html><body>
          <form action="/search" method="GET">
            <input type="text" name="q" value="test">
            <input type="submit">
          </form>
          <script>var query = location.search.split('q=')[1];
          document.write("You searched: " + query);</script>
        </body></html>
        """
        
        preprocessed = HTMLPreprocessor.extract_security_relevant(sample_html)
        print(f"\nPreprocessed HTML ({len(preprocessed)} chars):")
        print(preprocessed)
        print("\n[Mock] AI analysis would be sent here if library was installed.")
    else:
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            print("\n[WARNING] GEMINI_API_KEY not set in environment.")
            print("Set it with: export GEMINI_API_KEY='your-key-here'")
            print("\nRunning in mock mode...")
            
            sample_html = """
            <html><body>
              <form action="/search" method="GET">
                <input type="text" name="q" value="test">
              </form>
              <script>var query = location.search.split('q=')[1];</script>
            </body></html>
            """
            
            preprocessed = HTMLPreprocessor.extract_security_relevant(sample_html)
            print(f"\nPreprocessed HTML ({len(preprocessed)} chars):")
            print(preprocessed)
        else:
            config = AIProviderConfig(
                provider="gemini",
                model="gemini-1.5-flash",
                api_key=api_key,
            )

            analyzer = GeminiHTMLAnalyzer(config)

            sample_html = """
            <html><body>
              <form action="/search" method="GET">
                <input type="text" name="q" value="test">
                <input type="submit">
              </form>
              <script>var query = location.search.split('q=')[1];
              document.write("You searched: " + query);</script>
            </body></html>
            """

            result = analyzer.analyze("https://example.com", sample_html, "xss")
            
            if result.success:
                print("\n=== AI ANALYSIS RESULTS ===")
                print(json.dumps(result.parsed_findings, indent=2))
                print(f"\nAnalysis time: {result.analysis_time:.2f}s")
                print(f"Token usage: {result.token_usage}")
            else:
                print(f"\n[ERROR] Analysis failed: {result.error_message}")

    print("\n" + "=" * 60)
    print("Demo complete")
    print("=" * 60)
