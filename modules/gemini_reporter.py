"""
Gemini Reporter v1.0 — AI-powered HackerOne report generator
Part of Meta-Automation Suite for Monster Bug Bounty Agent v3.5 Ghost Edition

Uses free Google Gemini API (1M tokens/day) to craft professional bug bounty reports.
"""

import asyncio
import logging
from typing import Optional, Dict, List
from pathlib import Path
from datetime import datetime

logger = logging.getLogger(__name__)

# Default model - users can configure their own API key
DEFAULT_MODEL = 'gemini-1.5-flash'


class GeminiReporter:
    """
    Generates professional HackerOne-style bug bounty reports using Google Gemini AI.
    Free tier: 1M tokens/day (~700k words).
    """

    def __init__(self, api_key: Optional[str] = None, model: str = DEFAULT_MODEL):
        """
        Initialize Gemini reporter.
        
        Args:
            api_key: Google Gemini API key (get free at https://makersuite.google.com/app/apikey)
            model: Gemini model to use (default: gemini-1.5-flash)
        """
        self.api_key = api_key
        self.model = model
        self.client = None
        
        if api_key:
            self._initialize_client()

    def _initialize_client(self):
        """Initialize the Gemini client."""
        try:
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            self.client = genai.GenerativeModel(self.model)
            logger.info(f"Gemini Reporter initialized with model: {self.model}")
        except ImportError:
            logger.error("google-generativeai not installed. Run: pip install google-generativeai")
        except Exception as e:
            logger.error(f"Failed to initialize Gemini: {e}")

    def _build_prompt(self, finding: Dict, scope: str, program_policy: Optional[str] = None) -> str:
        """Build a comprehensive prompt for report generation."""
        vuln_type = finding.get('type', 'Unknown Vulnerability')
        url = finding.get('url', 'N/A')
        poc = finding.get('poc', 'N/A')
        severity = finding.get('severity', 'Medium')
        description = finding.get('description', '')
        request_response = finding.get('request_response', '')
        
        prompt = f"""You are an expert bug bounty hunter writing a professional HackerOne report.

VULNERABILITY DETAILS:
- Type: {vuln_type}
- URL: {url}
- Severity: {severity}
- Scope: {scope}

DESCRIPTION:
{description}

PROOF OF CONCEPT:
{poc}

HTTP REQUEST/RESPONSE:
{request_response[:2000] if request_response else 'N/A'}

PROGRAM POLICY NOTES:
{program_policy if program_policy else 'No specific policy notes provided'}

---

Generate a complete HackerOne-style report with:

1. **Title**: Clear, concise title following HackerOne standards
2. **Summary**: 2-3 sentence executive summary
3. **Vulnerability Type**: CWE classification if applicable
4. **Impact**: Detailed business impact analysis (CVSS scoring explanation)
5. **Steps to Reproduce**: Numbered, clear reproduction steps
6. **Supporting Material**: Explain the PoC and evidence
7. **Recommended Fix**: Actionable remediation steps
8. **References**: Relevant CVEs, OWASP links, or vendor docs

TONE: Professional, technical but accessible, respectful
FORMAT: Markdown with proper headings and code blocks
LENGTH: Comprehensive but concise (500-800 words)

IMPORTANT: 
- Do NOT include any disclaimers about being an AI
- Write as if you're the security researcher who found this
- Focus on business impact and reproducibility
- Follow responsible disclosure principles
"""
        return prompt

    async def generate_report(
        self,
        finding: Dict,
        scope: str,
        program_policy: Optional[str] = None,
        include_video_poc: bool = False,
        video_poc_path: Optional[str] = None
    ) -> Optional[str]:
        """
        Generate a complete HackerOne-style report.
        
        Args:
            finding: Dict with vulnerability details (type, url, poc, severity, etc.)
            scope: Target scope/domain
            program_policy: Optional program-specific policy notes
            include_video_poc: Whether to reference a video PoC
            video_poc_path: Path to video PoC file
            
        Returns:
            Generated report as markdown string, or None if failed
        """
        if not self.client:
            logger.error("Gemini client not initialized. Provide API key.")
            return None

        try:
            prompt = self._build_prompt(finding, scope, program_policy)
            
            if include_video_poc and video_poc_path:
                # For video support, we'd need to upload the file first
                # This is a simplified version without video upload
                prompt += f"\n\nNote: Video PoC available at: {video_poc_path}"
            
            # Generate response asynchronously
            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: self.client.generate_content(prompt)
            )
            
            report = response.text
            
            # Add metadata header
            metadata = f"""<!-- 
Auto-generated by Monster Bug Bounty Agent v3.5 Ghost Edition
Date: {datetime.now().isoformat()}
Target: {scope}
Vulnerability: {finding.get('type', 'Unknown')}
Severity: {finding.get('severity', 'Medium')}
-->

"""
            return metadata + report

        except Exception as e:
            logger.error(f"Failed to generate report: {e}")
            return None

    async def generate_multiple_reports(
        self,
        findings: List[Dict],
        scope: str,
        program_policy: Optional[str] = None
    ) -> List[Dict]:
        """
        Generate reports for multiple findings.
        
        Returns list of dicts with {'finding': ..., 'report': ...}
        """
        results = []
        
        for i, finding in enumerate(findings, 1):
            logger.info(f"Generating report {i}/{len(findings)}...")
            report = await self.generate_report(finding, scope, program_policy)
            
            if report:
                results.append({
                    'finding': finding,
                    'report': report,
                    'generated_at': datetime.now().isoformat()
                })
            else:
                logger.warning(f"Failed to generate report for finding {i}")
        
        return results

    def save_report(self, report: str, output_path: str):
        """Save report to a markdown file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(path, 'w', encoding='utf-8') as f:
            f.write(report)
        
        logger.info(f"Report saved to: {path}")


async def run_gemini_reporter(
    finding: Dict,
    scope: str,
    api_key: Optional[str] = None,
    output_path: Optional[str] = None
) -> Optional[str]:
    """
    Standalone function to generate a single report.
    
    Usage:
        report = await run_gemini_reporter(
            finding={'type': 'XSS', 'url': 'https://target.com/search?q=test', 'poc': '<script>alert(1)</script>'},
            scope='target.com',
            api_key='YOUR_GEMINI_API_KEY',
            output_path='reports/xss_report.md'
        )
    """
    reporter = GeminiReporter(api_key=api_key)
    report = await reporter.generate_report(finding, scope)
    
    if report and output_path:
        reporter.save_report(report, output_path)
    
    return report


def get_api_key_instructions() -> str:
    """Return instructions for getting a free Gemini API key."""
    return """
Google Gemini API Key Setup (FREE):
====================================

1. Go to: https://makersuite.google.com/app/apikey
2. Sign in with your Google account
3. Click "Create API Key"
4. Select a Google Cloud project (or create new one)
5. Copy your API key
6. Set as environment variable: export GEMINI_API_KEY="your-key-here"
   OR pass directly: --gemini-key "your-key-here"

Free Tier Limits:
- 1,500 requests per day
- 1M tokens per day (~700k words)
- Completely FREE for bug bounty hunting!

Rate Limits:
- gemini-1.5-flash: 15 RPM (requests per minute), 1M TPM (tokens per minute)
- gemini-1.5-pro: 2 RPM, 32K TPM (more powerful but slower)

For bug bounty reports, gemini-1.5-flash is perfect and fast!
"""


def show_api_key_guide():
    """Print API key setup instructions."""
    print(get_api_key_instructions())


# Example usage:
# reporter = GeminiReporter(api_key='YOUR_KEY')
# report = await reporter.generate_report(
#     finding={
#         'type': 'IDOR',
#         'url': 'https://target.com/api/user/123/settings',
#         'poc': 'Changed ID from 123 to 124 and accessed another user\'s data',
#         'severity': 'High',
#         'description': 'Insecure Direct Object Reference allows unauthorized access'
#     },
#     scope='target.com'
# )
# reporter.save_report(report, 'reports/idor_vulnerability.md')
