"""
PoC Generator - Automated visual proof-of-concept for findings
Uses Playwright to record exploitation steps as screenshot or video
Integrates with PHASE 6 reporting
"""

import asyncio
from pathlib import Path
import logging
from typing import List, Dict, Optional, Any
from datetime import datetime

logger = logging.getLogger(__name__)

class PoCGenerator:
    """Automated visual proof-of-concept for findings."""

    def __init__(self, output_dir: Optional[Path] = None):
        self.output_dir = output_dir or Path("reports/poc")
        self.output_dir.mkdir(parents=True, exist_ok=True)

    async def record(self, url: str, steps: List[Dict[str, Any]], 
                     output_name: str, record_video: bool = False,
                     timeout: int = 30000) -> Dict[str, Optional[str]]:
        """
        Record PoC with Playwright.
        
        Args:
            url: Target URL to start from
            steps: List of actions, e.g.:
                [{'type': 'click', 'selector': '#exploit-btn'},
                 {'type': 'fill', 'selector': '#input', 'value': '<script>alert(1)</script>'},
                 {'type': 'wait', 'seconds': 2}]
            output_name: Base name for output files
            record_video: Whether to record video (default: screenshot only)
            timeout: Page load timeout in milliseconds
        
        Returns:
            Dict with paths to generated files
        """
        results = {
            'screenshot': None,
            'video': None,
            'success': False,
            'error': None
        }
        
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            error_msg = "Playwright not installed. Run: pip install playwright && playwright install"
            logger.error(error_msg)
            results['error'] = error_msg
            return results
        
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=['--disable-dev-shm-usage', '--no-sandbox']
            )
            
            context_options = {
                'viewport': {'width': 1280, 'height': 720},
            }
            
            if record_video:
                context_options['record_video_dir'] = str(self.output_dir)
                context_options['record_video_size'] = {'width': 1280, 'height': 720}
            
            context = await browser.new_context(**context_options)
            page = await context.new_page()
            
            try:
                # Navigate to URL
                logger.info(f"Navigating to: {url}")
                await page.goto(url, wait_until='networkidle', timeout=timeout)
                await asyncio.sleep(1)  # Let page settle
                
                # Execute steps
                for i, step in enumerate(steps):
                    step_type = step.get('type', '')
                    logger.debug(f"Executing step {i+1}: {step_type}")
                    
                    if step_type == 'click':
                        selector = step.get('selector', '')
                        if selector:
                            try:
                                await page.click(selector, timeout=5000)
                                logger.debug(f"Clicked: {selector}")
                            except Exception as e:
                                logger.warning(f"Click failed for {selector}: {e}")
                    
                    elif step_type == 'fill':
                        selector = step.get('selector', '')
                        value = step.get('value', '')
                        if selector:
                            try:
                                await page.fill(selector, value, timeout=5000)
                                logger.debug(f"Filled {selector} with: {value[:50]}...")
                            except Exception as e:
                                logger.warning(f"Fill failed for {selector}: {e}")
                    
                    elif step_type == 'press':
                        selector = step.get('selector', '')
                        key = step.get('key', 'Enter')
                        if selector:
                            try:
                                await page.press(selector, key, timeout=5000)
                            except Exception as e:
                                logger.warning(f"Press failed: {e}")
                    
                    elif step_type == 'wait':
                        seconds = step.get('seconds', 1)
                        logger.debug(f"Waiting {seconds} seconds")
                        await asyncio.sleep(seconds)
                    
                    elif step_type == 'evaluate':
                        # Execute JavaScript
                        script = step.get('script', '')
                        if script:
                            try:
                                await page.evaluate(script)
                                logger.debug("Executed custom JS")
                            except Exception as e:
                                logger.warning(f"JS evaluation failed: {e}")
                    
                    elif step_type == 'navigate':
                        new_url = step.get('url', '')
                        if new_url:
                            try:
                                await page.goto(new_url, wait_until='networkidle', timeout=timeout)
                            except Exception as e:
                                logger.warning(f"Navigation failed: {e}")
                    
                    # Small delay between steps
                    await asyncio.sleep(0.5)
                
                # Take screenshot
                screenshot_path = self.output_dir / f"{output_name}.png"
                await page.screenshot(path=str(screenshot_path), full_page=True)
                results['screenshot'] = str(screenshot_path)
                logger.info(f"PoC screenshot saved: {screenshot_path}")
                
                # Handle video recording
                if record_video:
                    await asyncio.sleep(1)  # Ensure video is finalized
                    video_path = await page.video.path() if page.video else None
                    
                    if video_path:
                        # Rename video to match output_name
                        final_video = self.output_dir / f"{output_name}.webm"
                        video_path = Path(video_path)
                        if video_path.exists():
                            video_path.rename(final_video)
                            results['video'] = str(final_video)
                            logger.info(f"PoC video saved: {final_video}")
                
                results['success'] = True
                
            except Exception as e:
                error_msg = f"PoC recording failed: {e}"
                logger.error(error_msg)
                results['error'] = error_msg
                
            finally:
                await context.close()
                await browser.close()
        
        return results

    async def capture_xss_poc(self, url: str, payload: str, 
                              output_name: Optional[str] = None) -> Dict:
        """Specialized method for capturing XSS proof-of-concept."""
        if output_name is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_name = f"xss_poc_{timestamp}"
        
        # Encode payload for URL
        from urllib.parse import quote
        encoded_payload = quote(payload, safe='')
        
        # Construct URL with payload
        if '?' in url:
            exploit_url = f"{url}&q={encoded_payload}"
        else:
            exploit_url = f"{url}?q={encoded_payload}"
        
        steps = [
            {'type': 'wait', 'seconds': 2}  # Wait for XSS to execute
        ]
        
        logger.info(f"Capturing XSS PoC: {exploit_url}")
        return await self.record(exploit_url, steps, output_name, record_video=False)

    async def capture_idor_poc(self, base_url: str, resource_id: str,
                               output_name: Optional[str] = None) -> Dict:
        """Specialized method for capturing IDOR proof-of-concept."""
        if output_name is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_name = f"idor_poc_{timestamp}"
        
        # Construct URL with resource ID
        if '{id}' in base_url:
            exploit_url = base_url.format(id=resource_id)
        else:
            separator = '&' if '?' in base_url else '?'
            exploit_url = f"{base_url}{separator}id={resource_id}"
        
        steps = [
            {'type': 'wait', 'seconds': 1}
        ]
        
        logger.info(f"Capturing IDOR PoC: {exploit_url}")
        return await self.record(exploit_url, steps, output_name, record_video=False)

    async def generate_html_report(self, findings: List[Dict], 
                                   output_path: Optional[Path] = None) -> str:
        """Generate HTML report with embedded PoC screenshots."""
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = self.output_dir / f"poc_report_{timestamp}.html"
        
        html_content = """<!DOCTYPE html>
<html>
<head>
    <title>PoC Report - Monster Bug Bounty Agent</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        .finding { background: white; padding: 20px; margin: 20px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .severity-high { border-left: 4px solid #dc3545; }
        .severity-medium { border-left: 4px solid #ffc107; }
        .severity-low { border-left: 4px solid #28a745; }
        h1 { color: #333; }
        h2 { color: #666; }
        img { max-width: 100%; margin: 10px 0; border: 1px solid #ddd; }
        .meta { color: #888; font-size: 0.9em; }
    </style>
</head>
<body>
    <h1>🎯 Proof-of-Concept Report</h1>
    <p class="meta">Generated by Monster Bug Bounty Agent v3.0</p>
"""
        
        for i, finding in enumerate(findings):
            severity = finding.get('severity', 'medium').lower()
            poc_file = finding.get('poc_screenshot')
            
            html_content += f"""
    <div class="finding severity-{severity}">
        <h2>Finding {i+1}: {finding.get('type', 'Unknown')}</h2>
        <p><strong>URL:</strong> {finding.get('url', 'N/A')}</p>
        <p><strong>Severity:</strong> {severity.upper()}</p>
        <p><strong>Description:</strong> {finding.get('description', 'N/A')}</p>
"""
            
            if poc_file and Path(poc_file).exists():
                html_content += f"""
        <h3>Proof-of-Concept:</h3>
        <img src="{poc_file}" alt="PoC Screenshot">
"""
            
            html_content += """
    </div>
"""
        
        html_content += """
</body>
</html>
"""
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"HTML PoC report saved: {output_path}")
        return str(output_path)


async def run_poc_generator(findings: List[Dict], auto_capture: bool = True) -> List[Dict]:
    """
    Main entry point for PoC generation.
    Automatically captures screenshots for applicable findings.
    """
    logger.info(f"Starting PoC generation for {len(findings)} findings")
    
    generator = PoCGenerator()
    enhanced_findings = []
    
    for finding in findings:
        enhanced_finding = finding.copy()
        
        if auto_capture:
            finding_type = finding.get('type', '').lower()
            
            if finding_type == 'xss' or 'xss' in finding.get('description', '').lower():
                url = finding.get('url', '')
                if url:
                    result = await generator.capture_xss_poc(url, '<script>alert(1)</script>')
                    if result['success']:
                        enhanced_finding['poc_screenshot'] = result['screenshot']
                        logger.info(f"Captured XSS PoC for: {url}")
            
            elif finding_type == 'idor':
                url = finding.get('url', '')
                if url:
                    result = await generator.capture_idor_poc(url, '12345')
                    if result['success']:
                        enhanced_finding['poc_screenshot'] = result['screenshot']
                        logger.info(f"Captured IDOR PoC for: {url}")
        
        enhanced_findings.append(enhanced_finding)
    
    # Generate summary HTML report
    if enhanced_findings:
        report_path = await generator.generate_html_report(enhanced_findings)
        logger.info(f"Generated PoC report: {report_path}")
    
    return enhanced_findings
