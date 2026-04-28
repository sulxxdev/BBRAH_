"""
Monster Bug Bounty Agent v3.0 - WASM Analyzer Module
Decompiles WebAssembly files found in JS assets and extracts potential secrets,
hidden function calls, and API endpoints.
Integrates with PHASE 3f (API/SPA probing) for comprehensive frontend analysis.
"""

import re
import subprocess
import logging
from pathlib import Path
from typing import List, Set, Dict, Optional

logger = logging.getLogger(__name__)


class WasmAnalyzer:
    """Decompile WASM → WAT and extract secrets / endpoints."""

    def __init__(self, wasm2wat_bin: str = 'wasm2wat'):
        """
        Initialize the WASM analyzer.
        
        Args:
            wasm2wat_bin: Path to wasm2wat binary (from wabt package)
        """
        self.wasm2wat = wasm2wat_bin
        self._check_binary()

    def _check_binary(self):
        """Check if wasm2wat binary is available."""
        try:
            result = subprocess.run(
                [self.wasm2wat, '--version'],
                capture_output=True,
                timeout=5
            )
            if result.returncode == 0:
                logger.info(f"WASM analyzer ready: {self.wasm2wat}")
            else:
                logger.warning(f"wasm2wat returned non-zero: {result.returncode}")
        except FileNotFoundError:
            logger.error(
                f"wasm2wat not found at '{self.wasm2wat}'. "
                "Install with: apt-get install wabt OR npm install -g wabt"
            )
        except subprocess.TimeoutExpired:
            logger.warning("wasm2wat version check timed out")

    def analyze(self, wasm_path: Path) -> dict:
        """
        Analyze a WASM file and extract secrets and endpoints.
        
        Args:
            wasm_path: Path to the .wasm file
            
        Returns:
            Dict with 'secrets' and 'endpoints' found in WASM module
        """
        if not wasm_path.exists():
            logger.error(f"WASM file not found: {wasm_path}")
            return {'secrets': [], 'endpoints': [], 'functions': []}

        wat_path = wasm_path.with_suffix('.wat')
        
        # Decompile WASM to WAT (WebAssembly Text format)
        try:
            logger.info(f"Decompiling {wasm_path.name} to WAT...")
            result = subprocess.run(
                [self.wasm2wat, str(wasm_path), '-o', str(wat_path)],
                check=True,
                capture_output=True,
                timeout=30
            )
            logger.debug(f"wasm2wat stdout: {result.stdout.decode()[:200]}")
        except subprocess.CalledProcessError as e:
            logger.error(f"WASM decompilation failed: {e.stderr.decode() if e.stderr else e}")
            return {'secrets': [], 'endpoints': [], 'functions': []}
        except subprocess.TimeoutExpired:
            logger.error(f"WASM decompilation timed out for {wasm_path}")
            return {'secrets': [], 'endpoints': [], 'functions': []}

        # Read and analyze the WAT file
        try:
            with open(wat_path, 'r', encoding='utf-8', errors='ignore') as f:
                wat_text = f.read()
        except IOError as e:
            logger.error(f"Failed to read WAT file: {e}")
            return {'secrets': [], 'endpoints': [], 'functions': []}

        results = self._analyze_wat(wat_text, wasm_path)
        
        # Cleanup temporary file
        try:
            wat_path.unlink(missing_ok=True)
        except Exception as e:
            logger.debug(f"Failed to cleanup WAT file: {e}")
        
        return results

    def _analyze_wat(self, wat_text: str, wasm_path: Path) -> dict:
        """
        Analyze WAT text content for secrets, endpoints, and functions.
        
        Args:
            wat_text: The WAT file content
            wasm_path: Original WASM file path for reference
            
        Returns:
            Dict with extracted information
        """
        secrets = []
        endpoints = set()
        functions = set()
        
        # Extract high-entropy strings (potential API keys, tokens, secrets)
        # Pattern 1: Hex strings (MD5, SHA, or hex-encoded keys)
        hex_secrets = re.findall(r'"([a-fA-F0-9]{32,})"', wat_text)
        secrets.extend(hex_secrets)
        
        # Pattern 2: Base64-like strings (common for API keys)
        base64_secrets = re.findall(r'"([A-Za-z0-9+/=]{40,})"', wat_text)
        secrets.extend(base64_secrets)
        
        # Pattern 3: UUIDs
        uuids = re.findall(r'"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"', wat_text)
        secrets.extend(uuids)
        
        # Pattern 4: Strings that look like URLs or endpoints
        url_strings = re.findall(r'"(https?://[^"]+)"', wat_text)
        endpoints.update(url_strings)
        
        # Pattern 5: Path-like strings that could be API endpoints
        path_strings = re.findall(r'"(/api/[^"]+)"', wat_text)
        endpoints.update(path_strings)
        
        path_strings2 = re.findall(r'"(/v\d+/[^"]+)"', wat_text)
        endpoints.update(path_strings2)
        
        # Extract internal function calls (potential handlers or exported functions)
        function_calls = re.findall(r'call\s+\$([a-zA-Z_][a-zA-Z0-9_]*)', wat_text)
        functions.update(function_calls)
        
        # Extract function exports (public API of the WASM module)
        exports = re.findall(r'\(export\s+"([^"]+)"\s+\(func\s+\$(\w+)\)\)', wat_text)
        for export_name, func_name in exports:
            functions.add(f"export:{export_name}")
        
        # Look for imported functions (indicates interaction with JS environment)
        imports = re.findall(r'\(import\s+"([^"]+)"\s+"([^"]+)"', wat_text)
        for module, name in imports:
            functions.add(f"import:{module}.{name}")
        
        # Additional pattern: look for common secret key names
        secret_patterns = [
            r'(?:api[_-]?key|apikey|secret[_-]?key|token|auth|password|credential)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,})',
            r'(?:Bearer|Basic)\s+([A-Za-z0-9_\-\.]{20,})',
        ]
        for pattern in secret_patterns:
            matches = re.findall(pattern, wat_text, re.IGNORECASE)
            secrets.extend(matches)
        
        # Filter out obvious false positives (very common strings)
        filtered_secrets = self._filter_false_positives(list(set(secrets)))
        filtered_endpoints = self._filter_false_positives(list(endpoints))
        
        logger.info(
            f"Analyzed {wasm_path.name}: "
            f"{len(filtered_secrets)} potential secrets, "
            f"{len(filtered_endpoints)} endpoints, "
            f"{len(functions)} functions"
        )
        
        return {
            'secrets': filtered_secrets,
            'endpoints': filtered_endpoints,
            'functions': list(functions),
            'source_file': str(wasm_path)
        }

    def _filter_false_positives(self, items: List[str]) -> List[str]:
        """
        Filter out obvious false positives from extracted items.
        
        Args:
            items: List of extracted strings
            
        Returns:
            Filtered list
        """
        # Common false positive patterns
        fp_patterns = [
            r'^\d+$',  # Pure numbers
            r'^function$',  # JavaScript keywords
            r'^undefined$',
            r'^null$',
            r'^true$',
            r'^false$',
            r'^console$',
            r'^window$',
            r'^document$',
        ]
        
        filtered = []
        for item in items:
            if len(item) < 8:  # Too short to be interesting
                continue
            if any(re.match(pattern, item, re.IGNORECASE) for pattern in fp_patterns):
                continue
            filtered.append(item)
        
        return filtered

    def analyze_multiple(self, wasm_files: List[Path]) -> Dict[str, dict]:
        """
        Analyze multiple WASM files.
        
        Args:
            wasm_files: List of paths to WASM files
            
        Returns:
            Dict mapping file paths to analysis results
        """
        results = {}
        for wasm_file in wasm_files:
            logger.info(f"Analyzing WASM file: {wasm_file}")
            results[str(wasm_file)] = self.analyze(wasm_file)
        return results

    @staticmethod
    def find_wasm_files(directory: Path) -> List[Path]:
        """
        Find all .wasm files in a directory recursively.
        
        Args:
            directory: Directory to search
            
        Returns:
            List of Path objects for found WASM files
        """
        return list(directory.rglob('*.wasm'))


async def download_and_analyze_wasm(
    session,
    js_urls: List[str],
    output_dir: Optional[Path] = None
) -> Dict[str, dict]:
    """
    Download WASM files referenced in JavaScript and analyze them.
    
    Args:
        session: aiohttp ClientSession
        js_urls: List of JavaScript file URLs to scan for WASM references
        output_dir: Directory to save downloaded WASM files
        
    Returns:
        Dict mapping WASM URLs to analysis results
    """
    import aiohttp
    
    wasm_urls = set()
    
    # First, find WASM references in JS files
    wasm_pattern = re.compile(r'["\']([^"\']*\.wasm)["\']|instantiateStreaming\(fetch\(["\']([^"\']*\.wasm)')
    
    for js_url in js_urls:
        try:
            async with session.get(js_url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    matches = wasm_pattern.findall(text)
                    for match in matches:
                        wasm_ref = match[0] or match[1]
                        if wasm_ref:
                            # Resolve relative URLs
                            if not wasm_ref.startswith('http'):
                                from urllib.parse import urljoin
                                wasm_ref = urljoin(js_url, wasm_ref)
                            wasm_urls.add(wasm_ref)
                            logger.info(f"Found WASM reference: {wasm_ref}")
        except Exception as e:
            logger.debug(f"Failed to fetch JS file {js_url}: {e}")
    
    if not wasm_urls:
        logger.info("No WASM files found in JavaScript")
        return {}
    
    # Download and analyze each WASM file
    results = {}
    for wasm_url in wasm_urls:
        try:
            logger.info(f"Downloading WASM from {wasm_url}")
            async with session.get(wasm_url) as resp:
                if resp.status == 200:
                    wasm_data = await resp.read()
                    
                    # Save to disk temporarily
                    if output_dir:
                        output_dir.mkdir(parents=True, exist_ok=True)
                        wasm_filename = wasm_url.split('/')[-1] or 'module.wasm'
                        wasm_path = output_dir / wasm_filename
                        
                        with open(wasm_path, 'wb') as f:
                            f.write(wasm_data)
                        
                        logger.info(f"Saved WASM to {wasm_path}")
                    else:
                        # Use temporary file
                        import tempfile
                        with tempfile.NamedTemporaryFile(suffix='.wasm', delete=False) as tmp:
                            tmp.write(wasm_data)
                            wasm_path = Path(tmp.name)
                    
                    # Analyze the WASM file
                    analyzer = WasmAnalyzer()
                    analysis = analyzer.analyze(wasm_path)
                    results[wasm_url] = analysis
                    
                    # Cleanup
                    if not output_dir:
                        wasm_path.unlink(missing_ok=True)
                    
        except Exception as e:
            logger.error(f"Failed to download/analyze WASM from {wasm_url}: {e}")
            results[wasm_url] = {'error': str(e), 'secrets': [], 'endpoints': []}
    
    return results


# Usage example (during PHASE 3f - API/SPA probing)
if __name__ == "__main__":
    import asyncio
    
    logging.basicConfig(level=logging.INFO)
    
    # Example: Analyze local WASM files
    async def main():
        analyzer = WasmAnalyzer()
        
        # Find WASM files in current directory
        wasm_files = WasmAnalyzer.find_wasm_files(Path('.'))
        
        if wasm_files:
            for wasm_file in wasm_files:
                print(f"\n=== Analyzing {wasm_file} ===")
                results = analyzer.analyze(wasm_file)
                
                if results['secrets']:
                    print(f"Found {len(results['secrets'])} potential secrets:")
                    for secret in results['secrets'][:5]:  # Show first 5
                        print(f"  - {secret[:50]}...")
                
                if results['endpoints']:
                    print(f"Found {len(results['endpoints'])} endpoints:")
                    for endpoint in results['endpoints'][:5]:
                        print(f"  - {endpoint}")
                
                if results['functions']:
                    print(f"Found {len(results['functions'])} functions:")
                    for func in results['functions'][:5]:
                        print(f"  - {func}")
        else:
            print("No WASM files found in current directory")
    
    asyncio.run(main())
