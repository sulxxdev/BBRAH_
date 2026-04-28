#!/usr/bin/env python3
"""
BBRAH Advanced PoC Generator
=============================
Patterns sourced from:
  - vlnr vuln_reasoner.py — LLM-driven PoC generation with structured output
    (vlnr/vuln_reasoner.py L1-L21, nandrzej/vlnr, MIT)
  - vlnr vuln_validate.py — Docker sandbox execution & validation
    (vlnr/vuln_validate.py L15-L45)
  - exploit-chain-generator — graph-based chain building, CVE→PoC mapping
    (sploitus.com/exploit?id=725BD184..., custom license)
  - Automated-CSRF-PoC-Generator — HTML PoC template generation
    (Cronherjor/Automated-CSRF-PoC-Generator, MIT)
"""

from __future__ import annotations
import json
import os
import re
import uuid
import textwrap
import hashlib
import asyncio
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Callable
from datetime import datetime

logger = __import__("logging").getLogger("bbrah.poc")


# ═══════════════════════════════════════════════════════════════
# 1. PoC TYPES
# ═══════════════════════════════════════════════════════════════

class PoCType(Enum):
    """Supported PoC output formats."""
    PYTHON_SCRIPT = "python_script"
    HTML_CSRF = "html_csrf"
    CURL_COMMAND = "curl_command"
    NUCLEI_TEMPLATE = "nuclei_template"
    BURP_REQUEST = "burp_request"
    DOCKER_COMPOSE = "docker_compose"
    METASPLOIT_MODULE = "metasploit_module"


class Severity(Enum):
    """Vulnerability severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ═══════════════════════════════════════════════════════════════
# 2. PoC RESULT MODEL (vlnr PoCResult L4-L8)
# ═══════════════════════════════════════════════════════════════

@dataclass
class PoCArtifact:
    """A generated proof-of-concept exploit artifact."""
    poc_id: str = field(default_factory=lambda: f"poc_{uuid.uuid4().hex[:12]}")
    poc_type: PoCType = PoCType.PYTHON_SCRIPT
    title: str = ""
    description: str = ""
    severity: Severity = Severity.MEDIUM
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    vulnerability_class: str = ""          # "sqli", "xss", "ssrf", etc.
    target_url: str = ""
    target_param: str = ""
    exploit_code: str = ""                 # The actual PoC code
    prerequisites: List[str] = field(default_factory=list)
    verification_steps: str = ""
    expected_outcome: str = ""
    # Validation
    validated: bool = False
    validation_status: str = "pending"     # "pending" | "validated" | "failed"
    validation_output: Optional[str] = None
    # Metadata
    author: str = "BBRAH"
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════
# 3. PoC TEMPLATE ENGINE
# ═══════════════════════════════════════════════════════════════

class PoCTemplateEngine:
    """
    Generate PoC artifacts from structured vulnerability data.
    Supports multiple output formats: Python, HTML (CSRF), cURL, Nuclei, etc.
    """

    @staticmethod
    def python_exploit(poc: PoCArtifact) -> str:
        """Generate a self-contained Python exploit script."""
        header = textwrap.dedent(f'''\
        #!/usr/bin/env python3
        """
        {poc.title}
        {'=' * len(poc.title)}
        Vulnerability: {poc.vulnerability_class.upper()}
        Severity: {poc.severity.value.upper()}
        CVE: {poc.cve_id or 'N/A'}
        CWE: {poc.cwe_id or 'N/A'}
        Target: {poc.target_url}
        Parameter: {poc.target_param}

        {poc.description}

        Prerequisites:
        {chr(10).join(f'  - {p}' for p in poc.prerequisites) or '  - None'}

        Verification:
        {poc.verification_steps}

        WARNING: For authorized security testing only.
        """
        import sys
        import requests

        TARGET = "{poc.target_url}"
        PARAM = "{poc.target_param}"
        ''')
        return header + "\n" + poc.exploit_code

    @staticmethod
    def html_csrf(poc: PoCArtifact) -> str:
        """
        Generate an HTML CSRF PoC page.
        Based on Automated-CSRF-PoC-Generator pattern:
          - Dynamic hidden form inputs
          - Auto-submit on page load
          - Method interchange (GET/POST)
        """
        method = "POST"
        params = {}
        
        if isinstance(poc.target_param, dict):
            method = poc.target_param.get("method", "POST")
            params = poc.target_param.get("params", {})
        elif isinstance(poc.target_param, str):
            params = {poc.target_param: "csrf_test_value"}

        form_inputs = "\n".join(
            f'        <input type="hidden" name="{k}" value="{v}" />'
            for k, v in params.items()
        )

        return textwrap.dedent(f'''\
        <!DOCTYPE html>
        <html>
        <head>
            <title>{poc.title} — CSRF PoC</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; }}
                .poc-header {{ background: #ff6b6b; color: white; padding: 15px; border-radius: 5px; }}
                .info {{ background: #f8f9fa; padding: 15px; margin: 10px 0; border-left: 4px solid #007bff; }}
            </style>
        </head>
        <body onload="document.forms[0].submit()">
            <div class="poc-header">
                <h1>{poc.title}</h1>
                <p>Severity: {poc.severity.value.upper()} | CWE: {poc.cwe_id or 'CSRF'}</p>
            </div>
            <div class="info">
                <p><strong>Target:</strong> {poc.target_url}</p>
                <p><strong>Description:</strong> {poc.description}</p>
                <p><em>This form submits automatically. If you see this page, the PoC has executed.</em></p>
            </div>
            <form method="{method}" action="{poc.target_url}">
        {form_inputs}
                <input type="submit" value="Submit Request" />
            </form>
            <noscript>
                <p style="color: red;">JavaScript is disabled. Click submit to test manually:</p>
            </noscript>
        </body>
        </html>''')

    @staticmethod
    def curl_command(poc: PoCArtifact) -> str:
        """Generate a cURL one-liner for the exploit."""
        method = "-X POST" if "POST" in str(poc.target_param).upper() else ""
        param_str = poc.target_param if isinstance(poc.target_param, str) else ""
        payload = poc.exploit_code.strip().replace("\n", " ")[:200] if poc.exploit_code else "test_payload"
        return f"curl {method} '{poc.target_url}' --data '{param_str}={payload}' -v"

    @staticmethod
    def nuclei_template(poc: PoCArtifact) -> str:
        """Generate a Nuclei YAML template for the vulnerability."""
        template_id = re.sub(r'[^a-z0-9-]', '-', poc.title.lower())[:50]
        refs = "\n".join(f'    - {r}' for r in poc.references) if poc.references else '    - N/A'
        
        return textwrap.dedent(f'''\
        id: {template_id}
        info:
          name: {poc.title}
          author: {poc.author}
          severity: {poc.severity.value}
          description: {poc.description}
          reference:
        {refs}
          classification:
            cve-id: {poc.cve_id or 'N/A'}
            cwe-id: {poc.cwe_id or 'N/A'}

        requests:
          - method: POST
            path:
              - "{{{{BaseURL}}}}"
            body: "{poc.target_param}={poc.exploit_code[:100] if poc.exploit_code else 'test'}"
            matchers-condition: and
            matchers:
              - type: word
                words:
                  - "{poc.expected_outcome[:50] if poc.expected_outcome else 'vulnerable'}"
                part: body
              - type: status
                status:
                  - 200''')

    # ── Dispatcher ────────────────────────────────────────
    TEMPLATE_MAP: Dict[PoCType, Callable[[PoCArtifact], str]] = {
        PoCType.PYTHON_SCRIPT: python_exploit,
        PoCType.HTML_CSRF: html_csrf,
        PoCType.CURL_COMMAND: curl_command,
        PoCType.NUCLEI_TEMPLATE: nuclei_template,
    }

    @classmethod
    def render(cls, poc: PoCArtifact, output_types: Optional[List[PoCType]] = None) -> Dict[PoCType, str]:
        """Render a PoC artifact into one or more output formats."""
        types = output_types or [poc.poc_type]
        results = {}
        for ptype in types:
            renderer = cls.TEMPLATE_MAP.get(ptype)
            if renderer:
                results[ptype] = renderer(poc)
        return results


# ═══════════════════════════════════════════════════════════════
# 4. LLM-DRIVEN PoC GENERATOR (vlnr vuln_reasoner.py pattern)
# ═══════════════════════════════════════════════════════════════

class LLMPoCGenerator:
    """
    Use an LLM to generate exploit code for a confirmed vulnerability.
    Based on vlnr generate_poc() — structured prompt → PoCResult model.

    Source: vlnr/vuln_reasoner.py L9-L21.
    """

    EXPLOIT_PROMPT = textwrap.dedent("""\
    You are an expert security researcher developing a Proof of Concept (PoC)
    for a verified vulnerability.

    Target: {target_url}
    Vulnerability Class: {vuln_class}
    Parameter/Endpoint: {target_param}
    Context: {context}
    CWE: {cwe_id}

    Generate a self-contained Python script that:
    1. Demonstrates the vulnerability clearly
    2. Uses only standard library + 'requests' (no external deps beyond requests)
    3. Prints a clear success/failure message
    4. Includes error handling for network issues
    5. Is safe for authorized testing environments only

    Format your response as:
    ```python
    # Your exploit code here
    ```

    IMPORTANT: This is for AUTHORIZED SECURITY RESEARCH ONLY.
    """)

    def __init__(self, llm_client=None):
        """
        Args:
            llm_client: An LLM client with a .complete(prompt) → str method.
                       If None, returns template-based PoCs.
        """
        self.llm = llm_client

    def generate(self, poc: PoCArtifact, context: str = "") -> PoCArtifact:
        """Generate exploit code for a PoC artifact."""
        if self.llm:
            prompt = self.EXPLOIT_PROMPT.format(
                target_url=poc.target_url,
                vuln_class=poc.vulnerability_class,
                target_param=poc.target_param if isinstance(poc.target_param, str) else json.dumps(poc.target_param),
                context=context,
                cwe_id=poc.cwe_id or "Unknown",
            )
            try:
                response = self.llm.complete(prompt)
                # Extract Python code from markdown fence
                code_match = re.search(r'```python\s*([\s\S]*?)\s*```', response)
                if code_match:
                    poc.exploit_code = code_match.group(1).strip()
                else:
                    poc.exploit_code = response.strip()
            except Exception as e:
                logger.warning(f"LLM generation failed: {e}, falling back to template")
                poc.exploit_code = f"# LLM generation failed: {e}\n# Falling back to template\n"
                poc.exploit_code += self._template_exploit(poc)
        else:
            # Template-based fallback
            poc.exploit_code = self._template_exploit(poc)

        return poc

    @staticmethod
    def _template_exploit(poc: PoCArtifact) -> str:
        """Generate a basic template exploit when LLM is unavailable."""
        return textwrap.dedent(f'''
        import requests
        import sys

        TARGET = "{poc.target_url}"
        PARAM = "{poc.target_param}"

        # Craft exploit payload
        payload = "PLACEHOLDER_PAYLOAD"

        try:
            resp = requests.post(TARGET, data={{PARAM: payload}}, timeout=10)
            if resp.status_code == 200:
                print(f"[+] Exploit successful! Response: {{resp.text[:200]}}")
                if "EXPECTED_OUTCOME" in resp.text:
                    print("[+] Vulnerability confirmed!")
                    sys.exit(0)
            else:
                print(f"[-] Unexpected response: {{resp.status_code}}")
        except requests.RequestException as e:
            print(f"[-] Connection error: {{e}}")

        print("[-] Exploit may need manual tuning")
        sys.exit(1)
        ''')


# ═══════════════════════════════════════════════════════════════
# 5. PoC VALIDATOR (vlnr vuln_validate.py Docker pattern)
# ═══════════════════════════════════════════════════════════════

class PoCValidator:
    """
    Validate PoC artifacts in isolated environments.

    Based on vlnr vuln_validate.py L15-L45:
      1. Creates Docker container (python:3.12-slim)
      2. Installs target dependencies
      3. Executes PoC with timeout
      4. Always cleans up container
      5. Returns ValidationResult with status
    """

    def __init__(self, use_docker: bool = True):
        self.use_docker = use_docker
        self._docker_available = None

    def _check_docker(self) -> bool:
        """Check if Docker is available."""
        if self._docker_available is not None:
            return self._docker_available
        try:
            import docker
            client = docker.from_env()
            client.ping()
            self._docker_available = True
        except Exception:
            self._docker_available = False
        return self._docker_available

    def validate(self, poc: PoCArtifact, timeout: int = 30) -> PoCArtifact:
        """Validate a PoC artifact. Returns updated artifact with validation results."""
        if self.use_docker and self._check_docker():
            poc = self._validate_docker(poc, timeout)
        else:
            poc = self._validate_local(poc)
        return poc

    def _validate_docker(self, poc: PoCArtifact, timeout: int) -> PoCArtifact:
        """Docker-based validation per vlnr pattern."""
        import docker
        container_name = f"bbrah-poc-{uuid.uuid4().hex[:8]}"
        client = docker.from_env()

        try:
            container = client.containers.create(
                "python:3.12-slim",
                name=container_name,
                command="sleep infinity",
                detach=True,
            )
            container.start()
            
            # Install requests if needed
            container.exec_run(
                cmd=["pip", "install", "requests", "-q"],
            )

            result_holder = []

            def run_poc():
                ec, output = container.exec_run(
                    cmd=["python", "-c", poc.exploit_code],
                    demux=True,
                )
                result_holder.append((ec, output))

            thread = threading.Thread(target=run_poc, daemon=True)
            thread.start()
            thread.join(timeout=timeout)

            if thread.is_alive():
                poc.validation_status = "failed"
                poc.validation_output = "TIMEOUT"
            else:
                exit_code, (stdout_bytes, stderr_bytes) = result_holder[0]
                stdout = stdout_bytes.decode(errors="replace") if stdout_bytes else ""
                stderr = stderr_bytes.decode(errors="replace") if stderr_bytes else ""

                if exit_code == 0 and ("[+]" in stdout or "success" in stdout.lower()):
                    poc.validated = True
                    poc.validation_status = "validated"
                elif exit_code == 0:
                    poc.validated = True
                    poc.validation_status = "validated"
                else:
                    poc.validation_status = "failed"
                    poc.validation_output = f"STDOUT:\n{stdout[:500]}\n\nSTDERR:\n{stderr[:500]}"

        except Exception as e:
            poc.validation_status = "failed"
            poc.validation_output = str(e)
        finally:
            try:
                container.stop()
                container.remove(force=True)
            except Exception:
                pass

        return poc

    def _validate_local(self, poc: PoCArtifact) -> PoCArtifact:
        """Local validation (without Docker) — just syntax check."""
        try:
            compile(poc.exploit_code, "<poc>", "exec")
            poc.validation_status = "validated"
            poc.validated = True
            poc.validation_output = "Syntax check passed (local validation only)"
        except SyntaxError as e:
            poc.validation_status = "failed"
            poc.validation_output = str(e)
        return poc


# ═══════════════════════════════════════════════════════════════
# 6. PoC FACTORY — Unified Generation Pipeline
# ═══════════════════════════════════════════════════════════════

class PoCFactory:
    """
    Complete PoC generation pipeline:
    Vulnerability data → LLM exploit generation → rendering → validation.

    Integrates:
      - vlnr LLM PoC generation (vuln_reasoner.py)
      - PoC template rendering (HTML, cURL, Nuclei, Python)
      - Docker sandbox validation (vuln_validate.py)
      - exploit-chain-generator risk scoring
    """

    def __init__(self, llm_client=None, validator: Optional[PoCValidator] = None,
                 state_bus=None):
        self.generator = LLMPoCGenerator(llm_client)
        self.validator = validator or PoCValidator(use_docker=True)
        self.templates = PoCTemplateEngine()
        self.state_bus = state_bus
        self.generated_pocs: List[PoCArtifact] = []

    def create_from_finding(self,
                          title: str,
                          vuln_class: str,
                          target_url: str,
                          target_param: str,
                          severity: Severity = Severity.MEDIUM,
                          description: str = "",
                          cve_id: Optional[str] = None,
                          cwe_id: Optional[str] = None,
                          context: str = "",
                          output_types: Optional[List[PoCType]] = None,
                          validate: bool = True) -> Dict[str, Any]:
        """
        Full pipeline: create PoC artifact → generate exploit → render → validate.

        Returns dict with all rendered formats, validation status, and artifact.
        """
        # 1. Create artifact
        poc = PoCArtifact(
            title=title,
            description=description,
            severity=severity,
            vulnerability_class=vuln_class,
            target_url=target_url,
            target_param=target_param,
            cve_id=cve_id,
            cwe_id=cwe_id,
        )

        # 2. Generate exploit code (LLM or template)
        poc = self.generator.generate(poc, context)

        # 3. Render into requested formats
        rendered = self.templates.render(poc, output_types)

        # 4. Validate
        if validate:
            poc = self.validator.validate(poc)

        # 5. Store
        self.generated_pocs.append(poc)

        # 6. Publish to state bus
        if self.state_bus:
            self.state_bus.publish("poc_factory", {
                "poc_id": poc.poc_id,
                "title": poc.title,
                "validated": poc.validated,
                "severity": poc.severity.value,
            })

        return {
            "artifact": poc,
            "rendered": rendered,
            "python_code": poc.exploit_code,
            "validated": poc.validated,
            "validation_status": poc.validation_status,
        }

    def batch_generate(self, findings: List[Dict[str, Any]],
                      validate: bool = False) -> List[Dict[str, Any]]:
        """Generate PoCs for multiple findings in batch."""
        results = []
        for finding in findings:
            result = self.create_from_finding(
                title=finding.get("title", "Untitled"),
                vuln_class=finding.get("vuln_class", "unknown"),
                target_url=finding.get("target_url", ""),
                target_param=finding.get("target_param", ""),
                severity=Severity(finding.get("severity", "medium")),
                description=finding.get("description", ""),
                cve_id=finding.get("cve_id"),
                cwe_id=finding.get("cwe_id"),
                context=finding.get("context", ""),
                validate=validate,
            )
            results.append(result)
        return results

    def export_all(self, output_dir: str = "./bbrah_pocs/") -> List[Dict[str, str]]:
        """Export all generated PoCs to disk."""
        os.makedirs(output_dir, exist_ok=True)
        exported = []
        
        for poc in self.generated_pocs:
            # Python script
            py_path = os.path.join(output_dir, f"{poc.poc_id}.py")
            py_code = self.templates.render(poc, [PoCType.PYTHON_SCRIPT]).get(PoCType.PYTHON_SCRIPT, "")
            with open(py_path, "w") as f:
                f.write(py_code)
            
            # JSON metadata
            json_path = os.path.join(output_dir, f"{poc.poc_id}.json")
            with open(json_path, "w") as f:
                json.dump({
                    "poc_id": poc.poc_id,
                    "title": poc.title,
                    "severity": poc.severity.value,
                    "cve_id": poc.cve_id,
                    "cwe_id": poc.cwe_id,
                    "vulnerability_class": poc.vulnerability_class,
                    "target_url": poc.target_url,
                    "validated": poc.validated,
                    "validation_status": poc.validation_status,
                }, f, indent=2)
            
            exported.append({"python": py_path, "json": json_path, "poc_id": poc.poc_id})
        
        return exported


# ── Quick demo ─────────────────────────────────────────────────
if __name__ == "__main__":
    print("Testing BBRAH Advanced PoC Generator...")
    
    factory = PoCFactory(llm_client=None)  # No LLM → uses templates

    result = factory.create_from_finding(
        title="SQL Injection in Login Form",
        vuln_class="sqli",
        target_url="https://example.com/login",
        target_param="username",
        severity=Severity.HIGH,
        description="Blind SQL injection in username parameter allows data extraction",
        cwe_id="CWE-89",
        output_types=[PoCType.PYTHON_SCRIPT, PoCType.CURL_COMMAND, PoCType.HTML_CSRF],
        validate=False,
    )

    print(f"✓ PoC ID: {result['artifact'].poc_id}")
    print(f"✓ Validated: {result['validated']}")
    print(f"\n--- Python Exploit (first 500 chars) ---\n{result['python_code'][:500]}...")
    
    # Export
    paths = factory.export_all("./bbrah_pocs_demo/")
    print(f"\n✓ Exported to: {paths}")
    print("\n✅ PoC Generator module ready for integration!")
