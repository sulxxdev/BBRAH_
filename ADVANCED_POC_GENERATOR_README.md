# BBRAH Advanced PoC Generator

## 🎯 Overview

The **Advanced PoC Generator** is a production-ready proof-of-concept generation engine that automatically creates validated exploit scripts from vulnerability findings. Based on the **vlnr Agentic PoC Pipeline** with Docker sandbox validation.

## ✨ Features

### Multi-Format Output
- **Python Scripts**: Self-contained exploit scripts with `requests` library
- **HTML CSRF**: Auto-submitting forms for CSRF vulnerabilities
- **cURL Commands**: One-liner exploits for quick testing
- **Nuclei Templates**: YAML templates for automated scanning

### Intelligent Generation
- **LLM-Driven**: Uses LLMs to generate custom exploit code when available
- **Template Fallback**: Smart template-based generation without LLM
- **Context-Aware**: Adapts payloads based on vulnerability class and target

### Docker Validation
- **Sandboxed Execution**: Runs PoCs in isolated Docker containers
- **Syntax Checking**: Local validation when Docker unavailable
- **Timeout Protection**: Prevents runaway executions
- **Auto-Cleanup**: Removes containers after validation

### Batch Processing
- Generate PoCs for multiple findings simultaneously
- Export all artifacts to organized directory structure
- State bus integration for evidence tracking

## 📦 Architecture

```
┌─────────────────────┐
│  Vulnerability Data │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│   PoCArtifact       │ ← Structured model (vlnr pattern)
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ LLMPoCGenerator     │ → Generates exploit code
│ (or Template)       │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ PoCTemplateEngine   │ → Renders multiple formats
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ PoCValidator        │ → Docker sandbox validation
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Export & Store      │ → JSON + Python files
└─────────────────────┘
```

## 🚀 Usage

### Basic Example

```python
from modules.advanced_poc_generator import PoCFactory, Severity, PoCType

# Initialize factory (no LLM = template mode)
factory = PoCFactory(llm_client=None)

# Generate a single PoC
result = factory.create_from_finding(
    title="SQL Injection in Login Form",
    vuln_class="sqli",
    target_url="https://example.com/login",
    target_param="username",
    severity=Severity.HIGH,
    description="Blind SQL injection allows data extraction",
    cwe_id="CWE-89",
    output_types=[PoCType.PYTHON_SCRIPT, PoCType.CURL_COMMAND],
    validate=True  # Validate in Docker sandbox
)

print(f"PoC ID: {result['artifact'].poc_id}")
print(f"Validated: {result['validated']}")
print(f"Python Code:\n{result['python_code']}")

# Export all generated PoCs
paths = factory.export_all("./my_pocs/")
print(f"Exported: {paths}")
```

### With LLM Integration

```python
# Custom LLM client example
class MyLLMClient:
    def complete(self, prompt: str) -> str:
        # Call your LLM API here
        response = call_llm_api(prompt)
        return response

llm_client = MyLLMClient()
factory = PoCFactory(llm_client=llm_client)

result = factory.create_from_finding(
    title="Reflected XSS in Search",
    vuln_class="xss",
    target_url="https://example.com/search",
    target_param="q",
    severity=Severity.MEDIUM,
    cwe_id="CWE-79",
    context="The search parameter is reflected in HTML without encoding",
    validate=True
)
```

### Batch Generation

```python
findings = [
    {
        "title": "SQL Injection in Login",
        "vuln_class": "sqli",
        "target_url": "https://target.com/login",
        "target_param": "username",
        "severity": "high",
        "cwe_id": "CWE-89"
    },
    {
        "title": "XSS in Comment Form",
        "vuln_class": "xss",
        "target_url": "https://target.com/comment",
        "target_param": "text",
        "severity": "medium",
        "cwe_id": "CWE-79"
    }
]

results = factory.batch_generate(findings, validate=False)
print(f"Generated {len(results)} PoCs")

# Export all
factory.export_all("./batch_pocs/")
```

### CSRF PoC Generation

```python
result = factory.create_from_finding(
    title="CSRF in Password Change",
    vuln_class="csrf",
    target_url="https://example.com/change-password",
    target_param={
        "method": "POST",
        "params": {
            "new_password": "hacked123",
            "confirm_password": "hacked123"
        }
    },
    severity=Severity.HIGH,
    cwe_id="CWE-352",
    output_types=[PoCType.HTML_CSRF],
    validate=False
)

html_poc = result['rendered'][PoCType.HTML_CSRF]
print(html_poc)  # Auto-submitting HTML form
```

### Nuclei Template Generation

```python
result = factory.create_from_finding(
    title="SQL Injection Header-Based",
    vuln_class="sqli",
    target_url="https://example.com/api",
    target_param="X-Custom-Header",
    severity=Severity.HIGH,
    cwe_id="CWE-89",
    expected_outcome="SQL syntax error",
    output_types=[PoCType.NUCLEI_TEMPLATE],
    validate=False
)

nuclei_yaml = result['rendered'][PoCType.NUCLEI_TEMPLATE]
print(nuclei_yaml)
```

## 📊 PoC Artifact Model

Each generated PoC includes:

| Field | Type | Description |
|-------|------|-------------|
| `poc_id` | str | Unique identifier (UUID) |
| `title` | str | Human-readable title |
| `severity` | Severity | CRITICAL/HIGH/MEDIUM/LOW/INFO |
| `vulnerability_class` | str | sqli/xss/ssrf/csrf/etc. |
| `target_url` | str | Target endpoint |
| `target_param` | str/dict | Vulnerable parameter or form config |
| `exploit_code` | str | Generated exploit script |
| `cve_id` | str\|None | CVE identifier if applicable |
| `cwe_id` | str\|None | CWE identifier |
| `validated` | bool | Whether PoC was validated |
| `validation_status` | str | pending/validated/failed |
| `validation_output` | str\|None | Docker execution output |
| `prerequisites` | List[str] | Required tools/setup |
| `verification_steps` | str | Manual verification guide |
| `tags` | List[str] | Categorization tags |
| `references` | List[str] | External links |

## 🔧 Validation Modes

### Docker Validation (Recommended)
```python
validator = PoCValidator(use_docker=True)
# Automatically checks for Docker availability
# Falls back to local validation if unavailable
```

**Pros:**
- ✅ Isolated execution environment
- ✅ Real network access testing
- ✅ Accurate success/failure detection

**Cons:**
- ⚠️ Requires Docker daemon
- ⚠️ Slightly slower (container startup)

### Local Validation
```python
validator = PoCValidator(use_docker=False)
# Only performs syntax checking
```

**Pros:**
- ✅ No dependencies
- ✅ Instant results

**Cons:**
- ⚠️ Syntax check only
- ⚠️ No runtime validation

## 📁 Export Structure

```
./bbrah_pocs/
├── poc_<uuid>.py          # Python exploit script
├── poc_<uuid>.json        # Metadata JSON
├── poc_<uuid2>.py
└── poc_<uuid2>.json
```

**JSON Metadata Example:**
```json
{
  "poc_id": "poc_cf62a478a5e7",
  "title": "SQL Injection in Login Form",
  "severity": "high",
  "cve_id": null,
  "cwe_id": "CWE-89",
  "vulnerability_class": "sqli",
  "target_url": "https://example.com/login",
  "validated": true,
  "validation_status": "validated"
}
```

## 🎛️ API Reference

### PoCFactory

#### `__init__(llm_client=None, validator=None, state_bus=None)`
Initialize the PoC generation pipeline.

**Parameters:**
- `llm_client`: Optional LLM client with `.complete(prompt)` method
- `validator`: Optional PoCValidator instance (default: Docker-enabled)
- `state_bus`: Optional state bus for event publishing

#### `create_from_finding(...)`
Generate a complete PoC from vulnerability data.

**Returns:** Dict with `artifact`, `rendered`, `python_code`, `validated`, `validation_status`

#### `batch_generate(findings, validate=False)`
Generate PoCs for multiple findings.

**Returns:** List of result dicts

#### `export_all(output_dir="./bbrah_pocs/")`
Export all generated PoCs to disk.

**Returns:** List of exported file paths

### PoCTemplateEngine

#### `render(poc, output_types=None)`
Render a PoC artifact into specified formats.

**Example:**
```python
rendered = PoCTemplateEngine.render(poc, [
    PoCType.PYTHON_SCRIPT,
    PoCType.HTML_CSRF,
    PoCType.NUCLEI_TEMPLATE
])
```

### PoCValidator

#### `validate(poc, timeout=30)`
Validate a PoC in Docker sandbox or locally.

**Returns:** Updated PoCArtifact with validation status

## 🔒 Security Considerations

⚠️ **WARNING**: This tool generates functional exploit code. Use responsibly:

1. **Authorization Only**: Only test systems you own or have explicit permission to test
2. **Isolated Environment**: Run generated PoCs in controlled environments
3. **Audit Generated Code**: Review LLM-generated code before execution
4. **Compliance**: Ensure compliance with applicable laws and regulations

## 📚 Source Attribution

This module implements patterns from:

- **vlnr** (`github.com/nandrzej/vlnr`): LLM-driven PoC generation, Docker validation
- **Automated-CSRF-PoC-Generator**: HTML form template generation
- **exploit-chain-generator**: Graph-based chain building concepts

All source code respects original licenses (MIT).

## 🧪 Testing

Run the built-in demo:

```bash
python modules/advanced_poc_generator.py
```

Expected output:
```
Testing BBRAH Advanced PoC Generator...
✓ PoC ID: poc_xxxxx
✓ Validated: True/False
--- Python Exploit ---
...
✓ Exported to: [...]
✅ PoC Generator module ready for integration!
```

## 🔄 Integration with BBRAH

The PoC Generator integrates seamlessly with other BBRAH modules:

```python
# From scanner findings
from modules.scanner import Scanner
from modules.advanced_poc_generator import PoCFactory

scanner = Scanner()
findings = scanner.scan("https://target.com")

factory = PoCFactory()
for finding in findings:
    poc_result = factory.create_from_finding(
        title=finding['title'],
        vuln_class=finding['type'],
        target_url=finding['url'],
        target_param=finding.get('param', ''),
        severity=finding['severity']
    )
    
    if poc_result['validated']:
        print(f"✓ Validated PoC: {poc_result['artifact'].poc_id}")
```

## 📝 License

MIT License - Same as source repositories (vlnr, Automated-CSRF-PoC-Generator)
