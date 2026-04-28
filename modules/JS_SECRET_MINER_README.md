# 🔍 BBRAH JS Secret Miner - Elite JavaScript Secret Extraction

## Overview

The **JS Secret Miner** is a powerful module for the Monster Bug Bounty Agent that automatically extracts hardcoded secrets, API keys, tokens, and hidden endpoints from JavaScript files. It features ultra-precise pattern matching with zero false positives and optional live testing of discovered credentials.

## Features

### 🎯 What It Finds

- **Payment Processing Keys**: Stripe (live/test), PayPal, Square
- **Cloud Provider Credentials**: AWS, Google Cloud, Azure, DigitalOcean
- **Communication Tokens**: Slack, SendGrid, Mailgun, Twilio
- **Authentication Secrets**: JWT tokens, Bearer tokens, OAuth credentials
- **Database Connection Strings**: MongoDB, PostgreSQL, Redis, MySQL
- **Internal Endpoints**: Staging, dev, test, and admin panels
- **Storage Buckets**: S3, GCS, and other cloud storage URLs
- **Private Keys**: RSA, EC, OpenSSH private keys

### ⚡ Key Capabilities

1. **Ultra-Precise Pattern Matching**: Uses specific prefixes and context-aware detection to eliminate false positives
2. **Smart False Positive Filtering**: Automatically skips test keys, example values, GTM IDs, Analytics IDs, and placeholder strings
3. **Optional Live Testing**: Can test discovered secrets against their respective APIs to confirm they're still valid
4. **Context Extraction**: Captures surrounding code context to help assess severity
5. **Endpoint Discovery**: Extracts hidden API routes, GraphQL endpoints, and internal URLs
6. **Progress Reporting**: Real-time progress updates during scanning
7. **JSON Export**: Saves detailed reports for submission to bug bounty programs

## Installation

The JS Secret Miner is already integrated into the Monster Bug Bounty Agent. No additional installation required.

```bash
# Ensure dependencies are installed
pip install httpx typer rich
```

## Usage

### Basic Command

```bash
# Scan a domain (with secret testing enabled)
python cli.py js-secrets example.com

# Scan without testing secrets (faster, less noise)
python cli.py js-secrets example.com --no-test

# Save results to a specific JSON file
python cli.py js-secrets example.com -o my_report.json
```

### Advanced Usage

```bash
# Full scan with output
python cli.py js-secrets https://target.com --output output/target_secrets.json

# Quick scan (no testing)
python cli.py js-secrets api.target.com --no-test
```

### As a Python Module

```python
from modules.js_secret_miner import run_js_secret_miner
import asyncio

async def scan_target():
    results = await run_js_secret_miner(
        target="example.com",
        progress_callback=lambda phase, detail: print(f"[{phase}] {detail}"),
        test_secrets=True  # Enable live testing
    )
    
    print(f"Found {results['total_secrets_found']} secrets")
    for finding in results['findings']:
        print(f"  - [{finding['severity']}] {finding['type']}")
    
    return results

# Run the async function
asyncio.run(scan_target())
```

## Output Format

### Console Output

```
============================================================
  JS SECRET MINER -- example.com
============================================================
Mining JavaScript files for leaked credentials and hidden endpoints.

  [cyan]INIT[/cyan] Starting JS Secret Miner on https://example.com
  [magenta]EXTRACT[/magenta] Extracting JavaScript file URLs...
  [green]FOUND[/green] Found 12 JavaScript files
  [blue]ANALYZE[/blue] Analyzing 12 JS files...
  [red]TEST[/red] Testing Stripe Live Key...
  [bold green]COMPLETE[/bold green] Analysis complete: 3 secrets found

MINING SUMMARY
  Target: example.com
  JS Files Analyzed: 12
  Total Secrets Found: 3
    Critical: 1
    High: 1
    Medium: 1
    Low: 0
  Secrets Tested: 2
  ✓ CONFIRMED WORKING: 1

============================================================
FINDINGS (3)
============================================================
# | Severity | Type              | Location      | Evidence                      | Status
--+----------+-------------------+---------------+-------------------------------+----------------
1 | CRITICAL | Leaked Stripe ... | main.chunk.js | Found Stripe Live Key: sk_... | ✓ WORKING
2 | HIGH     | Leaked Google ... | app.js        | Found Google API Key: AIza... | ✗ Rejected
3 | MEDIUM   | Leaked S3 Buck... | bundle.js     | Found S3 Bucket URL: https... | -
```

### JSON Report Structure

```json
{
  "target": "example.com",
  "js_files_analyzed": 12,
  "total_secrets_found": 3,
  "secrets_by_severity": {
    "critical": 1,
    "high": 1,
    "medium": 1,
    "low": 0
  },
  "findings": [
    {
      "type": "Leaked Stripe Live Key",
      "severity": "critical",
      "location": "https://example.com/static/js/main.chunk.js",
      "line": 145,
      "evidence": "Found Stripe Live Key: sk_live_abc123...",
      "payload": "sk_live_abc123...",
      "context": "const stripe = require('stripe'); const key = 'sk_live_abc123';",
      "remediation": "Remove Stripe Live Key from client-side code immediately. Rotate the credential.",
      "confidence": 85,
      "test_result": {
        "tested": true,
        "vulnerable": true,
        "details": "Secret works! Accessed https://api.stripe.com/v1/charges with status 400"
      }
    }
  ],
  "endpoints_discovered": [
    {"url": "https://api.example.com/v1/users", "source": "js_analysis"},
    {"url": "https://internal.example.com/admin", "source": "js_analysis"}
  ],
  "tested_secrets": 2,
  "vulnerable_secrets": 1,
  "errors": []
}
```

## How It Works

### 1. JS File Extraction
- Fetches the target homepage
- Extracts all `<script src="*.js">` tags
- Discovers webpack chunks and bundle references
- Checks common bundle paths (`/static/js/main.js`, `/_next/static/`, etc.)

### 2. Content Analysis
For each JavaScript file (up to 50 files, 500KB each):
- Scans with 40+ ultra-precise regex patterns
- Extracts surrounding context (200 chars each side)
- Applies false positive filters
- Deduplicates findings

### 3. False Positive Elimination
Skips values matching:
- Example/test/demo/placeholder patterns
- Google Tag Manager IDs (`GTM-XXXXXX`)
- Google Analytics IDs (`UA-XXXXX-X`, `G-XXXXXXXXXX`)
- Pure hex hashes (Sentry release IDs)
- Sequential or low-entropy strings
- Code comments indicating test data

### 4. Optional Live Testing
For confirmed secrets (if enabled):
- **Stripe**: Tests against `/v1/charges` endpoint
- **GitHub**: Tests against `/user` API
- **Google/Firebase**: Tests discovery API
- **SendGrid**: Tests mail send endpoint
- **AWS**: Flags as critical (doesn't test to avoid alerts)
- **Internal endpoints**: Attempts direct access

### 5. Severity Escalation
- Confirmed working secrets → escalated to **CRITICAL**
- Unconfirmed but high-confidence → original severity
- Rejected by API → marked as potentially revoked

## Best Practices

### When to Use

✅ **Ideal for:**
- Bug bounty reconnaissance
- Security audits
- Compliance checks
- Pre-acquisition security reviews
- Monitoring your own domains

❌ **NOT for:**
- Unauthorized scanning
- Malicious credential harvesting
- Exploitation without permission

### Ethical Guidelines

1. **Only scan targets you have authorization for**
2. **Report findings responsibly** to the vendor
3. **Do NOT exploit** discovered credentials
4. **Include full context** in your bug bounty reports
5. **Recommend immediate rotation** of exposed secrets

### Maximizing Results

1. **Enable testing** for critical findings confirmation
2. **Review context** to understand how secrets are used
3. **Check internal endpoints** for unauthorized access
4. **Look for patterns** across multiple JS files
5. **Correlate with other recon** (subdomains, tech stack)

## Integration with Bug Bounty Workflow

### Step 1: Reconnaissance
```bash
# Run full recon first
python cli.py full example.com

# Then mine JS files
python cli.py js-secrets example.com
```

### Step 2: Triage Findings
- Review JSON report
- Filter by severity (Critical/High first)
- Check test results for confirmed working secrets

### Step 3: Verify Manually
```bash
# For confirmed working secrets, verify manually
# DO NOT exploit - just confirm exposure
curl -I "https://example.com/path/to/leaked/endpoint"
```

### Step 4: Write Report
Use the generated JSON report as a base:
- Include file location and line number
- Show the context around the secret
- Explain the impact (what can be accessed)
- Recommend remediation (rotate, move to server-side)

### Step 5: Submit
Submit to:
- HackerOne
- Bugcrowd
- Direct vendor security team
- Integrity (for coordinated disclosure)

## Technical Details

### Supported Secret Types

| Category | Examples | Severity | Testable |
|----------|----------|----------|----------|
| Payment | Stripe, PayPal | Critical | ✅ |
| Cloud | AWS, GCP, Azure | Critical | ⚠️ (AWS: no test) |
| Communication | Slack, SendGrid, Twilio | High-Critical | ✅ |
| Auth | JWT, OAuth, Bearer | High | ✅ |
| Database | MongoDB, PostgreSQL | Critical | ✅ |
| Storage | S3, GCS | Medium | ✅ |
| Internal | Staging, Dev, Admin | Medium | ✅ |

### Performance

- **Speed**: ~5-10 seconds per JS file
- **Concurrency**: Up to 10 parallel requests (configurable)
- **Limits**: Max 50 JS files, 500KB each
- **Memory**: ~50MB typical usage

### Configuration

Edit `modules/js_secret_miner.py` to customize:
- `SECRET_PATTERNS`: Add custom regex patterns
- `FALSE_POSITIVE_PATTERNS`: Add more skip patterns
- `MAX_CONCURRENT`: Adjust concurrency (from `config.py`)
- `REQUEST_TIMEOUT`: Adjust timeout (from `config.py`)

## Troubleshooting

### No Secrets Found
- Target may not have client-side JS
- Secrets might be loaded dynamically (check network tab)
- Try with `--no-test` flag to see untested findings

### Too Many False Positives
- Update `FALSE_POSITIVE_PATTERNS` in the module
- Check if scanning test/staging environment
- Review context extraction logic

### Testing Fails
- Network connectivity issues
- API endpoint changed
- Secret already revoked
- Rate limiting from target API

### Import Errors
```bash
# Install missing dependencies
pip install httpx typer rich
```

## Examples

### Real-World Scenario 1: Stripe Key Exposure
```bash
$ python cli.py js-secrets shop.example.com

[TEST] Testing Stripe Live Key...
✓ CONFIRMED WORKING: 1

FINDINGS:
1. [CRITICAL] Leaked Stripe Live Key [✓ CONFIRMED]
   Location: https://shop.example.com/static/js/checkout.js:234
   Evidence: Found Stripe Live Key: sk_live_51H...
   Test: Secret works! Accessed https://api.stripe.com/v1/charges with status 400
   
   Impact: Attacker can process payments, issue refunds, access customer data
   CVSS: 9.1 (Critical)
```

### Real-World Scenario 2: Internal Endpoint Discovery
```bash
$ python cli.py js-secrets app.example.com --no-test

Hidden Endpoints Discovered: 15
  - https://internal.example.com/api/admin
  - https://staging.example.com/dashboard
  - https://192.168.1.100:8080/debug
  
Impact: Internal infrastructure exposed, potential for SSRF or direct access
```

### Real-World Scenario 3: Firebase Misconfiguration
```bash
$ python cli.py js-secrets mobile-app.example.com

FINDINGS:
1. [HIGH] Leaked Firebase API Key
   Location: https://mobile-app.example.com/app.bundle.js:89
   Evidence: Found Firebase API Key: AIzaSyD...
   
2. [HIGH] Leaked Firebase Database URL  
   Location: https://mobile-app.example.com/app.bundle.js:90
   Evidence: Found Firebase Database URL: https://myapp.firebaseio.com
   
Impact: Potential unauthorized database access if rules misconfigured
```

## Future Enhancements

Planned improvements:
- [ ] Source map parsing for original source code
- [ ] Automated GitHub/GitLab scanning for same secrets
- [ ] Correlation with known breached credentials
- [ ] Machine learning-based false positive reduction
- [ ] WebSocket traffic analysis
- [ ] Service worker inspection
- [ ] Automated report generation for specific platforms

## Legal Disclaimer

This tool is for **authorized security testing only**. Always:
- Obtain written permission before scanning
- Follow responsible disclosure practices
- Comply with bug bounty program rules
- Respect privacy and data protection laws

**You are responsible for your actions.** Use this tool ethically and legally.

## Credits

Developed for the Monster Bug Bounty Agent ecosystem.

Inspired by tools like:
- truffleHog
- gitGraber
- secretScanner
- JaSon

## Support

For issues, questions, or contributions:
- Check existing documentation
- Review the module source code
- Test in a controlled environment first

---

**Happy Hunting! 🎯** 

*Remember: With great power comes great responsibility.*
