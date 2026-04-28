# 🤖 BBRAH v2.0 — Autonomous Bug Bounty Agent Guide

**The World's First RL-Powered, Cloud-Exploiting, Zero-False-Positive Security Scanner**

---

## 📋 Table of Contents

1. [Quick Start](#quick-start)
2. [Installation](#installation)
3. [Command Reference](#command-reference)
4. [Workflow Guide](#workflow-guide)
5. [Advanced Usage](#advanced-usage)
6. [Configuration](#configuration)
7. [Troubleshooting](#troubleshooting)

---

## 🚀 Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Initialize configuration
bbrah config --init

# 3. Run your first scan
bbrah quick-scan example.com

# 4. View results
bbrah report generate --input bbrah_reports/latest.json --format html
```

---

## 📦 Installation

### Prerequisites
- Python 3.9+
- pip package manager
- (Optional) wkhtmltopdf for PDF reports

### Setup Steps

```bash
# Clone repository
git clone https://github.com/yourusername/bbrah.git
cd bbrah

# Install dependencies
pip install -r requirements.txt

# Initialize tool
bbrah config --init

# Verify installation
bbrah --help
```

### Optional: Cloud Integration
For AWS credential validation in `cloud-assault`:
```bash
pip install boto3 botocore
```

---

## 🎯 Command Reference

### Core Workflows (Pyramid Approach)

#### `quick-scan` — Speed Mode (<10 mins)
**Purpose:** Find low-hanging fruit fast. Ideal for bug bashes or initial triage.

```bash
bbrah quick-scan <domain> [--resume]
```

**What it scans:**
- ✅ Reflected XSS
- ✅ Open Redirects
- ✅ Subdomain Takeovers
- ✅ CORS Misconfigurations
- ✅ Information Disclosure
- ❌ Skips: Time-SQLi, Race Conditions, Cloud, Heavy Brute-force

**Example:**
```bash
bbrah quick-scan target.com
bbrah quick-scan target.com --resume  # Resume interrupted scan
```

---

#### `deep-hunt` — Maximum Coverage (1-4 hours)
**Purpose:** Exhaustive scanning for private programs and high-value targets.

```bash
bbrah deep-hunt <domain> [--auth AUTH_FILE] [--resume]
```

**What it scans:**
- ✅ ALL injection types (SQLi, XSS, SSTI, XXE, RCE)
- ✅ Business Logic Flaws
- ✅ IDOR & Access Control
- ✅ SSRF + Cloud Exploitation
- ✅ Race Conditions
- ✅ JWT & OAuth Flaws
- ✅ Container Escape Vectors

**Example:**
```bash
# Unauthenticated scan
bbrah deep-hunt target.com

# Authenticated scan (load cookies/tokens from JSON)
bbrah deep-hunt target.com --auth auth.json

# Resume after interruption
bbrah deep-hunt target.com --resume
```

---

#### `cloud-assault` — Cloud Account Takeover (15-30 mins)
**Purpose:** Turn SSRF vulnerabilities into full cloud infrastructure compromise.

```bash
bbrah cloud-assault <SSRF_URL> [--param PARAM_NAME] [--file JSON_FILE]
```

**What it does:**
1. Probes 12+ cloud metadata endpoints (AWS, GCP, Azure, etc.)
2. Extracts IAM credentials & service account tokens
3. Validates credentials via STS GetCallerIdentity
4. Enumerates S3/GCS/Azure Blob storage
5. Tests Kubernetes API access
6. Checks container escape vectors

**Example:**
```bash
# Direct SSRF endpoint
bbrah cloud-assault "https://target.com/fetch?url=http://169.254.169.254"

# With custom parameter
bbrah cloud-assault "https://target.com/proxy" --param target

# From JSON file of SSRF findings
bbrah cloud-assault --file ssrf_findings.json
```

---

### Specialized Modules

#### `bypass` — WAF Evasion with RL
**Purpose:** Evolve payloads that bypass WAFs using Reinforcement Learning.

```bash
bbrah bypass <URL> --param PARAM [--episodes N] [--tor]
```

**How it works:**
- Q-Learning agent tests payload families (XSS, SQLi, encoded)
- Learns from live HTTP responses
- Converges on working bypasses in ~50 episodes

**Example:**
```bash
bbrah bypass "https://target.com/search?q=test" --param q
bbrah bypass "https://target.com/login" --param user --episodes 100
bbrah bypass "https://target.com/api" --param id --tor  # Via Tor
```

---

#### `strict-scan` — Zero False Positives
**Purpose:** Verify vulnerabilities with cryptographic proof (nonces, baselines, z-scores).

```bash
bbrah strict-scan -t <URL> --type TYPE [--verbose]
```

**Supported types:** `xss`, `sqli-error`, `sqli-time`, `ssrf`, `all`

**Verification methods:**
- Nonce reflection (proves YOUR request caused response)
- Baseline comparison (rejects cached/static pages)
- Z-score statistical analysis (for time-based attacks)
- Dual verification (repeats tests)

**Example:**
```bash
bbrah strict-scan -t https://target.com/search?q=test --type xss
bbrah strict-scan -t https://target.com/item?id=1 --type sqli-time --verbose
```

---

#### `inject-all` — Brute Force All Injections
**Purpose:** Run all injection modules in one sweep.

```bash
bbrah inject-all -t <URL> [--profile PROFILE] [-m MODULE] [--resume]
```

**Profiles:** `stealth` (1 RPS), `balanced` (5 RPS), `aggressive` (20 RPS)

**Modules:** `sqli`, `xss`, `ssrf`, `jwt`, `nosql`, `race`, `bizlogic`, `idor`

**Example:**
```bash
bbrah inject-all -t https://target.com --profile aggressive
bbrah inject-all -t https://api.target.com -m sqli -m jwt -m idor
```

---

#### `idor-compare` — Access Control Testing
**Purpose:** Detect IDOR by comparing two users' resource access.

```bash
bbrah idor-compare --url-a URL_A --url-b URL_B --token-a TOKEN_A --token-b TOKEN_B
```

**What it checks:**
- Cross-user data leakage
- Response length/status anomalies
- Parameter tampering

**Example:**
```bash
bbrah idor-compare \
  --url-a /users/100/orders \
  --url-b /users/200/orders \
  --token-a "Bearer eyJ..." \
  --token-b "Bearer eyJ..."
```

---

#### `chain-test` — Exploit Chain Orchestration
**Purpose:** Execute multi-step exploit chains from YAML configs.

```bash
bbrah chain-test -c <CONFIG_FILE> [--mode MODE] [--dry-run]
```

**Modes:** `sequential`, `parallel`, `conditional`

**Example Config (`chain_sqli_rce.yaml`):**
```yaml
name: "SQLi → RCE"
steps:
  - id: waf_detect
    tool: waf_detector
  - id: sqli_probe
    tool: sqli_scanner
    depends_on: [waf_detect]
  - id: sqli_exploit
    tool: sqlmap
    depends_on: [sqli_probe]
```

**Example:**
```bash
bbrah chain-test -c chain_sqli_rce.yaml
bbrah chain-test -c chains/full_assessment.yaml --mode parallel --dry-run
```

---

### Utility Commands

#### `config` — Configuration Management
```bash
bbrah config --init              # Generate default config
bbrah config --validate          # Validate current config
bbrah config --show              # Display active config
```

#### `workspace` — Scan State Management
```bash
bbrah workspace list             # List all workspaces
bbrah workspace export <TARGET>  # Export workspace as ZIP
bbrah workspace clear            # Clear old workspaces
```

#### `report` — Report Generation
```bash
bbrah report generate --input <JSON_FILE> --format html
bbrah report generate --input findings.json --format markdown
bbrah report generate --input findings.json --format json
```

---

## 🧠 Workflow Guide

### When to Use Each Workflow

| Scenario | Recommended Command | Why |
|----------|---------------------|-----|
| **Public Program Triage** | `quick-scan` | Fast, skips heavy tests, finds easy wins |
| **Private Invitation** | `deep-hunt` | Maximum coverage, finds deep logic flaws |
| **SSRF Found** | `cloud-assault` | Proves critical impact (account takeover) |
| **WAF Blocking** | `bypass` | RL evolves working payloads automatically |
| **High False Positive Rate** | `strict-scan` | Cryptographic proof eliminates noise |
| **Authenticated Testing** | `deep-hunt --auth` | Tests logged-in functionality |
| **Bug Bash Competition** | `quick-scan` + `inject-all` | Speed + breadth |
| **Long-term Engagement** | `deep-hunt --resume` | Resume across sessions |

---

## ⚙️ Advanced Usage

### Authentication Setup

Create `auth.json`:
```json
{
  "headers": {
    "Authorization": "Bearer YOUR_TOKEN",
    "Cookie": "session=abc123"
  },
  "cookies": {
    "session": "abc123",
    "user_id": "12345"
  }
}
```

Use in scans:
```bash
bbrah deep-hunt target.com --auth auth.json
```

### Custom Configuration

Edit `~/.config/bbrah/config.yaml`:
```yaml
default_profile: balanced
scope:
  allowed_hosts:
    - "*.target.com"
    - "target.com"
  excluded_hosts:
    - "dev.target.com"

modules:
  sqli:
    enabled: true
    dbms: ["mysql", "postgresql"]
  jwt:
    enabled: true
    attacks: ["none", "rs-to-hs", "jwk"]

notifications:
  discord_webhook_url: "https://discord.com/api/webhooks/..."
  notify_on: ["critical", "high"]
```

### Notification Integration

**Discord:**
```bash
export BBRAH_DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."
bbrah deep-hunt target.com
```

**Telegram:**
```bash
export BBRAH_TELEGRAM_TOKEN="YOUR_BOT_TOKEN"
export BBRAH_TELEGRAM_CHAT_ID="YOUR_CHAT_ID"
bbrah deep-hunt target.com
```

---

## 🔧 Troubleshooting

### Common Issues

**1. "ModuleNotFoundError: No module named 'httpx'"**
```bash
pip install -r requirements.txt --upgrade
```

**2. "SSL Certificate Error"**
```bash
# Tool already uses verify=False for pentesting
# If persistent, add to config:
# verify_ssl: false
```

**3. "Rate Limited by Target"**
```bash
# Use stealth profile
bbrah quick-scan target.com --profile stealth
# Or reduce concurrency in config
```

**4. "No findings reported"**
```bash
# Try aggressive mode
bbrah inject-all -t target.com --profile aggressive
# Or enable verbose output
bbrah strict-scan -t target.com --type all --verbose
```

**5. "Cloud Assault returns no credentials"**
```bash
# Ensure SSRF is real (test manually)
# Check if IMDSv2 is required (AWS)
# Verify target is actually in cloud (not on-prem)
```

---

## 📊 Expected Output

### Quick Scan Example
```
[✓] Reflected XSS: /search?q=<script>alert(1)</script>
[✓] Open Redirect: /redirect?url=//evil.com
[✓] Subdomain Takeover: dev.target.com → GitHub Pages
[!] 3 findings in 8 minutes
```

### Deep Hunt Example
```
[✓] SQL Injection (Error-based): /product?id=1
[✓] SSRF → AWS Metadata: /fetch?url=http://169.254.169.254
[✓] IDOR: /api/users/{id} → Access other users' data
[✓] Valid AWS Credentials: AKIA... (Account: 123456789)
[!] 15 findings (4 Critical, 6 High, 5 Medium) in 2.5 hours
```

### Cloud Assault Example
```
[✓] AWS EC2 Metadata Accessible
[✓] IAM Role: admin-role
[✓] Validated Credentials: Account 123456789, ARN: arn:aws:iam::...
[✓] Permissions: s3:ListBuckets, ec2:DescribeInstances, iam:ListUsers
[☁️] CLOUD ACCOUNT TAKEOVER CONFIRMED
```

---

## 🎓 Pro Tips

1. **Start Small:** Always run `quick-scan` first to identify low-hanging fruit.
2. **Save Time:** Use `--resume` for long scans—never lose progress.
3. **Prove Impact:** When you find SSRF, immediately run `cloud-assault`.
4. **Bypass WAFs:** If blocked, let RL evolve payloads with `bypass`.
5. **Reduce Noise:** Use `strict-scan` before reporting to eliminate FPs.
6. **Automate:** Set up Discord/Telegram alerts for critical findings.
7. **Stay Legal:** Only scan targets you have explicit permission to test.

---

## 📜 License & Disclaimer

**License:** MIT  
**Disclaimer:** This tool is for educational and authorized security testing only. Unauthorized scanning is illegal. Always obtain written permission before testing any target.

---

**Built with ❤️ by the BBRAH Team**  
*Version 2.0 — RL-Powered, Cloud-Ready, Zero-FP*
