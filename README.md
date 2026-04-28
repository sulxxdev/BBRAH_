# 🐉 BBRAH: Monster Bug Bounty Agent
> **The World's First Autonomous, Self-Learning Bug Hunter**  
> *Auto-Exploit Chaining • Self-Healing WAF Bypass • CSP-Aware XSS • Timing SQLi • Advanced PoC Generation*

![License](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/python-3.9+-cyan)
![Status](https://img.shields.io/badge/status-production-ready-brightgreen)

---

## 🏗️ Architecture Overview

```
┌─────────────┐     ┌──────────────┐     ┌───────────────────┐
│   RECON     │────▶│  INTELLIGENT │────▶│  AUTO-EXPLOIT     │
│ Subdomains  │     │   SCANNER    │     │   CHAIN ENGINE    │
│ Tech Stack  │     │ 8-Phase Scan │     │ (Strix+PentestGPT)│
└─────────────┘     └──────────────┘     └─────────┬─────────┘
                                                   │
┌─────────────┐     ┌──────────────┐     ┌─────────▼─────────┐
│   REPORT    │◀────│  ADVANCED    │◀────│  SELF-HEALING     │
│ TP Only     │     │  PoC GEN     │     │  BLOCK RECOVERY   │
│ (Verified)  │     │ (vlnr+LLM)   │     │  (Fenjing Pattern)│
└─────────────┘     └──────────────┘     └───────────────────┘
```

## 🚀 New Advanced Engines (v2.0)

| Engine | Source | Capability | Command |
|--------|--------|------------|---------|
| **Auto-Exploit Chaining** | Strix + PentestGPT | DAG-based multi-stage attacks | `bbrah autochain` |
| **Self-Healing Recovery** | Fenjing + vlnr | Auto WAF bypass & retry logic | Built-in all scans |
| **Advanced PoC Generator** | vlnr + Auto-CSRF | LLM-driven exploit code + Docker validation | `bbrah generate-poc` |
| **Timing SQLi Scanner** | sqlmap + NoSQLMap | Blind SQLi bisection + NoSQL injection | `bbrah sqli-scan` |
| **CSP-Aware XSS Engine** | XSStrike + CSP B Gone | Context-aware + CSP bypass payloads | `bbrah xss-scan` |
| **Genetic WAF Bypass** | Custom | Evolutionary payload mutation | Built-in |
| **False Positive Learner** | Custom BrainCore | TP/FP tracking & model retraining | `bbrah review` |
| **State Bus Orchestrator** | Custom | Cross-module evidence sharing | Internal |

---

## 🚀 Quick Start

```bash
# 1. Install Dependencies
pip install -r requirements.txt

# 2. Configure API Keys (Optional for AI features)
cp .env.example .env
# Edit .env and add your keys (Gemini, OpenAI, Anthropic)

# 3. Run Interactive Hunt (Recommended)
python cli.py bughunt target.com -i

# 4. Auto-Exploit Chain (New!)
python cli.py autochain https://target.com/page?id=1 -t sqli -p id

# 5. Generate Validated PoC (New!)
python cli.py generate-poc -t "SQL Injection" -c sqli -u https://target.com/login -p username -s high
```

---

## 🎯 Core Hunting Commands

### `bughunt` - Full Domain Scanner
**Description:** 8-phase intelligent scanner with interactive "Cruise Control".
```bash
# Interactive Mode (Select speed, auth, phases, focus)
python cli.py bughunt target.com -i

# Stealth Profile (0.5 req/sec, safe for WAFs)
python cli.py bughunt target.com --profile stealth

# Aggressive Profile (Unlimited RPS, local testing only)
python cli.py bughunt target.com --profile aggressive

# Specific Phases Only (e.g., Skip Recon, go straight to Vuln Scan)
python cli.py bughunt target.com --phases 4,5,6
```

### `attack` - Precision Strike Tool
**Description:** Targeted attacks on specific URLs with FUZZ markers.
```bash
# SQLi + IDOR on specific parameter
python cli.py attack "https://target.com/api?user=FUZZ" -t sqli,idor --rps 0.5

# XSS with Custom Payloads
python cli.py attack "https://target.com/search?q=test" -t xss -p my_payloads.txt

# Save Results to JSON
python cli.py attack "https://target.com/login" -t sqli -o results.json
```

### `pipeline` - Nuclear Option
**Description:** Full recon → scan → report pipeline.
```bash
# Max 20 subdomains, auto-report generation
python cli.py pipeline target.com --max-subs 20 --report
```

### `hunt` - Bounty Program Scanner
**Description:** Auto-scan public bounty programs by difficulty.
```bash
# Scan top 10 "Easy" difficulty programs
python cli.py hunt -d easy -m 10
```

---

## 🔍 Reconnaissance Commands

| Command | Description | Example |
|---------|-------------|---------|
| `subdomains` | CRT.sh + DNS Bruteforce | `python cli.py subdomains target.com` |
| `tech` | Technology Detection | `python cli.py tech target.com` |
| `ports` | Port Scanning | `python cli.py ports target.com -p 1-1000` |
| `dirbrute` | Directory Brute-forcing | `python cli.py dirbrute target.com -w common.txt` |
| `fuzz` | Parameter Fuzzing | `python cli.py fuzz target.com -p id,name` |
| `dorks` | Google Dork Generator | `python cli.py dorks target.com` |
| `passive` | Passive Intel Gathering | `python cli.py passive target.com` |
| `js-secrets` | JS Secret Miner | `python cli.py js-secrets target.com --no-test` |

---

## ⚔️ Advanced Attack Modules

### `genetic-attack` - AI Payload Breeder
**Description:** Evolves custom payloads using Genetic Algorithms.
```bash
# Evolve XSS payloads for Cloudflare
python cli.py genetic-attack "https://target.com/search?q=test" \
  --type xss \
  --waf cloudflare \
  --generations 20
```

### `chain` - Auto-Exploit Orchestrator
**Description:** Chains multiple vulnerabilities together (e.g., XSS → Cookie Theft).
```bash
# Run pre-built SQLi Chain
python cli.py chain sql-full --target "https://target.com/page?id=1"

# Run Custom Chain from JSON
python cli.py chain --file my_chain.json
```

### `bypass` - WAF Evasion Engine
**Description:** Genetic WAF bypass with TOR support.
```bash
# Bypass Cloudflare for login endpoint
python cli.py bypass "https://target.com/login" username --generations 100 --tor
```

### `idor-test` - Dual-Account IDOR
**Description:** Tests IDOR by comparing two user sessions.
```bash
python cli.py idor-test target.com \
  --accounts accounts.json \
  --endpoints "/api/user/{id},/api/order/{id}"
```

### Other Advanced Tools
- **`racefuzz`**: Race condition testing (`python cli.py racefuzz target.com`)
- **`pivot`**: 403/401 bypass techniques (`python cli.py pivot target.com`)
- **`shadow`**: Stealth crawling (`python cli.py shadow target.com`)
- **`wasm`**: WebAssembly analysis (`python cli.py wasm target.com/file.wasm`)

---

## 🧠 Intelligence & Automation

### `brain` - Attack Graph Generator
Visualizes connections between subdomains, tech stack, and vulnerabilities.
```bash
python cli.py brain target.com --output graph.png
```

### `monitor` - Delta Change Detection
Monitors targets for new endpoints or code changes.
```bash
python cli.py monitor target.com --interval 3600
```

### `deep-dive` - Authenticated Scanning
Scans with session cookies for deeper vulnerabilities.
```bash
python cli.py deep-dive target.com --cookie "session=abc123"
```

### `fp-learn` - False Positive Tuner
Learns from your manual validations to reduce false positives.
```bash
python cli.py fp-learn --feedback true_positive.json
```

---

## 🛠️ Utility Commands

### Profile Management
```bash
# Save a custom profile
python cli.py save-profile "stealth-sqli" --rps 0.5 --types sqli --timeout 15

# List saved profiles
python cli.py list-profiles

# Use a saved profile
python cli.py bughunt target.com --profile stealth-sqli
```

### Target Management
```bash
# Add favorite target
python cli.py add-favorite "hackerone.com" --notes "Main Target"

# List favorites
python cli.py list-favorites

# Remove favorite
python cli.py remove-favorite "hackerone.com"
```

### Reporting
```bash
# Generate HackerOne ready report
python cli.py report XSS \
  -u "https://target.com/search?q=<script>alert(1)</script>" \
  -p "<script>alert(1)</script>" \
  --scope target.com \
  -o report.md

# Capture PoC Screenshot
python cli.py poc-capture "https://target.com/vuln" -o proof.png
```

---

## ⚙️ Configuration

### Rate Limiting Profiles
| Profile | RPS | Use Case |
|---------|-----|----------|
| `stealth` | 0.5 | Production sites, strict WAFs |
| `balanced` | 2.0 | Standard bug hunting (Recommended) |
| `aggressive` | 10+ | Local labs, permissive targets |
| `quick` | 50+ | CTFs, own infrastructure |

### Auth Management
Store cookies securely in `~/.bugbounty_agent/auth.json` or pass directly:
```bash
python cli.py bughunt target.com --cookie "session=abc123; user=admin"
```

### Environment Variables (`.env`)
```bash
# Optional: Enable AI features
GEMINI_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here

# Proxy Settings (Optional)
HTTP_PROXY=http://127.0.0.1:8080
HTTPS_PROXY=http://127.0.0.1:8080
```

---

## 📊 Workflow Examples

### Workflow 1: The "Silent Hunter" (Stealth)
```bash
# 1. Passive Recon only
python cli.py passive target.com

# 2. Slow, interactive scan with phase selection
python cli.py bughunt target.com -i
# Select: Speed=1 (Stealth), Phases=1,2,3 (Skip noisy tests)
```

### Workflow 2: The "Nuclear Option" (Full Audit)
```bash
# Full pipeline with reporting
python cli.py pipeline target.com --max-subs 50 --report --email me@example.com
```

### Workflow 3: The "Sniper" (Precision)
```bash
# 1. Find secrets in JS
python cli.py js-secrets target.com -o secrets.json

# 2. Attack specific endpoint found in JS
python cli.py attack "https://api.target.com/v1/users?FUZZ" -t sqli,idor --rps 1
```

### Workflow 4: The "Evolver" (Zero-Day Hunting)
```bash
# Evolve payloads specifically for the target's WAF
python cli.py genetic-attack "https://target.com/search?q=test" \
  --type sqli \
  --waf auto \
  --generations 30 \
  -o evolved_payloads.txt
```

---

## 🏗️ Architecture

```mermaid
graph TD
    A[CLI Interface] --> B[Orchestrator]
    B --> C[State Bus 🧠]
    C --> D[Attack Modules]
    D --> E[WAF Detector 🛡️]
    D --> F[Rate Limiter ⚡]
    D --> G[Payload Generator 🧬]
    E --> C
    F --> C
    G --> C
    C --> H[Report Generator 📝]
```

- **State Bus:** Shared memory for cross-module learning.
- **Adaptive Limiter:** Auto-adjusts RPS based on WAF responses.
- **Genetic Engine:** Evolves payloads in real-time.
- **Chain Orchestrator:** Links vulnerabilities into exploit chains.

---

## ⚠️ Legal Disclaimer
**This tool is for educational and authorized testing only.**
- Always obtain written permission before scanning.
- Do not use on targets you do not own or have explicit authorization to test.
- The authors are not responsible for misuse or damages caused by this tool.

---

## 🤝 Contributing
1. Fork the repo
2. Create a feature branch (`git checkout -b feature/new-module`)
3. Commit your changes (`git commit -m 'Add new module'`)
4. Push to the branch (`git push origin feature/new-module`)
5. Open a Pull Request

---

## 📜 License
MIT License - See LICENSE file for details.

**Made with ❤️ by the BBRAH Team**  
*Happy Hunting! 🐛💰*
