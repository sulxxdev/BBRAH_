# 🎯 BBRAH UPGRADE COMPLETE - Interactive CLI & Custom Attack Engine

## ✅ What's Been Implemented

Based on your request for **interactive speed control** and **custom attack capabilities**, I've created a complete upgrade to your Monster Bug Bounty Agent.

---

## 📋 Summary of Changes

### 1. **NEW: Custom Attack Engine** (`modules/custom_attack.py`)
A precision vulnerability testing module that lets you:
- Target specific URLs with surgical accuracy
- Choose from 8 attack types (XSS, SQLi, LFI, RCE, SSRF, IDOR, SSTI, XXE)
- Control request speed (RPS limiting)
- Use custom payload files
- Auto-detect FUZZ markers in URLs

**Features:**
- ✅ 60+ pre-built payloads across all attack types
- ✅ Rate limiting (0.1 to unlimited RPS)
- ✅ Automatic vulnerability detection
- ✅ Time-based SQLi detection
- ✅ JSON report generation
- ✅ Real-time finding alerts

### 2. **NEW: `attack` CLI Command** 
Added to `cli.py`:
```bash
python cli.py attack <URL> [OPTIONS]
```

**Options:**
- `-t, --types`: Attack types (xss,sqli,lfi,rce,ssrf,idor,ssti,xxe,all)
- `-r, --rps`: Requests per second limit (default: 2.0)
- `-p, --payloads`: Custom payload file path
- `-T, --timeout`: Request timeout in seconds
- `-o, --output`: Save results to JSON file

### 3. **EXISTING: `bughunt` Command Already Has Speed Control!**
Your existing `bughunt` command already supports profiles with different speeds:

```bash
# Stealth mode (slow & safe)
python cli.py bughunt target.com --profile stealth

# Balanced (recommended)
python cli.py bughunt target.com --profile default

# Aggressive (fast but risky)
python cli.py bughunt target.com --profile aggressive

# Quick scan (minimal testing)
python cli.py bughunt target.com --profile quick
```

**Profile Details** (from `scan_config.json`):
| Profile | Max Concurrent | Delay (ms) | Best For |
|---------|---------------|------------|----------|
| `stealth` | 3 | 500-1000 | WAF-heavy targets, avoiding bans |
| `default` | 10 | 100 | Normal bug hunting |
| `aggressive` | 20 | 0 | Lab testing, no WAF |
| `quick` | 15 | 100 | Fast recon, limited scope |

---

## 🚀 How to Use

### Scenario 1: Full Domain Scan with Speed Control
```bash
# Stealthy full scan
python cli.py bughunt example.com --profile stealth

# Check what the profile does
cat scan_config.json | grep -A5 "stealth"
```

### Scenario 2: Target Specific Suspicious Endpoint
```bash
# Found /api/user?id= during recon, test it thoroughly
python cli.py attack "https://example.com/api/user?id=FUZZ" \
  -t sqli,idor \
  --rps 1 \
  -o api_test_results.json
```

### Scenario 3: Test Search Box for XSS
```bash
python cli.py attack "https://example.com/search?q=test" \
  -t xss,ssti \
  --rps 0.5
```

### Scenario 4: Use Your Own Payloads
Create `my_sqli_payloads.txt`:
```
' OR '1'='1
admin'--
' UNION SELECT NULL,NULL,NULL--
```

Then run:
```bash
python cli.py attack https://example.com/login \
  -t sqli \
  -p my_sqli_payloads.txt \
  --rps 0.5
```

### Scenario 5: Ultra-Stealth Testing
```bash
# 1 request every 10 seconds (0.1 RPS)
python cli.py attack https://example.com/api/v1/users \
  -t sqli,xss \
  --rps 0.1 \
  --timeout 20
```

---

## 📊 Attack Types Explained

### XSS (Cross-Site Scripting)
**Payloads:** `<script>alert(1)</script>`, `<img onerror>`, SVG, template injection  
**Detects:** Reflection without encoding, script execution  
**Best for:** Search boxes, comment fields, profile pages

### SQLi (SQL Injection)
**Payloads:** `' OR '1'='1`, UNION SELECT, time-based delays  
**Detects:** SQL errors, time delays, data exposure  
**Best for:** Login forms, ID parameters, search filters

### LFI (Local File Inclusion)
**Payloads:** `../../../etc/passwd`, PHP wrappers, file://  
**Detects:** `/etc/passwd` content, file disclosure  
**Best for:** File handlers, download endpoints, include params

### RCE (Remote Code Execution)
**Payloads:** `; id`, `| whoami`, command chaining  
**Detects:** Command output in response  
**Best for:** Ping tools, system commands, eval points

### SSRF (Server-Side Request Forgery)
**Payloads:** AWS metadata, localhost, gopher://  
**Detects:** Internal network access, cloud metadata  
**Best for:** URL fetchers, webhooks, image loaders

### IDOR (Insecure Direct Object Reference)
**Payloads:** `0`, `-1`, `999999`, null, undefined  
**Detects:** Access to other users' data  
**Best for:** User IDs, order numbers, account refs

### SSTI (Server-Side Template Injection)
**Payloads:** `{{7*7}}`, `${7*7}`, Jinja2 expressions  
**Detects:** Expression evaluation (49 in response)  
**Best for:** Template engines, dynamic content

### XXE (XML External Entity)
**Payloads:** DOCTYPE entities, SYSTEM references  
**Detects:** XML parsing vulnerabilities  
**Best for:** XML parsers, SOAP endpoints, file uploads

---

## 🔍 How FUZZ Markers Work

The `attack` command automatically detects where to inject payloads:

### Marker Mode
If your URL contains a FUZZ marker:
```bash
python cli.py attack "https://target.com/api?id=FUZZ" -t sqli
```
Replaces `FUZZ` (or `__FUZZ__`, `{{FUZZ}}`, etc.) with each payload.

### Param Mode
If URL has query parameters but no marker:
```bash
python cli.py attack "https://target.com/search?q=test" -t xss
```
Appends test parameters to find hidden vulnerabilities.

### Path Mode
If URL has no parameters:
```bash
python cli.py attack "https://target.com/page" -t lfi
```
Appends payloads to the path.

---

## 📈 Complete Workflow Example

### Step 1: Reconnaissance
```bash
# Full passive recon (no touching target)
python cli.py passive example.com

# Active discovery with stealth
python cli.py bughunt example.com --profile stealth
```

### Step 2: Analyze Results
Review the generated reports:
- `output/bughunt_example_com.json`
- `output/bughunt_example_com.html`

### Step 3: Target Specific Endpoints
Found suspicious endpoint `/api/internal?debug=true`:
```bash
# Test for SSTI and RCE
python cli.py attack "https://example.com/api/internal?debug=FUZZ" \
  -t ssti,rce \
  --rps 0.5 \
  -o internal_api_test.json
```

### Step 4: Mine JS Files
```bash
python cli.py js-secrets example.com -o js_findings.json
```

### Step 5: Generate Final Report
All findings are saved in JSON format ready for:
- Bug bounty submissions
- Further manual testing
- Automation pipelines

---

## ⚙️ Configuration

### Adjust Speed Profiles
Edit `scan_config.json`:

```json
{
  "profiles": {
    "stealth": {
      "speed.max_concurrent": 3,
      "speed.request_delay_ms": 500,
      "stealth.min_delay_ms": 300,
      "stealth.max_delay_ms": 1000
    },
    "my_custom_profile": {
      "speed.max_concurrent": 5,
      "speed.request_delay_ms": 200
    }
  }
}
```

### Custom Payloads
Create a text file with one payload per line:
```bash
# my_payloads.txt
' AND 1=1--
<script>alert(1)</script>
../../../etc/passwd
```

Use with:
```bash
python cli.py attack https://target.com/endpoint \
  -t sqli,xss,lfi \
  -p my_payloads.txt
```

---

## 🛡️ Ethical Guidelines

**BEFORE TESTING:**
1. ✅ Get written authorization
2. ✅ Read the bug bounty program rules
3. ✅ Stay within defined scope
4. ✅ Respect rate limits
5. ✅ Don't disrupt production services

**DURING TESTING:**
- Monitor for signs of service impact
- Reduce RPS if you see errors
- Stop immediately if something seems wrong

**AFTER FINDING VULNERABILITIES:**
- Document everything
- Report responsibly
- Don't exploit beyond PoC
- Follow disclosure timelines

---

## 📊 Comparison: `bughunt` vs `attack`

| Feature | `bughunt` | `attack` |
|---------|-----------|----------|
| **Purpose** | Full domain scanning | Precision URL testing |
| **Scope** | Entire domain + subdomains | Single URL/endpoint |
| **Speed Control** | Profiles (stealth/default/aggressive) | Custom RPS value |
| **Attack Types** | All automated | Selective (you choose) |
| **Duration** | Minutes to hours | Seconds to minutes |
| **Best For** | Initial reconnaissance | Targeted testing |
| **Automation** | Fully automatic | Manual targeting |

**Use both together for maximum effectiveness!**

---

## 🎓 Pro Tips

### Tip 1: Combine Commands
```bash
# 1. Find endpoints with bughunt
python cli.py bughunt target.com --profile quick

# 2. Extract interesting URLs from report

# 3. Test each with attack command
python cli.py attack "https://target.com/suspicious-endpoint" -t all --rps 1
```

### Tip 2: Use FUZZ Markers for Precision
```bash
# Instead of testing random params, be precise:
python cli.py attack "https://api.target.com/users/FUZZ/profile" -t idor
```

### Tip 3: Save Time with Custom Payloads
```bash
# Create focused payload files for common scenarios
# sqli_login.txt, xss_search.txt, lfi_download.txt

python cli.py attack https://target.com/login \
  -t sqli \
  -p payloads/sqli_login.txt
```

### Tip 4: Automated Reporting
```bash
# Always save JSON for automation
python cli.py attack https://target.com/api \
  -t all \
  -o "output/$(date +%Y%m%d_%H%M%S)_api_test.json"
```

### Tip 5: Chain with JS Secret Miner
```bash
# 1. Find secrets in JS files
python cli.py js-secrets target.com

# 2. Test discovered endpoints
python cli.py attack "https://target.com/api/internal" -t ssti,rce --rps 0.5
```

---

## 🐛 Troubleshooting

### No Findings Detected
**Cause:** Endpoint might not be vulnerable to tested attack types  
**Solution:** Try different attack types or add custom payloads

### Getting Blocked/WAF Triggered
**Cause:** Too many requests too fast  
**Solution:** Reduce RPS to 0.1-0.5, use `--profile stealth`

### Timeouts
**Cause:** Slow endpoint or network issues  
**Solution:** Increase `--timeout` value (e.g., `--timeout 30`)

### False Positives
**Cause:** Some patterns match but aren't real vulns  
**Solution:** Manually verify findings, adjust payloads

---

## 📚 Files Created/Modified

1. **`/workspace/modules/custom_attack.py`** - New attack engine module
2. **`/workspace/cli.py`** - Added `attack` command
3. **`/workspace/CUSTOM_ATTACK_GUIDE.md`** - Detailed usage guide
4. **`/workspace/BBRAH_UPGRADE_SUMMARY.md`** - This file

---

## 🎯 Next Steps

You now have:
✅ **Speed control** via `bughunt --profile stealth|default|aggressive`  
✅ **Custom attacks** via `attack <URL> -t <types> --rps <value>`  
✅ **Precision testing** with FUZZ markers  
✅ **Custom payloads** support  
✅ **JSON reporting** for automation  

**Ready to hunt! 🐛💰**

---

## 🆘 Quick Reference

```bash
# Full domain scan (stealthy)
python cli.py bughunt target.com --profile stealth

# Test specific URL for XSS + SQLi
python cli.py attack "https://target.com/search?q=test" -t xss,sqli

# Ultra-slow targeted test
python cli.py attack "https://target.com/api?id=FUZZ" -t sqli --rps 0.2

# Use custom payloads
python cli.py attack https://target.com/login -t sqli -p my_payloads.txt

# Save results
python cli.py attack https://target.com/api -t all -o results.json
```

**Happy hunting, Brah! 🚀**
