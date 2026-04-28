# 🎯 CUSTOM ATTACK ENGINE - USAGE GUIDE

## Overview

The **Custom Attack Engine** is a precision vulnerability testing tool that lets you target specific URLs with customizable attack types and payloads. It's perfect for when you've found a suspicious endpoint during recon and want to test it thoroughly.

---

## 🔥 Quick Start

### Basic Usage
```bash
# Test all attack types on a URL
python cli.py attack https://example.com/search?q=test

# Test specific attack types (XSS + SQLi)
python cli.py attack https://example.com/search?q=test -t xss,sqli

# Control speed (1 request per second)
python cli.py attack https://example.com/api?id=123 -t sqli --rps 1
```

---

## 📋 Command Options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--types` | `-t` | Attack types (comma-separated) | `all` |
| `--rps` | `-r` | Requests per second limit | `2.0` |
| `--payloads` | `-p` | Custom payload file path | None |
| `--timeout` | `-T` | Request timeout (seconds) | `10` |
| `--output` | `-o` | Save results to JSON file | None |

---

## 🎭 Attack Types

| Type | Description | Payloads | Best For |
|------|-------------|----------|----------|
| **xss** | Cross-Site Scripting | `<script>`, `<img onerror>`, SVG, template injection | Search boxes, comment fields, profile pages |
| **sqli** | SQL Injection | `' OR '1'='1`, UNION SELECT, time-based | Login forms, ID parameters, search filters |
| **lfi** | Local File Inclusion | `../../../etc/passwd`, PHP wrappers | File upload handlers, download endpoints |
| **rce** | Remote Code Execution | `; id`, `| whoami`, command chaining | Command execution points, ping tools |
| **ssrf** | Server-Side Request Forgery | AWS metadata, localhost, gopher | URL fetchers, webhook testers, image loaders |
| **idor** | IDOR Enumeration | `0`, `-1`, `999999`, null | User IDs, order numbers, account references |
| **ssti** | Server-Side Template Injection | `{{7*7}}`, `${7*7}`, Jinja2/Payloads | Template engines, dynamic content generators |
| **xxe** | XML External Entity | DOCTYPE entities, SYSTEM references | XML parsers, SOAP endpoints, file uploads |
| **all** | All attack types | Combined payload set | Comprehensive testing |

---

## 💡 Advanced Examples

### 1. Target Specific Parameter with FUZZ Marker
```bash
# Replace FUZZ marker with each payload
python cli.py attack "https://target.com/api?user_id=FUZZ" -t idor,sqli --rps 0.5
```

### 2. Use Custom Payloads
Create a file `my_payloads.txt`:
```
# My custom SQL injection payloads
' AND 1=1--
admin'--
' UNION SELECT password FROM users--
```

Then run:
```bash
python cli.py attack https://target.com/login -t sqli -p my_payloads.txt
```

### 3. Slow and Stealthy Scan
```bash
# Ultra-slow scan to avoid WAF detection
python cli.py attack https://target.com/api/v1/users -t sqli,xss --rps 0.2 --timeout 15
```

### 4. Test Multiple Attack Types
```bash
# Test XSS, SSTI, and LFI together
python cli.py attack https://target.com/render -t xss,ssti,lfi -o findings.json
```

### 5. Save Results for Reporting
```bash
# Save full report to JSON
python cli.py attack https://target.com/upload -t lfi,rce -o /path/to/report.json
```

---

## 🚀 How It Works

### 1. **FUZZ Position Detection**
The engine automatically detects where to inject payloads:
- **Marker mode**: If URL contains `FUZZ`, `__FUZZ__`, etc., it replaces the marker
- **Param mode**: If URL has query parameters, it appends test parameters
- **Path mode**: Appends payloads to the URL path

### 2. **Payload Testing**
For each attack type:
- Sends payload with proper encoding
- Measures response time (for time-based attacks)
- Analyzes response body for vulnerability indicators
- Tracks statistics per attack type

### 3. **Vulnerability Detection**
Automatically detects:
- **XSS**: Payload reflection without encoding
- **SQLi**: Database error messages, time delays
- **LFI**: `/etc/passwd` content exposure
- **SSTI**: Template expression evaluation (7*7=49)
- **SSRF**: AWS metadata endpoint access

### 4. **Rate Limiting**
Built-in RPS control prevents:
- WAF triggering
- IP bans
- Service disruption

---

## 📊 Output Format

### Console Output
```
🎯 Starting custom attack on: https://example.com/search
   Attack types: xss, sqli
   RPS limit: 2.0
   Total payloads: 68

   Fuzz position: param_value

   Testing XSS (28 payloads)...
      ⚠️  POTENTIAL XSS FOUND!
          Payload: <script>alert(1)</script>...
          Evidence: Payload reflected in response
   
   Testing SQLI (40 payloads)...

✅ Attack complete!
   Total requests: 68
   Findings: 1
```

### JSON Report Structure
```json
{
  "target": "https://example.com/search",
  "attack_types": ["xss", "sqli"],
  "rps": 2.0,
  "total_requests": 68,
  "findings": [
    {
      "type": "XSS",
      "severity": "high",
      "url": "https://example.com/search?q=<script>alert(1)</script>",
      "payload": "<script>alert(1)</script>",
      "evidence": "Payload reflected in response",
      "status": 200,
      "response_time": 0.234
    }
  ],
  "stats": {
    "xss_tests": 28,
    "sqli_tests": 40
  },
  "errors": []
}
```

---

## ⚠️ Ethical Guidelines

**ALWAYS:**
- ✅ Get explicit written permission before testing
- ✅ Stay within the defined scope
- ✅ Respect rate limits to avoid DoS
- ✅ Report findings responsibly
- ✅ Follow the bug bounty program rules

**NEVER:**
- ❌ Test without authorization
- ❌ Exfiltrate sensitive data
- ❌ Disrupt production services
- ❌ Share vulnerabilities publicly before disclosure
- ❌ Use on critical infrastructure without caution

---

## 🔧 Integration with Other Commands

### Workflow Example

1. **Discover endpoints** with `bughunt`:
   ```bash
   python cli.py bughunt target.com --profile stealth
   ```

2. **Mine JS files** for hidden endpoints:
   ```bash
   python cli.js-secrets target.com
   ```

3. **Attack suspicious endpoints** with `attack`:
   ```bash
   python cli.py attack "https://target.com/api/internal?debug=FUZZ" -t ssti,rce --rps 0.5
   ```

4. **Generate report** with findings:
   ```bash
   # JSON report saved automatically with -o flag
   ```

---

## 🛠️ Troubleshooting

### Common Issues

**Issue**: No findings detected
- **Solution**: Try different attack types or add custom payloads
- **Tip**: Some endpoints require authentication (use cookies/headers)

**Issue**: Too many false positives
- **Solution**: Lower RPS, increase timeout for better analysis
- **Tip**: Manually verify findings before reporting

**Issue**: Getting blocked/WAF triggered
- **Solution**: Reduce RPS to 0.1-0.5, use `--profile stealth` in bughunt
- **Tip**: Consider using the Ghost Protocol or TOR rotation

**Issue**: Timeouts on slow endpoints
- **Solution**: Increase `--timeout` value (e.g., `--timeout 30`)

---

## 📈 Performance Tips

| Scenario | Recommended RPS | Timeout |
|----------|-----------------|---------|
| Stealth testing | 0.1 - 0.5 | 15-30s |
| Normal testing | 1.0 - 2.0 | 10s |
| Fast testing (lab) | 5.0+ | 5s |
| Time-based SQLi | 0.5 | 20-30s |
| Large payload sets | 0.5 - 1.0 | 10s |

---

## 🎓 Learning Resources

- **OWASP Testing Guide**: https://owasp.org/www-project-web-security-testing-guide/
- **PayloadsAllTheThings**: https://github.com/swisskyrepo/PayloadsAllTheThings
- **Bug Bounty Hunter's Methodology**: https://github.com/jhaddix/tbhm

---

## 🆘 Support

For issues or feature requests, check the main repository documentation or community channels.

**Happy (ethical) hunting! 🐛💰**
