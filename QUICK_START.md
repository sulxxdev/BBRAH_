# 🚀 BBRAH Quick Start Guide

Get up and running with BBRAH in 5 minutes!

## Step 1: Install Dependencies (2 min)

```bash
cd /workspace
pip install -r requirements.txt
```

## Step 2: Initialize Configuration (30 sec)

```bash
bbrah config --init
```

This creates:
- `~/.config/bbrah/config.yaml` (default settings)
- Workspace directories
- Default profiles

## Step 3: Run Your First Scan (2 min)

### Option A: Quick Scan (Recommended for first run)
```bash
bbrah quick-scan example.com
```
⏱️ Takes ~5-10 minutes  
🎯 Finds: XSS, Open Redirects, Subdomain Takeovers

### Option B: Deep Hunt (Full assessment)
```bash
bbrah deep-hunt example.com
```
⏱️ Takes 1-4 hours  
🎯 Finds: SQLi, SSRF, IDOR, Business Logic, Cloud vulnerabilities

### Option C: Cloud Assault (If you have an SSRF URL)
```bash
bbrah cloud-assault "https://example.com/fetch?url=http://169.254.169.254"
```
⏱️ Takes ~15-30 minutes  
🎯 Proves: Cloud account takeover (AWS/GCP/Azure)

## Step 4: View Results

Results are saved automatically to:
- `bbrah_reports/` — HTML/Markdown/JSON reports
- `bbrah_workspaces/` — Scan state (for resume)

Generate a report:
```bash
bbrah report generate --input bbrah_reports/latest.json --format html
```

## Common Commands Cheat Sheet

| Command | What It Does | When to Use |
|---------|--------------|-------------|
| `bbrah quick-scan target.com` | Fast scan (<10 min) | Bug bashes, initial triage |
| `bbrah deep-hunt target.com` | Full scan (1-4 hrs) | Private programs, deep audits |
| `bbrah cloud-assault "URL"` | Cloud takeover | After finding SSRF |
| `bbrah bypass "URL" --param p` | WAF evasion | When blocked by WAF |
| `bbrah strict-scan -t URL` | Zero false positives | Before reporting |
| `bbrah --resume` | Resume interrupted scan | After crash/interruption |

## Next Steps

1. **Read the full guide:** `cat AGENT_GUIDE.md`
2. **Configure notifications:** Edit `~/.config/bbrah/config.yaml`
3. **Set up auth:** Create `auth.json` for authenticated scans
4. **Join the community:** [Link to Discord/Telegram]

## Troubleshooting

**Issue:** `command not found: bbrah`  
**Fix:** `export PATH="$HOME/.local/bin:$PATH"`

**Issue:** `ModuleNotFoundError`  
**Fix:** `pip install -r requirements.txt --upgrade`

**Issue:** Scan interrupted  
**Fix:** `bbrah quick-scan target.com --resume`

---

**Happy Hunting!** 🎯  
For detailed documentation, see `AGENT_GUIDE.md`
