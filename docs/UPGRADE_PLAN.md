# AGENT BRAIN UPGRADE -- Phase Plan
# Lessons learned from Semrush + Mozilla real-world hunting
# Date: April 15, 2026

---

## PHASE 1: False Positive Killer (Day 1)
**Goal:** Eliminate the noise. Stop reporting things that aren't bugs.

### 1a. SSTI Double-Check (1 hour)
- Current: sends `${7*7}`, searches for "49" in page = false positive on every site
- Fix: 
  - First fetch the page WITHOUT any payload (baseline)
  - Check if "49" already exists in baseline
  - If yes = false positive, skip
  - If no = send `${7*7}` AND `${13*37}` (=481), check if BOTH results appear
  - Only flag if both math results appear AND neither existed in baseline

### 1b. API Key Smart Filter (30 min)
- Current: flags any 40+ hex string as API key
- Fix: Build a whitelist of known safe patterns
  - Skip: Sentry DSN (`{id:"..."`), GTM containers, Google Analytics UA-codes
  - Skip: Alphabet/charset strings, base64 encoded JSON blobs
  - Only flag: keys matching real prefixes (`sk_live_`, `AKIA`, `ghp_`, `xox-`, `Bearer`, AWS keys)
  - Check: is the key in a comment? In a test file? In an example? Skip those too

### 1c. Tech-Aware Attack Skipping (30 min)
- Current: runs Log4Shell on Python apps, PHP attacks on Node.js
- Fix: After tech detection, create a skip list
  - Python/Django → skip Log4Shell, skip PHP deser, skip JSP attacks
  - Node.js/React → skip PHP attacks, skip Java deser
  - Java/Spring → enable Log4Shell, enable Java deser
  - Build a `TECH_ATTACK_MAP` dict in config

**Phase 1 Total: ~2 hours**
**Result: Eliminates 25-30 false positives per scan**

---

## PHASE 2: Verification Layer (Day 2)
**Goal:** Don't just detect -- verify. Try the handle before reporting the door is open.

### 2a. Baseline Response Comparison (2 hours)
- Current: sends payload, checks if response has error patterns
- Fix: For every test, fetch the SAME URL twice:
  - Request 1: normal (no payload) = baseline
  - Request 2: with payload = test
  - Compare: if the "evidence" (SQL error, XSS reflection) exists in BOTH → false positive
  - Only flag if evidence appears in test but NOT in baseline
- Apply to: SQLi, XSS, SSTI, SSRF

### 2b. XSS Execution Verification (1 hour)
- Current: checks if payload STRING appears in response
- Fix: For reflected XSS findings:
  - Check Content-Type header (if application/json, XSS won't execute)
  - Check if CSP header blocks inline scripts
  - Check if payload is inside an HTML comment, attribute, or actual script context
  - Only flag as HIGH/CRITICAL if payload can actually execute

### 2c. OAuth Redirect Validation (1 hour)
- Current: flags every OAuth endpoint as "open redirect"
- Fix: 
  - Test with `redirect_uri=https://evil.com` AND a real client_id
  - If server rejects unknown redirect_uri → not vulnerable
  - If server accepts any redirect_uri → vulnerable
  - Also check: does redirect actually include auth code/token?

**Phase 2 Total: ~4 hours**
**Result: 90% fewer false positives on core attacks**

---

## PHASE 3: Smart Rate Limit Detection (Day 3)
**Goal:** Accurately detect rate limiting, WAF blocks, and lockouts

### 3a. Rate Limit Proper Testing (1 hour)
- Current: sends 5 requests and says "no rate limit"
- Fix:
  - Send 15 sequential requests (not concurrent)
  - Check after each: status code change? CAPTCHA? Delay increase?
  - Track response time progression (if time increases = rate limit)
  - Check for `Retry-After` header, 429 status, HTML CAPTCHA forms
  - Only flag "no rate limit" if ALL 15 pass with no change

### 3b. WAF Block Detection (30 min)
- Current: some probes get blocked by WAF, agent counts them as "clean"
- Fix:
  - If response is 403/406/429 with WAF signature → mark as "WAF blocked, not tested"
  - Don't count WAF blocks as "no vulnerability found"
  - Report: "X endpoints blocked by WAF, Y actually tested"

**Phase 3 Total: ~1.5 hours**

---

## PHASE 4: Confidence Scoring (Day 4)
**Goal:** Every finding gets a confidence score (0-100%). Only report HIGH confidence.

### 4a. Confidence Calculator (2 hours)
- Each finding gets scored:
  - Payload reflected in response? +20%
  - Payload changes behavior (status/size/time)? +30%
  - Verified in browser (DOM XSS)? +40%
  - Baseline comparison passed? +30%
  - Tech stack matches attack type? +10%
  - Known false positive pattern? -50%
- Threshold: only report findings with confidence > 70%
- Show confidence in report: "SQLi on /api/search (confidence: 85%)"

### 4b. Finding Deduplication (30 min)
- Current: same bug on 20 different URL parameters = 20 findings
- Fix: Group findings by type + root endpoint
- Report: "SQLi on /api/search affecting 5 parameters" (1 finding, not 5)

**Phase 4 Total: ~2.5 hours**

---

## PHASE 5: Learning Loop (Day 5)
**Goal:** Agent remembers what's real and what's fake across scans

### 5a. False Positive Database (1 hour)
- When you mark a finding as false positive, save it
- Next scan: if same pattern appears, auto-skip
- Example: "Sentry release ID in JS" → saved → never flagged again

### 5b. Tech Stack Memory (1 hour)
- Remember: semrush.com = React/Next.js/Nginx
- Next scan on similar stack → prioritize relevant attacks
- Skip attacks that never work on that stack

### 5c. Verified Finding Templates (1 hour)
- When a finding IS confirmed, save the exact detection pattern
- Build a library of "this is what a REAL SQLi looks like on Django"
- Use these templates to compare new findings against

**Phase 5 Total: ~3 hours**

---

## TIMELINE

| Phase | What | Time | Day |
|-------|------|------|-----|
| Phase 1 | False Positive Killer | 2 hours | Tomorrow (Apr 16) |
| Phase 2 | Verification Layer | 4 hours | Apr 16-17 |
| Phase 3 | Smart Rate Limits | 1.5 hours | Apr 17 |
| Phase 4 | Confidence Scoring | 2.5 hours | Apr 17-18 |
| Phase 5 | Learning Loop | 3 hours | Apr 18 |
| **TOTAL** | **Brain Upgrade Complete** | **13 hours** | **3-4 days** |

---

## AFTER UPGRADE

Expected results on same targets:
- Semrush: 54 findings → ~5-8 real findings (90% noise eliminated)
- Mozilla addons: 5 findings → ~1-2 real findings
- False positive rate: 80% → under 20%
- Confidence scores on every finding
- Agent learns from every scan

---

## THE PROMISE

This upgrade turns the agent from a DOOR KNOCKER into a LOCK PICKER.
Same 59 modules. Same 114 capabilities. But now it knows which doors are actually open.
