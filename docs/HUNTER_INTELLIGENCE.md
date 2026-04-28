# HUNTER INTELLIGENCE — Extracted from Deep Research
> Sources: Justin Gardner (Zero Trust World), NahamSec ($2M hunter), Critical Thinking Bug Bounty Guide
> Compiled: April 16, 2026

---

## THE SUCCESS FORMULA (NahamSec — $2M earned)
- 30% = Skill + Program Selection
- 20% = Luck (CREATED, not random — access gated apps others skip)
- 50% = Creativity + Differentiation

## CRITICAL RULES FROM PRO HUNTERS

### 1. The 200-Hour Rule (Justin Gardner)
- Invest 200 hours learning ALL major vuln types through failure
- After 200 hours: STOP learning, START hacking real targets
- Pick ONE vuln type you find coolest → specialize
- Don't stay in "learner's purgatory"

### 2. Program Selection (NahamSec)
- Focus on 2-3 programs MAX — 50%+ of income came from ONE program
- Threshold: programs paying $10K-12K for high/critical findings are worth it
- Amazon pays up to $25K for criticals, Epic Games up to $100K
- Use live events as 10-day trial periods for programs

### 3. The Luck You CREATE (NahamSec)
- Set up a business entity to access GATED applications (publisher portals, vendor dashboards)
- That single "lucky" access earned $100K+ in weeks
- Go where others DON'T — gated apps have fewer hunters
- Spend money/time to reach untouched attack surface

### 4. Creativity (50% of success)
- Can't copy exact approaches from YouTube — thousands do the same
- Try things that DON'T make sense — "shooting in the dark"
- Assume bypasses weren't tested, weird encodings weren't tried
- Study other hackers' THOUGHT PROCESSES, not just findings

### 5. Financial Discipline
- If earning $10-15K/month: avoid lifestyle creep
- Invest portions of earnings
- Start part-time, build to full-time salary before quitting job

---

## TOP 4 EASIEST BOUNTY BUGS (Justin Gardner)

### 1. IDOR — Still #1 in 2026
- Change user ID in URL → access other user's data
- Found on Google, Uber, Meta within 3 weeks
- Still happening in "deeply configured" app sections
- Agent module: idor_hunter.py, bola_scanner.py ✅

### 2. Broken Access Controls (Client-Side)
- Browser UI blocks actions but server allows them
- Remove "disabled" attribute → server processes request
- "Get possessive about your browser — you control your software"
- Agent module: auth_scanner.py ✅

### 3. XSS — Still Alive
- Simple reflected XSS rarer due to framework fixes
- Advanced: race conditions on postMessage, CSP bypasses
- Justin found XSS on www.google.com using AI to understand code
- Agent modules: context_xss.py, dom_xss.py, mxss_scanner.py, blind_xss.py ✅

### 4. CSRF — Evolved but Real
- Mitigated by SameSite cookies but GET-based CSRF still works
- Used for account linking rather than destructive actions
- Agent module: extras_phase.py (clickjacking/CSRF) ✅

### BONUS: Hidden API Data
- APIs return sensitive fields not displayed in UI
- Example: age field from date-of-birth (monitor 365 days = exact birthday)
- Agent module: credential_monitor.py, api_fuzzer.py ✅

---

## CRITICAL THINKING FRAMEWORK — What to Add to Agent Brain

### Hypothesis-Driven Hunting Loop
1. OBSERVE → What do I see? (response headers, params, behavior)
2. HYPOTHESIZE → "If X then Y" (specific, testable prediction)
3. TEST → Send the exact request to verify
4. REFINE → If wrong, ask WHY and form new hypothesis

### Problem Framing (BEFORE scanning)
- What is the BUSINESS MODEL? (e-commerce, SaaS, fintech, social)
- What are the CROWN JEWELS? (payments, user data, transactions)
- Where are the TRUST BOUNDARIES? (user↔admin, guest↔auth, role A↔role B)

### Attack Surface Mapping Intelligence
For scan_learner_v2 to implement:

| Business Domain | Crown Jewels | Priority Attack Types |
|----------------|-------------|----------------------|
| E-commerce | Orders, payments, inventory | Price manipulation, coupon abuse, IDOR on orders |
| SaaS | Multi-tenant data, permissions | Tenant isolation bypass, privilege escalation |
| Fintech | Transactions, balances, PII | Transaction manipulation, auth bypass, IDOR |
| Social Media | Posts, DMs, account recovery | XSS, account takeover, CSRF |

### Pattern Recognition Database
Add to scan_learner_v2:
- /api/v1/users/{id}/profile → IDOR test priority HIGH
- ?export=pdf, ?format=csv → Path traversal, SSRF test
- /v1/ vs /v2/ endpoints → Different auth logic check
- React app → Extract all routes from JS bundle
- GraphQL → Test introspection, alias DoS, auth bypass
- ?callback= → JSONP XSS, SSRF
- ?redirect_url= → Open redirect → OAuth token theft chain

### Business Logic Testing Matrix
For each workflow step, ask:
- What if I do steps OUT OF ORDER?
- What if I do a step MULTIPLE TIMES?
- What if I SKIP a step?
- What if I use NEGATIVE values?
- What if I change CURRENCY or TIMEZONE?
- What if two users do the same thing SIMULTANEOUSLY? (race condition)

---

## WHAT YOUR AGENT SHOULD ADD (New Features from Research)

### 1. Business Logic Testing Module (NEW)
- Cart manipulation (negative quantities, price changes)
- Coupon abuse (reuse, expired coupons, stacking)
- Race conditions (double-spend, parallel requests)
- State transition violations (checkout → modify cart → complete)
- Currency confusion attacks
Already have: race_condition.py, payment_logic.py ✅ — but need CART SPECIFIC tests

### 2. Hypothesis Engine (NEW for scan_learner_v2)
- Before each endpoint test, generate specific hypothesis
- Log hypothesis → test result → update model
- "This /api/users/{id} endpoint likely has IDOR because pattern=RESTful+numeric_id"
- Track hypothesis accuracy over time

### 3. Business Model Detector (NEW)
- Analyze target to determine business type (e-commerce, SaaS, fintech, social)
- Auto-prioritize attack types based on business model
- E-commerce detected → prioritize: payment logic, cart manipulation, coupon abuse
- SaaS detected → prioritize: tenant isolation, privilege escalation, IDOR

### 4. Trust Boundary Mapper (NEW)
- Identify privilege transitions in the app
- Map: guest→user, user→admin, free→paid, viewer→editor
- Auto-test each boundary crossing

### 5. Gated Application Strategy (from NahamSec)
- Track which programs have publisher/vendor/partner portals
- Flag these as HIGH PRIORITY (less competition, more bugs)
- Include in target_selector.py scoring

### 6. Chain Builder Enhancement
- Current chain_engine.py chains individual findings
- Need: AUTOMATIC chain suggestion based on finding combinations
- "You found info leak (user ID format) + IDOR endpoint → suggest account takeover chain"

---

## AGENT CAPABILITIES AFTER THIS UPDATE: 143 + 6 NEW = 149 TOTAL

## LEARNING PATH FOR YOOSUF
1. Week 1-2: PortSwigger Academy labs (XSS, IDOR, Auth) — 200 hour rule starts
2. Week 3-4: Pick ONE real program, do recon with agent, manual test with hypothesis loop
3. Week 5-8: Specialize in IDOR (highest success rate, easiest to automate)
4. Month 3+: Add SSRF specialization (higher payouts)
5. Month 6+: Go after gated applications (NahamSec strategy)
