# MARRIOTT HUNT CHECKLIST
> Created: April 16, 2026
> Status: IN PROGRESS
> "$1 or $100K — money is money" — Titan

---

## TASK 1: Teach Agent Professional Report Writing
- [ ] Research how top hackers write reports (HackerOne Hacktivity disclosed reports)
- [ ] Research HackerOne report format best practices
- [ ] Study 10+ real disclosed reports for structure, tone, impact description
- [ ] Build report_writer module that generates HackerOne-ready reports
- [ ] Include: title, severity, CVSS score, description, steps to reproduce, impact, PoC, remediation
- [ ] Compare agent reports vs professional reports — match quality
- [ ] Auto-generate screenshots/evidence description
- [ ] Auto-calculate CVSS 3.1 vector string

## TASK 2: Write & Submit First Report (User Enumeration + No Rate Limit)
- [ ] Verify the bug one more time (confirm admin vs fake user response difference)
- [ ] Test 2-3 more potential usernames to strengthen evidence
- [ ] Write professional report with:
  - [ ] Clear title: "User Enumeration via Password Reset on Saviynt IAM (ssm-marriottms.saviyntcloud.com)"
  - [ ] CVSS score
  - [ ] Step-by-step reproduction
  - [ ] Impact statement (why this matters to Marriott)
  - [ ] Evidence (response comparison)
  - [ ] Remediation suggestion
- [ ] Review report quality (compare with professional examples)
- [ ] Submit on HackerOne
- [ ] Track report status

## TASK 3: Hunt Remaining 5 Marriott Targets (One by One, Deep)
- [ ] **Target 1: all-inclusive.marriott.com** (booking + payments = business logic bugs)
  - [ ] Deep recon (tech stack, JS files, API endpoints)
  - [ ] Test booking flow (price tampering, currency confusion, race conditions)
  - [ ] Test payment integration
  - [ ] Test IDOR on bookings/reservations
  - [ ] Test auth (login, password reset, session management)
  
- [ ] **Target 2: esupplier.marriott.com** (supplier portal = less competition)
  - [ ] Deep recon
  - [ ] Test login/auth (user enum, brute force, 2FA bypass)
  - [ ] Test IDOR on supplier data
  - [ ] Test file upload (if any)
  - [ ] Test business logic

- [ ] **Target 3: help.marriott.com** (support portal)
  - [ ] Deep recon
  - [ ] Test search for XSS
  - [ ] Test support ticket system for IDOR
  - [ ] Test file upload in ticket creation

- [ ] **Target 4: moments.marriottbonvoy.com** (rewards/experiences)
  - [ ] Deep recon
  - [ ] Test points system (manipulation, race condition)
  - [ ] Test booking flow
  - [ ] Test IDOR on user rewards

- [ ] **Target 5: careers.marriott.com** (job portal)
  - [ ] Deep recon
  - [ ] Test resume/file upload
  - [ ] Test IDOR on applications
  - [ ] Test search for XSS

---

## PRIORITY ORDER
1. TASK 2 first — submit what we have NOW (money is money)
2. TASK 1 while waiting for response — teach agent to write better
3. TASK 3 ongoing — hunt the big bugs on remaining targets

## RULES
- Every finding gets verified before reporting
- Save ALL progress after each step
- No bullshit — if it's not real, don't report it
- One target at a time, DEEP not wide
- Learn from every report response (accepted, rejected, informational)

---
> "Vamos a construir algo grande." — Titan, 2026
