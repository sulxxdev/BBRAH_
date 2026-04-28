# Wave 2 Testing Plan

## Test Target: OWASP Juice Shop
- **URL**: https://demo.owasp-juice.shop
- **What it has**: JWT auth, NoSQL (SQLite but similar patterns), File Upload, REST API, XSS, SQLi, IDOR
- **Creds**: admin@juice-sh.op / admin123
- **JWT**: RS256, leaks password hash + role in payload
- **Authorization**: This is an INTENTIONALLY vulnerable app made for testing. 100% authorized.

## What We're Testing

### 1. JWT Module
- [x] Target has JWTs (RS256, returned on login)
- [ ] Can our module FIND the JWT in responses?
- [ ] Can it detect the algorithm (RS256)?
- [ ] Does it try 'none' algorithm bypass?
- [ ] Does it detect sensitive data in payload (password hash, role)?

### 2. NoSQL Module  
- [ ] Does it test login endpoints with MongoDB operators?
- [ ] Does it try $gt, $ne auth bypass on login form?
- [ ] Note: Juice Shop uses SQLite not MongoDB, so NoSQL findings may be 0 (expected)

### 3. File Upload Module
- [ ] Juice Shop has complaint form with file upload + profile photo upload
- [ ] Does our module discover upload endpoints?
- [ ] Does it test extension bypasses?

### 4. GraphQL Module
- [ ] Need to find if Juice Shop has GraphQL (checking...)
- [ ] If not, need alternate target

### 5. WAF Fingerprint Module
- [ ] Already tested on testfire (no WAF detected - correct)
- [ ] Need a target behind Cloudflare to test WAF detection

## Also Test
- [ ] Run full `bughunt` against Juice Shop
- [ ] Compare findings with known Juice Shop vulnerabilities
- [ ] Verify no false positives
