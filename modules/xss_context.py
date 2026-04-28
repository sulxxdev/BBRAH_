"""
XSS Execution Context Verification Module
Phase 2b of Agent Brain Upgrade.

After detecting XSS reflection, verify whether the payload can
actually EXECUTE in a browser context. Checks:
1. Content-Type header (JSON/plain text won't execute XSS)
2. CSP script-src blocking inline scripts
3. Payload inside HTML comments (won't execute)
4. Payload HTML-encoded (won't execute)
5. Actual rendering context (html_body, attribute, script, json, comment)
"""

import re


def verify_xss_context(response_body, response_headers, payload):
    """
    Verify whether a reflected XSS payload can actually execute.

    Args:
        response_body: str -- full response body
        response_headers: dict-like -- response headers (httpx Headers or dict)
        payload: str -- the XSS payload that was reflected

    Returns:
        dict with:
            executable: bool -- True if XSS can likely fire in browser
            reason: str -- explanation
            context: str -- where payload landed: html_body|attribute|script|comment|json|plaintext
            severity_override: str|None -- if set, override to this severity (e.g. "low")
    """
    result = {
        "executable": True,
        "reason": "Payload reflected in HTML body",
        "context": "html_body",
        "severity_override": None,
    }

    # Normalize headers to lowercase keys
    headers = {}
    if hasattr(response_headers, "items"):
        for k, v in response_headers.items():
            headers[k.lower()] = v
    elif isinstance(response_headers, dict):
        for k, v in response_headers.items():
            headers[k.lower()] = v

    content_type = headers.get("content-type", "").lower()

    # ── CHECK 1: Content-Type ──
    # If response is JSON or plain text, XSS won't execute
    non_html_types = ["application/json", "text/plain", "application/xml", "text/xml",
                      "application/javascript", "text/javascript", "text/css"]
    for nht in non_html_types:
        if nht in content_type:
            ctx = "json" if "json" in nht else "plaintext"
            return {
                "executable": False,
                "reason": f"Content-Type is {content_type} -- XSS won't execute in browser",
                "context": ctx,
                "severity_override": "low",
            }

    # ── CHECK 2: CSP blocks inline scripts ──
    csp = headers.get("content-security-policy", "")
    if csp:
        # Parse script-src directive
        script_src_match = re.search(r"script-src\s+([^;]+)", csp, re.IGNORECASE)
        if script_src_match:
            script_src = script_src_match.group(1).lower()
            # If script-src doesn't include 'unsafe-inline', inline scripts are blocked
            if "'unsafe-inline'" not in script_src:
                # Check if there's a nonce or hash (still blocks generic inline)
                blocks_inline = True
                return {
                    "executable": False,
                    "reason": f"CSP script-src blocks inline scripts: {script_src[:100]}",
                    "context": "html_body",
                    "severity_override": "low",
                }
        # Also check default-src if no script-src
        elif "default-src" in csp:
            default_match = re.search(r"default-src\s+([^;]+)", csp, re.IGNORECASE)
            if default_match:
                default_src = default_match.group(1).lower()
                if "'unsafe-inline'" not in default_src and "'none'" in default_src:
                    return {
                        "executable": False,
                        "reason": f"CSP default-src blocks inline scripts: {default_src[:100]}",
                        "context": "html_body",
                        "severity_override": "low",
                    }

    # ── CHECK 3: Payload is HTML-encoded ──
    # Check if the payload was sanitized/encoded in the response
    encoded_payload = (payload
                       .replace("&", "&amp;")
                       .replace("<", "&lt;")
                       .replace(">", "&gt;")
                       .replace('"', "&quot;")
                       .replace("'", "&#x27;"))

    # Also check partial encoding (just < and >)
    partial_encoded = payload.replace("<", "&lt;").replace(">", "&gt;")

    if encoded_payload in response_body or partial_encoded in response_body:
        # Check if the RAW payload also exists (some pages show both)
        if payload not in response_body:
            return {
                "executable": False,
                "reason": "Payload is HTML-encoded in response (&lt;script&gt;)",
                "context": "html_body",
                "severity_override": None,  # Not even a finding -- it's properly sanitized
            }

    # ── CHECK 4: Payload inside HTML comment ──
    # Find all HTML comments and check if payload is inside one
    comment_pattern = re.compile(r"<!--(.*?)-->", re.DOTALL)
    for match in comment_pattern.finditer(response_body):
        comment_content = match.group(1)
        if payload in comment_content:
            # Payload is inside a comment -- check if it ALSO exists outside
            body_without_comments = comment_pattern.sub("", response_body)
            if payload not in body_without_comments:
                return {
                    "executable": False,
                    "reason": "Payload only appears inside HTML comment <!-- -->",
                    "context": "comment",
                    "severity_override": None,  # False positive
                }

    # ── CHECK 5: Determine rendering context ──
    if payload in response_body:
        payload_pos = response_body.find(payload)
        # Get surrounding context (200 chars before and after)
        start = max(0, payload_pos - 200)
        end = min(len(response_body), payload_pos + len(payload) + 200)
        surrounding = response_body[start:end]

        # Check if inside a <script> tag
        if re.search(r"<script[^>]*>.*?" + re.escape(payload), surrounding, re.DOTALL | re.IGNORECASE):
            result["context"] = "script"
            result["reason"] = "Payload reflected inside <script> block -- high risk"

        # Check if inside an HTML attribute
        elif re.search(r'(value|href|src|action|data-\w+)\s*=\s*["\'][^"\']*' + re.escape(payload),
                       surrounding, re.IGNORECASE):
            result["context"] = "attribute"
            result["reason"] = "Payload reflected inside HTML attribute"

        # Otherwise it's in the HTML body
        else:
            result["context"] = "html_body"
            result["reason"] = "Payload reflected in HTML body"

    return result
