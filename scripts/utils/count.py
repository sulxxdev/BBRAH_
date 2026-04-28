import os
code = open("modules/bug_hunter.py", encoding="utf-8").read()
mods = [f for f in os.listdir("modules") if f.endswith(".py") and f != "__init__.py"]
size = os.path.getsize("modules/bug_hunter.py")
print(f"Module files: {len(mods)}")
print(f"Pipeline: {size:,} bytes")
print(f"Scope checker: {'scope_checker' in code}")
print(f"Program fetcher: {os.path.exists('modules/program_fetcher.py')}")
print(f"DOM XSS: {'dom_xss' in code}")
print(f"Web UI: {os.path.exists('web_ui.py')}")
