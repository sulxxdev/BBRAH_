"""
Scan Semrush subdomains -- find the forgotten ones with real bugs.
Fetches subdomains from CT logs, probes which are alive, then scans the juicy ones.
"""
import json, os, sys, time, urllib.request, asyncio, httpx

os.environ["PYTHONUTF8"] = "1"
os.environ["PYTHONIOENCODING"] = "utf-8"

PYTHON = r"C:\Python314\python.exe"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def fetch_subdomains(domain):
    """Get all subdomains from crt.sh"""
    print(f"\n  [1/3] Fetching subdomains from CT logs for *.{domain}...", flush=True)
    subs = set()
    
    # Source 1: CertSpotter (free, reliable)
    try:
        url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
        for entry in data:
            for name in entry.get("dns_names", []):
                name = name.lower().replace("*.", "")
                if name.endswith(f".{domain}") and all(ord(c) < 128 for c in name):
                    subs.add(name)
        print(f"        CertSpotter: {len(subs)} subdomains", flush=True)
    except Exception as e:
        print(f"        CertSpotter failed: {e}", flush=True)
    
    # Source 2: crt.sh (can be slow)
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
        ct_count = 0
        for entry in data:
            for line in entry.get("name_value", "").lower().split("\n"):
                line = line.strip().replace("*.", "")
                if line.endswith(f".{domain}") and all(ord(c) < 128 for c in line) and line not in subs:
                    subs.add(line)
                    ct_count += 1
        print(f"        crt.sh: +{ct_count} new subdomains", flush=True)
    except Exception as e:
        print(f"        crt.sh: skipped ({type(e).__name__})", flush=True)
    
    print(f"        Total: {len(subs)} unique subdomains", flush=True)
    return sorted(subs)

def probe_alive(subdomains):
    """Check which subdomains are actually responding"""
    print(f"\n  [2/3] Probing {len(subdomains)} subdomains for live hosts...", flush=True)
    
    alive = []
    interesting = []
    
    # Interesting keywords that indicate dev/staging/internal
    juicy_keywords = [
        "dev", "staging", "stage", "test", "internal", "admin", "api-dev",
        "api-staging", "beta", "demo", "sandbox", "debug", "old", "legacy",
        "vpn", "jenkins", "gitlab", "grafana", "kibana", "jira", "confluence",
        "mail", "db", "backup", "monitor", "log", "ci", "cd", "deploy",
        "docker", "k8s", "kube", "elastic", "redis", "mongo", "postgres",
        "phpmyadmin", "adminer", "portal", "dash", "panel", "manage",
        "cms", "wp", "wordpress", "drupal", "magento"
    ]
    
    async def check_sub(sub):
        async with httpx.AsyncClient(verify=False, timeout=8, follow_redirects=True) as client:
            for scheme in ["https", "http"]:
                try:
                    resp = await client.get(f"{scheme}://{sub}", timeout=6)
                    status = resp.status_code
                    size = len(resp.content)
                    server = resp.headers.get("server", "")
                    powered = resp.headers.get("x-powered-by", "")
                    title = ""
                    body = resp.content.decode("utf-8", errors="replace")
                    import re
                    m = re.search(r"<title>([^<]{1,100})</title>", body, re.I)
                    if m:
                        title = m.group(1).strip()
                    
                    is_juicy = any(kw in sub.lower() for kw in juicy_keywords)
                    
                    return {
                        "subdomain": sub,
                        "url": f"{scheme}://{sub}",
                        "status": status,
                        "size": size,
                        "server": server,
                        "powered_by": powered,
                        "title": title[:60],
                        "juicy": is_juicy,
                    }
                except Exception:
                    continue
        return None
    
    async def probe_all():
        sem = asyncio.Semaphore(10)  # 10 concurrent probes
        async def limited(sub):
            async with sem:
                return await check_sub(sub)
        
        tasks = [limited(sub) for sub in subdomains]
        results = await asyncio.gather(*tasks)
        return [r for r in results if r]
    
    alive = asyncio.run(probe_all())
    
    # Sort: juicy first, then by status
    alive.sort(key=lambda x: (not x["juicy"], x["status"]))
    
    print(f"        {len(alive)} alive hosts found", flush=True)
    return alive

def display_results(alive):
    """Show results in a nice table"""
    print(f"\n  [3/3] Results:\n", flush=True)
    
    juicy = [a for a in alive if a["juicy"]]
    normal = [a for a in alive if not a["juicy"]]
    
    if juicy:
        print(f"  === INTERESTING (dev/staging/internal) === [{len(juicy)} hosts]", flush=True)
        for a in juicy:
            tag = "JUICY"
            print(f"    [{tag}] {a['subdomain']}", flush=True)
            print(f"           Status: {a['status']} | Size: {a['size']}B | Server: {a['server']}", flush=True)
            if a["title"]:
                print(f"           Title: {a['title']}", flush=True)
            print(flush=True)
    
    if normal:
        print(f"\n  === OTHER ALIVE HOSTS === [{len(normal)} hosts]", flush=True)
        for a in normal[:30]:  # Show first 30
            print(f"    {a['subdomain']:50s} {a['status']}  {a['size']:>8}B  {a['server'][:20]}", flush=True)
    
    return juicy

def main():
    domain = sys.argv[1] if len(sys.argv) > 1 else "semrush.com"
    
    print(f"""
  ╔══════════════════════════════════════════════╗
  ║        SUBDOMAIN SCANNER                     ║
  ║        Target: *.{domain:25s}  ║
  ╚══════════════════════════════════════════════╝""", flush=True)
    
    # Step 1: Fetch subdomains
    subs = fetch_subdomains(domain)
    if not subs:
        print("  No subdomains found. Exiting.", flush=True)
        return
    
    # Step 2: Probe alive
    alive = probe_alive(subs)
    if not alive:
        print("  No alive hosts found. Exiting.", flush=True)
        return
    
    # Step 3: Display
    juicy = display_results(alive)
    
    # Save results
    out_file = f"output/subdomains_{domain.replace('.','_')}.json"
    os.makedirs("output", exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump({"domain": domain, "total_subs": len(subs), "alive": alive, "juicy": juicy}, f, indent=2, ensure_ascii=True)
    
    print(f"\n  Saved to: {out_file}", flush=True)
    print(f"\n  Next: Run phase_runner.py on the JUICY subdomains", flush=True)
    
    if juicy:
        print(f"\n  Suggested scans:", flush=True)
        for j in juicy[:5]:
            print(f"    python phase_runner.py {j['subdomain']} --profile quick", flush=True)

if __name__ == "__main__":
    main()
