# Monster Bug Bounty Agent v3.0 - New Modules

This directory contains five new production-ready modules for the Monster Bug Bounty Agent v3.0, designed to enhance vulnerability detection, reduce false positives, and improve WAF bypass capabilities.

## Module Overview

### 1. Enhanced Chain Engine v3 (`chain_engine_v3.py`)

**Purpose:** Context-aware vulnerability chaining based on Nuclei/scan findings.

**Features:**
- Reads JSON output from scans and maps findings to follow-up modules
- Uses a dependency graph to determine which modules to trigger next
- Supports custom chain rules via YAML/JSON configuration
- Integrates with existing `chain_engine.py` for enhanced chain detection

**Key Methods:**
- `chain_findings(findings)`: Returns list of module names to run next
- `get_chain_details(vuln_type)`: Get modules for specific vulnerability type
- `add_chain_rule(vuln_type, modules)`: Dynamically add new chain rules

**Usage:**
```python
from modules.chain_engine_v3 import ChainEngine, run_chain_engine

# Simple usage
engine = ChainEngine()
findings = [{'type': 'ssrf', 'evidence': 'http://169.254.169.254'}]
next_modules = engine.chain_findings(findings)
# Returns: ['ssti_scanner', 'rce_probe']

# With custom config
engine = ChainEngine(config_path='config/custom_chains.json')

# Process scan results file
next_modules = run_chain_engine('scan_results.json')
```

---

### 2. State-Machine Race Fuzzer (`race_fuzzer.py`)

**Purpose:** Threaded, multi-step race condition testing with precise timing windows.

**Features:**
- Async concurrent request firing within 50ms TOCTOU windows
- Multi-step state machine support (e.g., cart/add → cart/checkout)
- Response diff analysis for anomaly detection
- TOR proxy integration for anonymity
- Configurable burst sizes and cooldown periods

**Key Methods:**
- `fuzz_race(payloads, races)`: Launch concurrent requests
- `fuzz_state_machine(initial, transitions, final)`: Advanced state-machine testing
- `_diff_responses(responses)`: Detect race condition indicators

**Usage:**
```python
import asyncio
from modules.race_fuzzer import run_race_fuzzer

async def test_race():
    findings = await run_race_fuzzer(
        target_url='https://example.com',
        steps=['/api/cart/add', '/api/cart/checkout'],
        payloads=[{'item': 'A'}, {'item': 'B'}],
        races=100,
        proxy='http://127.0.0.1:9050'  # TOR
    )
    
    for f in findings:
        print(f"Race condition: {f['evidence']}")

asyncio.run(test_race())
```

---

### 3. WASM Analyzer (`wasm_analyzer.py`)

**Purpose:** Decompile WebAssembly files and extract secrets, endpoints, and functions.

**Features:**
- Automatic WASM → WAT decompilation using wasm2wat
- High-entropy string extraction (API keys, tokens)
- Endpoint discovery from embedded URLs
- Function call analysis (exports, imports, internal calls)
- Batch processing for multiple WASM files
- Async download and analyze from JavaScript sources

**Requirements:**
```bash
apt-get install wabt  # or: npm install -g wabt
```

**Key Methods:**
- `analyze(wasm_path)`: Analyze single WASM file
- `analyze_multiple(wasm_files)`: Batch analysis
- `download_and_analyze_wasm(session, js_urls)`: Find and analyze WASM from JS

**Usage:**
```python
from modules.wasm_analyzer import WasmAnalyzer, download_and_analyze_wasm

# Local file analysis
analyzer = WasmAnalyzer()
results = analyzer.analyze(Path('module.wasm'))

print(f"Secrets found: {results['secrets']}")
print(f"Endpoints found: {results['endpoints']}")
print(f"Functions found: {results['functions']}")

# Remote analysis (async)
import aiohttp
async with aiohttp.ClientSession() as session:
    js_files = ['https://target.com/app.js']
    results = await download_and_analyze_wasm(session, js_files)
```

---

### 4. Dynamic Wordlist & False Positive Learner (`dynamic_wordlist.py`)

**Purpose:** Generate wordlists from JavaScript and learn from false positives.

**Features:**

#### Part A: Dynamic Wordlist
- Scrape JavaScript files for API endpoints
- Multiple pattern matching (fetch, axios, XHR, Angular, React)
- Automatic URL resolution and deduplication
- Export to file for use with other tools

#### Part B: False Positive Learning
- SQLite database for FP tracking
- Auto-tune Nuclei templates with negative matchers
- Pattern analysis and recommendations
- Batch template tuning

**Key Functions:**
- `scrape_js_endpoints(session, js_urls)`: Extract endpoints from JS
- `build_dynamic_wordlist(domain)`: Full wordlist generation
- `learn_false_positive(response_path, template_id, matched)`: Record FP
- `auto_tune_template(template_yaml, negative_match)`: Fix template
- `analyze_fp_patterns(template_id)`: Get FP analysis

**Usage:**
```python
# Build wordlist
from modules.dynamic_wordlist import build_dynamic_wordlist

endpoints = await build_dynamic_wordlist(
    target_domain='example.com',
    output_file=Path('data/endpoints.txt')
)

# Record false positive
from modules.dynamic_wordlist import learn_false_positive, auto_tune_template

learn_false_positive(
    response_path='https://example.com/api/status',
    template_id='exposed-panel',
    matched_part='Server: nginx',
    tech_stack='Cloudflare WAF'
)

# Auto-fix template
auto_tune_template(
    template_yaml=Path('templates/exposed-panel.yaml'),
    negative_match='Server: nginx',
    match_type='header'
)
```

---

### 5. Genetic Algorithm WAF Bypass (`genetic_bypass.py`)

**Purpose:** Evolve payloads to evade WAFs using genetic algorithms.

**Features:**
- 13 mutation operators (urlencode, case swap, comments, etc.)
- Crossover between successful payloads
- Fitness scoring based on HTTP responses
- TOR proxy integration
- Configurable population size and generations
- Elitism and tournament selection

**Mutation Operators:**
- `urlencode_all`, `double_urlencode`
- `html_encode`, `unicode_escape`
- `case_swap`, `comment_insertion`
- `whitespace_variation`, `null_byte`
- `hex_encode`, `mixed_encoding`
- And more...

**Key Methods:**
- `evolve(seed_payloads)`: Run GA evolution
- `_fitness(payload)`: Evaluate payload effectiveness
- `_mutate(payload)`: Apply random mutation
- `_crossover(p1, p2)`: Combine two payloads

**Usage:**
```python
from modules.genetic_bypass import run_genetic_bypass

seed_payloads = [
    "' OR '1'='1",
    "admin'--",
    "' UNION SELECT NULL--"
]

result = await run_genetic_bypass(
    target_url='https://target.com/login',
    param='username',
    seed_payloads=seed_payloads,
    proxy='http://127.0.0.1:9050',  # TOR
    pop_size=30,
    generations=50
)

print(f"Best payload: {result['best_payload']}")
print(f"Best score: {result['best_score']}")
```

---

## Integration Guide

### CLI Integration

Add these modules to your `cli.py` argument parser:

```python
parser.add_argument('--chain', action='store_true', help='Enable vulnerability chaining')
parser.add_argument('--race-fuzz', action='store_true', help='Run race condition fuzzer')
parser.add_argument('--wasm-analyze', action='store_true', help='Analyze WASM files')
parser.add_argument('--genetic-bypass', action='store_true', help='Use GA for WAF bypass')
parser.add_argument('--learn-fp', action='store_true', help='Enable FP learning mode')
```

### Profile Integration

Update `profiles.json` to include new module triggers:

```json
{
  "aggressive": {
    "enable_race_fuzzer": true,
    "enable_genetic_bypass": true,
    "ga_generations": 30
  },
  "paranoid": {
    "enable_race_fuzzer": true,
    "race_delay": 0.1,
    "tor_proxy": "http://127.0.0.1:9050"
  }
}
```

### Phase Runner Integration

In `phase_runner.py`, add calls after scan completion:

```python
# After nuclei scan
if args.chain:
    from modules.chain_engine_v3 import run_chain_engine
    next_modules = run_chain_engine('output/scan_results.json')
    if next_modules:
        run_modules(next_modules)

# During SPA/API probing
if args.wasm_analyze:
    from modules.wasm_analyzer import download_and_analyze_wasm
    wasm_results = await download_and_analyze_wasm(session, js_urls)
```

---

## Testing

Run basic tests:

```bash
cd /workspace

# Test imports
python3 -c "from modules.chain_engine_v3 import ChainEngine; print('OK')"
python3 -c "from modules.race_fuzzer import RaceFuzzer; print('OK')"
python3 -c "from modules.wasm_analyzer import WasmAnalyzer; print('OK')"
python3 -c "from modules.dynamic_wordlist import init_fp_db; init_fp_db(); print('OK')"
python3 -c "from modules.genetic_bypass import GeneticBypass; print('OK')"

# Test chain engine
echo '[{"type": "ssrf"}]' > /tmp/test_findings.json
python3 modules/chain_engine_v3.py /tmp/test_findings.json

# Test FP learner
python3 modules/dynamic_wordlist.py
```

---

## Ethical Use Warning

These modules are powerful offensive security tools. Use ONLY:
- On systems you own
- With explicit written permission
- In authorized bug bounty programs
- For educational purposes in isolated lab environments

Unauthorized use against systems without permission is illegal and unethical.

---

## Version History

- **v3.0** (Current): Initial release of all five modules
  - Enhanced Chain Engine with dependency graph
  - State-Machine Race Fuzzer with TOCTOU detection
  - WASM Analyzer with secret extraction
  - Dynamic Wordlist + FP Learner
  - Genetic Algorithm WAF Bypass

---

## Support & Contributing

For issues, feature requests, or contributions:
1. Check existing documentation in `/workspace/MONSTER_BLUEPRINT.md`
2. Review `UPGRADE_PLAN.md` for roadmap
3. Submit pull requests with tests

Happy hunting! 🎯
