"""
Bug Bounty Agent - Tech-Aware Attack Skipping
Maps detected technology stacks to attacks that should be SKIPPED.
No point running Log4Shell on Python apps or PHP deser on Node.js.

Usage:
    from modules.tech_attack_map import should_skip_attack
    
    if should_skip_attack(technologies=["Python", "Django"], attack_id="log4shell"):
        print("Skipping -- irrelevant for this tech stack")
"""


# ═══════════════════════════════════════════════
# TECH → ATTACKS TO SKIP
# Key = lowercase tech name (matched against detected technologies)
# Value = set of attack IDs to SKIP for that tech
# ═══════════════════════════════════════════════

TECH_SKIP_MAP = {
    # Python-based stacks: skip Java/PHP/JSP attacks
    "python": {"log4shell", "php_deser", "jsp_attacks", "java_deser"},
    "django": {"log4shell", "php_deser", "jsp_attacks", "java_deser"},
    "flask": {"log4shell", "php_deser", "jsp_attacks", "java_deser"},
    "pyramid": {"log4shell", "php_deser", "jsp_attacks", "java_deser"},
    "fastapi": {"log4shell", "php_deser", "jsp_attacks", "java_deser"},
    "tornado": {"log4shell", "php_deser", "jsp_attacks", "java_deser"},

    # Node.js / JavaScript stacks: skip PHP/Java attacks
    "node.js": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "node": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "express": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "react": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "next.js": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "angular": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "vue.js": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "vue": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "nuxt": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "svelte": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},
    "deno": {"php_deser", "php_attacks", "java_deser", "jsp_attacks", "log4shell"},

    # Java stacks: ENABLE Log4Shell + Java deser, skip PHP deser
    "java": {"php_deser", "php_attacks"},
    "spring": {"php_deser", "php_attacks"},
    "tomcat": {"php_deser", "php_attacks"},
    "spring boot": {"php_deser", "php_attacks"},
    "wildfly": {"php_deser", "php_attacks"},
    "jboss": {"php_deser", "php_attacks"},
    "jetty": {"php_deser", "php_attacks"},
    "glassfish": {"php_deser", "php_attacks"},
    "websphere": {"php_deser", "php_attacks"},

    # PHP stacks: ENABLE PHP deser, skip Java deser and Log4Shell
    "php": {"java_deser", "jsp_attacks", "log4shell"},
    "laravel": {"java_deser", "jsp_attacks", "log4shell"},
    "symfony": {"java_deser", "jsp_attacks", "log4shell"},
    "wordpress": {"java_deser", "jsp_attacks", "log4shell"},
    "drupal": {"java_deser", "jsp_attacks", "log4shell"},
    "magento": {"java_deser", "jsp_attacks", "log4shell"},
    "codeigniter": {"java_deser", "jsp_attacks", "log4shell"},

    # Ruby stacks: skip Java/PHP deser
    "ruby": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    "rails": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    "ruby on rails": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    "sinatra": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},

    # Go stacks: skip Java/PHP deser
    "go": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    "gin": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},

    # Rust stacks: skip Java/PHP deser
    "rust": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    "actix": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},

    # .NET stacks: skip Java/PHP-specific
    "asp.net": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    ".net": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    "c#": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
    "blazor": {"java_deser", "php_deser", "php_attacks", "jsp_attacks", "log4shell"},
}


def should_skip_attack(technologies: list, attack_id: str) -> bool:
    """
    Determine if an attack should be skipped based on detected technologies.

    Args:
        technologies: List of detected technology names (e.g. ["Python", "Django", "Nginx"])
        attack_id: The attack identifier (e.g. "log4shell", "php_deser", "java_deser")

    Returns:
        True if the attack should be SKIPPED (irrelevant for this tech stack)
        False if the attack should be RUN (relevant or tech stack unknown)
    """
    if not technologies:
        return False  # Unknown tech stack = run everything

    attack_lower = attack_id.lower().strip()
    skip_counts = 0
    enable_counts = 0
    matched_any = False

    for tech in technologies:
        tech_lower = str(tech).lower().strip()
        if tech_lower in TECH_SKIP_MAP:
            matched_any = True
            if attack_lower in TECH_SKIP_MAP[tech_lower]:
                skip_counts += 1
            else:
                enable_counts += 1

    if not matched_any:
        return False  # No recognized tech = run everything

    # If ANY matched tech says "enable" (doesn't skip), run the attack
    # This handles mixed stacks: e.g. Java + React → still run Log4Shell
    if enable_counts > 0:
        return False

    # All matched techs agree to skip
    return skip_counts > 0


def get_skip_list(technologies: list) -> set:
    """
    Get the full set of attack IDs to skip for the given tech stack.
    Useful for logging/debugging.
    """
    if not technologies:
        return set()

    # Collect all skips
    all_skips = set()
    all_enables = set()

    for tech in technologies:
        tech_lower = str(tech).lower().strip()
        if tech_lower in TECH_SKIP_MAP:
            skips = TECH_SKIP_MAP[tech_lower]
            all_skips.update(skips)

    # For each tech, find attacks NOT in its skip list (= enabled)
    all_known_attacks = set()
    for skips in TECH_SKIP_MAP.values():
        all_known_attacks.update(skips)

    for tech in technologies:
        tech_lower = str(tech).lower().strip()
        if tech_lower in TECH_SKIP_MAP:
            enabled = all_known_attacks - TECH_SKIP_MAP[tech_lower]
            all_enables.update(enabled)

    # Remove any attack that at least one tech enables
    return all_skips - all_enables
