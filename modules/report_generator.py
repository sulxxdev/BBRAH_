"""
Bug Bounty Agent - Report Generator
Generates professional HTML recon reports.
"""

import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader

from config import TEMPLATES_DIR, OUTPUT_DIR, REPORT_TITLE, REPORT_AUTHOR

logger = logging.getLogger(__name__)


def generate_report(scan_data: dict, filename: Optional[str] = None) -> str:
    """Generate an HTML recon report."""
    now = datetime.now()
    target = scan_data.get("target", "unknown")

    if not filename:
        safe_target = "".join(c if c.isalnum() else "_" for c in target)
        filename = f"bounty_report_{safe_target}_{now.strftime('%Y%m%d_%H%M%S')}"

    template_data = {
        "title": REPORT_TITLE,
        "author": REPORT_AUTHOR,
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "target": target,
        "scan_data": scan_data,
    }

    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    template = env.get_template("report.html")
    html = template.render(**template_data)

    output_path = OUTPUT_DIR / f"{filename}.html"
    output_path.write_text(html, encoding="utf-8")
    logger.info(f"Report generated: {output_path}")
    return str(output_path)
