"""
Honeypot Detector v1.0 - Modern Honeypot Bypass
Detect and avoid honeypot traps in HTML/CSS.
"""
import re
from urllib.parse import urljoin
from typing import List, Set, Optional
from bs4 import BeautifulSoup, Tag
import logging

logger = logging.getLogger(__name__)


class HoneypotDetector:
    """Detect and avoid honeypot traps in HTML/CSS."""

    HONEYPOT_CLASS_PATTERNS = [
        re.compile(r"(?:honey|trap|spam|bot|hidden|invisible|fake|decoy)", re.I),
        re.compile(r"visually-hidden|screen-reader|sr-only"),
        re.compile(r"display-?none|hidden-xs|hidden-sm|hidden-md|hidden-lg"),
    ]

    def __init__(self):
        self.visited_links: Set[str] = set()
        self.base_url: Optional[str] = None

    def _extract_inline_styles(self, element: Tag) -> List[str]:
        """Get all style rules affecting this element."""
        styles = []
        if element.get("style"):
            styles.append(element["style"])
        parent = element.find_parent()
        if parent and parent.get("style"):
            styles.append(parent["style"])
        return styles

    def _is_hidden_by_style(self, styles: List[str]) -> bool:
        """Parse CSS styles to detect hidden elements."""
        for style in styles:
            style_lower = style.lower()

            # Obvious display/visibility/opacity rules
            if any(hint in style_lower for hint in [
                "display:none",
                "display: none",
                "visibility:hidden",
                "visibility: hidden",
                "opacity:0",
                "opacity: 0",
                "opacity:0.0",
                "height:0",
                "height: 0",
                "width:0",
                "width: 0",
                "left:-9999",
                "top:-9999",
            ]):
                return True

            # White text on white background
            if "color:#fff" in style_lower and "background:#fff" in style_lower:
                return True
            if "color:white" in style_lower and "background:white" in style_lower:
                return True

            # Element completely collapsed
            if "max-height:0" in style_lower or "max-width:0" in style_lower:
                return True

        return False

    def _has_honeypot_class(self, element: Tag) -> bool:
        """Check if element has suspicious class names."""
        classes = element.get("class", [])
        if isinstance(classes, str):
            classes = [classes]

        for cls in classes:
            for pattern in self.HONEYPOT_CLASS_PATTERNS:
                if pattern.search(cls):
                    logger.debug(f"Detected honeypot class: {cls}")
                    return True
        return False

    def _is_zero_dimension(self, element: Tag) -> bool:
        """Check if element has zero or near-zero dimensions."""
        styles = self._extract_inline_styles(element)
        for style in styles:
            if "width:0" in style.lower() or "width: 0" in style.lower():
                return True
            if "height:0" in style.lower() or "height: 0" in style.lower():
                return True
        return False

    def _is_off_screen(self, element: Tag) -> bool:
        """Detect if element is positioned far off-screen."""
        styles = self._extract_inline_styles(element)
        for style in styles:
            if "position:absolute" in style.lower() and (
                "left:-" in style.lower() or "top:-" in style.lower()
            ):
                return True
        return False

    def is_honeypot(self, element: Tag) -> bool:
        """Combined check: is this element a trap?"""
        if self._has_honeypot_class(element):
            return True

        styles = self._extract_inline_styles(element)
        if self._is_hidden_by_style(styles):
            return True

        if self._is_zero_dimension(element):
            return True

        if self._is_off_screen(element):
            return True

        # Check for decoy input fields
        if element.name == "input":
            input_type = element.get("type", "").lower()
            if input_type in ["hidden", "honeypot", "trap"]:
                return True
            name = element.get("name", "").lower()
            if any(trap in name for trap in ["honeypot", "trap", "spam", "bot"]):
                return True

        # Check for links with suspicious href
        if element.name == "a" and element.get("href"):
            href = element["href"].lower()
            if any(trap in href for trap in ["honeypot", "trap", "nofollow"]):
                return True

        return False

    def extract_safe_links(self, html: str, base_url: str) -> List[str]:
        """
        Crawl HTML and return only visible, non-trap links.
        """
        self.base_url = base_url
        soup = BeautifulSoup(html, "html.parser")
        safe_links = []

        for element in soup.find_all("a", href=True):
            if self.is_honeypot(element):
                logger.debug(f"Skipping honeypot link: {element.get('href')}")
                continue

            href = element["href"]
            full_url = urljoin(base_url, href)

            # Avoid recursion and out-of-scope
            if full_url in self.visited_links:
                continue
            if not full_url.startswith(("http://", "https://")):
                continue

            safe_links.append(full_url)
            self.visited_links.add(full_url)

        logger.info(f"Extracted {len(safe_links)} safe links from {len(soup.find_all('a', href=True))} total")
        return safe_links

    def extract_safe_inputs(self, html: str) -> List[dict]:
        """Return visible form inputs only."""
        soup = BeautifulSoup(html, "html.parser")
        safe_inputs = []

        for element in soup.find_all(["input", "textarea", "select"]):
            if self.is_honeypot(element):
                continue
            safe_inputs.append({
                "name": element.get("name", ""),
                "type": element.get("type", "text"),
                "element": str(element),
            })

        return safe_inputs
