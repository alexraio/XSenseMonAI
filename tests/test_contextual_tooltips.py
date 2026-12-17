"""Regression and structural tests for Contextual Web UI Tooltips (Item 2)."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_SRC = ROOT / "web" / "frontend" / "src"
HELP_CONTENT_PATH = FRONTEND_SRC / "lib" / "helpContent.ts"
POLYFILLS_PATH = FRONTEND_SRC / "lib" / "webPlatformPolyfills.ts"
THEME_CSS_PATH = FRONTEND_SRC / "styles" / "theme.css"
HELP_COMPONENT_PATH = FRONTEND_SRC / "components" / "ui" / "HelpTooltip.tsx"


def _extract_ts_object_keys(source: str, export_name: str) -> set[str]:
    match = re.search(
        rf"export const {export_name}\s*=\s*\{{(.*?)\}}\s*as const",
        source,
        flags=re.DOTALL,
    )
    assert match is not None, f"Could not find {export_name} in helpContent.ts"
    body = match.group(1)
    keys: set[str] = set()
    for line in body.splitlines():
        key_match = re.match(r"^\s{2}([a-z0-9_]+)\s*:\s*(?:\{|')", line)
        if key_match:
            keys.add(key_match.group(1))
    return keys


def test_help_topics_and_nav_tooltips_are_wired_without_dangling_or_orphan_keys() -> None:
    help_src = HELP_CONTENT_PATH.read_text(encoding="utf-8")
    defined_help_topics = _extract_ts_object_keys(help_src, "HELP_TOPICS")
    defined_nav_tooltips = _extract_ts_object_keys(help_src, "NAV_TOOLTIPS")

    assert len(defined_help_topics) >= 25
    assert len(defined_nav_tooltips) == 19

    # Ensure every HELP_TOPICS entry has non-empty title and summary
    for topic in sorted(defined_help_topics):
        block_match = re.search(
            rf"^\s{{2}}{re.escape(topic)}\s*:\s*\{{(.*?)^\s{{2}}\}},",
            help_src,
            flags=re.DOTALL | re.MULTILINE,
        )
        assert block_match is not None, f"Missing block for topic '{topic}'"
        block = block_match.group(1)
        assert "title:" in block, f"Topic '{topic}' is missing title"
        assert "summary:" in block, f"Topic '{topic}' is missing summary"

    # Scan all TSX files for helpTopic/topic references
    referenced_help_topics: set[str] = set()
    referenced_nav_tooltips: set[str] = set()
    for tsx_file in FRONTEND_SRC.rglob("*.tsx"):
        text = tsx_file.read_text(encoding="utf-8")
        for m in re.finditer(r'helpTopic=["\']([a-z0-9_]+)["\']', text):
            referenced_help_topics.add(m.group(1))
        for m in re.finditer(r'<HelpPopover[^>]*\btopic=["\']([a-z0-9_]+)["\']', text):
            referenced_help_topics.add(m.group(1))
        for m in re.finditer(r'<NavTooltip[^>]*\btopic=["\']([a-z0-9_]+)["\']', text):
            referenced_nav_tooltips.add(m.group(1))
        for m in re.finditer(r'tooltipTopic:\s*["\']([a-z0-9_]+)["\']', text):
            referenced_nav_tooltips.add(m.group(1))

    missing_help = referenced_help_topics - defined_help_topics
    orphan_help = defined_help_topics - referenced_help_topics
    missing_nav = referenced_nav_tooltips - defined_nav_tooltips
    orphan_nav = defined_nav_tooltips - referenced_nav_tooltips

    assert not missing_help, f"Dangling HelpTopicId references: {sorted(missing_help)}"
    assert not orphan_help, f"Unused HelpTopicId entries: {sorted(orphan_help)}"
    assert not missing_nav, f"Dangling NavTooltipId references: {sorted(missing_nav)}"
    assert not orphan_nav, f"Unused NavTooltipId entries: {sorted(orphan_nav)}"


def test_help_content_contains_no_real_public_ips_or_secrets() -> None:
    help_src = HELP_CONTENT_PATH.read_text(encoding="utf-8")
    for ip_str in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", help_src):
        addr = ipaddress.ip_address(ip_str)
        is_allowed_doc = (
            addr.is_private
            or addr.is_loopback
            or addr in ipaddress.ip_network("192.0.2.0/24")
            or addr in ipaddress.ip_network("198.51.100.0/24")
            or addr in ipaddress.ip_network("203.0.113.0/24")
        )
        assert is_allowed_doc, f"Disallowed non-RFC1918/non-RFC5737 IP in helpContent.ts: {ip_str}"

    for secret_re in (r"sk-[A-Za-z0-9]{20,}", r"ghp_[A-Za-z0-9]{20,}", r"xsm_[A-Za-z0-9]{16,}"):
        assert not re.search(secret_re, help_src), "Secret-like pattern found in helpContent.ts"


def test_conditional_polyfills_and_modern_popover_css_contract() -> None:
    polyfills_src = POLYFILLS_PATH.read_text(encoding="utf-8")
    for pkg in (
        "@oddbird/popover-polyfill",
        "invokers-polyfill",
        "interestfor",
        "@oddbird/css-anchor-positioning",
    ):
        assert f"import('{pkg}')" in polyfills_src, f"Missing dynamic import for {pkg}"
        # Ensure it is not loaded at top level via static import
        assert f"from '{pkg}'" not in polyfills_src, f"Unexpected static import for {pkg}"

    assert "Object.hasOwn(HTMLElement.prototype, 'popover')" in polyfills_src
    assert "'commandForElement' in HTMLButtonElement.prototype" in polyfills_src
    assert "'interestForElement' in HTMLButtonElement.prototype" in polyfills_src
    assert "CSS.supports('anchor-name: --a')" in polyfills_src

    css_src = THEME_CSS_PATH.read_text(encoding="utf-8")
    assert ":is(:popover-open, .\\:popover-open)" in css_src
    assert "position-area: block-end" in css_src
    assert "anchor(bottom)" in css_src
    assert "--interest-delay-start" in css_src

    comp_src = HELP_COMPONENT_PATH.read_text(encoding="utf-8")
    assert "commandfor" in comp_src
    assert "interestfor" in comp_src
    assert "popover: 'auto'" in comp_src
    assert "popover: 'hint'" in comp_src
