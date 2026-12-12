"""Public vendor directories used independently of any account credentials.

These parsers only extract model identifiers. Never follow links in downloaded
documents, import display text, or use the documents to set prices or endpoints.
"""
from __future__ import annotations

from html.parser import HTMLParser
import re


_SOURCES = {
    "openai": "https://developers.openai.com/api/docs/models.md",
    "claude": "https://platform.claude.com/docs/en/about-claude/model-deprecations.md",
    "glm": "https://docs.bigmodel.cn/cn/guide/start/model-overview.md",
    "deepseek": "https://api-docs.deepseek.com/quick_start/pricing/",
}

# Match the catalog entries, not example request bodies or historical references.
_ROWS = {
    "openai": re.compile(
        r"^- \[[^\]\r\n]{1,160}\]\((?:https://developers\.openai\.com)?/api/docs/models/"
        r"((?:gpt-[0-9]|o[0-9])[a-z0-9.-]{0,150}|chat-latest)\.md\)", re.M),
    "claude": re.compile(r"^\| *`?(claude-[a-z0-9-]{1,150})`? *\| *Active *\|", re.M),
    # The GLM display name identifies the variant. Multiple variants share a documentation URL.
    "glm": re.compile(
        r"^(?:> *)?\| *\[(GLM-[0-9][A-Za-z0-9.-]{0,150})\]"
        r"\(https://docs\.bigmodel\.cn/cn/guide/models/(?:text/|vlm/|free/|glm-)", re.M | re.I | re.ASCII),
}


class _DeepSeekTable(HTMLParser):
    """Read only the MODEL row. Footnotes in superscripts are not part of IDs."""
    def __init__(self):
        super().__init__()
        self.models = []
        self.row = []
        self.cell = None
        self.footnote = False

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.row = []
        if tag in ("td", "th"):
            self.cell = []
        if tag == "sup":
            self.footnote = True

    def handle_data(self, data):
        if self.cell is not None and not self.footnote:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag == "sup":
            self.footnote = False
        if tag in ("td", "th") and self.cell is not None:
            self.row.append("".join(self.cell).strip())
            self.cell = None
        if tag == "tr" and self.row and self.row[0].lower() == "model":
            self.models.extend(value for value in self.row[1:]
                               if re.fullmatch(r"deepseek-[a-z0-9.-]{1,150}", value))


def public_source(provider: str) -> str:
    if not isinstance(provider, str) or provider not in _SOURCES:
        raise ValueError("unsupported_directory")
    return _SOURCES[provider]


def parse_public(provider: str, raw: bytes) -> list[str]:
    """Fail closed on empty or unrecognizable pages so callers can retain the last good list."""
    public_source(provider)
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 256 * 1024:
        raise ValueError("invalid_directory")
    try:
        body = raw.decode("utf-8")
        if provider == "deepseek":
            table = _DeepSeekTable()
            table.feed(body)
            table.close()
            ids = table.models
        else:
            ids = _ROWS[provider].findall(body)
            if provider == "glm":
                ids = [model.lower() for model in ids]
    except (ValueError, AssertionError):
        raise ValueError("invalid_directory") from None
    if not ids:
        raise ValueError("empty_directory")
    return list(dict.fromkeys(ids))
