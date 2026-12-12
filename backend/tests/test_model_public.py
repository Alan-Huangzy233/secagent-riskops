"""Offline fixtures for public model directories. No API keys or HTTP clients."""
from urllib.parse import urlsplit

import pytest

from app.telemetry.model_public import parse_public, public_source


@pytest.mark.parametrize("provider,origin", [
    ("glm", "docs.bigmodel.cn"),
    ("openai", "developers.openai.com"),
    ("deepseek", "api-docs.deepseek.com"),
    ("claude", "platform.claude.com"),
])
def test_public_documents_use_only_vendor_hosts(provider, origin):
    url = urlsplit(public_source(provider))
    assert url.scheme == "https" and url.netloc == origin and not url.query and not url.fragment
    for body in (b"", b"unexpected document", b"<title>Sign in</title>", b"\xff", b"x" * (256 * 1024 + 1)):
        with pytest.raises(ValueError):
            parse_public(provider, body)


@pytest.mark.parametrize("provider", ["custom", "https://untrusted.invalid", None, ["claude"]])
def test_unknown_directory_cannot_be_used_as_url(provider):
    with pytest.raises(ValueError):
        public_source(provider)
    with pytest.raises(ValueError):
        parse_public(provider, b"value")


def test_openai_reads_unique_language_model_links_only():
    body = b"""
- [GPT A](/api/docs/models/gpt-6.3-astra.md): featured
- [GPT B](https://developers.openai.com/api/docs/models/gpt-6.2-sol.md)
- [Mirror](https://untrusted.invalid/api/docs/models/gpt-40.md)
- [Image](/api/docs/models/gpt-image-example.md)
- [Chat](/api/docs/models/chat-latest.md)
- [GPT A](/api/docs/models/gpt-6.3-astra.md)
See also [older model](/api/docs/models/gpt-5.md)
"""
    assert parse_public("openai", body) == ["gpt-6.3-astra", "gpt-6.2-sol", "chat-latest"]


def test_claude_reads_current_state_and_ignores_migration_text():
    body = b"""
| claude-active-2 | Active | N/A | unknown |
| claude-older-1 | Deprecated | June | October |
| claude-retired-1 | Retired | June | October |
| `claude-current` | Active | N/A | unknown |
| October | `claude-old` | `claude-replacement` |
"""
    assert parse_public("claude", body) == ["claude-active-2", "claude-current"]


def test_glm_uses_variant_names_not_shared_urls():
    body = b"""
| [GLM-5.4](https://docs.bigmodel.cn/cn/guide/models/glm-5.4.md) | 1M |
> | [GLM-5.3-FlashX](https://docs.bigmodel.cn/cn/guide/models/vlm/glm-5.3-flash.md) | 1M |
> | [GLM-5.3-FlashX-Legal](https://docs.bigmodel.cn/cn/guide/models/vlm/glm-5.3-flash.md#legal) | 1M |
> | [GLM-4-Voice](https://docs.bigmodel.cn/cn/guide/models/sound-and-video/glm-4-voice) | Audio |
| [GLM-99](https://untrusted.invalid/cn/guide/models/text/glm-99) | 10 |
"""
    assert parse_public("glm", body) == ["glm-5.4", "glm-5.3-flashx", "glm-5.3-flashx-legal"]


def test_deepseek_reads_model_row_without_footnotes_or_other_tables():
    body = b"""<!doctype html>
<table><tr><td colspan="3">MODEL</td><td>deepseek-flash<sup>(1)</sup></td>
<td><code>deepseek-v4-pro</code></td></tr>
<tr><th>History</th><td>deepseek-removed</td></tr></table>
<p>deepseek-retired</p>
"""
    assert parse_public("deepseek", body) == ["deepseek-flash", "deepseek-v4-pro"]
